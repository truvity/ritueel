package ceremony_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The check of the history on a personal bundle: an adoption writes a trust set with no root list, and the check reads
// such a set through the record that lists its files, with no root list to anchor.

// aaWholeBundle is a personal bundle that the whole of an adoption was written into, with its record.
func aaWholeBundle(t *testing.T) (*aaRun, []byte) {
	t.Helper()
	r := aaStart(t)
	rb := r.whole()
	return r, rb
}

func aaCodes(rep *history.Report) []history.Code { return rep.Reasons() }

func TestTheCheckOfTheHistoryIsCleanOnAPersonalBundleThatIsWhole(t *testing.T) {
	r, rb := aaWholeBundle(t)
	rep := r.b.check()
	if !rep.Clean() || rep.Records != 1 || len(rep.Ends) != 1 || rep.Ends[0] != sum(rb) || len(rep.Notices()) != 0 {
		t.Fatalf("findings %+v, %d records, ends %v", rep.Findings, rep.Records, rep.Ends)
	}
	// the set has no root list, and the check does not ask for one
	if _, err := os.Stat(filepath.Join(r.setDir(), "root-list.json")); err == nil {
		t.Error("the personal set holds a root list")
	}
	// the state that a later plan is judged against: one record, its end, and no root list
	in, err := history.Inspect(context.Background(), r.b.raw)
	if err != nil || in.State == nil || in.State.Records != 1 || in.State.End != sum(rb) || len(in.State.Lists) != 0 || in.State.Newest != nil {
		t.Errorf("Inspect: %+v, %v", in, err)
	}
	// and the artifacts of the record are the checks' own: the checks of the artifacts accept what the history check does
	a := r.a
	if err := checkAdoptedOnDisk(t, r, a); err != nil {
		t.Error(err)
	}
}

func TestTheCheckOfTheHistoryFindsWhatIsChangedInAPersonalBundle(t *testing.T) {
	type edit func(t *testing.T, r *aaRun)
	pgp := func(r *aaRun) string { return filepath.Join(r.setDir(), aaFingerprint(r.a)+".pgp") }
	asc := func(r *aaRun) string { return filepath.Join(r.setDir(), aaFingerprint(r.a)+".asc") }
	flip := func(path func(r *aaRun) string, at int) edit {
		return func(t *testing.T, r *aaRun) {
			b, err := os.ReadFile(path(r))
			if err != nil {
				t.Fatal(err)
			}
			b[at%len(b)] ^= 1
			aaWrite(t, path(r), b)
		}
	}
	for name, c := range map[string]struct {
		edit edit
		code history.Code
	}{
		"a file in the set that is not listed": {func(t *testing.T, r *aaRun) { aaWrite(t, filepath.Join(r.setDir(), "notes.txt"), []byte("x")) }, history.FileUnlisted},
		"a changed certificate":                {flip(pgp, 10), history.FileDigest},
		"a changed armoured file":              {flip(asc, 40), history.FileDigest},
		"a root.json that does not match": {func(t *testing.T, r *aaRun) {
			p := filepath.Join(r.b.dir, "roots", "A", "root.json")
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			aaWrite(t, p, append(b, ' '))
		}, history.FileDigest},
		"a certificate that is gone":    {func(t *testing.T, r *aaRun) { _ = os.Remove(pgp(r)) }, history.FileMissing},
		"an armoured file that is gone": {func(t *testing.T, r *aaRun) { _ = os.Remove(asc(r)) }, history.FileMissing},
	} {
		r, _ := aaWholeBundle(t)
		c.edit(t, r)
		rep := r.b.check()
		if rep.Clean() || !slices.Contains(aaCodes(rep), c.code) {
			t.Errorf("%s: findings %v, want one with the code %s", name, aaCodes(rep), c.code)
		}
	}
}

// checkAdoptedOnDisk holds the files of the bundle to the checks of an adoption.
func checkAdoptedOnDisk(t *testing.T, r *aaRun, a *aaMadeOnce) error {
	t.Helper()
	if err := ceremony.CheckAdoptedRootJSON(r.b.read("roots", "A", "root.json"), a.plan, a.made); err != nil {
		return err
	}
	return ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, aaFingerprint(a), a.made.CertificateSHA256)
}

// The damage that the check of the history judges in a personal set, which has no root list: the files are listed by the record
// and their digests are checked as for any set, and the set as a whole is judged against the digest that the record lists.
func TestTheCheckOfTheHistoryJudgesAPersonalSetAsAWhole(t *testing.T) {
	pgp := func(r *aaRun) string { return filepath.Join(r.setDir(), aaFingerprint(r.a)+".pgp") }
	asc := func(r *aaRun) string { return filepath.Join(r.setDir(), aaFingerprint(r.a)+".asc") }
	for name, c := range map[string]struct {
		damage func(t *testing.T, r *aaRun)
		codes  []history.Code // each must be among the findings
	}{
		"a second key after the armoured block": {func(t *testing.T, r *aaRun) {
			b, _ := os.ReadFile(asc(r))
			aaWrite(t, asc(r), append(b, aaOtherBlock(t)...))
		}, []history.Code{history.PersonalSetInvalid, history.FileDigest}},
		"the certificate replaced by an older certificate of the same key": {func(t *testing.T, r *aaRun) {
			aaWrite(t, pgp(r), aaOlderCertificate(t))
		}, []history.Code{history.PersonalSetInvalid, history.FileDigest}},
		"the files renamed to another fingerprint": {func(t *testing.T, r *aaRun) {
			other := strings.Repeat("c", 40)
			_ = os.Rename(pgp(r), filepath.Join(r.setDir(), other+".pgp"))
			_ = os.Rename(asc(r), filepath.Join(r.setDir(), other+".asc"))
		}, []history.Code{history.PersonalSetInvalid, history.FileMissing}},
		"a third file": {func(t *testing.T, r *aaRun) { aaWrite(t, filepath.Join(r.setDir(), "notes.txt"), []byte("x")) }, []history.Code{history.FileUnlisted}},
		"a link for the armoured file": {func(t *testing.T, r *aaRun) {
			_ = os.Remove(asc(r))
			_ = os.Symlink(pgp(r), asc(r))
		}, []history.Code{history.PersonalSetInvalid, history.FileDigest}},
		"the folder renamed": {func(t *testing.T, r *aaRun) {
			_ = os.Rename(r.setDir(), filepath.Join(r.b.dir, "trust", "1-00000000"))
		}, []history.Code{history.TrustSetUnlisted, history.FileMissing}},
	} {
		r, _ := aaWholeBundle(t)
		c.damage(t, r)
		rep := r.b.check()
		for _, want := range c.codes {
			if rep.Clean() || !slices.Contains(aaCodes(rep), want) {
				t.Errorf("%s: findings %v, want one with the code %s", name, aaCodes(rep), want)
			}
		}
	}
	// the record that lists no certificate: the set is listed by the armoured file and the root.json only
	r := aaStart(t)
	r.journals()
	if err := r.folder.WriteTranscript([]byte("the plan was shown\n")); err != nil {
		t.Fatal(err)
	}
	r.artifacts()
	in := r.recordIn()
	in.Artifacts = slices.DeleteFunc(slices.Clone(in.Artifacts), func(p string) bool { return strings.HasSuffix(p, ".pgp") })
	if _, err := r.folder.Record(in); err != nil {
		t.Fatalf("Record: %v", err)
	}
	rep := r.b.check()
	if !slices.Contains(aaCodes(rep), history.PersonalSetInvalid) {
		t.Errorf("a record with no certificate: findings %v", aaCodes(rep))
	}
}

// aaOlderCertificate is the certificate of the key as it was before the adoption: whole and the same key, and not the one that
// the record lists.
func aaOlderCertificate(t testing.TB) []byte {
	t.Helper()
	f := mgFixture(t, exporttest.P384, true)
	fk, err := openpgp.ReadForeignKey(f.export)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	return fk.Certificate()
}

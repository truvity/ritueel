package ceremony_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/ceremonytest"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/testrepo"
)

// qrHistory runs the check of the history on the bundle of a run, and says what it says: "found" and the codes of the
// failing findings, "notice" and the codes of the notices, "not found" for a bundle that the check takes as whole, or
// "error" for a bundle that the check cannot read at all.
func qrHistory(t testing.TB, r *qrSetRun) string {
	t.Helper()
	rep, err := history.Check(context.Background(), r.b.raw)
	if err != nil {
		return "error " + err.Error()
	}
	in, err := history.Inspect(context.Background(), r.b.raw)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	// Inspect reports what Check reports, and holds the state of the history exactly when the report is clean
	if got, want := fmt.Sprint(in.Report.Findings), fmt.Sprint(rep.Findings); got != want || (in.State != nil) != rep.Clean() {
		t.Errorf("Inspect: findings %s, state %t; Check: findings %s, clean %t", got, in.State != nil, want, rep.Clean())
	}
	switch {
	case !rep.Clean():
		return "found " + qrCodes(rep.Reasons())
	case len(rep.Notices()) != 0:
		return "notice " + qrCodes(rep.Warnings())
	}
	return "not found"
}

func qrCodes(cs []history.Code) string {
	var out []string
	for _, c := range cs {
		out = append(out, string(c))
	}
	return strings.Join(out, ",")
}

func qrWholeSet(t testing.TB, q *qrAdoption) *qrSetRun {
	t.Helper()
	r, _ := qrWhole(t, q)
	return &qrSetRun{aaRun: r, q: q, dir: r.arts.SetDir, fp: q.plan.Adoption.Fingerprint, sha: q.made.CertificateSHA256}
}

// qrRootDamages are damages of roots/ in a whole personal bundle.
func qrRootDamages() []qrSetDamage {
	rootJSON := func(r *qrSetRun) string { return filepath.Join(r.b.dir, "roots", "A", "root.json") }
	return []qrSetDamage{
		{name: "root.json missing", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Remove(rootJSON(r))) }},
		{name: "root.json with a space at its end", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, rootJSON(r), append(qrRead(t, rootJSON(r)), ' ')) }},
		{name: "root.json of another adoption", do: func(t *testing.T, r *qrSetRun) {
			o := qrOtherKey(t, r.q)
			arts, err := ceremonyBuild(o)
			qrOK(t, err)
			aaWrite(t, rootJSON(r), arts)
		}},
		{name: "root.json with the mode 0600", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Chmod(rootJSON(r), 0o600)) }},
		{name: "a link in place of root.json", do: func(t *testing.T, r *qrSetRun) {
			target := filepath.Join(r.b.dir, "elsewhere.json")
			aaWrite(t, target, qrRead(t, rootJSON(r)))
			qrOK(t, os.Remove(rootJSON(r)))
			qrOK(t, os.Symlink(target, rootJSON(r)))
		}},
		{name: "a folder in place of root.json", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Remove(rootJSON(r)))
			qrOK(t, os.Mkdir(rootJSON(r), 0o755))
		}},
		{name: "an extra file next to root.json", do: func(t *testing.T, r *qrSetRun) {
			aaWrite(t, filepath.Join(r.b.dir, "roots", "A", "notes.txt"), []byte("x"))
		}},
		{name: "an extra empty folder in roots", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Mkdir(filepath.Join(r.b.dir, "roots", "B"), 0o755)) }},
		{name: "a second root.json that no record lists", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Mkdir(filepath.Join(r.b.dir, "roots", "B"), 0o755))
			aaWrite(t, filepath.Join(r.b.dir, "roots", "B", "root.json"), qrRead(t, rootJSON(r)))
		}},
		{name: "a second set that no record lists", do: func(t *testing.T, r *qrSetRun) {
			dir := filepath.Join(r.b.dir, "trust", "2-"+r.sha[:8])
			qrOK(t, os.Mkdir(dir, 0o755))
			aaWrite(t, filepath.Join(dir, filepath.Base(r.pgp())), qrRead(t, r.pgp()))
		}},
		{name: "an empty set folder that no record lists", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Mkdir(filepath.Join(r.b.dir, "trust", "2-00000000"), 0o755))
		}},
		{name: "a file in trust", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, filepath.Join(r.b.dir, "trust", "notes.txt"), []byte("x")) }},
		{name: "the whole trust folder missing", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.RemoveAll(filepath.Join(r.b.dir, "trust"))) }},
		{name: "the whole roots folder missing", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.RemoveAll(filepath.Join(r.b.dir, "roots"))) }},
		{name: "an extra file in a folder of the set", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Mkdir(filepath.Join(r.setDir(), "more"), 0o755))
			aaWrite(t, filepath.Join(r.setDir(), "more", "x"), []byte("x"))
		}},
	}
}

var qrHistoryWant = map[string]string{
	"a byte added to the certificate":                                                        "found file-digest,personal-set-invalid",
	"a file in trust":                                                                        "notice unexpected-file",
	"a folder in place of root.json":                                                         "found file-digest",
	"a folder in place of the armoured form":                                                 "found file-digest,personal-set-invalid",
	"a folder in place of the certificate":                                                   "found file-digest,personal-set-invalid",
	"a keyring":                                                                              "found file-unlisted,personal-set-invalid",
	"a link in place of root.json":                                                           "found file-digest",
	"a link in place of the armoured form":                                                   "found file-digest,personal-set-invalid",
	"a link in place of the certificate":                                                     "found file-digest,personal-set-invalid",
	"a link in place of the set folder":                                                      "found file-missing,unexpected-name",
	"a link in place of the trust folder":                                                    "error fsx: open-dir \"trust\": a symbolic link is not followed: not a directory",
	"a link to the other file in place of the certificate":                                   "found file-digest,personal-set-invalid",
	"a root list":                                                                            "found file-unlisted,anchor-unknown",
	"a second root.json that no record lists":                                                "not found",
	"a second set that no record lists":                                                      "found trust-set-unlisted",
	"an empty armoured form":                                                                 "found file-digest,personal-set-invalid",
	"an empty certificate":                                                                   "found file-digest,personal-set-invalid",
	"an empty set folder that no record lists":                                               "found trust-set-unlisted",
	"an extra empty folder in roots":                                                         "not found",
	"an extra empty folder":                                                                  "found personal-set-invalid",
	"an extra file in a folder of the set":                                                   "found file-unlisted,personal-set-invalid",
	"an extra file next to root.json":                                                        "not found",
	"an extra file that is hidden":                                                           "found file-unlisted,personal-set-invalid",
	"an extra file":                                                                          "found file-unlisted,personal-set-invalid",
	"both files missing":                                                                     "found file-missing,personal-set-invalid",
	"one byte of the certificate changed":                                                    "found file-digest,personal-set-invalid",
	"root.json missing":                                                                      "found file-missing",
	"root.json of another adoption":                                                          "found file-digest",
	"root.json with a space at its end":                                                      "found file-digest",
	"root.json with the mode 0600":                                                           "not found",
	"the armoured form missing":                                                              "found file-missing,personal-set-invalid",
	"the armoured form of a private key block":                                               "found file-digest,personal-set-invalid",
	"the armoured form of a signature block":                                                 "found file-digest,personal-set-invalid",
	"the armoured form of another certificate":                                               "found file-digest,personal-set-invalid",
	"the armoured form of the binary certificate":                                            "found file-digest,personal-set-invalid",
	"the armoured form of the same key with another set of user IDs":                         "found file-digest,personal-set-invalid",
	"the armoured form with a block of a secret key after it":                                "found file-digest,personal-set-invalid",
	"the armoured form with a header line":                                                   "found file-digest,personal-set-invalid",
	"the armoured form with a wrong checksum":                                                "found file-digest,personal-set-invalid",
	"the armoured form with another Version line":                                            "found file-digest,personal-set-invalid",
	"the armoured form with blank lines before the block":                                    "found file-digest,personal-set-invalid",
	"the armoured form with line ends of two bytes":                                          "found file-digest,personal-set-invalid",
	"the armoured form with no checksum":                                                     "found file-digest,personal-set-invalid",
	"the armoured form with no line feed at its end":                                         "found file-digest,personal-set-invalid",
	"the armoured form with text after it":                                                   "found file-digest,personal-set-invalid",
	"the armoured form with text before it":                                                  "found file-digest,personal-set-invalid",
	"the armoured form with the armour of another certificate after it":                      "found file-digest,personal-set-invalid",
	"the armoured form with the block twice":                                                 "found file-digest,personal-set-invalid",
	"the armoured form with the mode 0755":                                                   "not found",
	"the certificate and the armoured form of another adoption of the same key":              "found file-digest,personal-set-invalid",
	"the certificate cut short":                                                              "found file-digest,personal-set-invalid",
	"the certificate missing":                                                                "found file-missing,personal-set-invalid",
	"the certificate of another key under the right names":                                   "found file-digest,personal-set-invalid",
	"the certificate of another key, its digest given, under the right names":                "found file-digest,personal-set-invalid",
	"the certificate of another key, its digest, its fingerprint and its folder given":       "found file-digest,personal-set-invalid",
	"the certificate with the mode 0600":                                                     "not found",
	"the certificate with the mode 0666":                                                     "not found",
	"the digest of the changed certificate given, with its folder":                           "found file-missing,trust-set-unlisted",
	"the digest of the changed certificate given, with the old folder":                       "found file-digest,personal-set-invalid",
	"the files of another key under its names":                                               "found file-missing,file-unlisted,personal-set-invalid",
	"the last byte of the certificate changed":                                               "found file-digest,personal-set-invalid",
	"the right certificate under the names of another fingerprint":                           "found file-missing,file-unlisted,personal-set-invalid",
	"the right certificate under the names of another fingerprint, which the caller expects": "found file-missing,file-unlisted,personal-set-invalid",
	"the set folder missing":                                                                 "found file-missing",
	"the set folder under another digest, given as its folder":                               "found file-missing,trust-set-unlisted",
	"the set folder under another sequence, given as its folder":                             "found file-missing,trust-set-unlisted",
	"the set folder with the mode 0777":                                                      "not found",
	"the whole roots folder missing":                                                         "found file-missing",
	"the whole trust folder missing":                                                         "found file-missing",
}

// qrArgumentOnly are the damages of the set that are in the arguments of the check and not on the disk.
var qrArgumentOnly = map[string]bool{"a wrong digest given": true}

// What the check of the history says of each damage of the disk of a whole personal bundle, pinned: the list of the
// damages that it does not find is the list of the entries "not found" above (the order of the entries is the order of
// their names). The bundle is of each of three kinds of key, and the answer is the same for all.
func TestTheCheckOfTheHistorySaysThisOfEveryDamageOfAWholePersonalBundle(t *testing.T) {
	damages := append(qrSetDamages(), qrRootDamages()...)
	seen := map[string]bool{}
	for _, d := range damages {
		if qrArgumentOnly[d.name] {
			continue
		}
		seen[d.name] = true
		want, ok := qrHistoryWant[d.name]
		if !ok {
			t.Errorf("%s: no entry in the table of what the check says", d.name)
			continue
		}
		t.Run(strings.ReplaceAll(d.name, " ", "_"), func(t *testing.T) {
			for _, i := range []int{0, 3, 4} {
				if d.sameKey && qrCfgs[i].algo != exporttest.P384 {
					continue
				}
				r := qrWholeSet(t, qrMade(t, i))
				d.do(t, r)
				got := qrHistory(t, r)
				if want == "error" && strings.HasPrefix(got, "error ") {
					continue
				}
				if got != want {
					t.Errorf("%s: the check says %q, pinned %q", qrCfgs[i].name, got, want)
				}
			}
		})
	}
	for name := range qrHistoryWant {
		if !seen[name] {
			t.Errorf("the table has an entry for %q, which is no damage", name)
		}
	}
}

// Whole personal bundles of every kind: the check is clean with one record and one end, the state of the history holds no
// root list, and Inspect says what Check says.
func TestTheCheckOfTheHistoryIsCleanOnWholePersonalBundlesOfEveryKind(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		r, rb := qrWhole(t, q)
		rep, err := history.Check(context.Background(), r.b.raw)
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Clean() || len(rep.Findings) != 0 || rep.Records != 1 || len(rep.Ends) != 1 || rep.Ends[0] != sum(rb) || rep.Omitted != 0 {
			t.Fatalf("findings %+v, %d records, ends %v", rep.Findings, rep.Records, rep.Ends)
		}
		if line := rep.EndLine(); line != "history: 1 ceremony records, end "+sum(rb)[:8] {
			t.Errorf("end line %q", line)
		}
		in, err := history.Inspect(context.Background(), r.b.raw)
		if err != nil || in.State == nil || in.OrderErr != nil || len(in.Unfinished) != 0 {
			t.Fatalf("Inspect: %+v, %v", in, err)
		}
		if in.State.Records != 1 || in.State.End != sum(rb) || len(in.State.Lists) != 0 || in.State.Newest != nil || len(in.State.Unlisted) != 0 || len(in.State.Chain) != 1 {
			t.Errorf("state: %+v", in.State)
		}
	})
}

// Every change of a member of root.json, on the disk of a whole bundle, is a changed file that the record lists: the check
// of the history finds it, as the check of root.json does.
func TestTheCheckOfTheHistoryFindsEveryChangeOfRootJSONOnTheDisk(t *testing.T) {
	q := qrMade(t, 1)
	other := qrOtherKey(t, q)
	arts, err := ceremonyBuild(q)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range qrRootJSONVariants(t, arts, other.plan.Adoption.Fingerprint, other.made.Revocations[0].SHA256) {
		r := qrWholeSet(t, q)
		aaWrite(t, filepath.Join(r.b.dir, "roots", "A", "root.json"), v.b)
		if got := qrHistory(t, r); got != "found file-digest" {
			t.Errorf("%s: the check says %q", name, got)
		}
		if err := ceremony.CheckAdoptedRootJSON(v.b, q.plan, q.made); err == nil {
			t.Errorf("%s: the check of root.json accepts it", name)
		}
	}
}

// An X.509 bundle whose trust set loses its root list: the files are listed by the record, and the check finds them
// missing; a listed set that has neither a root list nor the personal shape is the failing finding personal-set-invalid,
// also when the record is rewritten to list what is left. The one case that is clean is a root list that lost only its
// signature file, with the record rewritten: a rewritten record has another digest, so the history has another end, and
// the end is what a holder of the earlier digest sees (here the end is no longer a19947c6).
func TestTheCheckOfTheHistoryOnAnX509BundleThatLosesItsRootListSaysThis(t *testing.T) {
	const set, rec = "trust/1-9c9a9768/", "history/20261120T100000Z-apply/record.json"
	oldEnd := "a19947c6"
	for name, c := range map[string]struct {
		drop    []string // removed from the disk
		unlist  bool     // and from the list of artifacts of the record
		want    string   // the codes of the failing findings ("" for a clean report)
		lists   int      // the root lists in the state, -1 when there is none
		sameEnd bool
	}{
		"the root list and its signature lost":                       {drop: []string{"root-list.json", "root-list.jws"}, want: "file-missing,personal-set-invalid", lists: -1, sameEnd: true},
		"the root list lost":                                         {drop: []string{"root-list.json"}, want: "file-missing,personal-set-invalid", lists: -1, sameEnd: true},
		"the signature lost":                                         {drop: []string{"root-list.jws"}, want: "file-missing", lists: -1, sameEnd: true},
		"the root list and its signature lost, the record rewritten": {drop: []string{"root-list.json", "root-list.jws"}, unlist: true, want: "personal-set-invalid", lists: -1},
		"the root list lost, the record rewritten":                   {drop: []string{"root-list.json"}, unlist: true, want: "personal-set-invalid", lists: -1},
		// clean on purpose: a record that was rewritten has another digest, so the history has another end, and the end is what
		// a holder of the earlier digest sees (here it is no longer a19947c6)
		"the signature lost, the record rewritten":                   {drop: []string{"root-list.jws"}, unlist: true, want: "", lists: 1},
		"the whole set but the CA bundle lost, the record rewritten": {drop: []string{"root-list.json", "root-list.jws", "ca-bundle.pem"}, unlist: true, want: "trust-set-unlisted", lists: -1},
	} {
		dst := filepath.Join(t.TempDir(), "ca")
		ceremonytest.Copy(t, testrepo.Path(t, "testdata", "recorded-bundles", "first-apply-x509-test-root"), dst)
		var gone []string
		for _, f := range c.drop {
			gone = append(gone, set+f)
			if err := os.Remove(filepath.Join(dst, set+f)); err != nil {
				t.Fatal(err)
			}
		}
		if c.unlist {
			b, err := os.ReadFile(filepath.Join(dst, rec))
			if err != nil {
				t.Fatal(err)
			}
			r, err := files.ReadRecord(b)
			if err != nil {
				t.Fatal(err)
			}
			r.Artifacts = slices.DeleteFunc(r.Artifacts, func(a files.FileRef) bool { return slices.Contains(gone, a.Path) })
			out, err := r.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dst, rec), out, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		fsys, err := fsx.OpenFS(dst)
		if err != nil {
			t.Fatal(err)
		}
		in, err := history.Inspect(context.Background(), fsys)
		_ = fsys.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := qrCodes(in.Report.Reasons()); got != c.want {
			t.Errorf("%s: the failing findings are %q, pinned %q", name, got, c.want)
		}
		lists := -1
		if in.State != nil {
			lists = len(in.State.Lists)
		}
		if lists != c.lists {
			t.Errorf("%s: %d root lists in the state, pinned %d", name, lists, c.lists)
		}
		if same := len(in.Report.Ends) == 1 && strings.HasPrefix(in.Report.Ends[0], oldEnd); same != c.sameEnd {
			t.Errorf("%s: the end is the recorded end: %t, pinned %t (ends %v)", name, same, c.sameEnd, in.Report.Ends)
		}
	}
}

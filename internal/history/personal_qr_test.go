//go:build linux || darwin

package history

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalset"
)

// More of the check of the history on personal bundles: two sets from two records, records that disagree, and the files of a
// set that a record lists with the digests of what stands there (so that no digest finds the damage, and the judgement of the
// set as a whole has to).

// qrKeyFor is the certificate, its armoured form and its fingerprint for the key of a variant, with one user ID.
func qrKeyFor(t testing.TB, variant int, users ...exporttest.Identity) (cert, armoured []byte, fp string) {
	t.Helper()
	if len(users) == 0 {
		users = []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}
	}
	k := exporttest.Make(t, exporttest.Spec{Variant: variant, Identities: users})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	cert, fp = fk.Certificate(), fk.Primary.Fingerprint
	armoured, err = openpgp.ArmourPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	return cert, armoured, fp
}

// qrSetFiles is what a test changes of a personal set before the record lists it: the certificate, the armoured form and the
// fingerprint that the two names carry. The record names the fingerprint of the key, and its folder is named after the digest
// of the certificate that it lists.
type qrSetFiles struct {
	cert, armoured []byte
	nameFP         string
	rootFP         string
}

// qrPersonal makes the ceremony write the personal set of the key of a variant at a trust number, with the record listing the
// files that stand in it, whatever the tweak made of them.
func qrPersonal(t testing.TB, variant int, seq int64, tweak func(f *qrSetFiles)) func(*rec) {
	t.Helper()
	cert, armoured, fp := qrKeyFor(t, variant)
	return qrPersonalFrom(cert, armoured, fp, seq, tweak)
}

// qrPersonalFrom is qrPersonal for a certificate that a test made once, so that two records can list the same bytes.
func qrPersonalFrom(cert, armoured []byte, fp string, seq int64, tweak func(f *qrSetFiles)) func(*rec) {
	f := &qrSetFiles{cert: cert, armoured: armoured, nameFP: fp, rootFP: fp}
	if tweak != nil {
		tweak(f)
	}
	return func(r *rec) {
		r.set = personalset.SetName(seq, files.Digest(f.cert))
		r.artifacts = map[string][]byte{"trust/" + r.set + "/" + f.nameFP + ".pgp": f.cert, "trust/" + r.set + "/" + f.nameFP + ".asc": f.armoured}
		r.record.TrustSequence = seq
		r.plan.TrustSequence = &seq
		r.record.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: f.rootFP, Copyable: true}
		r.refresh()
	}
}

func TestTwoPersonalSetsFromTwoRecordsAreClean(t *testing.T) {
	// the same certificate twice is a certificate that holds every packet of the one before it; two keys are not (that is the finding
	// personal-set-continuity, held in personal_continuity_test.go)
	cert, armoured, fp := qrKeyFor(t, 0)
	b := newBundle(t)
	b.apply(qrPersonalFrom(cert, armoured, fp, 1, nil))
	b.apply(qrPersonalFrom(cert, armoured, fp, 2, nil))
	rep := b.run()
	wantFindings(t, rep, nil)
	if rep.Records != 2 || len(rep.Ends) != 1 {
		t.Errorf("%d records, ends %v", rep.Records, rep.Ends)
	}
	in := b.inspectAdditions()
	if in.State == nil || len(in.State.Lists) != 0 || len(in.State.Unlisted) != 0 || in.State.Records != 2 {
		t.Errorf("state %+v", in.State)
	}
}

func TestARecordThatListsAPersonalSetBesidesAnotherRecordIsJudgedByItsOwnRoot(t *testing.T) {
	setOf := func(b *bundle, i int) string { return "trust/" + b.recs[i].set }
	t.Run("the second record names another fingerprint", func(t *testing.T) {
		b := newBundle(t)
		b.apply(qrPersonal(t, 0, 1, nil))
		b.apply(qrPersonal(t, 1, 2, func(f *qrSetFiles) { f.rootFP = strings.Repeat("0", 40) }))
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, setOf(b, 1)}})
	})
	t.Run("the second record names the fingerprint of the first key", func(t *testing.T) {
		b := newBundle(t)
		_, _, fp0 := qrKeyFor(t, 0)
		b.apply(qrPersonal(t, 0, 1, nil))
		b.apply(qrPersonal(t, 1, 2, func(f *qrSetFiles) { f.rootFP = fp0 }))
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, setOf(b, 1)}})
	})
	t.Run("the first record names no root", func(t *testing.T) {
		b := newBundle(t)
		b.apply(qrPersonal(t, 0, 1, nil), func(r *rec) { r.record.Root = nil; r.refresh() })
		b.apply(qrPersonal(t, 1, 2, nil))
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, setOf(b, 0)}})
	})
	t.Run("the fingerprint of the root in capitals", func(t *testing.T) {
		b := newBundle(t)
		b.apply(qrPersonal(t, 0, 1, func(f *qrSetFiles) { f.rootFP = strings.ToUpper(f.nameFP) }))
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, setOf(b, 0)}})
	})
	t.Run("the trust number of the record is not the number of the folder", func(t *testing.T) {
		b := newBundle(t)
		b.apply(qrPersonal(t, 0, 1, nil), func(r *rec) {
			r.record.TrustSequence = 2
			seq := int64(2)
			r.plan.TrustSequence = &seq
			r.refresh()
		})
		rep := b.run()
		if rep.Clean() || !slices.Contains(rep.Reasons(), PersonalSetInvalid) && !slices.Contains(rep.Reasons(), TrustSequence) {
			t.Errorf("findings %v", findingsOf(rep))
		}
	})
	t.Run("a second set that no record lists", func(t *testing.T) {
		b := newBundle(t)
		b.apply(qrPersonal(t, 0, 1, nil))
		cert, armoured, fp := qrKeyFor(t, 1)
		set := "trust/" + personalset.SetName(2, files.Digest(cert))
		b.mkdir(set)
		b.put(set+"/"+fp+".pgp", cert)
		b.put(set+"/"+fp+".asc", armoured)
		wantFindings(t, b.run(), []wf{{TrustSetUnlisted, set}})
	})
	t.Run("a personal set of a ceremony with no record", func(t *testing.T) {
		b := newBundle(t)
		b.apply(qrPersonal(t, 0, 1, nil))
		b.unfinished(qrPersonal(t, 1, 2, nil))
		rep := b.run()
		if !rep.Clean() || !slices.Contains(rep.Warnings(), UnfinishedCeremony) {
			t.Errorf("findings %v", findingsOf(rep))
		}
	})
}

// A set that two records list: the records agree on its digest, its trust number and the fingerprint of the root, or the set
// cannot be judged.
func TestAPersonalSetThatTwoRecordsListMustBeListedTheSameWay(t *testing.T) {
	cert, armoured, fp := qrKeyFor(t, 0)
	seqOf := func(r *rec, n int64) { r.record.TrustSequence = n; r.plan.TrustSequence = &n }
	_, _, otherFP := qrKeyFor(t, 1)
	list := func(r *rec, set string, c, a []byte) {
		r.artifacts["trust/"+set+"/"+fp+".pgp"], r.artifacts["trust/"+set+"/"+fp+".asc"] = c, a
	}
	for name, c := range map[string]struct {
		second func(set string) func(*rec)
		// exact is a listing that is refused as a set listed at two places: personal-set-invalid at the set, and nothing else
		exact bool
	}{
		"the same files, the same root, the same number": {func(set string) func(*rec) {
			return func(r *rec) {
				r.artifacts = map[string][]byte{}
				list(r, set, cert, armoured)
				seqOf(r, 1)
				r.record.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: fp, Copyable: true}
				r.refresh()
			}
		}, true},
		"another digest for the certificate": {func(set string) func(*rec) {
			return func(r *rec) {
				r.artifacts = map[string][]byte{}
				list(r, set, append(bytes.Clone(cert), 0), armoured)
				seqOf(r, 1)
				r.record.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: fp, Copyable: true}
				r.refresh()
			}
		}, false},
		"another trust number": {func(set string) func(*rec) {
			return func(r *rec) {
				r.artifacts = map[string][]byte{}
				list(r, set, cert, armoured)
				seqOf(r, 2)
				r.record.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: fp, Copyable: true}
				r.refresh()
			}
		}, false},
		"another fingerprint of the root": {func(set string) func(*rec) {
			return func(r *rec) {
				r.artifacts = map[string][]byte{}
				list(r, set, cert, armoured)
				seqOf(r, 1)
				r.record.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: otherFP, Copyable: true}
				r.refresh()
			}
		}, false},
		"no root": {func(set string) func(*rec) {
			return func(r *rec) {
				r.artifacts = map[string][]byte{}
				list(r, set, cert, armoured)
				seqOf(r, 1)
				r.record.Root = nil
				r.refresh()
			}
		}, false},
	} {
		b := newBundle(t)
		first := b.apply(qrPersonalFrom(cert, armoured, fp, 1, nil))
		b.apply(c.second(first.set))
		rep := b.run()
		if c.exact {
			// one set, listed by two records at different places of the history: a personal set is written by one ceremony
			wantFindings(t, rep, []wf{{PersonalSetInvalid, "trust/" + first.set}})
			if d := detail(rep, PersonalSetInvalid, "trust/"+first.set); d != "the set is listed by records at different places of the history; a personal set is written by one ceremony" {
				t.Errorf("%s: the words: %q", name, d)
			}
			continue
		}
		if !slices.Contains(rep.Reasons(), PersonalSetInvalid) && !slices.Contains(rep.Reasons(), FileDigest) {
			t.Errorf("%s: the bundle is taken as whole or for another reason: %v", name, findingsOf(rep))
		}
		if rep.Clean() {
			t.Errorf("%s: the check is clean", name)
		}
	}
}

// qrArmourEdits are the changes of the armoured form that the set check pins, applied to the file that the record lists.
var qrArmourEdits = map[string]func(a []byte) []byte{
	"a header line": func(a []byte) []byte {
		return bytes.Replace(a, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: x\n"), 1)
	},
	"a wrong checksum": func(a []byte) []byte {
		i := bytes.LastIndex(a, []byte("\n=")) + 2
		b := bytes.Clone(a)
		b[i] = 'A'
		if a[i] == 'A' {
			b[i] = 'B'
		}
		return b
	},
	"no checksum": func(a []byte) []byte {
		i := bytes.LastIndex(a, []byte("\n=")) + 1
		j := bytes.Index(a[i:], []byte("\n")) + i + 1
		return slices.Concat(a[:i], a[j:])
	},
	"text before":        func(a []byte) []byte { return append([]byte("note\n"), a...) },
	"text after":         func(a []byte) []byte { return append(bytes.Clone(a), []byte("note\n")...) },
	"the block twice":    func(a []byte) []byte { return slices.Concat(a, a) },
	"no final line":      func(a []byte) []byte { return bytes.TrimRight(a, "\n") },
	"two-byte line ends": func(a []byte) []byte { return bytes.ReplaceAll(a, []byte("\n"), []byte("\r\n")) },
	"another block type": func(a []byte) []byte {
		return bytes.ReplaceAll(a, []byte("PUBLIC KEY BLOCK"), []byte("PRIVATE KEY BLOCK"))
	},
	"empty": func(a []byte) []byte { return nil },
}

// The files of a personal set that the record lists with the digests of what stands in the folder: no digest finds the damage,
// and the judgement of the set as a whole does, with the failing finding personal-set-invalid on the set or on the file.
func TestAPersonalSetThatTheRecordListsAsItStandsIsJudgedAsAWhole(t *testing.T) {
	for name, edit := range qrArmourEdits {
		b := newBundle(t)
		r := b.apply(qrPersonal(t, 0, 1, func(f *qrSetFiles) { f.armoured = edit(f.armoured) }))
		fp := r.record.Root.OpenPGP
		t.Log(name)
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set + "/" + fp + ".asc"}})
	}
	cert0, armoured0, fp0 := qrKeyFor(t, 0)
	cert1, armoured1, fp1 := qrKeyFor(t, 1)
	sameKeyCert, sameKeyArmoured, _ := qrKeyFor(t, 0, exporttest.Identity{Name: "Quokka Tester", Email: "quokka@example.org"}, exporttest.Identity{Name: "Another Name", Email: "another@example.org"})
	for name, c := range map[string]struct {
		tweak func(f *qrSetFiles)
		path  func(set string) string // the path of the finding, from the set
	}{
		"the certificate of another key under the names of the first": {func(f *qrSetFiles) { f.cert, f.armoured = cert1, armoured1 }, func(set string) string { return "trust/" + set + "/" + fp0 + ".pgp" }},
		"the files of another key under its own names, the root naming the first": {func(f *qrSetFiles) {
			f.cert, f.armoured, f.nameFP = cert1, armoured1, fp1
		}, func(set string) string { return "trust/" + set }},
		"the names of another fingerprint": {func(f *qrSetFiles) { f.nameFP = strings.Repeat("c", 40) }, func(set string) string { return "trust/" + set }},
		"the names in capitals":            {func(f *qrSetFiles) { f.nameFP = strings.ToUpper(fp0) }, func(set string) string { return "trust/" + set }},
		"a certificate cut short":          {func(f *qrSetFiles) { f.cert = f.cert[:len(f.cert)-1] }, func(set string) string { return "trust/" + set + "/" + fp0 + ".pgp" }},
		"a certificate with a byte added":  {func(f *qrSetFiles) { f.cert = append(bytes.Clone(f.cert), 0) }, func(set string) string { return "trust/" + set + "/" + fp0 + ".pgp" }},
		"a certificate of the same key with another user ID, its own armour": {func(f *qrSetFiles) {
			f.cert, f.armoured = sameKeyCert, sameKeyArmoured
		}, nil},
		"an armoured form of the certificate of another key": {func(f *qrSetFiles) { f.armoured = armoured1 }, func(set string) string { return "trust/" + set + "/" + fp0 + ".asc" }},
	} {
		t.Log(name)
		b := newBundle(t)
		r := b.apply(qrPersonal(t, 0, 1, c.tweak))
		rep := b.run()
		if c.path == nil {
			// a whole set of the same key whose certificate has more user IDs: the set is as good as any other
			wantFindings(t, rep, nil)
			continue
		}
		wantFindings(t, rep, []wf{{PersonalSetInvalid, c.path(r.set)}})
	}
	_, _ = cert0, armoured0
}

// A set that the record lists only in part, or lists with the digests of other files than the ones that stand in the folder:
// the set is judged against what the RECORD holds, never against the file in the bundle, and the failing finding names the file.
func TestAPersonalSetIsJudgedAgainstTheRecordAndNotAgainstTheFile(t *testing.T) {
	cert, armoured, fp := qrKeyFor(t, 0)
	otherCert, _, _ := qrKeyFor(t, 1)
	t.Run("the record lists only the armoured form", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(qrPersonalFrom(cert, armoured, fp, 1, nil), func(r *rec) {
			delete(r.artifacts, "trust/"+r.set+"/"+fp+".pgp")
			r.refresh()
		})
		b.put("trust/"+r.set+"/"+fp+".pgp", cert)
		wantFindings(t, b.run(), []wf{{FileUnlisted, "trust/" + r.set + "/" + fp + ".pgp"}, {PersonalSetInvalid, "trust/" + r.set + "/" + fp + ".pgp"}})
	})
	t.Run("the record lists only the certificate", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(qrPersonalFrom(cert, armoured, fp, 1, nil), func(r *rec) {
			delete(r.artifacts, "trust/"+r.set+"/"+fp+".asc")
			r.refresh()
		})
		b.put("trust/"+r.set+"/"+fp+".asc", armoured)
		wantFindings(t, b.run(), []wf{{FileUnlisted, "trust/" + r.set + "/" + fp + ".asc"}})
	})
	t.Run("the certificate on the disk is another than the one the record lists", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(qrPersonalFrom(cert, armoured, fp, 1, nil))
		p := "trust/" + r.set + "/" + fp
		b.put(p+".pgp", otherCert)
		wantFindings(t, b.run(), []wf{{FileDigest, p + ".pgp"}, {PersonalSetInvalid, p + ".pgp"}})
	})
	t.Run("the armoured form on the disk is another than the one the record lists", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(qrPersonalFrom(cert, armoured, fp, 1, nil))
		p := "trust/" + r.set + "/" + fp
		b.put(p+".asc", append([]byte("note\n"), armoured...))
		wantFindings(t, b.run(), []wf{{FileDigest, p + ".asc"}, {PersonalSetInvalid, p + ".asc"}})
	})
}

// Two records list one certificate with other digests, and the file that stands there is the one that the first lists: the
// second listing fails its digest, and the set that two records list at different places is a failing finding of its own, at the set.
func TestTwoRecordsThatListOneCertificateWithOtherDigestsAreFoundAsSuch(t *testing.T) {
	cert, armoured, fp := qrKeyFor(t, 0)
	b := newBundle(t)
	first := b.apply(qrPersonalFrom(cert, armoured, fp, 1, nil))
	p := "trust/" + first.set + "/" + fp
	b.apply(func(r *rec) {
		r.artifacts = map[string][]byte{p + ".pgp": append(bytes.Clone(cert), 0), p + ".asc": armoured}
		r.record.TrustSequence = 1
		seq := int64(1)
		r.plan.TrustSequence = &seq
		r.record.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: fp, Copyable: true}
		r.refresh()
	})
	b.put(p+".pgp", cert)
	wantFindings(t, b.run(), []wf{{FileDigest, p + ".pgp"}, {PersonalSetInvalid, "trust/" + first.set}})
}

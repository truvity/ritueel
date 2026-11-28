package ceremony_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The record of an adoption plan, which has no direct-key signature: the self-signatures are on the user IDs, and their
// subjects are <label>/user-id-<k>.

func TestTheRecordOfAnAdoptionIsBuiltAndReadBack(t *testing.T) {
	r := aaStart(t)
	rb := r.whole()
	rec, err := files.ReadRecord(rb)
	if err != nil {
		t.Fatalf("ReadRecord: %v", err)
	}
	a := r.a
	fp := aaFingerprint(a)
	if rec.Root == nil || *rec.Root != (files.PlanRoot{Label: "A", Store: "software", OpenPGP: fp, Copyable: true}) {
		t.Errorf("root: %+v", rec.Root)
	}
	if len(rec.Applied) != 1 || len(rec.LeftOut) != len(a.plan.LeavesOut) {
		t.Errorf("applied %v, left out %v", rec.Applied, rec.LeftOut)
	}
	if m, _ := rec.Applied[0].(map[string]any); m["change"] != "adopt" || m["object"] != "openpgp/A" {
		t.Errorf("applied: %v", rec.Applied)
	}
	if len(rec.Signatures) != len(a.plan.AdoptSignatures) {
		t.Fatalf("%d signatures in the record", len(rec.Signatures))
	}
	for i, s := range rec.Signatures {
		m, _ := s.(map[string]any)
		made := a.made.Signatures[i]
		if m["key"] != fp || m["signature_sha256"] != made.SignatureSHA256 || m["subject"] != made.Subject || m["kind"] != made.Kind {
			t.Errorf("signature %d: %v", i+1, m)
		}
	}
	if len(rec.Revocations) != 2 || rec.Revocations[0] != r.arts.Revocations[0] || rec.Revocations[1] != r.arts.Revocations[1] {
		t.Errorf("revocations: %v", rec.Revocations)
	}
	paths := r.arts.Paths()
	if len(rec.Artifacts) != 3 {
		t.Fatalf("artifacts: %v", rec.Artifacts)
	}
	for i, f := range rec.Artifacts {
		if f.Path != paths[i] {
			t.Errorf("artifact %d is %s, want %s", i+1, f.Path, paths[i])
		}
	}
	if rec.RanOn != "workstation" || !rec.LimitShown || rec.Confirmation == nil || rec.Confirmation.By != "typed" || rec.TrustSequence != 1 {
		t.Errorf("ran_on %q, limit %v, confirmation %+v, trust sequence %d", rec.RanOn, rec.LimitShown, rec.Confirmation, rec.TrustSequence)
	}
	// the digest of an empty file of births, and no member that the format does not have
	if rec.BirthsSHA256 != ceremonyDigest("") {
		t.Errorf("births digest %s", rec.BirthsSHA256)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(rb, &members); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"adopted", "adoption", "personal"} {
		if _, has := members[name]; has {
			t.Errorf("the record has the member %s", name)
		}
	}
}

// aaPlanEdited is the plan of the fixture with its signature entries edited and the key member left out of each: a plan
// that names no key for a signature, as the plan of a key that is born does not. The folder takes it, since its reader is
// the reader of the files; the plan that an adoption makes names the key, and the comparison with it is a second check.
func aaPlanEdited(t testing.TB, edit func(sigs []any)) []byte {
	t.Helper()
	p, err := files.ReadPlan(aaMade(t).plan.JSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Signatures {
		delete(s.(map[string]any), "key")
	}
	if edit != nil {
		edit(p.Signatures)
	}
	b, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// aaLinesWithKey is the lines of the journal of signatures with the key of the lines at the places given set to key.
func aaLinesWithKey(t testing.TB, key string, places ...int) [][]byte {
	t.Helper()
	lines := slices.Clone(aaMade(t).made.Journal.Lines)
	for _, i := range places {
		lines[i] = aaLine(t, lines[i], func(l *files.SignatureLine) { l.Key = key })
	}
	return lines
}

func TestTheFingerprintOfTheRootIsHeldToTheKeyOfTheSelfSignaturesOfAnAdoption(t *testing.T) {
	a := aaMade(t)
	other := strings.Repeat("b", 40)
	// the plan names no key: the fingerprint of the root is held to the key of the lines for the self-signatures, which
	// are on the user IDs and have the subjects A/user-id-1 and so on, so that no signature has the subject A
	good := aaStartWith(t, aaPlanEdited(t, nil), a.made.Journal.Lines)
	if _, err := files.ReadRecord(good.whole()); err != nil {
		t.Fatalf("the record with the right key: %v", err)
	}
	for name, c := range map[string]struct {
		lines [][]byte
		word  string
	}{
		"every line of another key":               {aaLinesWithKey(t, other, allPlaces(len(a.made.Journal.Lines))...), "the line of signatures.jsonl for the self-signature of the key \"A\" has"},
		"the first self-signature of another key": {aaLinesWithKey(t, other, 0), "not all made by one key"},
		"the last self-signature of another key":  {aaLinesWithKey(t, other, lastSelfSignature(a)), "not all made by one key"},
	} {
		recordRefused(t, name, aaStartWith(t, aaPlanEdited(t, nil), c.lines), c.word)
	}
	// the plan that an adoption makes names the key of each signature, and holds the line to it as well
	recordRefused(t, "a line of another key against the plan that names the key", aaStartWith(t, a.plan.JSON, aaLinesWithKey(t, other, 0)), "the key of the journal is not the key of the plan")
	// the check of a subject that stands twice is on the whole subject
	twice := aaPlanEdited(t, func(sigs []any) {
		sigs[1].(map[string]any)["subject"] = sigs[0].(map[string]any)["subject"]
	})
	recordRefused(t, "a subject twice", aaStartWith(t, twice, a.made.Journal.Lines), "no single subject")
}

// recordRefused takes a bundle to the point before its record and fails unless the record is refused, with no file
// written, and the refusal holds every word.
func recordRefused(t *testing.T, name string, r *aaRun, words ...string) {
	t.Helper()
	r.journals()
	if err := r.folder.WriteTranscript([]byte("the plan was shown\n")); err != nil {
		t.Fatal(err)
	}
	r.artifacts()
	before := tree(t, r.b.dir)
	_, err := r.folder.Record(r.recordIn())
	var fe *ceremony.FolderError
	if !errors.As(err, &fe) {
		t.Errorf("%s: err = %v, want a refusal of the record", name, err)
		return
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%s: the refusal lacks %q: %v", name, w, err)
		}
	}
	sameTree(t, name, before, tree(t, r.b.dir))
}

func allPlaces(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

// lastSelfSignature is the place of the last self-signature of the plan.
func lastSelfSignature(a *aaMadeOnce) int {
	last := 0
	for i, s := range a.plan.AdoptSignatures {
		if s.Kind == "primary-self-signature" {
			last = i
		}
	}
	return last
}

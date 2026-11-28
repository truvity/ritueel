package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/history"
)

// The record of an adoption over adoptions of every kind: it is built, read back and checked, with and without a
// direct-key signature in the plan, and the fingerprint of the root is held to the key of the self-signatures in both.

// qrKeylessPlan is the plan of an adoption with the key member left out of each signature and the signature entries
// edited, as in aaPlanEdited, for an adoption of the kit: a plan that names no key for a signature.
func qrKeylessPlan(t testing.TB, q *qrAdoption, edit func(sigs []any)) []byte {
	t.Helper()
	p, err := files.ReadPlan(q.plan.JSON)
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

// qrLinesKey is the lines of the journal of signatures with the key of the lines at the places given set to key.
func qrLinesKey(t testing.TB, q *qrAdoption, key string, places ...int) [][]byte {
	t.Helper()
	lines := slices.Clone(q.made.Journal.Lines)
	for _, i := range places {
		lines[i] = aaLine(t, lines[i], func(l *files.SignatureLine) { l.Key = key })
	}
	return lines
}

// qrSelfPlaces are the places of the signatures of the kind primary-self-signature in the plan.
func qrSelfPlaces(q *qrAdoption) []int {
	var out []int
	for i, s := range q.plan.AdoptSignatures {
		if s.Kind == files.KindPrimarySelfSignature {
			out = append(out, i)
		}
	}
	return out
}

// qrRecordRefused takes a bundle to the point before its record and fails unless the record is refused, with no file
// written, and the refusal holds one of the words (at least one of the words).
func qrRecordRefused(t *testing.T, name string, r *aaRun, edit func(in *ceremony.RecordIn), words ...string) {
	t.Helper()
	r.journals()
	if err := r.folder.WriteTranscript([]byte("the plan was shown\n")); err != nil {
		t.Fatal(err)
	}
	r.artifacts()
	before := tree(t, r.b.dir)
	in := r.recordIn()
	if edit != nil {
		edit(&in)
	}
	_, err := r.folder.Record(in)
	var fe *ceremony.FolderError
	if !errors.As(err, &fe) {
		t.Errorf("%s: err = %v, want a refusal of the record", name, err)
		return
	}
	found := len(words) == 0
	for _, w := range words {
		found = found || strings.Contains(err.Error(), w)
	}
	if !found {
		t.Errorf("%s: the refusal holds none of %q: %v", name, words, err)
	}
	sameTree(t, name, before, tree(t, r.b.dir))
}

func TestTheRecordOfEveryKindOfAdoptionIsBuiltReadBackAndChecked(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		r := qrStart(t, q)
		births, sigs := r.journals()
		if err := ceremony.CheckAdoptionJournals(q.plan, q.made, births, sigs); err != nil {
			t.Fatalf("CheckAdoptionJournals: %v", err)
		}
		if err := r.folder.WriteTranscript([]byte("the plan was shown\nthe plan was confirmed\n")); err != nil {
			t.Fatal(err)
		}
		r.artifacts()
		rb, err := r.folder.Record(r.recordIn())
		if err != nil {
			t.Fatalf("Record: %v", err)
		}
		rec, err := files.ReadRecord(rb)
		if err != nil {
			t.Fatalf("ReadRecord: %v", err)
		}
		if again, err := rec.Canonical(); err != nil || !bytes.Equal(again, rb) {
			t.Errorf("the record is not read and written to the same bytes: %v", err)
		}
		fp := q.plan.Adoption.Fingerprint
		if rec.Root == nil || *rec.Root != (files.PlanRoot{Label: "A", Store: "software", OpenPGP: fp, Copyable: true}) {
			t.Errorf("root: %+v", rec.Root)
		}
		if len(rec.Signatures) != len(q.plan.AdoptSignatures) {
			t.Fatalf("%d signatures in the record, %d in the plan", len(rec.Signatures), len(q.plan.AdoptSignatures))
		}
		for i, s := range rec.Signatures {
			m, _ := s.(map[string]any)
			if m["key"] != fp || m["signature_sha256"] != q.made.Signatures[i].SignatureSHA256 || m["subject"] != q.made.Signatures[i].Subject || m["kind"] != q.made.Signatures[i].Kind {
				t.Errorf("signature %d: %v", i+1, m)
			}
		}
		if !slices.Equal(rec.Revocations, r.arts.Revocations) || len(rec.Revocations) != len(q.plan.Adoption.Reasons) {
			t.Errorf("revocations: %v", rec.Revocations)
		}
		// the record lists the three files with the digests of what stands on the disk
		var want []files.FileRef
		for _, p := range r.arts.Paths() {
			want = append(want, files.FileRef{Path: p, SHA256: qrDigest(r.b.read(strings.Split(p, "/")...))})
		}
		if !slices.Equal(rec.Artifacts, want) {
			t.Errorf("artifacts: %v, want %v", rec.Artifacts, want)
		}
		// the history check is clean on the whole bundle, and the checks of the artifacts accept what it accepts
		rep := r.b.check()
		if !rep.Clean() || rep.Records != 1 || len(rep.Notices()) != 0 || len(rep.Ends) != 1 || rep.Ends[0] != sum(rb) {
			t.Fatalf("findings %+v, %d records, ends %v", rep.Findings, rep.Records, rep.Ends)
		}
		in, err := history.Inspect(context.Background(), r.b.raw)
		if err != nil || in.State == nil || in.State.Records != 1 || in.State.End != sum(rb) || len(in.State.Lists) != 0 {
			t.Errorf("Inspect: %+v, %v", in, err)
		}
		if err := ceremony.CheckAdoptedRootJSON(r.b.read("roots", "A", "root.json"), q.plan, q.made); err != nil {
			t.Error(err)
		}
		if err := ceremony.CheckAdoptedSet(r.b.raw, r.arts.SetDir, fp, q.made.CertificateSHA256); err != nil {
			t.Error(err)
		}
	})
}

func TestTheRecordOfAnAdoptionWithNoKeyInThePlanIsBuiltAndReadBack(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		r := qrStartWith(t, q, qrKeylessPlan(t, q, nil), q.made.Journal.Lines)
		rec, err := files.ReadRecord(r.whole())
		if err != nil {
			t.Fatalf("ReadRecord: %v", err)
		}
		for i, s := range rec.Signatures {
			if m, _ := s.(map[string]any); m["key"] != q.plan.Adoption.Fingerprint {
				t.Errorf("signature %d: the key of the line is not given to the record: %v", i+1, m)
			}
		}
		if rep := r.b.check(); !rep.Clean() {
			t.Errorf("findings %+v", rep.Findings)
		}
	})
}

func TestARecordThatNamesAnotherKeyInASignatureLineIsRefusedWithAndWithoutADirectKey(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		other := qrOtherKey(t, q).plan.Adoption.Fingerprint
		self := qrSelfPlaces(q)
		if len(self) == 0 {
			t.Fatal("the plan has no self-signature")
		}
		all := make([]int, len(q.made.Journal.Lines))
		for i := range all {
			all[i] = i
		}
		// the plan names no key: the fingerprint of the root is held to the key of the lines of the self-signatures, which
		// are on the user IDs (<label>/user-id-<k>) and, for a key that has one, the direct-key signature (<label>)
		qrRecordRefused(t, "every self-signature of another key", qrStartWith(t, q, qrKeylessPlan(t, q, nil), qrLinesKey(t, q, other, self...)), nil,
			`for the self-signature of the key "A" has`)
		for _, i := range self {
			name := fmt.Sprintf("the self-signature at the place %d of another key", i+1)
			qrRecordRefused(t, name, qrStartWith(t, q, qrKeylessPlan(t, q, nil), qrLinesKey(t, q, other, i)), nil,
				"not all made by one key", `for the self-signature of the key "A" has`)
		}
		// every line of another key: the self-signatures are the ones that are compared with the root
		qrRecordRefused(t, "every line of another key", qrStartWith(t, q, qrKeylessPlan(t, q, nil), qrLinesKey(t, q, other, all...)), nil,
			`for the self-signature of the key "A" has`)
		// the plan names the key of each signature, and holds each line to it
		for _, i := range all {
			qrRecordRefused(t, "a line of another key against a plan that names the key", qrStartWith(t, q, q.plan.JSON, qrLinesKey(t, q, other, i)), nil,
				"the key of the journal is not the key of the plan", "not all made by one key")
		}
		// the root of another key over the right lines
		for name, edit := range map[string]func(in *ceremony.RecordIn){
			"the root of another key":  func(in *ceremony.RecordIn) { in.Root.OpenPGP = other },
			"a root that names no key": func(in *ceremony.RecordIn) { in.Root.OpenPGP = "" },
		} {
			qrRecordRefused(t, name, qrStartWith(t, q, qrKeylessPlan(t, q, nil), q.made.Journal.Lines), func(in *ceremony.RecordIn) {
				root := *in.Root
				in.Root = &root
				edit(in)
			}, "the OpenPGP fingerprint of the root is")
		}
	})
}

// A subject of a self-signature is cut at its first slash to get the label, and the lines of one label have one key. The
// subjects that a plan holds are <label> and <label>/user-id-<k>; the others are pinned here as the record reads them.
func TestTheSubjectsOfSelfSignaturesWithASlashInOddPlacesAreCutAtTheFirstSlash(t *testing.T) {
	q := qrMade(t, 0)
	other := qrOtherKey(t, q).plan.Adoption.Fingerprint
	self := qrSelfPlaces(q)
	if len(self) != 1 {
		t.Fatalf("%d self-signatures in the plan", len(self))
	}
	at := self[0]
	for _, c := range []struct {
		subject string
		// labelA says that the label of the subject is the label of the root, so that a line of another key is refused
		labelA bool
	}{
		{"A/user-id-1", true}, {"A/", true}, {"A//", true}, {"A/user-id-1/x", true}, {"A/A", true}, {"A/ ", true}, {"A/ä", true},
		{"/", false}, {"/user-id-1", false}, {"/A", false}, {"B/user-id-1", false}, {"AB/user-id-1", false}, {"a/user-id-1", false},
		{"A ", false}, {" A/user-id-1", false}, {"A\\user-id-1", false}, {"А/user-id-1", false},
	} {
		plan := qrKeylessPlan(t, q, func(sigs []any) { sigs[at].(map[string]any)["subject"] = c.subject })
		// the right key: the record is built and read back whatever the subject, and the subject stands in it as it is
		r := qrStartWith(t, q, plan, q.made.Journal.Lines)
		rec, err := files.ReadRecord(r.whole())
		if err != nil {
			t.Errorf("%q: the record with the right key: %v", c.subject, err)
			continue
		}
		if m, _ := rec.Signatures[at].(map[string]any); m["subject"] != c.subject {
			t.Errorf("%q: the subject in the record is %v", c.subject, m["subject"])
		}
		// the line of another key: refused when the label is the root's, and not compared with the root otherwise
		r = qrStartWith(t, q, plan, qrLinesKey(t, q, other, at))
		if c.labelA {
			qrRecordRefused(t, "another key under the subject "+c.subject, r, nil, `for the self-signature of the key "A" has`)
			continue
		}
		rb := r.whole()
		if _, err := files.ReadRecord(rb); err != nil {
			t.Errorf("%q: the record with a line of another key under another label: %v", c.subject, err)
		}
	}
}

// A subject that stands twice is refused on the whole subject, whatever its label.
func TestTwoSelfSignaturesOfOneSubjectAreRefusedWhateverTheSubject(t *testing.T) {
	q := qrMade(t, 1) // a direct-key signature and several user IDs
	self := qrSelfPlaces(q)
	if len(self) < 3 {
		t.Fatalf("%d self-signatures in the plan", len(self))
	}
	for _, subject := range []string{"A", "A/user-id-1", "A/", "B/x"} {
		plan := qrKeylessPlan(t, q, func(sigs []any) {
			sigs[self[0]].(map[string]any)["subject"] = subject
			sigs[self[1]].(map[string]any)["subject"] = subject
		})
		qrRecordRefused(t, "the subject "+subject+" twice", qrStartWith(t, q, plan, q.made.Journal.Lines), nil, "no single subject")
	}
	// the same label with different subjects is the usual plan of an adoption: one key for a label
	plan := qrKeylessPlan(t, q, func(sigs []any) {
		sigs[self[0]].(map[string]any)["subject"] = "A"
		for k, i := range self[1:] {
			sigs[i].(map[string]any)["subject"] = fmt.Sprintf("A/user-id-%d", k+1)
		}
	})
	if _, err := files.ReadRecord(qrStartWith(t, q, plan, q.made.Journal.Lines).whole()); err != nil {
		t.Errorf("one label with several subjects: %v", err)
	}
}

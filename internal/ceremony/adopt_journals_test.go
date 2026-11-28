package ceremony_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The journals of an adoption, read back from their files, against what the make step returned.

func aaMadeWith(a *aaMadeOnce, edit func(m *ceremony.AdoptionMade)) *ceremony.AdoptionMade {
	m := *a.made
	m.Signatures = slices.Clone(m.Signatures)
	m.Journal.Lines = slices.Clone(m.Journal.Lines)
	edit(&m)
	return &m
}

// aaLine is a line of the journal of signatures with one member changed.
func aaLine(t testing.TB, raw []byte, edit func(l *files.SignatureLine)) []byte {
	t.Helper()
	l, err := files.ReadSignatureLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	edit(l)
	b, err := l.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheJournalsOfAnAdoptionAreAcceptedWhenTheyAreWhatWasMade(t *testing.T) {
	r := aaStart(t)
	births, sigs := r.journals()
	if len(births.Lines) != 0 || len(sigs.Lines) != len(r.a.plan.AdoptSignatures) {
		t.Fatalf("the journals hold %d and %d lines", len(births.Lines), len(sigs.Lines))
	}
	if err := ceremony.CheckAdoptionJournals(r.a.plan, r.a.made, births, sigs); err != nil {
		t.Errorf("CheckAdoptionJournals: %v", err)
	}
}

func TestTheJournalsOfAnAdoptionAreRefusedWhenAnythingIsNotWhatWasMade(t *testing.T) {
	r := aaStart(t)
	births, sigs := r.journals()
	a := r.a
	n := len(sigs.Lines)
	if n < 4 {
		t.Fatalf("the plan has %d signatures", n)
	}
	withLines := func(edit func(l [][]byte) [][]byte) ceremony.JournalRead {
		return ceremony.JournalRead{Lines: edit(slices.Clone(sigs.Lines))}
	}
	birth, err := (&files.BirthLine{At: "2026-11-26T12:00:00Z", Label: "A", Purpose: "openpgp-primary", Store: "software", Place: "A.openpgp.key.age", PublicKeySHA256: strings.Repeat("a", 64)}).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("e", 64)
	type c struct {
		births, sigs ceremony.JournalRead
		made         *ceremony.AdoptionMade
	}
	cases := map[string]c{
		"a line missing at the end": {births, withLines(func(l [][]byte) [][]byte { return l[:n-1] }), a.made},
		"the first line missing":    {births, withLines(func(l [][]byte) [][]byte { return l[1:] }), a.made},
		"a line too many":           {births, withLines(func(l [][]byte) [][]byte { return append(l, l[n-1]) }), a.made},
		"a line twice":              {births, withLines(func(l [][]byte) [][]byte { l[1] = l[0]; return l }), a.made},
		"two lines swapped":         {births, withLines(func(l [][]byte) [][]byte { l[0], l[1] = l[1], l[0]; return l }), a.made},
		"another digest": {births, withLines(func(l [][]byte) [][]byte {
			l[2] = aaLine(t, l[2], func(x *files.SignatureLine) { x.SignatureSHA256 = other })
			return l
		}), a.made},
		"another key": {births, withLines(func(l [][]byte) [][]byte {
			l[0] = aaLine(t, l[0], func(x *files.SignatureLine) { x.Key = strings.Repeat("b", 40) })
			return l
		}), a.made},
		"another kind": {births, withLines(func(l [][]byte) [][]byte {
			l[0] = aaLine(t, l[0], func(x *files.SignatureLine) { x.Kind = files.KindPrimaryRevocation })
			return l
		}), a.made},
		"another time of the line": {births, withLines(func(l [][]byte) [][]byte {
			l[0] = aaLine(t, l[0], func(x *files.SignatureLine) { x.At = "2026-11-26T13:00:00Z" })
			return l
		}), a.made},
		"a line that is not a line":             {births, withLines(func(l [][]byte) [][]byte { l[0] = []byte("{}"); return l }), a.made},
		"a half line":                           {births, ceremony.JournalRead{Lines: sigs.Lines, Partial: []byte(`{"at"`)}, a.made},
		"a birth line":                          {ceremony.JournalRead{Lines: [][]byte{birth}}, sigs, a.made},
		"a half birth line":                     {ceremony.JournalRead{Partial: []byte(`{`)}, sigs, a.made},
		"a made signature with another subject": {births, sigs, aaMadeWith(a, func(m *ceremony.AdoptionMade) { m.Signatures[0].Subject = "A/user-id-9" })},
		"a made signature with another number":  {births, sigs, aaMadeWith(a, func(m *ceremony.AdoptionMade) { m.Signatures[1].N = 7 })},
		"a made signature with another digest":  {births, sigs, aaMadeWith(a, func(m *ceremony.AdoptionMade) { m.Signatures[1].SignatureSHA256 = other })},
		"a made signature with another key":     {births, sigs, aaMadeWith(a, func(m *ceremony.AdoptionMade) { m.Signatures[1].Key = strings.Repeat("b", 40) })},
		"one made signature less":               {births, sigs, aaMadeWith(a, func(m *ceremony.AdoptionMade) { m.Signatures = m.Signatures[:n-1] })},
		"made lines that are not the lines read": {births, sigs, aaMadeWith(a, func(m *ceremony.AdoptionMade) {
			m.Journal.Lines[0] = aaLine(t, m.Journal.Lines[0], func(x *files.SignatureLine) { x.At = "2026-11-26T13:00:00Z" })
		})},
		"nothing made": {births, sigs, nil},
	}
	for name, k := range cases {
		err := ceremony.CheckAdoptionJournals(a.plan, k.made, k.births, k.sigs)
		aaPlain(t, name, err)
		var ae *ceremony.ArtifactError
		if !errors.As(err, &ae) {
			t.Errorf("%s: err = %v, want an artifact error", name, err)
		}
	}
	if err := ceremony.CheckAdoptionJournals(nil, a.made, births, sigs); err == nil {
		t.Error("the journals were checked against no plan")
	}
	// a plan of the first apply of a test root is not the plan of an adoption
	if err := ceremony.CheckAdoptionJournals(&ceremony.PlanOut{}, a.made, births, sigs); err == nil {
		t.Error("the journals were checked against a plan that is no adoption")
	}
}

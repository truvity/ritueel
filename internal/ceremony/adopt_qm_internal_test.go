package ceremony

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The judge of a line of the journal of signatures that the file trace uses, with the kind of an adoption: the line
// is taken with the reader of the files package and numbered from 1 without a gap.
func TestQmTheFileJournalTakesTheLineOfAUserIDRevocationInOrderAndNoUnknownKind(t *testing.T) {
	line := func(n int64, kind string) []byte {
		b, err := (&files.SignatureLine{At: "2026-11-26T12:00:00Z", N: n, Kind: kind, Key: strings.Repeat("ab", 20), SignatureSHA256: strings.Repeat("c", 64)}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	j := &fileJournal{kind: kindSignatures, op: "signatures.jsonl"}
	if _, err := j.check(line(1, kindUserIDRevocation)); err != nil {
		t.Errorf("a line of the kind of an adoption: %v", err)
	}
	if kindUserIDRevocation != files.KindUserIDRevocation {
		t.Error("the word of the kind in the plan is not the word of the kind in the journal")
	}
	bad := []byte(strings.Replace(string(line(1, files.KindUserIDRevocation)), `"user-id-revocation"`, `"user-id-revoked"`, 1))
	if _, err := j.check(bad); err == nil {
		t.Error("a line of a kind that is not a kind was taken")
	}
	// the number is the next one, whatever the kind
	j.count = 2
	if _, err := j.check(line(2, files.KindUserIDRevocation)); err == nil {
		t.Error("a line that is not the next number was taken")
	}
	if _, err := j.check(line(3, files.KindUserIDRevocation)); err != nil {
		t.Errorf("the next line was refused: %v", err)
	}
	// the journal of births has no kind of signature
	b := &fileJournal{kind: kindBirths, op: "births.jsonl"}
	if _, err := b.check(line(1, files.KindUserIDRevocation)); err == nil {
		t.Error("a line of signatures was taken by the journal of births")
	}
}

// Every kind of a plan of an adoption is a kind of the journal of signatures: the three words that the plan writes
// for its signatures are accepted by the reader of the files package.
func TestQmTheKindsOfThePlanOfAnAdoptionAreKindsOfTheJournal(t *testing.T) {
	for _, k := range []string{kindPrimarySelf, kindPrimaryRevocation, kindUserIDRevocation} {
		b, err := (&files.SignatureLine{At: "2026-11-26T12:00:00Z", N: 1, Kind: k, Key: strings.Repeat("ab", 20), SignatureSHA256: strings.Repeat("c", 64)}).Canonical()
		if err != nil {
			t.Errorf("the kind %q of a plan of an adoption is not a kind of the journal: %v", k, err)
			continue
		}
		if _, err := files.ReadSignatureLine(b); err != nil {
			t.Errorf("the line of the kind %q: %v", k, err)
		}
	}
}

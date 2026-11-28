package ceremony_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The readers of the journal of signatures in this package, and what each of them does with the kind that an adoption
// writes for a user ID that it retires. Each takes the line with the reader of the files package, so each refuses a kind
// that is not one; what a reader does with the kind beyond that is its own rule, pinned here.

func qmLine(t testing.TB, n int64, kind, key string) []byte {
	t.Helper()
	b, err := (&files.SignatureLine{At: "2026-11-26T12:00:00Z", N: n, Kind: kind, Key: key, SignatureSHA256: strings.Repeat("c", 64)}).Canonical()
	if err != nil {
		t.Fatalf("the line of the kind %q: %v", kind, err)
	}
	return b
}

// CheckJournals holds a journal to the plan's signatures, kind for kind: a line of the new kind is the line of a plan
// signature of the new kind, and of no other, and a kind that the reader refuses is refused.
func TestQmCheckJournalsTakesTheNewKindWhereThePlanHasItAndNowhereElse(t *testing.T) {
	key := strings.Repeat("ab", 20)
	plan := func(kind string) *ceremony.PlanOut {
		return &ceremony.PlanOut{SHA256: strings.Repeat("d", 64), Signatures: []ceremony.PlanSignature{{N: 1, Kind: kind, Subject: "A"}}}
	}
	pins := map[string]string{"A": key}
	check := func(planKind, lineKind string) error {
		return ceremony.CheckJournals(plan(planKind), pins, ceremony.JournalRead{}, ceremony.JournalRead{Lines: [][]byte{qmLine(t, 1, lineKind, key)}})
	}
	for _, kind := range []string{files.KindUserIDRevocation, files.KindPrimaryRevocation, files.KindPrimarySelfSignature, files.KindRootCertificate} {
		if err := check(kind, kind); err != nil {
			t.Errorf("the line of the kind %s for a plan signature of that kind: %v", kind, err)
		}
	}
	for _, c := range [][2]string{
		{files.KindUserIDRevocation, files.KindPrimaryRevocation}, {files.KindPrimaryRevocation, files.KindUserIDRevocation},
		{files.KindUserIDRevocation, files.KindPrimarySelfSignature}, {files.KindPrimarySelfSignature, files.KindUserIDRevocation},
	} {
		if err := check(c[0], c[1]); err == nil {
			t.Errorf("a line of the kind %s was taken for a plan signature of the kind %s", c[1], c[0])
		}
	}
	raw := []byte(strings.Replace(string(qmLine(t, 1, files.KindUserIDRevocation, key)), "user-id-revocation", "user-id-revocations", 1))
	if err := ceremony.CheckJournals(plan(files.KindUserIDRevocation), pins, ceremony.JournalRead{}, ceremony.JournalRead{Lines: [][]byte{raw}}); err == nil {
		t.Error("a line of a kind that is not a kind was accepted")
	}
}

// CheckSignatureDigests knows the artifacts of the first apply of a test root (a certificate, a removal authorisation and
// the list) and no other kind: the kind of an adoption is not one of its kinds, so a journal with it is refused there.
func TestQmCheckSignatureDigestsKnowsNoSignatureOfAnAdoption(t *testing.T) {
	key := strings.Repeat("ab", 20)
	p := &ceremony.PlanOut{SHA256: strings.Repeat("d", 64), Signatures: []ceremony.PlanSignature{{N: 1, Kind: files.KindUserIDRevocation, Subject: "A"}}}
	err := ceremony.CheckSignatureDigests(p, nil, nil, nil, ceremony.JournalRead{Lines: [][]byte{qmLine(t, 1, files.KindUserIDRevocation, key)}})
	if err == nil || !strings.Contains(err.Error(), "is not one that this check knows") {
		t.Errorf("CheckSignatureDigests: %v", err)
	}
	// the kinds that it knows are still known: a certificate with no certificate to read is refused for that and not for its kind
	p.Signatures[0].Kind = files.KindRootCertificate
	err = ceremony.CheckSignatureDigests(p, nil, nil, nil, ceremony.JournalRead{Lines: [][]byte{qmLine(t, 1, files.KindRootCertificate, key)}})
	if err == nil || strings.Contains(err.Error(), "is not one that this check knows") {
		t.Errorf("a root certificate is not known to the check any more: %v", err)
	}
}

package files_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// The revocation of a user ID is a kind of the journal of signatures, with the fingerprint of an OpenPGP primary as
// its key: an adoption writes one line for each user ID that the person retires.
func TestTheRevocationOfAUserIDIsAKindOfTheJournalOfSignatures(t *testing.T) {
	if files.KindUserIDRevocation != "user-id-revocation" {
		t.Fatalf("the constant is %q", files.KindUserIDRevocation)
	}
	m := sigMap()
	m["kind"] = files.KindUserIDRevocation
	m["key"] = strings.Repeat("ab", 20)
	l, err := files.ReadSignatureLine(canon(t, m))
	if err != nil || l.Kind != "user-id-revocation" || l.Key != strings.Repeat("ab", 20) {
		t.Fatalf("the line is refused: %v", err)
	}
	m["kind"] = "user-id-revocations"
	if _, err := files.ReadSignatureLine(canon(t, m)); err == nil {
		t.Error("a kind that is not a kind was accepted")
	}
}

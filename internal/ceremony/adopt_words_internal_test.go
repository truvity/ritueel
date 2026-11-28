package ceremony

import (
	"slices"
	"strings"
	"testing"
)

// The tables of the words, and the lines about a direct-key signature, which no key of the test support has.

func TestEveryNamedSubpacketTypeHasItsNameAndTheOthersAreNumbers(t *testing.T) {
	want := map[int64]string{
		2: "signature creation time (2)", 3: "signature expiration time (3)", 4: "exportable certification (4)", 5: "trust signature (5)",
		6: "regular expression (6)", 7: "revocable (7)", 9: "key expiration time (9)", 11: "preferred symmetric ciphers (11)",
		12: "revocation key (a designated revoker) (12)", 16: "issuer key ID (16)", 20: "notation data (20)", 21: "preferred hash algorithms (21)",
		22: "preferred compression algorithms (22)", 23: "key server preferences (23)", 24: "preferred key server (24)", 25: "primary user ID (25)",
		26: "policy URI (26)", 27: "key flags (27)", 28: "signer's user ID (28)", 29: "reason for revocation (29)", 30: "features (30)",
		31: "signature target (31)", 32: "embedded signature (32)", 33: "issuer fingerprint (33)", 35: "intended recipient fingerprint (35)",
		39: "preferred AEAD ciphersuites (39)",
	}
	for n, w := range want {
		if got := subpacketWord(n); got != w {
			t.Errorf("type %d: %q, want %q", n, got, w)
		}
	}
	if len(subpacketNames) != len(want) {
		t.Errorf("the table has %d names, want %d", len(subpacketNames), len(want))
	}
	for _, n := range []int64{0, 1, 8, 99, 255} {
		if got := subpacketWord(n); strings.ContainsAny(got, "() ") {
			t.Errorf("type %d: %q is not its number", n, got)
		}
	}
}

func TestTheKeyFlagsAreInWords(t *testing.T) {
	for f, want := range map[int64]string{
		0x00: "no use", 0x01: "certify", 0x03: "certify, sign", 0x0c: "encrypt communications, encrypt storage",
		0x20: "authenticate", 0x10: "split key", 0x80: "group key", 0x40: "bits 0x40 that this program does not name",
	} {
		if got := flagWords(f); got != want {
			t.Errorf("0x%02x: %q, want %q", f, got, want)
		}
	}
}

func TestADroppedTypeThatMattersIsSaidInWordsAndTheIssuerKeyIDIsSaidOnce(t *testing.T) {
	s := AdoptSignature{N: 4, Content: &AdoptContent{Dropped: []int64{3, 7, 12, 16, 20, 24, 26, 99}}}
	lines := lossLines(s)
	if len(lines) != 6 {
		t.Fatalf("%d lines: %v", len(lines), lines)
	}
	for i, w := range []string{"had an end of its own (a signature expiration time)", "said that it cannot be revoked", "named a designated revoker", "carried a notation", "named a preferred key server", "carried a policy URI"} {
		if want := "signature 4: the old signature " + w; !strings.Contains(lines[i], want) || !strings.HasSuffix(lines[i], "; the new one does not; the old signature stays in the certificate") {
			t.Errorf("line %d: %s", i, lines[i])
		}
	}
	got := contentWords(s.Content)
	if strings.Contains(got, "issuer key ID") || !strings.Contains(got, "does not carry signature expiration time (3), revocable (7), revocation key (a designated revoker) (12), notation data (20), preferred key server (24), policy URI (26), 99") {
		t.Errorf("content: %s", got)
	}
	p := &PlanOut{AdoptSignatures: []AdoptSignature{s}}
	if !p.dropsIssuerKeyID() || (&PlanOut{AdoptSignatures: []AdoptSignature{{Content: &AdoptContent{Dropped: []int64{3}}}}}).dropsIssuerKeyID() {
		t.Error("dropsIssuerKeyID")
	}
}

func TestTheDirectKeySignatureThatIsTiedOrWeakHasALineOfItsOwn(t *testing.T) {
	fp := strings.Repeat("a", 40)
	p := &PlanOut{
		Name: "n", SHA256: strings.Repeat("b", 64),
		Adoption: &Adoption{
			Label: "A", Fingerprint: fp, ValidUntil: "2029-11-26T00:00:00Z", EndBefore: "never", EndSourcesAgree: true, DirectKey: true, DirectEnd: "never",
			Reasons: []string{"compromised", "superseded"}, UserIDs: []AdoptUserID{{Text: "x", SHA256: strings.Repeat("c", 64), Action: actionKeep, Primary: true, End: "never"}},
		},
		AdoptSignatures: []AdoptSignature{{N: 1, Kind: kindPrimarySelf, SigType: sigTypeDirectKey, Subject: "A", TBSSHA256: strings.Repeat("d", 64), Content: &AdoptContent{End: "2029-11-26T00:00:00Z", SourceWeak: true, SourceTied: true}}},
	}
	text := strings.Join(p.Words(), "\n")
	for _, w := range []string{"the direct-key signature: the one that the key has is made with SHA-1 only", "the direct-key signature: two of its signatures are equal in time"} {
		if !strings.Contains(text, w) {
			t.Errorf("the words lack %q", w)
		}
	}
	// A disagreement lists the direct-key signature among the sources.
	p.Adoption.EndSourcesAgree, p.Adoption.EndBefore, p.Adoption.DirectEnd = false, "2027-01-01T00:00:00Z", "2027-01-01T00:00:00Z"
	if text := strings.Join(p.Words(), "\n"); !strings.Contains(text, "the direct-key signature says that the key ends on 2027-01-01T00:00:00Z") || !slices.Contains(p.Words(), "plan digest "+p.SHA256) {
		t.Errorf("the sources: %s", text)
	}
}

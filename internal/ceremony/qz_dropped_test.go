package ceremony_test

import (
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
)

// What the words say of what a source signature carries and a new one does not: for each type of subpacket that
// matters, a source that carries it is made by hand and its line is found; the issuer key ID is said once; the
// carried preferences have their bytes; a source of the end that disagrees is said by its end; the user ID that
// carried the primary mark before is named.

func TestEachDroppedTypeThatMattersHasALineThatSaysTheOldSignatureKeepsIt(t *testing.T) {
	cases := []struct {
		name   string
		sub    []byte
		typ    int64
		word   string // how the signature line names the type
		clause string
	}{
		{"a signature expiration time", qzSubSigExpires, 3, "signature expiration time (3)", "the old signature had an end of its own (a signature expiration time); the new one does not; the old signature stays in the certificate"},
		{"not revocable", qzSubNotRevocable, 7, "revocable (7)", "the old signature said that it cannot be revoked; the new one does not; the old signature stays in the certificate"},
		{"a designated revoker", qzSubRevoker(), 12, "revocation key (a designated revoker) (12)", "the old signature named a designated revoker, who may revoke the key; the new one does not; the old signature stays in the certificate"},
		{"a notation", qzSubNotation, 20, "notation data (20)", "the old signature carried a notation; the new one does not; the old signature stays in the certificate"},
		{"a preferred key server", qzSubKeyServer, 24, "preferred key server (24)", "the old signature named a preferred key server; the new one does not; the old signature stays in the certificate"},
		{"a policy URI", qzSubPolicy, 26, "policy URI (26)", "the old signature carried a policy URI; the new one does not; the old signature stays in the certificate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := qzMake(t, qzBase(qzUID{Raw: qzPerson, Hashed: c.sub}))
			p := qzMustPlan(t, k.File, qzWant{}, qzNow)
			dropped := p.AdoptSignatures[0].Content.Dropped
			found := false
			for _, d := range dropped {
				if d == c.typ {
					found = true
				}
			}
			if !found {
				t.Fatalf("the document does not list the type %d as dropped: %v", c.typ, dropped)
			}
			lines := p.Words()
			want := "signature 1: " + c.clause
			if n := qzCountLines(lines, want); n != 1 {
				t.Errorf("%d lines say %q", n, want)
			}
			sigLine := ""
			for _, l := range lines {
				if strings.HasPrefix(l, "signature 1: certifies") {
					sigLine = l
				}
			}
			if !strings.Contains(sigLine, "does not carry") || !strings.Contains(sigLine, c.word) {
				t.Errorf("the signature line does not name the type %q: %s", c.word, sigLine)
			}
			// The issuer key ID is dropped by the same signature and is said once, as no loss, not as a loss.
			if n := qzCountLines(lines, "every signature names its issuer twice"); n != 1 {
				t.Errorf("%d lines say that the issuer is named twice", n)
			}
			for _, l := range lines {
				if strings.Contains(l, "issuer key ID") && strings.Contains(l, "does not carry") {
					t.Errorf("the issuer key ID is said as a loss: %s", l)
				}
			}
		})
	}
	// The neighbour: a source that carries none of them has no line of loss.
	k := qzMake(t, qzBase())
	for _, l := range qzMustPlan(t, k.File, qzWant{}, qzNow).Words() {
		if strings.Contains(l, "the old signature") {
			t.Errorf("a loss is said of a source that loses nothing: %s", l)
		}
	}
}

func qzCountLines(lines []string, prefix string) int {
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func TestAnUnknownTypeIsShownByItsNumberAndTheIssuerIsSaidOncePerPlan(t *testing.T) {
	k := qzMake(t, qzBase(qzUID{Raw: qzPerson, Hashed: qzSubUnknown}, qzUID{Raw: "Other One <o@example.org>"}))
	p := qzMustPlan(t, k.File, qzWant{}, qzNow)
	text := strings.Join(p.Words(), "\n")
	if !strings.Contains(text, "does not carry 100,") && !strings.Contains(text, "does not carry 100 ") {
		t.Errorf("the unknown type is not shown by its number:\n%s", text)
	}
	if n := qzCountLines(p.Words(), "every signature names its issuer twice"); n != 1 {
		t.Errorf("%d lines say that the issuer is named twice, with two signatures that drop it", n)
	}
}

func TestCarriedPreferencesAreShownWithTheirBytesAndTheKeyFlagsInWords(t *testing.T) {
	p := qzMustPlan(t, qzMake(t, qzBase()).File, qzWant{}, qzNow)
	line := ""
	for _, l := range p.Words() {
		if strings.HasPrefix(l, "signature 1: certifies") {
			line = l
		}
	}
	for _, w := range []string{"key flags 0x03 (certify, sign) written", "carries preferred symmetric ciphers (11) ", "preferred hash algorithms (21) ", "(without a critical mark)"} {
		if !strings.Contains(line, w) {
			t.Errorf("the line lacks %q: %s", w, line)
		}
	}
	for _, pref := range p.AdoptSignatures[0].Content.Prefs {
		if !strings.Contains(line, subpacketNameOf(pref.Type)+" ("+qzItoa(pref.Type)+") "+pref.Data) {
			t.Errorf("the line does not carry the preference %d with its bytes %s: %s", pref.Type, pref.Data, line)
		}
	}
	// Key flags with a bit that the program names, and with encryption added.
	enc := qzMustPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson, Encrypt: true})).File, qzWant{}, qzNow)
	if !strings.Contains(strings.Join(enc.Words(), "\n"), "key flags 0x07 (certify, sign, encrypt communications) written") {
		t.Error("the key flags are not in words")
	}
}

func subpacketNameOf(t int64) string {
	return map[int64]string{11: "preferred symmetric ciphers", 21: "preferred hash algorithms", 22: "preferred compression algorithms", 30: "features", 23: "key server preferences", 39: "preferred AEAD ciphersuites"}[t]
}

func qzItoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestADirectKeySourceThatIsTiedOrWeakHasALineAndTheSourcesOfTheEndAreEachSaid(t *testing.T) {
	spec := qzBase()
	spec.Direct, spec.DirectWeak, spec.DirectTie = true, true, true
	spec.EndsAfter, spec.DirectEndsAfter = 3000*24*3600*1e9, 2000*24*3600*1e9
	p := qzMustPlan(t, qzMake(t, spec).File, qzWant{}, qzNow)
	text := strings.Join(p.Words(), "\n")
	for _, w := range []string{
		"the direct-key signature: the one that the key has is made with SHA-1 only, a weak hash",
		"the direct-key signature: two of its signatures are equal in time and differ in what a new signature takes over",
		"the signatures of the key do not agree on when it ends",
		"user ID 1: its newest signature says that the key ends on ",
		"the direct-key signature says that the key ends on ",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("the words lack %q:\n%s", w, text)
		}
	}
	if p.Adoption.DirectEnd == "" || p.Adoption.UserIDs[0].End == "" || p.Adoption.DirectEnd == p.Adoption.UserIDs[0].End || p.Adoption.EndSourcesAgree {
		t.Errorf("the ends: %+v", p.Adoption)
	}
}

func TestTheUserIDThatCarriedThePrimaryMarkBeforeIsNamedWhenItDoesNotCarryItAfter(t *testing.T) {
	spec := qzBase(qzUID{Raw: "Alpha One <alpha@example.org>"}, qzUID{Raw: qzPerson, NoPrimary: true})
	p := qzMustPlan(t, qzMake(t, spec).File, qzWant{}, qzNow)
	if !p.Adoption.UserIDs[0].WasPrimary || p.Adoption.UserIDs[1].WasPrimary || !p.Adoption.UserIDs[1].Primary {
		t.Fatalf("the user IDs: %+v", p.Adoption.UserIDs)
	}
	want := "user ID 1 carried the primary mark before; it does not carry it after this plan, because the person of ritueel.yaml is the primary user ID"
	if qzCountLines(p.Words(), want) != 1 {
		t.Errorf("the words lack %q", want)
	}
	// A key whose primary user ID is the person's says nothing of the kind.
	q := qzMustPlan(t, qzMake(t, qzBase()).File, qzWant{}, qzNow)
	if qzCountLines(q.Words(), "user ID 1 carried the primary mark before") != 0 {
		t.Error("a line says that the person's user ID lost the mark")
	}
	_ = ceremony.AcceptedAdoptionLimit
}

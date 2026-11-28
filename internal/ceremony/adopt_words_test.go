package ceremony_test

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The words of the plan of an adoption: what a user ID can and cannot make of them, and what they say in plain
// words where the document holds a number.

func TestNoUserIDCanWriteWordsOfTheProgramIntoTheWords(t *testing.T) {
	imitation := `Imit", digest 3f2a9c1d: retired: it is gone; user ID 9: "x`
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	for name, id := range map[string]exporttest.Identity{
		"an imitation":         {Name: imitation, Email: "imit@example.org"},
		"a backslash":          {Name: `Back\slash`, Email: "b@example.org"},
		"a quote":              {Name: `Quo"te`, Email: "q@example.org"},
		"a space at the end":   {Name: "Trailing ", Email: ""},
		"a space at the start": {Name: " Leading", Email: ""},
		"two spaces":           {Name: "Two  Spaces", Email: "t@example.org"},
	} {
		t.Run(name, func(t *testing.T) {
			k := exporttest.Make(t, aoSpec(person, id))
			p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
			var lines []string
			for _, l := range p.Words() {
				if strings.HasPrefix(l, "user ID ") && strings.Contains(l, ", digest ") && strings.Contains(l, "kept and signed again") {
					lines = append(lines, l)
				}
				if !pfPrintable(l) {
					t.Errorf("a line is not printable ASCII: %+q", l)
				}
			}
			if len(lines) != 2 {
				t.Fatalf("the words have %d lines of user IDs, want 2:\n%s", len(lines), strings.Join(p.Words(), "\n"))
			}
			// The user ID is shown escaped, and said to be, and what it holds is not read as words.
			odd := lines[0]
			if strings.HasPrefix(odd, `user ID 1: "`+aoPersonName) {
				odd = lines[1]
			}
			if !strings.Contains(odd, "(shown escaped: it is not plain text), digest "+ceremonyDigest(id.Text())[:8]+": not in the wanted files, kept and signed again") || strings.Count(odd, ", digest ") != 1 || strings.Contains(odd, " digest 3f2a9c1d") {
				t.Errorf("the line of the user ID: %s", odd)
			}
			if strings.Contains(odd, `"`) {
				t.Errorf("an escaped user ID holds a double quote: %s", odd)
			}
			for _, l := range p.Words() {
				if strings.Contains(l, ": retired: ") || strings.HasPrefix(l, "user ID 9") {
					t.Errorf("a line that no user ID may write: %s", l)
				}
			}
		})
	}
}

func TestThePlainUserIDIsShownBetweenQuotesAsItIs(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	if !strings.Contains(strings.Join(p.Words(), "\n"), `user ID 1: "Quokka Tester <quokka@example.org>", digest 1ddfc091: kept and signed again; it is the primary user ID`) {
		t.Error("the plain user ID is not shown as it is")
	}
}

func TestTheWordsNameTheFlagsThePreferencesAndTheSubpacketsInPlainWords(t *testing.T) {
	k := exporttest.Make(t, aoSpec())
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	text := strings.Join(p.Words(), "\n")
	for _, w := range []string{
		"key flags 0x03 (certify, sign) written",
		"carries preferred symmetric ciphers (11) 0907, preferred hash algorithms (21) 08, preferred compression algorithms (22) 00, features (30) 01 (without a critical mark)",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("the words lack %q:\n%s", w, text)
		}
	}
}

func TestTheWordsSayWhichUserIDCarriedThePrimaryMarkAndWhatEachSourceOfTheEndSays(t *testing.T) {
	first := exporttest.Identity{Name: "First Person", Email: "first@example.org"} // no end
	second := exporttest.Identity{Name: "Second Person", Email: "second@example.org", EndsAfter: 400 * 24 * time.Hour}
	k := exporttest.Make(t, aoSpec(first, second))
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	text := strings.Join(p.Words(), "\n")
	for _, w := range []string{
		"user ID 1 carried the primary mark before; it does not carry it after this plan, because the person of ritueel.yaml is the primary user ID",
		"the signatures of the key do not agree on when it ends",
		"user ID 1: its newest signature says that the key ends never",
		"user ID 2: its newest signature says that the key ends on 2024-12-18T22:13:20Z",
		"the key ended on 2024-12-18T22:13:20Z, so it is expired today",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("the words lack %q:\n%s", w, text)
		}
	}
	if p.Adoption.EndSourcesAgree || p.Adoption.EndBefore != "2024-12-18T22:13:20Z" {
		t.Errorf("%+v", p.Adoption)
	}
}

func TestEveryUserIDThatLosesThePrimaryMarkHasALineOfItsOwn(t *testing.T) {
	first, second := exporttest.Identity{Name: "First Person", Email: "first@example.org"}, exporttest.Identity{Name: "Second Person", Email: "second@example.org", Primary: true}
	k := exporttest.Make(t, aoSpec(first, second))
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	text := strings.Join(p.Words(), "\n")
	for _, w := range []string{"user ID 1 carried the primary mark before; it does not carry it after this plan", "user ID 2 carried the primary mark before; it does not carry it after this plan"} {
		if !strings.Contains(text, w) {
			t.Errorf("the words lack %q", w)
		}
	}
}

func TestTheWordsSayForWhichUserIDAnOlderUncountedSignatureWasLeftOut(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, SignedOffset: 48 * time.Hour}
	other := exporttest.Identity{Name: "Other Person", Email: "other@example.org", Uncounted: true, UncountedOffset: -24 * time.Hour}
	k := exporttest.Make(t, aoSpec(person, other))
	p := aoPlan(t, aoFiles(k.Fingerprint), k.File)
	text := strings.Join(p.Words(), "\n")
	if !strings.Contains(text, "user ID 1: 1 signature that claims to be made by this key was not counted") || !strings.Contains(text, "it is older than the signature that was counted for it; it stays out") {
		t.Errorf("the words:\n%s", text)
	}
	if p.Adoption.UserIDs[0].Uncounted != 1 || p.Adoption.UserIDs[1].Uncounted != 0 {
		t.Errorf("%+v", p.Adoption.UserIDs)
	}
}

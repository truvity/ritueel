package ceremony_test

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// A user ID that the wanted files ADD and that the export holds only with signatures that cannot be counted is refused
// uncounted-newer, in its shown form. The neighbours: the same user ID kept or retired (it counts then), a user ID that the
// wanted files do not name (it stays out with a count), and one that differs from the added one only in case.

func TestAUserIDTheWantedFilesAddThatTheExportHoldsOnlyUncountedIsRefusedInItsShownForm(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, SignedOffset: time.Hour}
	local := exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableNo}
	file := exporttest.Make(t, aoSpec(person, local)).File
	// The wanted files add it: refused, named by its text between quotes (it is plain), nothing else of the key.
	_, err := qzPlan(t, file, qzWant{Users: []qzWantedUser{{"Marked Person", "marked@example.org", false}}}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, `the wanted files add the user ID "Marked Person <marked@example.org>"`, "1 signature for it that claims", "marked local (not exportable)")
	// The person's own user ID is the added one: the person is a different identity, and the one that is local is refused.
	own := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, Mark: exporttest.ExportableNo}
	other := exporttest.Identity{Name: "Other", Email: "o@example.org", SignedOffset: time.Hour}
	_, err = qzPlan(t, exporttest.Make(t, aoSpec(own, other)).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, `the wanted files add the user ID "`+aoPerson+`"`)
	// Neighbours. Not named by the wanted files: it stays out, with one claim counted for the key.
	p := qzMustPlan(t, file, qzWant{}, qzNow)
	if len(p.Adoption.UserIDs) != 1 || p.Adoption.Counts.UncountedClaims != 1 {
		t.Errorf("a user ID that the wanted files do not name: %+v", p.Adoption)
	}
	// Held by the export WITH a signature that counts, and added by the wanted files: it is on the key, so it is kept and
	// signed again and nothing is added; the claim that cannot be counted is older and is shown for the user ID.
	both := exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Uncounted: true, UncountedOffset: -time.Second, SignedOffset: 0}
	q := qzMustPlan(t, exporttest.Make(t, aoSpec(person, both)).File, qzWant{Users: []qzWantedUser{{"Marked Person", "marked@example.org", false}}}, qzNow)
	for _, u := range q.Adoption.UserIDs {
		if u.Text == "Marked Person <marked@example.org>" && (u.Action != "keep" || u.Uncounted != 1 || !u.Named) {
			t.Errorf("the user ID with a counted signature: %+v", u)
		}
	}
	// And the same user ID retired by the wanted files: revoked, and the claim is shown for it.
	r := qzMustPlan(t, exporttest.Make(t, aoSpec(person, both)).File, qzWant{Users: []qzWantedUser{{"Marked Person", "marked@example.org", true}}}, qzNow)
	for _, u := range r.Adoption.UserIDs {
		if u.Text == "Marked Person <marked@example.org>" && (u.Action != "retire" || u.Uncounted != 1) {
			t.Errorf("the retired user ID: %+v", u)
		}
	}
}

// A user ID that differs from the added one only in case, or in a part of the address, is another user ID: the export
// holds the added one's exact bytes with no signature, so the wanted files add a NEW one, and the one that cannot be
// counted stays out with its count. What a person sees is pinned here, and is not a refusal: the plan adds
// "Marked Person <MARKED@example.org>" as a new user ID next to the local one that it leaves out.
func TestAUserIDThatDiffersFromTheAddedOneOnlyInCaseIsAnotherUserID(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, SignedOffset: time.Hour}
	local := exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableNo}
	file := exporttest.Make(t, aoSpec(person, local)).File
	for name, user := range map[string]qzWantedUser{
		"the address in capitals": {"Marked Person", "MARKED@example.org", false},
		"the name in lower case":  {"marked person", "marked@example.org", false},
		"a further word":          {"Marked Person Two", "marked@example.org", false},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := qzPlan(t, file, qzWant{Users: []qzWantedUser{user}}, qzNow)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			added := 0
			for _, u := range p.Adoption.UserIDs {
				if u.Action == "add" {
					added++
				}
				if u.Text == "Marked Person <marked@example.org>" {
					t.Errorf("the local user ID is in the plan: %+v", u)
				}
			}
			if added != 1 || p.Adoption.Counts.UncountedClaims != 1 {
				t.Errorf("added %d, uncounted %d", added, p.Adoption.Counts.UncountedClaims)
			}
			if !strings.Contains(strings.Join(p.Words(), "\n"), "signature that claims to be made by this key was not counted") {
				t.Error("the words do not say that a claim was left out")
			}
		})
	}
}

// Only a counted CERTIFICATION counts for a user ID that the wanted files add. A user ID that the export holds with a
// valid revocation by the primary and, as its only certification, one that cannot be counted is refused uncounted-newer;
// with a counted certification and a counted revocation it is revoked, and the wanted files that add it are refused by the
// reason for a user ID that the key has revoked already.
func TestAOnlyACountedCertificationCountsForAnAddedUserID(t *testing.T) {
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, SignedOffset: time.Hour}
	add := qzWant{Users: []qzWantedUser{{"Marked Person", "marked@example.org", false}}}
	// A revocation that counts and a certification that cannot be counted: refused, in the shown form.
	revokedLocal := exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableNo, Revoke: true, RevokeOffset: time.Hour}
	_, err := qzPlan(t, exporttest.Make(t, aoSpec(person, revokedLocal)).File, add, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, `the wanted files add the user ID "Marked Person <marked@example.org>"`)
	// A certification that counts and a revocation that counts: the user ID is on the key and revoked, and the wanted files
	// that add it are refused for that, not as an uncounted claim.
	revoked := exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Revoke: true, RevokeOffset: time.Hour}
	_, err = qzPlan(t, exporttest.Make(t, aoSpec(person, revoked)).File, add, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUserIDNotLive, "has revoked already")
	// Neither named by the wanted files: the revoked user ID is not in the plan and is counted among the revoked, and the
	// claim that cannot be counted is one claim of the key.
	for name, id := range map[string]exporttest.Identity{"counted and revoked": revoked, "uncounted and revoked": revokedLocal} {
		p, err := qzPlan(t, exporttest.Make(t, aoSpec(person, id)).File, qzWant{}, qzNow)
		if err != nil {
			t.Errorf("%s, not named: refused: %v", name, err)
			continue
		}
		if len(p.Adoption.UserIDs) != 1 {
			t.Errorf("%s, not named: %+v", name, p.Adoption.UserIDs)
		}
	}
}

// An escaped user ID of more than 2048 bytes is refused by the reader, and one of 2048 bytes is taken: the edge of the
// size of a user ID of a key.
func TestTheReaderTakesAnEscapedUserIDOf2048BytesAndRefusesOneOf2049(t *testing.T) {
	user := func(n int) string { return strings.Repeat("A", n-1) + `"` }
	p := qzMustPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: user(2048)})).File, qzWant{}, qzNow)
	if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
		t.Fatalf("the plan with a user ID of 2048 bytes is not read: %v", err)
	}
	var at int
	for i, u := range p.Adoption.UserIDs {
		if u.Escaped != "" {
			at = i
		}
	}
	edit := func(raw string) []byte {
		m := pfDecode(t, p.JSON)
		u := m["adoption"].(map[string]any)["user_ids"].([]any)[at].(map[string]any)
		u["escaped"] = strings.ReplaceAll(raw, `"`, `\x22`)
		u["sha256"] = ceremonyDigest(raw)
		return aoEncode(t, m)
	}
	// The same edit with a user ID of 2048 bytes is the plan that was made (the document is the same but for the order of
	// the user IDs, which does not depend on the text here): it is read.
	if _, err := ceremony.ReadPlanOut(edit(user(2048))); err != nil {
		t.Errorf("the user ID of 2048 bytes is refused: %v", err)
	}
	qzRefused(t, "a user ID of 2049 bytes", edit(user(2049)))
	qzRefused(t, "a user ID of 4096 bytes", edit(user(4096)))
}

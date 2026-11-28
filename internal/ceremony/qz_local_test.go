package ceremony_test

import (
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// A user ID that a person keeps local: the self-signature carries the subpacket "exportable certification" (type 4).
// With the value 1 the adoption is refused (user-id-local). With the value 0 the reader of the key does not count the
// signature, so the user ID is not in the certificate at all and is one of the claims that were not counted.

func qzPersonAndMarked(m exporttest.ExportMark) (exporttest.Identity, exporttest.Identity) {
	return exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}, exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: m}
}

func TestAnExportableMarkOfValueOneIsRefusedForAKeptAndARetiredUserIDAndTheDirectKeySource(t *testing.T) {
	person, marked := qzPersonAndMarked(exporttest.ExportableYes)
	personMarked := person
	personMarked.Mark = exporttest.ExportableYes
	direct := qzBase()
	direct.DirectHashed = qzSubExportable
	retire := []qzWantedUser{{"Marked Person", "marked@example.org", true}}
	for name, tc := range map[string]struct {
		file  []byte
		want  qzWant
		words string
	}{
		"a kept user ID that the wanted files do not name": {exporttest.Make(t, aoSpec(person, marked)).File, qzWant{}, "the newest self-signature of user ID 1 (digest " + ceremonyDigest(marked.Text())[:8] + ")"},
		"the person's own user ID":                         {exporttest.Make(t, aoSpec(personMarked, exporttest.Identity{Name: "Other", Email: "o@example.org"})).File, qzWant{}, "digest " + ceremonyDigest(person.Text())[:8]},
		"a user ID that the wanted files retire":           {exporttest.Make(t, aoSpec(person, marked)).File, qzWant{Users: retire}, "digest " + ceremonyDigest(marked.Text())[:8]},
		"the direct-key source":                            {qzMake(t, direct).File, qzWant{}, "the direct-key signature of the key carries a mark about being exportable"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := qzPlan(t, tc.file, tc.want, qzNow)
			aoWantRefusal(t, err, ceremony.ReasonUserIDLocal, tc.words)
			if strings.Contains(err.Error(), "marked@example.org") || strings.Contains(err.Error(), "Marked Person") {
				t.Errorf("the refusal shows the user ID: %v", err)
			}
		})
	}
	// The neighbours: the same keys without the mark are planned.
	plain := exporttest.Identity{Name: "Marked Person", Email: "marked@example.org"}
	for name, file := range map[string][]byte{"kept": exporttest.Make(t, aoSpec(person, plain)).File, "direct": qzMake(t, qzBase()).File} {
		if _, err := qzPlan(t, file, qzWant{Users: nil}, qzNow); err != nil {
			t.Errorf("%s: the neighbour is refused: %v", name, err)
		}
	}
	if _, err := qzPlan(t, exporttest.Make(t, aoSpec(person, plain)).File, qzWant{Users: retire}, qzNow); err != nil {
		t.Errorf("retired: the neighbour is refused: %v", err)
	}
}

// With the value 0 the user ID is not counted. A user ID that the wanted files do not name stays out with a count whose
// words name the causes; the person's own user ID, which the wanted files ADD, is refused: ritueel does not sign over a
// user ID that the person kept local.
func TestAnExportableMarkOfValueZeroIsNotCountedAndIsRefusedWhenTheWantedFilesAddTheUserID(t *testing.T) {
	person, marked := qzPersonAndMarked(exporttest.ExportableNo)
	// A secondary user ID that the wanted files do not name: it is not in the plan, one claim is counted and the words say
	// that a signature may be marked local.
	// The person's signature is an hour newer, so that the claim is older than the newest one that counted. (At the same
	// second it is refused: a tie cannot be ordered.)
	newer := person
	newer.SignedOffset = time.Hour
	p := qzMustPlan(t, exporttest.Make(t, aoSpec(newer, marked)).File, qzWant{}, qzNow)
	_, tie := qzPlan(t, exporttest.Make(t, aoSpec(person, marked)).File, qzWant{}, qzNow)
	aoWantRefusal(t, tie, ceremony.ReasonUncountedNewer, "as new as, or newer than, the newest signature that ritueel counted")
	if len(p.Adoption.UserIDs) != 1 || p.Adoption.UserIDs[0].Text != aoPerson || p.Adoption.Counts.UncountedClaims != 1 {
		t.Errorf("the plan: %+v", p.Adoption)
	}
	text := strings.Join(p.Words(), "\n")
	if !strings.Contains(text, "1 signature that claims to be made by this key was not counted (a hash that is not accepted, a subpacket that is not accepted, a signature that is marked local (not exportable), or a form that cannot be read)") {
		t.Errorf("the line of the uncounted claim is not there:\n%s", text)
	}
	if strings.Contains(text, "Marked") {
		t.Errorf("the words name the user ID")
	}
	// The person's own user ID with the value 0 and another user ID on the key: the wanted files add it, the export holds
	// it only with a signature that cannot be counted, and it is refused, in its shown form and by the reason uncounted-newer.
	personLocal := person
	personLocal.Mark = exporttest.ExportableNo
	_, err := qzPlan(t, exporttest.Make(t, aoSpec(personLocal, exporttest.Identity{Name: "Other", Email: "o@example.org", SignedOffset: time.Hour})).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, `the wanted files add the user ID "`+aoPerson+`"`, "marked local")
	// A further user ID that the wanted files add and the export holds only with such a signature: refused the same way.
	_, err = qzPlan(t, exporttest.Make(t, aoSpec(newer, marked)).File, qzWant{Users: []qzWantedUser{{"Marked Person", "marked@example.org", false}}}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, `the wanted files add the user ID "Marked Person <marked@example.org>"`)
	// A wanted retirement of such a user ID matches nothing: it is not live.
	_, err = qzPlan(t, exporttest.Make(t, aoSpec(newer, marked)).File, qzWant{Users: []qzWantedUser{{"Marked Person", "marked@example.org", true}}}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUserIDNotLive)
	// The only user ID with the value 0: no user ID has a valid self-signature, the file is refused.
	_, err = qzPlan(t, exporttest.Make(t, aoSpec(personLocal)).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonImportRefused, "no user ID has a valid self-signature")
	// The direct-key signature with the value 0, and no direct-key signature that counts: refused.
	d := qzBase()
	d.DirectHashed = qzSubLocal
	_, err = qzPlan(t, qzMake(t, d).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, "as new as, or newer than, the newest signature that ritueel counted")
	// A user ID with the value 0 that is NEWER than the newest signature that counted is the refusal uncounted-newer.
	s := qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Late <l@example.org>", Hashed: qzSubLocal, At: exporttest.Epoch.Add(time.Hour)})
	_, err = qzPlan(t, qzMake(t, s).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonUncountedNewer, "as new as, or newer than, the newest signature that ritueel counted")
}

// A user ID that a person keeps local, marked with the value 0, must not be published by the plan: it is refused, and
// it is no new primary user ID (the finding of the first round, answered).
func TestAUserIDThatIsKeptLocalWithTheValueZeroIsNotPublished(t *testing.T) {
	person, _ := qzPersonAndMarked(exporttest.ExportableNo)
	person.Mark = exporttest.ExportableNo
	file := exporttest.Make(t, aoSpec(person, exporttest.Identity{Name: "Other", Email: "o@example.org", SignedOffset: time.Hour})).File
	for name, want := range map[string]qzWant{"the person's own": {}, "with a further one added": {Users: []qzWantedUser{{"Newer Name", "newer@example.org", false}}}} {
		t.Run(name, func(t *testing.T) {
			p, err := qzPlan(t, file, want, qzNow)
			if p != nil {
				t.Fatalf("the plan was made, and adds %+v", p.Adoption.UserIDs)
			}
			aoWantRefusal(t, err, ceremony.ReasonUncountedNewer)
		})
	}
}

// Every user ID whose source carried the primary mark says so, and each one that loses the mark has a line of its own:
// a key with two and with three flagged user IDs.
func TestEveryFlaggedUserIDThatLosesThePrimaryMarkHasALineOfItsOwn(t *testing.T) {
	for name, tc := range map[string]struct {
		ids  []qzUID
		lost []int // the places, from 1, in the list of the plan
	}{
		"two flagged, the person is one of them": {[]qzUID{{Raw: "Alpha One <alpha@example.org>"}, {Raw: qzPerson, Primary: true}}, []int{1}},
		"two flagged, the person is not":         {[]qzUID{{Raw: "Alpha One <alpha@example.org>"}, {Raw: "Beta Two <beta@example.org>", Primary: true}, {Raw: qzPerson, NoPrimary: true}}, []int{1, 2}},
		"three flagged":                          {[]qzUID{{Raw: "Alpha One <alpha@example.org>"}, {Raw: "Beta Two <beta@example.org>", Primary: true}, {Raw: "Gamma Three <gamma@example.org>", Primary: true}, {Raw: qzPerson, NoPrimary: true}}, []int{1, 2, 3}},
		"three flagged, the person sorts last":   {[]qzUID{{Raw: qzPerson}, {Raw: "Beta Two <beta@example.org>", Primary: true}, {Raw: "Gamma Three <gamma@example.org>", Primary: true}}, []int{1, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			p := qzMustPlan(t, qzMake(t, qzBase(tc.ids...)).File, qzWant{}, qzNow)
			was := 0
			for _, u := range p.Adoption.UserIDs {
				if u.WasPrimary {
					was++
				}
			}
			lines := p.Words()
			for k := range p.Adoption.UserIDs {
				want := "user ID " + qzItoa(int64(k+1)) + " carried the primary mark before; it does not carry it after this plan"
				lost := false
				for _, place := range tc.lost {
					if place == k+1 {
						lost = true
					}
				}
				if got := qzCountLines(lines, want) == 1; got != lost {
					t.Errorf("user ID %d: line %v, want %v", k+1, got, lost)
				}
			}
			if was != len(tc.lost)+btoiLost(p) {
				t.Errorf("%d user IDs say that they carried the mark, %d lose it", was, len(tc.lost))
			}
			if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
				t.Errorf("the reader refuses the plan: %v", err)
			}
		})
	}
}

// btoiLost is 1 when the person's own user ID carried the mark and keeps it.
func btoiLost(p *ceremony.PlanOut) int {
	for _, u := range p.Adoption.UserIDs {
		if u.Primary && u.WasPrimary {
			return 1
		}
	}
	return 0
}

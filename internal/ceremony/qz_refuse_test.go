package ceremony_test

import (
	"context"
	"crypto"
	"fmt"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The refusals of the plan of an adoption at the level of the package: the claims that were not counted (older, at
// the ceremony time, with no time), the clock that moves between the reading of the wanted files and the plan, and
// the order of the refusals when two apply at once.

// qzPlanAt reads the wanted files with the clock findAt and makes the plan with the clock planAt.
func qzPlanAt(t testing.TB, file []byte, fp string, w qzWant, findAt, planAt time.Time) (*ceremony.PlanOut, error) {
	t.Helper()
	if fp == "" {
		fp = qzKeyOf(t, file)
	}
	dir := pfWrite(t, qzFiles(fp, w))
	f, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, dir), Now: func() time.Time { return findAt }})
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	return ceremony.MakeAdoptionPlan(f, file, qzEnv(planAt))
}

func TestClaimsThatWereNotCountedAreRefusedWhenNewerAtTheCeremonyTimeOrWithNoTime(t *testing.T) {
	keyID := qzEntity(t, exporttest.P384, 0, exporttest.NoSubkey).PrimaryKey.KeyId
	claim := func(at time.Time) []qzUID {
		return []qzUID{{Raw: qzPerson}, {Raw: "Late <l@example.org>", Hash: crypto.SHA224, At: at}}
	}
	day := 24 * time.Hour
	cases := []struct {
		name   string
		spec   qzSpec
		at     time.Time
		code   string // empty: planned
		counts int64
		words  string
	}{
		{"a claim older than the newest counted", func() qzSpec {
			s := qzBase(claim(exporttest.Epoch)...)
			s.SignedAt = exporttest.Epoch.Add(day)
			return s
		}(), qzNow, "", 1, ""},
		{"a claim one second older than the newest counted", func() qzSpec {
			s := qzBase(claim(exporttest.Epoch)...)
			s.SignedAt = exporttest.Epoch.Add(time.Second)
			return s
		}(), qzNow, "", 1, ""},
		{"a claim equal in time to the newest counted", qzBase(claim(exporttest.Epoch)...), qzNow, ceremony.ReasonUncountedNewer, 0, "as new as, or newer than, the newest signature that ritueel counted"},
		{"a claim one second newer than the newest counted", qzBase(claim(exporttest.Epoch.Add(time.Second))...), qzNow, ceremony.ReasonUncountedNewer, 0, "as new as, or newer than, the newest signature that ritueel counted"},
		{"a claim at the ceremony time", qzBase(claim(qzNow)...), qzNow, ceremony.ReasonUncountedNewer, 0, "as new as, or newer than, the newest signature that ritueel counted"},
		{"a claim equal to the newest counted at the ceremony time", func() qzSpec { s := qzBase(claim(qzNow)...); s.SignedAt = qzNow; return s }(), qzNow.Add(time.Second), ceremony.ReasonUncountedNewer, 0, "as new as, or newer than, the newest signature that ritueel counted"},
		{"a claim older than the newest counted and not before the ceremony time", func() qzSpec { s := qzBase(claim(qzNow)...); s.SignedAt = qzNow.Add(time.Hour); return s }(), qzNow, ceremony.ReasonUncountedNewer, 0, "is not before the ceremony time"},
		{"a claim with no time", qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Late <l@example.org>", Extra: qzNoTimeClaim(keyID)}), qzNow, ceremony.ReasonUncountedNewer, 0, "it carries no time"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := qzMake(t, c.spec)
			p, err := qzPlanAt(t, k.File, "", qzWant{}, qzNow, c.at)
			if c.code != "" {
				aoWantRefusal(t, err, c.code, c.words)
				if c.words == "is not before the ceremony time" && !strings.Contains(err.Error(), "a wrong clock of this machine can also cause: check the clock first") {
					t.Errorf("the refusal does not name a wrong clock: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if p.Adoption.Counts.UncountedClaims != c.counts {
				t.Errorf("uncounted claims: %d, want %d", p.Adoption.Counts.UncountedClaims, c.counts)
			}
			if !strings.Contains(strings.Join(p.Words(), "\n"), "and it is older than the newest signature that counted") {
				t.Error("the words do not say that the claims are older")
			}
		})
	}
}

// The end of the key is judged at the clock of the plan, which is read after the wanted files were read: a clock that
// moves between the two is the refusal expiry-bound.
func TestAnEndThatTheClockOfThePlanMakesTooLateOrNotAfterNowIsRefused(t *testing.T) {
	k := qzMake(t, qzBase())
	for name, tc := range map[string]struct {
		at    time.Time
		until string
		code  string
		words string
	}{
		"a plan at the clock of the files":           {qzNow, "", "", ""},
		"the end is not after the clock":             {time.Date(2029, 11, 26, 0, 0, 0, 0, time.UTC), "", ceremony.ReasonExpiryBound, "is not after now"},
		"the end is a second after the clock":        {time.Date(2029, 11, 25, 23, 59, 59, 0, time.UTC), "", "", ""},
		"the end is more than 36 months from now":    {qzNow.Add(-24 * time.Hour), "", ceremony.ReasonExpiryBound, "more than 36 months"},
		"the end is exactly 36 months from the time": {time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC), "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := qzPlanAt(t, k.File, "", qzWant{Until: tc.until}, qzNow, tc.at)
			if tc.code == "" {
				// The clock of the plan is after the newest signature, so the neighbour is planned.
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			aoWantRefusal(t, err, tc.code, tc.words)
		})
	}
}

func TestWhenTwoRefusalsApplyTheEarlierOfTheOrderIsGiven(t *testing.T) {
	// The order: the file is not the wanted key; it has no secret (before everything); key-revoked; revocation-unread;
	// uncounted-newer; time-before-key; expiry-bound; user-id-not-live; user-id-existing; template-ambiguous; the plan.
	base := qzMake(t, qzBase())
	otherSpec := qzBase()
	otherSpec.Variant = 1
	otherSpec.Revoked = true
	otherRevoked := qzMake(t, otherSpec)
	pub := exporttest.Make(t, exporttest.Spec{Variant: 1, Identities: []exporttest.Identity{{Name: "Other Person", Email: "other@example.org"}}, PublicOnly: true})
	day := 24 * time.Hour
	hostile := qzUID{Raw: "a\tb <x@example.org>"}
	retireNobody := []qzWantedUser{{"Nobody Here", "nobody@example.org", true}}
	many := func(n int) []qzUID {
		var ids []qzUID
		for i := 0; i < n; i++ {
			ids = append(ids, qzUID{Raw: fmt.Sprintf("Many %02d <m%02d@example.org>", i, i), Encrypt: i%2 == 0})
		}
		return ids
	}
	spec := func(mod func(*qzSpec), ids ...qzUID) []byte {
		s := qzBase(ids...)
		if mod != nil {
			mod(&s)
		}
		return qzMake(t, s).File
	}
	before := exporttest.Epoch.Add(-time.Hour)
	type tc struct {
		name         string
		file         []byte
		fp           string
		want         qzWant
		planAt       time.Time
		first, other string
	}
	cases := []tc{
		{"differs and revoked", otherRevoked.File, base.Fingerprint, qzWant{}, qzNow, ceremony.ReasonImportKeyDiffers, ceremony.ReasonKeyRevoked},
		{"no secret and differs", pub.File, base.Fingerprint, qzWant{}, qzNow, ceremony.ReasonPrimaryNoSecret, ceremony.ReasonImportKeyDiffers},
		{"revoked and unread", spec(func(s *qzSpec) { s.Revoked, s.OtherKeyRevokes = true, true }), "", qzWant{}, qzNow, ceremony.ReasonKeyRevoked, ceremony.ReasonRevocationUnread},
		{"unread and uncounted newer", spec(func(s *qzSpec) { s.OtherKeyRevokes = true }, qzUID{Raw: qzPerson}, qzUID{Raw: "Late <l@example.org>", Hash: crypto.SHA224, At: exporttest.Epoch.Add(day)}), "", qzWant{}, qzNow, ceremony.ReasonRevocationUnread, ceremony.ReasonUncountedNewer},
		{"uncounted newer and time before key", spec(nil, qzUID{Raw: qzPerson}, qzUID{Raw: "Late <l@example.org>", Hash: crypto.SHA224, At: exporttest.Epoch.Add(day)}), "", qzWant{}, before, ceremony.ReasonUncountedNewer, ceremony.ReasonTimeBeforeKey},
		{"time before key and expiry", base.File, "", qzWant{}, before, ceremony.ReasonTimeBeforeKey, ceremony.ReasonExpiryBound},
		{"expiry and a retire that matches nothing", base.File, "", qzWant{Users: retireNobody}, qzNow.Add(-day), ceremony.ReasonExpiryBound, ceremony.ReasonUserIDNotLive},
		{"a retire that matches nothing and a user ID that cannot be signed again", spec(nil, qzUID{Raw: qzPerson}, hostile), "", qzWant{Users: retireNobody}, qzNow, ceremony.ReasonUserIDNotLive, ceremony.ReasonUserIDExisting},
		{"a user ID that cannot be signed again and a local one", exporttest.Make(t, aoSpec(exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}, exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableYes}, exporttest.Identity{Name: "a\tb", Email: "x@example.org"})).File, "", qzWant{}, qzNow, ceremony.ReasonUserIDExisting, ceremony.ReasonUserIDLocal},
		{"a local user ID and a template that is not clear", exporttest.Make(t, aoSpec(exporttest.Identity{Name: "Alpha One", Email: "alpha@example.org", Mark: exporttest.ExportableYes}, exporttest.Identity{Name: "Beta Two", Email: "beta@example.org", Encrypt: true})).File, "", qzWant{}, qzNow, ceremony.ReasonUserIDLocal, ceremony.ReasonTemplateAmbiguous},
		{"a user ID that cannot be signed again and a template that is not clear", spec(nil, qzUID{Raw: "Alpha One <alpha@example.org>"}, qzUID{Raw: "Beta Two <beta@example.org>", Encrypt: true}, hostile), "", qzWant{}, qzNow, ceremony.ReasonUserIDExisting, ceremony.ReasonTemplateAmbiguous},
		{"a retire that matches nothing and a count of user IDs", spec(nil, many(32)...), "", qzWant{Users: retireNobody}, qzNow, ceremony.ReasonUserIDNotLive, ceremony.ReasonAdoptionLimit},
		{"a count of user IDs and a user ID that cannot be signed again", spec(nil, append(many(31), hostile)...), "", qzWant{Users: []qzWantedUser{{"Newer Name", "newer@example.org", false}}}, qzNow, ceremony.ReasonAdoptionLimit, ceremony.ReasonUserIDExisting},
		{"a user ID that cannot be signed again and an added user ID that cannot be counted", exporttest.Make(t, aoSpec(exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, Mark: exporttest.ExportableNo}, exporttest.Identity{Name: "a\tb", Email: "x@example.org", SignedOffset: time.Hour})).File, "", qzWant{}, qzNow, ceremony.ReasonUserIDExisting, ceremony.ReasonUncountedNewer},
		{"an added user ID that cannot be counted and a local user ID", exporttest.Make(t, aoSpec(exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, Mark: exporttest.ExportableNo}, exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableYes, SignedOffset: time.Hour})).File, "", qzWant{}, qzNow, ceremony.ReasonUncountedNewer, ceremony.ReasonUserIDLocal},
		{"a count of user IDs and a template that is not clear", spec(nil, many(32)...), "", qzWant{}, qzNow, ceremony.ReasonAdoptionLimit, ceremony.ReasonTemplateAmbiguous},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := qzPlanAt(t, c.file, c.fp, c.want, qzNow, c.planAt)
			aoWantRefusal(t, err, c.first)
			if strings.Contains(err.Error(), c.other) {
				t.Errorf("the refusal that is later in the order is in the words: %v", err)
			}
		})
	}
}

// A retirement is by the exact text of the user ID: a name or an address that differs in case matches nothing, and
// the refusal is the reason for a retirement that matches nothing, not another one.
func TestARetirementIsByTheExactTextAndNotByCase(t *testing.T) {
	k := qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Old Name <old@example.org>"}))
	for name, user := range map[string]qzWantedUser{
		"a name in lower case":    {"old name", "old@example.org", true},
		"a name in capitals":      {"OLD NAME", "old@example.org", true},
		"an address in capitals":  {"Old Name", "OLD@example.org", true},
		"another name altogether": {"Older Name", "old@example.org", true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := qzPlan(t, k.File, qzWant{Users: []qzWantedUser{user}}, qzNow)
			aoWantRefusal(t, err, ceremony.ReasonUserIDNotLive, "character for character")
		})
	}
	p := qzMustPlan(t, k.File, qzWant{Users: []qzWantedUser{{"Old Name", "old@example.org", true}}}, qzNow)
	if p.Adoption.UserIDs[0].Action != "retire" {
		t.Errorf("the exact text does not retire: %+v", p.Adoption.UserIDs)
	}
}

// A revocation of a user ID that another key made is the refusal revocation-unread, at the user ID as at the key, and
// it names the user ID by its place and digest.
func TestARevocationOfAUserIDByAnotherKeyIsRefusedByItsPlaceAndDigest(t *testing.T) {
	text := "Old Name <old@example.org>"
	_, err := qzPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: text, OtherRevokes: true})).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonRevocationUnread, "on a user ID", "digest "+ceremonyDigest(text)[:8])
	if strings.Contains(err.Error(), "Old Name") {
		t.Errorf("the refusal shows the user ID: %v", err)
	}
	if _, err := qzPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: text})).File, qzWant{}, qzNow); err != nil {
		t.Errorf("the neighbour: %v", err)
	}
}

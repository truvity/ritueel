package ceremony_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/wanted"
)

// The inputs of the verification of a saved plan of an adoption, and its clock.

// qmEditedPlan reads the plan again after the edit of its document, as a person who edits the file and confirms its
// new digest would; the reader must accept the shape.
func qmEditedPlan(t testing.TB, p *ceremony.PlanOut, edit func(doc map[string]any)) *ceremony.PlanOut {
	t.Helper()
	doc := qmDecode(t, p.JSON).(map[string]any)
	edit(doc)
	b, err := qmEncode(doc)
	if err != nil {
		t.Fatal(err)
	}
	out, err := ceremony.ReadPlanOut(b)
	if err != nil {
		t.Fatalf("the edited plan has not the shape of a plan: %v", err)
	}
	return out
}

// qmRedigest sets the digest of a wanted file in the plan.
func qmRedigest(doc map[string]any, path string, data []byte) {
	for _, w := range doc["wanted"].([]any) {
		if m := w.(map[string]any); m["path"] == path {
			m["sha256"] = qmDigest(data)
		}
	}
}

func TestQmVerifyWritesNothingAndReturnsNothingWithARefusal(t *testing.T) {
	f := qmDefault(t)
	w := qmMakeWorld(t, f)
	before := qmSnap(t, w.parent)
	changed := bytes.Clone(f.export)
	changed[len(changed)/2] ^= 1
	for name, run := range map[string]func() (*ceremony.VerifiedAdoption, error){
		"export changed": func() (*ceremony.VerifiedAdoption, error) {
			return qmVA(f, f.plan, changed, f.copies(), qmAfter(f))
		},
		"clock behind":  func() (*ceremony.VerifiedAdoption, error) { return f.verify(f.plan.Time.Add(-time.Second)) },
		"the good plan": func() (*ceremony.VerifiedAdoption, error) { return f.verify(f.plan.Time) },
		"no copy": func() (*ceremony.VerifiedAdoption, error) {
			return qmVA(f, f.plan, f.export, nil, qmAfter(f))
		},
		"the plan is nil": func() (*ceremony.VerifiedAdoption, error) {
			return qmVA(f, nil, f.export, f.copies(), qmAfter(f))
		},
		"the plan is zero": func() (*ceremony.VerifiedAdoption, error) {
			return qmVA(f, &ceremony.PlanOut{}, f.export, f.copies(), qmAfter(f))
		},
	} {
		v, err := run()
		if v != nil {
			v.Wipe()
			if err != nil {
				t.Errorf("%s: a verified value came with the error %v", name, err)
			}
		}
		if (name == "the good plan") != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
	qmSame(t, "the verification", before, qmSnap(t, w.parent))
}

func TestQmVerifyRefusesThePlanOfTheFirstApplyOfATestRoot(t *testing.T) {
	f := qmDefault(t)
	first := pfPlan(t, pfFiles())
	if first.Adopts() {
		t.Fatal("the plan of the first apply is the plan of an adoption")
	}
	if v, err := qmVA(f, first, f.export, f.copies(), qmAfter(f)); err == nil || v != nil {
		t.Errorf("the plan of the first apply of a test root was verified: %v", err)
	}
}

func TestQmVerifyRefusesAnotherExportOfTheSameKeyAndAnotherKey(t *testing.T) {
	f := qmDefault(t)
	same := func(mod func(*exporttest.Spec)) []byte {
		spec := aoSpec(qmPerson, qmOld)
		spec.Algorithm = exporttest.P384
		spec.Passphrase = qmExportPass
		mod(&spec)
		return exporttest.Make(t, spec).File
	}
	others := map[string][]byte{
		"a user ID more": same(func(s *exporttest.Spec) {
			s.Identities = append(s.Identities, exporttest.Identity{Name: "More Name", Email: "more@example.org"})
		}),
		"a user ID less":               same(func(s *exporttest.Spec) { s.Identities = s.Identities[:1] }),
		"a direct-key signature added": same(func(s *exporttest.Spec) { s.DirectKey = true }),
		"the signatures dated later":   same(func(s *exporttest.Spec) { s.SignedAt = exporttest.Epoch.Add(time.Hour) }),
		"not protected":                same(func(s *exporttest.Spec) { s.Passphrase = "" }),
		"no subkey":                    same(func(s *exporttest.Spec) { s.Subkeys = exporttest.NoSubkey }),
	}
	other := aoSpec(qmPerson, qmOld)
	other.Variant = 1
	others["another key"] = exporttest.Make(t, other).File
	for name, export := range others {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(export, f.export) {
				t.Fatal("the other export is the export")
			}
			v, err := qmVA(f, f.plan, export, f.copies(), qmAfter(f))
			if v != nil {
				v.Wipe()
			}
			qmRefusal(t, err, ceremony.ReasonExportChanged)
			// a person who edits the digest of the export in the plan and confirms it: what the export says
			// is not what the plan says, so the plan is refused anyway
			edited := qmEditedPlan(t, f.plan, func(doc map[string]any) { doc["adoption"].(map[string]any)["export_sha256"] = qmDigest(export) })
			v, err = qmVA(f, edited, export, f.copies(), qmAfter(f))
			if v != nil {
				v.Wipe()
				t.Fatal("a plan with the digest of another export was verified")
			}
			qmRefusal(t, err, ceremony.ReasonPlanDiffers, ceremony.ReasonImportKeyDiffers, ceremony.ReasonWantedChanged, ceremony.ReasonUserIDNotLive)
		})
	}
}

func TestQmVerifyRefusesEveryWantedCopyThatIsMissingExtraRenamedChangedOrTwice(t *testing.T) {
	for _, c := range []qmCase{qmCases()[0], qmCases()[1]} {
		f := qmBuild(t, c)
		var cases = map[string]func(cp []wanted.File) []wanted.File{
			"no copy at all": func([]wanted.File) []wanted.File { return nil },
			"an empty list":  func([]wanted.File) []wanted.File { return []wanted.File{} },
			"another file besides": func(cp []wanted.File) []wanted.File {
				return append(cp, wanted.File{Path: "want/other.yaml", Data: []byte("x")})
			},
			"the user IDs file besides": func(cp []wanted.File) []wanted.File {
				return append(cp, wanted.File{Path: wanted.UserIDsPath, Data: []byte("version: 1\nuser_ids:\n")})
			},
		}
		for i, l := range f.plan.Wanted {
			path := l.Path
			cases["missing "+path] = func(cp []wanted.File) []wanted.File { return slices.Delete(cp, i, i+1) }
			cases["twice "+path] = func(cp []wanted.File) []wanted.File { return append(cp, cp[i]) }
			cases["empty "+path] = func(cp []wanted.File) []wanted.File { cp[i].Data = nil; return cp }
			cases["renamed "+path] = func(cp []wanted.File) []wanted.File { cp[i].Path = "want/renamed/" + path; return cp }
			cases["renamed to its upper case "+path] = func(cp []wanted.File) []wanted.File { cp[i].Path = strings.ToUpper(path); return cp }
			cases["renamed with a dot "+path] = func(cp []wanted.File) []wanted.File { cp[i].Path = "./" + path; return cp }
			cases["a byte added to "+path] = func(cp []wanted.File) []wanted.File { cp[i].Data = append(cp[i].Data, '\n'); return cp }
			cases["a byte changed in "+path] = func(cp []wanted.File) []wanted.File { cp[i].Data[len(cp[i].Data)/2] ^= 0x20; return cp }
			cases["a byte removed from "+path] = func(cp []wanted.File) []wanted.File { cp[i].Data = cp[i].Data[:len(cp[i].Data)-1]; return cp }
			cases["the digest field of "+path+" is the plan's and the bytes are not"] = func(cp []wanted.File) []wanted.File {
				cp[i].Data = append(cp[i].Data, '#')
				cp[i].SHA256 = l.SHA256
				return cp
			}
			// the copy of another file is given under this path
			cases["the bytes of another file under "+path] = func(cp []wanted.File) []wanted.File { cp[i].Data = cp[(i+1)%len(cp)].Data; return cp }
		}
		for name, mutate := range cases {
			t.Run(c.name+"/"+name, func(t *testing.T) {
				v, err := qmVA(f, f.plan, f.export, mutate(f.copies()), qmAfter(f))
				if v != nil {
					v.Wipe()
					t.Fatal("the plan was verified")
				}
				qmRefusal(t, err, ceremony.ReasonWantedChanged)
			})
		}
		// the order of the copies is no part of the plan
		rev := f.copies()
		slices.Reverse(rev)
		v, err := qmVA(f, f.plan, f.export, rev, qmAfter(f))
		if err != nil {
			t.Errorf("%s: the copies in another order: %v", c.name, err)
		} else {
			v.Wipe()
		}
	}
}

// A copy that a person changes together with the digest of the plan is a plan that says something else than what the
// copy gives: the adoption that is built again from the new copy is not the saved one.
func TestQmVerifyRefusesAWantedCopyThatWasChangedAndRedigestedInThePlan(t *testing.T) {
	f := qmDefault(t)
	until := aoUntil
	cases := []struct {
		name, path string
		edit       func(s string) string
		codes      []string
	}{
		{"the person's name", wanted.SettingsPath, func(s string) string { return strings.Replace(s, "name: Quokka Tester", "name: Quokka Other", 1) }, []string{ceremony.ReasonPlanDiffers, ceremony.ReasonUserIDExisting, ceremony.ReasonUserIDNotLive, ceremony.ReasonNoLiveUserID}},
		{"the person's address", wanted.SettingsPath, func(s string) string { return strings.Replace(s, "quokka@example.org", "quokka@example.net", 1) }, []string{ceremony.ReasonPlanDiffers, ceremony.ReasonUserIDExisting, ceremony.ReasonUserIDNotLive, ceremony.ReasonNoLiveUserID}},
		{"the end of the key", wanted.RootsDir + "/openpgp.yaml", func(s string) string { return strings.Replace(s, until, "2029-11-25", 1) }, []string{ceremony.ReasonPlanDiffers}},
		{"the fingerprint", wanted.RootsDir + "/openpgp.yaml", func(s string) string { return strings.Replace(s, f.key.Fingerprint, strings.Repeat("a", 40), 1) }, []string{ceremony.ReasonImportKeyDiffers}},
		{"the encryption switch", wanted.RootsDir + "/openpgp.yaml", func(s string) string {
			return strings.Replace(s, "encryption: false", "encryption: false\nrevocation_reasons: [retired]", 1)
		}, []string{ceremony.ReasonPlanDiffers}},
		{"the added user ID", wanted.UserIDsPath, func(s string) string { return strings.Replace(s, "Newer Name", "Newest Name", 1) }, []string{ceremony.ReasonPlanDiffers}},
		{"the retired user ID is kept", wanted.UserIDsPath, func(s string) string { return strings.Replace(s, ", retire: true", "", 1) }, []string{ceremony.ReasonPlanDiffers, ceremony.ReasonUserIDExisting}},
		{"a user ID more", wanted.UserIDsPath, func(s string) string { return s + "  - {name: Third One, address: third@example.org}\n" }, []string{ceremony.ReasonPlanDiffers}},
		{"no user ID", wanted.UserIDsPath, func(string) string { return "version: 1\nuser_ids:\n" }, []string{ceremony.ReasonPlanDiffers, ceremony.ReasonWantedChanged}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			copies := f.copies()
			i := slices.IndexFunc(copies, func(x wanted.File) bool { return x.Path == c.path })
			copies[i].Data = []byte(c.edit(string(copies[i].Data)))
			if bytes.Equal(copies[i].Data, f.copies()[i].Data) {
				t.Fatal("the edit changed nothing")
			}
			edited := qmEditedPlan(t, f.plan, func(doc map[string]any) { qmRedigest(doc, c.path, copies[i].Data) })
			v, err := qmVA(f, edited, f.export, copies, qmAfter(f))
			if v != nil {
				v.Wipe()
				t.Fatal("the plan was verified")
			}
			if !slices.Contains(c.codes, qmRefusalReason(err)) {
				t.Errorf("the reason is %q, want one of %v: %v", qmRefusalReason(err), c.codes, err)
			}
		})
	}
}

// A plan whose members were edited together so that the reader still accepts its shape.
func TestQmVerifyRefusesMembersThatWereEditedTogether(t *testing.T) {
	f := qmDefault(t)
	later := f.plan.Time.Add(time.Minute)
	cases := map[string]struct {
		edit  func(doc map[string]any)
		words []string
	}{
		"the ceremony time, its name and the time that it was made": {func(doc map[string]any) {
			doc["ceremony_time"], doc["made_at"] = later.Format(time.RFC3339), later.Format(time.RFC3339)
			doc["ceremony"] = "20261126T120100Z-apply"
		}, []string{"signature 1 "}},
		"the text of a user ID with its digest": {func(doc map[string]any) {
			u := doc["adoption"].(map[string]any)["user_ids"].([]any)[1].(map[string]any)
			u["text"] = "Other Name <old@example.org>"
			u["sha256"] = qmDigest([]byte("Other Name <old@example.org>"))
		}, []string{"user_ids"}},
		"the new end of the key everywhere": {func(doc map[string]any) {
			a := doc["adoption"].(map[string]any)
			a["valid_until"] = "2029-11-25T00:00:00Z"
			for _, s := range doc["signatures"].([]any) {
				if c, ok := s.(map[string]any)["content"].(map[string]any); ok {
					c["end"] = "2029-11-25T00:00:00Z"
				}
			}
		}, nil},
		"the digest of a user ID that is kept with its text": {func(doc map[string]any) {
			u := doc["adoption"].(map[string]any)["user_ids"].([]any)[0].(map[string]any)
			u["text"] = aoPerson + "x"
			u["sha256"] = qmDigest([]byte(aoPerson + "x"))
		}, []string{"user_ids"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			edited := qmEditedPlan(t, f.plan, c.edit)
			v, err := qmVA(f, edited, f.export, f.copies(), qmClock(later.Add(time.Minute)))
			if v != nil {
				v.Wipe()
				t.Fatal("the plan was verified")
			}
			text := qmRefusal(t, err, ceremony.ReasonPlanDiffers, ceremony.ReasonWantedChanged)
			for _, w := range c.words {
				if !strings.Contains(text, w) {
					t.Errorf("the refusal lacks %q: %v", w, err)
				}
			}
		})
	}
}

// Which refusal comes first, when a plan is wrong in several ways.
func TestQmVerifyRefusesInTheOrderOfItsChecks(t *testing.T) {
	f := qmDefault(t)
	changedExport := bytes.Clone(f.export)
	changedExport[3] ^= 1
	badCopies := f.copies()
	badCopies[0].Data = append(badCopies[0].Data, '#')
	behind := f.plan.Time.Add(-time.Second)
	for name, c := range map[string]struct {
		export []byte
		copies []wanted.File
		at     time.Time
		code   string
	}{
		"the clock before the export":  {changedExport, badCopies, behind, ceremony.ReasonClockBehind},
		"the age before the export":    {changedExport, badCopies, f.plan.Time.Add(ceremony.MaxAdoptionPlanAge + time.Second), ceremony.ReasonPlanTooOld},
		"the export before the copies": {changedExport, badCopies, f.plan.Time.Add(time.Minute), ceremony.ReasonExportChanged},
		"the copies":                   {f.export, badCopies, f.plan.Time.Add(time.Minute), ceremony.ReasonWantedChanged},
	} {
		v, err := qmVA(f, f.plan, c.export, c.copies, qmClock(c.at))
		if v != nil {
			v.Wipe()
		}
		if got := qmRefusalReason(err); got != c.code {
			t.Errorf("%s: %q, want %q: %v", name, got, c.code, err)
		}
	}
}

// ---- the clock

func TestQmVerifyHoldsTheClockToThePlanToTheSecond(t *testing.T) {
	f := qmDefault(t)
	p := f.plan.Time
	max := ceremony.MaxAdoptionPlanAge
	good := []time.Time{p, p.Add(time.Second), p.Add(999 * time.Millisecond), p.Add(max - time.Second), p.Add(max), p.Add(max + 999*time.Millisecond)}
	for _, at := range good {
		v, err := f.verify(at)
		if err != nil {
			t.Errorf("at %s (%v after the plan): %v", at.Format(time.RFC3339Nano), at.Sub(p), err)
			continue
		}
		v.Wipe()
	}
	bad := map[string]struct {
		at   time.Time
		code string
	}{
		"one second before":           {p.Add(-time.Second), ceremony.ReasonClockBehind},
		"a nanosecond before":         {p.Add(-time.Nanosecond), ceremony.ReasonClockBehind},
		"a day and a second after":    {p.Add(max + time.Second), ceremony.ReasonPlanTooOld},
		"a day and a nanosecond more": {p.Add(max + 1000*time.Millisecond), ceremony.ReasonPlanTooOld},
		"far ahead":                   {time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), ceremony.ReasonPlanTooOld},
		"far behind":                  {time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), ceremony.ReasonClockBehind},
		"in another zone, behind":     {p.Add(-time.Second).In(time.FixedZone("x", 5*3600)), ceremony.ReasonClockBehind},
		"in another zone, too late":   {p.Add(max + time.Second).In(time.FixedZone("x", -9*3600)), ceremony.ReasonPlanTooOld},
	}
	for name, c := range bad {
		v, err := f.verify(c.at)
		if v != nil {
			v.Wipe()
			t.Errorf("%s: the plan was verified", name)
			continue
		}
		if got := qmRefusalReason(err); got != c.code {
			t.Errorf("%s: %q, want %q: %v", name, got, c.code, err)
		}
	}
	// a clock that gives a year outside 1 to 9999, or that panics, or that is not there, is no pass
	for name, now := range map[string]func() time.Time{
		"year 10000": func() time.Time { return time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"year 0":     func() time.Time { return time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC) },
		"a panic":    func() time.Time { panic("test: the clock") },
	} {
		if v, err := qmVA(f, f.plan, f.export, f.copies(), ceremony.Env{Now: now}); err == nil || v != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// qmShortEnd is the plan of a key whose new end is 00:00 UTC of the day after the ceremony: twelve hours.
func qmShortEnd(t testing.TB) (*qmFix, time.Time) {
	t.Helper()
	c := qmCases()[0]
	c.files = func(fp string) map[string]string {
		f := aoWithUsers(fp, qmUsersAddRetire)
		f["want/roots/openpgp.yaml"] = strings.ReplaceAll(f["want/roots/openpgp.yaml"], aoUntil, "2026-11-27")
		return f
	}
	f := qmBuild(t, c)
	end, err := time.Parse(time.RFC3339, f.plan.Adoption.ValidUntil)
	if err != nil || !end.Equal(time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("the end of the plan: %v %v", f.plan.Adoption.ValidUntil, err)
	}
	return f, end
}

func TestQmVerifyHoldsTheClockToTheEndOfTheKeyToTheSecond(t *testing.T) {
	f, end := qmShortEnd(t)
	for name, at := range map[string]time.Time{
		"a second before": end.Add(-time.Second),
		"a nanosecond before (the clock counts whole seconds)": end.Add(-time.Nanosecond),
	} {
		v, err := f.verify(at)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		v.Wipe()
	}
	for name, at := range map[string]time.Time{
		"at the end":           end,
		"a nanosecond after":   end.Add(time.Nanosecond),
		"a second after":       end.Add(time.Second),
		"at the end in a zone": end.In(time.FixedZone("x", 3600)),
	} {
		v, err := f.verify(at)
		if v != nil {
			v.Wipe()
			t.Errorf("%s: the plan was verified", name)
			continue
		}
		if got := qmRefusalReason(err); got != ceremony.ReasonExpiryPassed {
			t.Errorf("%s: %q: %v", name, got, err)
		}
	}
	// the end of the day and the age at once: the age is judged first
	v, err := f.verify(f.plan.Time.Add(ceremony.MaxAdoptionPlanAge + time.Second))
	if v != nil {
		v.Wipe()
	}
	if got := qmRefusalReason(err); got != ceremony.ReasonPlanTooOld {
		t.Errorf("both the age and the end: %q: %v", got, err)
	}
}

// Between the two calls a person confirms: the verification is made in time and the make is made too late.
func TestQmMakeHoldsTheClockAgainWhenTheVerifiedPlanIsMade(t *testing.T) {
	f := qmDefault(t)
	p := f.plan.Time
	max := ceremony.MaxAdoptionPlanAge
	cases := []struct {
		name string
		at   time.Time
		code string // "" says that the clock is good: the step goes as far as the store
	}{
		{"the same second as the plan", p, ""},
		{"the bound of the age", p.Add(max), ""},
		{"the bound of the age and nearly a second", p.Add(max + 999*time.Millisecond), ""},
		{"a second over the bound", p.Add(max + time.Second), ceremony.ReasonPlanTooOld},
		{"a clock that went back", p.Add(-time.Second), ceremony.ReasonClockBehind},
		{"far ahead", time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), ceremony.ReasonPlanTooOld},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := qmDoEnv(t, f, t.Context(), qmClock(c.at), func(st *qmStore, _ *qmTrace) { st.failSave = qmErr("the key file is refused") })
			qmWantInputOrStore(t, r, c.code)
		})
	}
	// the end of the key
	short, end := qmShortEnd(t)
	for name, c := range map[string]struct {
		at   time.Time
		code string
	}{
		"a second before the end": {end.Add(-time.Second), ""},
		"at the end":              {end, ceremony.ReasonExpiryPassed},
		"a second after the end":  {end.Add(time.Second), ceremony.ReasonExpiryPassed},
	} {
		t.Run("the end of the key, "+name, func(t *testing.T) {
			r := qmDoEnv(t, short, t.Context(), qmClock(c.at), func(st *qmStore, _ *qmTrace) { st.failSave = qmErr("the key file is refused") })
			qmWantInputOrStore(t, r, c.code)
		})
	}
}

func qmErr(text string) error { return fmt.Errorf("test: %s", text) }

// qmWantInputOrStore checks a run that was made with a store that refuses the key file: with the reason set, the
// clock refused the plan before the store was asked; without it the store was asked and the step stopped there.
func qmWantInputOrStore(t *testing.T, r *qmRun, code string) {
	t.Helper()
	if r.made != nil {
		t.Fatal("a certificate was made")
	}
	if code != "" {
		qmRefusal(t, r.err, code)
		if n := r.st.count("save"); n != 0 {
			t.Errorf("the store was asked to keep the key %d times for a plan that the clock refused", n)
		}
	} else {
		qmStopped(t, r.err, ceremony.StepAdoptKeyFile)
		if n := r.st.count("save"); n != 1 {
			t.Errorf("the store was asked %d times", n)
		}
	}
	if r.tr.sigs.count() != 0 || len(qmNames(t, r.w.keys)) != 0 {
		t.Error("something was written")
	}
	qmSame(t, "the run", r.before, qmSnap(t, r.w.parent))
}

// A PlanOut that is not its own bytes (a value that a caller built by hand, or changed after it was read) is not
// verified: the verification reads the plan again from its bytes and requires the value to be equal to that reading,
// whatever member was changed (a list of signatures longer or shorter, a member of the adoption, the name, what the plan
// leaves out, the digest, the bytes themselves). Nothing comes back with the error.
func TestQmVerifyRefusesAPlanThatIsNotItsOwnBytes(t *testing.T) {
	f := qmBuild(t, qmCases()[5])
	for name, edit := range map[string]func(p *ceremony.PlanOut){
		"one signature more": func(p *ceremony.PlanOut) {
			p.AdoptSignatures = append(p.AdoptSignatures, p.AdoptSignatures[len(p.AdoptSignatures)-1])
		},
		"the last signature missing":  func(p *ceremony.PlanOut) { p.AdoptSignatures = p.AdoptSignatures[:len(p.AdoptSignatures)-1] },
		"the first signature missing": func(p *ceremony.PlanOut) { p.AdoptSignatures = p.AdoptSignatures[1:] },
		"the digest of a signature":   func(p *ceremony.PlanOut) { p.AdoptSignatures[0].TBSSHA256 = strings.Repeat("ab", 32) },
		"a member of the adoption":    func(p *ceremony.PlanOut) { a := *p.Adoption; a.Counts.UncountedClaims++; p.Adoption = &a },
		"the name":                    func(p *ceremony.PlanOut) { p.Name = "20261126T120001Z-apply" },
		"the time":                    func(p *ceremony.PlanOut) { p.Time = p.Time.Add(time.Second) },
		"what the plan leaves out":    func(p *ceremony.PlanOut) { p.LeavesOut = nil },
		"the digest":                  func(p *ceremony.PlanOut) { p.SHA256 = strings.Repeat("0", 64) },
		"the program":                 func(p *ceremony.PlanOut) { p.Program.Version = "v9.9.9" },
		"the root name":               func(p *ceremony.PlanOut) { p.RootName = "other" },
		"the wanted list":             func(p *ceremony.PlanOut) { p.Wanted = p.Wanted[1:] },
		"the bytes":                   func(p *ceremony.PlanOut) { p.JSON = append(bytes.Clone(p.JSON), ' ') },
		"no bytes":                    func(p *ceremony.PlanOut) { p.JSON = nil },
		"the bytes of another plan":   func(p *ceremony.PlanOut) { p.JSON = qmDefault(t).plan.JSON },
	} {
		t.Run(name, func(t *testing.T) {
			p := *f.plan
			p.AdoptSignatures = slices.Clone(f.plan.AdoptSignatures)
			p.LeavesOut = slices.Clone(f.plan.LeavesOut)
			p.Wanted = slices.Clone(f.plan.Wanted)
			edit(&p)
			v, err := qmVA(f, &p, f.export, f.copies(), qmAfter(f))
			if v != nil {
				v.Wipe()
				t.Fatal("the plan was verified")
			}
			if err == nil || !pfPrintable(err.Error()) || !strings.HasSuffix(err.Error(), "nothing was written") {
				t.Errorf("the refusal: %v", err)
			}
		})
	}
}

// What the find step gives at the run is held to the plan, entry for entry and in order, with the encryption of the root
// rebuilt from the copy of the root file: a list that is not the plan's is a plan that differs.
func TestQmVerifyHoldsWhatThePlanLeavesOutToWhatTheFindStepGives(t *testing.T) {
	f := qmBuild(t, qmCases()[5])
	if len(f.plan.LeavesOut) != 2 {
		t.Fatalf("the plan leaves out %+v", f.plan.LeavesOut)
	}
	own := f.plan.LeavesOut
	for name, lo := range map[string][]ceremony.LeftOut{
		"nothing, as nil":              nil,
		"nothing, as an empty list":    {},
		"the entries in another order": {own[1], own[0]},
		"the first entry only":         own[:1],
		"the second entry only":        own[1:],
		"an entry more":                append(slices.Clone(own), ceremony.LeftOut{Object: "requests/x", Reason: own[0].Reason}),
		"the first entry changed":      {{Object: own[0].Object + "x", Reason: own[0].Reason}, own[1]},
		"the reason of one changed":    {own[0], {Object: own[1].Object, Reason: own[1].Reason + "."}},
		"an entry twice":               {own[0], own[0], own[1]},
	} {
		t.Run(name, func(t *testing.T) {
			v, err := ceremony.VerifyAdoptionPlan(f.plan, f.export, f.copies(), lo, qmAfter(f))
			if v != nil {
				v.Wipe()
				t.Fatal("the plan was verified")
			}
			text := qmRefusal(t, err, ceremony.ReasonPlanDiffers)
			if !strings.Contains(text, "leaves_out") {
				t.Errorf("the refusal does not name leaves_out: %v", err)
			}
		})
	}
	v, err := ceremony.VerifyAdoptionPlan(f.plan, f.export, f.copies(), slices.Clone(own), qmAfter(f))
	if err != nil {
		t.Fatalf("the list of the plan: %v", err)
	}
	v.Wipe()
	// a plan that leaves nothing out: nil and an empty list are the same list
	g := qmDefault(t)
	if len(g.plan.LeavesOut) != 0 {
		t.Fatalf("the default plan leaves out %+v", g.plan.LeavesOut)
	}
	for name, lo := range map[string][]ceremony.LeftOut{"nil": nil, "empty": {}} {
		v, err := ceremony.VerifyAdoptionPlan(g.plan, g.export, g.copies(), lo, qmAfter(g))
		if err != nil {
			t.Errorf("a plan that leaves nothing out against %s: %v", name, err)
			continue
		}
		v.Wipe()
	}
	if v, err := ceremony.VerifyAdoptionPlan(g.plan, g.export, g.copies(), own, qmAfter(g)); err == nil {
		v.Wipe()
		t.Error("a plan that leaves nothing out was verified against a list with entries")
	}
}

// The entry of leaves_out for the encryption of the root is rebuilt from the copy of the root file, whatever the list of the
// find step says: a plan whose list was edited together with the list that is passed (the person's own edit of both) is
// refused when the entry is not what the copy says, in either direction.
func TestQmVerifyRebuildsTheEncryptionEntryFromTheCopyOfTheRootFile(t *testing.T) {
	f := qmBuild(t, qmCases()[5])
	enc := ceremony.LeftOut{}
	var without []ceremony.LeftOut
	for _, l := range f.plan.LeavesOut {
		if strings.HasSuffix(l.Object, "/encryption") {
			enc = l
		} else {
			without = append(without, l)
		}
	}
	if enc.Object == "" {
		t.Fatal("the plan has no entry for the encryption")
	}
	edited := qmEditedPlan(t, f.plan, func(doc map[string]any) {
		var keep []any
		for _, e := range doc["leaves_out"].([]any) {
			if !strings.HasSuffix(e.(map[string]any)["object"].(string), "/encryption") {
				keep = append(keep, e)
			}
		}
		doc["leaves_out"] = keep
	})
	v, err := ceremony.VerifyAdoptionPlan(edited, f.export, f.copies(), without, qmAfter(f))
	if v != nil {
		v.Wipe()
		t.Fatal("a plan without the entry for the encryption was verified against a list without it")
	}
	if text := qmRefusal(t, err, ceremony.ReasonPlanDiffers); !strings.Contains(text, "encryption") {
		t.Errorf("the refusal does not name the encryption: %v", err)
	}
	// the other way: the root file does not want the encryption and the plan and the list say that it is left out
	g := qmDefault(t)
	with := []ceremony.LeftOut{enc}
	edited = qmEditedPlan(t, g.plan, func(doc map[string]any) {
		doc["leaves_out"] = []any{map[string]any{"object": enc.Object, "reason": enc.Reason}}
	})
	v, err = ceremony.VerifyAdoptionPlan(edited, g.export, g.copies(), with, qmAfter(g))
	if v != nil {
		v.Wipe()
		t.Fatal("a plan with an entry for an encryption that the root file does not want was verified")
	}
	if text := qmRefusal(t, err, ceremony.ReasonPlanDiffers); !strings.Contains(text, "encryption") {
		t.Errorf("the refusal does not name the encryption: %v", err)
	}
}

// The root of the plan is the adopted key in a software key file that can be copied, rebuilt here: a plan whose root is
// another is refused, whatever its digest (the reader holds the root to the adoption, and the verification to the key).
func TestQmVerifyTakesTheRootOfThePlanFromTheKeyThatWasBuilt(t *testing.T) {
	f := qmDefault(t)
	v := f.mustVerify(t)
	root := v.Plan().Plan.Root
	if root == nil || root.Label != "A" || root.OpenPGP != f.key.Fingerprint || !root.Copyable || root.Store != "software" {
		t.Errorf("the root of the verified plan: %+v", root)
	}
}

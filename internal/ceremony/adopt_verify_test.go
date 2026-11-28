package ceremony_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/wanted"
)

// The verification of a saved plan of an adoption against the export and the wanted copies. None of these tests
// keeps a key or asks a passphrase: the verification writes nothing and opens no secret.

func mgVerify(f *mgFix, p *ceremony.PlanOut, export []byte, copies []wanted.File, now time.Time) (*ceremony.VerifiedAdoption, error) {
	return ceremony.VerifyAdoptionPlan(p, export, copies, f.plan.LeavesOut, ceremony.Env{Now: func() time.Time { return now }})
}

// mgEdited reads the plan again after an edit of its JSON, as a person who edits the file and confirms its new digest
// would: the reader accepts what has the shape of a plan.
func mgEdited(t *testing.T, p *ceremony.PlanOut, edit func(doc map[string]any)) *ceremony.PlanOut {
	t.Helper()
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(p.JSON))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	b, err := canonjson.Marshal(mgIntegers(doc))
	if err != nil {
		t.Fatal(err)
	}
	out, err := ceremony.ReadPlanOut(b)
	if err != nil {
		t.Fatalf("the edited plan has not the shape of a plan: %v", err)
	}
	return out
}

// mgIntegers turns the numbers that the decoder kept as text into integers, which is what a plan holds.
func mgIntegers(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = mgIntegers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = mgIntegers(e)
		}
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			panic(err)
		}
		return n
	case float64:
		return int64(x)
	}
	return v
}

func TestVerifyAdoptionPlanAcceptsThePlanOfItsOwnExportAndCopies(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	v := f.verify(t) // the clock of mgEnv is ten minutes after the ceremony time
	if v.Plan() == f.plan || v.Plan().SHA256 != f.plan.SHA256 || !bytes.Equal(v.Plan().JSON, f.plan.JSON) {
		t.Error("the verified value does not hold a copy of its own of the plan that was verified")
	}
	// the clock may stand at the ceremony time itself and at the limit of the age
	for _, now := range []time.Time{aoClock, aoClock.Add(ceremony.MaxAdoptionPlanAge)} {
		v, err := mgVerify(f, f.plan, f.export, f.copies(), now)
		if err != nil {
			t.Errorf("at %s: %v", now, err)
			continue
		}
		v.Wipe()
	}
}

func TestVerifyAdoptionPlanRefusesAnExportThatChangedByOneByte(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	for _, at := range []int{0, len(f.export) / 2, len(f.export) - 1} {
		changed := bytes.Clone(f.export)
		changed[at] ^= 1
		v, err := mgVerify(f, f.plan, changed, f.copies(), aoClock.Add(time.Minute))
		aoWantRefusal(t, err, ceremony.ReasonExportChanged, "SHA-256")
		if v != nil {
			t.Error("a verified value came with the refusal")
		}
	}
	if _, err := mgVerify(f, f.plan, nil, f.copies(), aoClock.Add(time.Minute)); err == nil {
		t.Error("an empty export was verified")
	}
}

func TestVerifyAdoptionPlanRefusesAWantedCopyThatIsNotThePlans(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	now := aoClock.Add(time.Minute)
	cases := map[string]func(c []wanted.File) []wanted.File{
		"a byte added": func(c []wanted.File) []wanted.File {
			c[0].Data = append(c[0].Data, '#')
			return c
		},
		"a file missing": func(c []wanted.File) []wanted.File { return c[1:] },
		"a file twice":   func(c []wanted.File) []wanted.File { return append(c, c[0]) },
		"another file": func(c []wanted.File) []wanted.File {
			return append(c, wanted.File{Path: "want/roots/other.yaml", Data: []byte("x")})
		},
		"a path renamed": func(c []wanted.File) []wanted.File {
			c[1].Path = "want/roots/renamed.yaml"
			return c
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			copies := mutate(f.copies())
			_, err := mgVerify(f, f.plan, f.export, copies, now)
			aoWantRefusal(t, err, ceremony.ReasonWantedChanged)
		})
	}
	// the copy that is changed in a way that keeps its digest in a field is refused by its bytes: the field is not trusted
	c := f.copies()
	c[0].Data = append(c[0].Data, '#')
	c[0].SHA256 = f.plan.Wanted[0].SHA256
	_, err := mgVerify(f, f.plan, f.export, c, now)
	aoWantRefusal(t, err, ceremony.ReasonWantedChanged)
}

// The wanted copies that are the plan's by digest and are refused by their reader are refused too: here the plan is
// edited to list the digest of a copy that is not a file of an adoption.
func TestVerifyAdoptionPlanRefusesACopyThatItsReaderRefuses(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	bad := f.copies()
	bad[1].Data = []byte("version: 1\nnot: a root\n")
	edited := mgEdited(t, f.plan, func(doc map[string]any) {
		for _, w := range doc["wanted"].([]any) {
			m := w.(map[string]any)
			if m["path"] == bad[1].Path {
				m["sha256"] = ceremonyDigest(string(bad[1].Data))
			}
		}
	})
	_, err := mgVerify(f, edited, f.export, bad, aoClock.Add(time.Minute))
	aoWantRefusal(t, err, ceremony.ReasonWantedChanged)
}

func TestVerifyAdoptionPlanRefusesASignatureEditedAndRedigested(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	now := aoClock.Add(time.Minute)
	edits := map[string]struct {
		edit    func(sigs []any)
		members string
	}{
		"the digest of what it signs": {func(s []any) { s[0].(map[string]any)["tbs_sha256"] = strings.Repeat("ab", 32) }, "tbs_sha256"},
		"the key flags it says": {func(s []any) {
			c := s[0].(map[string]any)["content"].(map[string]any)
			n, _ := c["key_flags"].(json.Number).Int64()
			c["key_flags"] = n + 4
		}, "content"},
		"the digest of a key revocation": {func(s []any) {
			s[len(s)-1].(map[string]any)["tbs_sha256"] = strings.Repeat("ef", 32)
		}, "tbs_sha256"},
	}
	for name, e := range edits {
		t.Run(name, func(t *testing.T) {
			edited := mgEdited(t, f.plan, func(doc map[string]any) { e.edit(doc["signatures"].([]any)) })
			if edited.SHA256 == f.plan.SHA256 {
				t.Fatal("the edit did not change the plan")
			}
			_, err := mgVerify(f, edited, f.export, f.copies(), now)
			aoWantRefusal(t, err, ceremony.ReasonPlanDiffers, "signature", e.members)
			if strings.Contains(err.Error(), f.plan.AdoptSignatures[0].TBSSHA256) {
				t.Error("the refusal shows a digest")
			}
		})
	}
}

func TestVerifyAdoptionPlanRefusesAnAdoptionMemberThatWasEdited(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	now := aoClock.Add(time.Minute)
	edits := map[string]func(a map[string]any){
		"counts":           func(a map[string]any) { a["counts"].(map[string]any)["uncounted_claims"] = int64(3) },
		"secret_protected": func(a map[string]any) { a["secret_protected"] = true },
		"algorithm":        func(a map[string]any) { a["algorithm"] = "RSA 4096" },
		"subkeys": func(a map[string]any) {
			a["subkeys"].([]any)[0].(map[string]any)["form"] = "stub"
		},
	}
	for member, edit := range edits {
		t.Run(member, func(t *testing.T) {
			edited := mgEdited(t, f.plan, func(doc map[string]any) { edit(doc["adoption"].(map[string]any)) })
			_, err := mgVerify(f, edited, f.export, f.copies(), now)
			aoWantRefusal(t, err, ceremony.ReasonPlanDiffers, "member adoption", member)
		})
	}
	// the certificate digest of the plan is held to the reader's
	edited := mgEdited(t, f.plan, func(doc map[string]any) {
		doc["adoption"].(map[string]any)["certificate_sha256"] = strings.Repeat("cd", 32)
	})
	_, err := mgVerify(f, edited, f.export, f.copies(), now)
	aoWantRefusal(t, err, ceremony.ReasonPlanDiffers, "certificate")
}

func TestVerifyAdoptionPlanHoldsTheClockToThePlan(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	copies := f.copies()
	_, err := mgVerify(f, f.plan, f.export, copies, aoClock.Add(-time.Second))
	aoWantRefusal(t, err, ceremony.ReasonClockBehind)
	_, err = mgVerify(f, f.plan, f.export, copies, aoClock.Add(ceremony.MaxAdoptionPlanAge+time.Second))
	aoWantRefusal(t, err, ceremony.ReasonPlanTooOld)
	// a clock so far ahead that the planned end of the key has passed: the end is the day after the plan, and the clock
	// is at that day, inside the age limit
	files := aoFiles(f.key.Fingerprint)
	files["want/roots/openpgp.yaml"] = strings.ReplaceAll(files["want/roots/openpgp.yaml"], aoUntil, "2026-11-27")
	short := aoPlan(t, files, f.export)
	g := &mgFix{key: f.key, files: files, export: f.export, plan: short}
	_, err = mgVerify(g, short, g.export, g.copies(), time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC))
	aoWantRefusal(t, err, ceremony.ReasonExpiryPassed)
	v, err := mgVerify(g, short, g.export, g.copies(), time.Date(2026, 11, 26, 23, 59, 59, 0, time.UTC))
	if err != nil {
		t.Fatalf("one second before the end: %v", err)
	}
	v.Wipe()
	// the clock that cannot be read is no pass
	if _, err := ceremony.VerifyAdoptionPlan(f.plan, f.export, copies, nil, ceremony.Env{}); err == nil {
		t.Error("a plan was verified with no clock")
	}
}

func TestVerifyAdoptionPlanPassesOnTheRefusalOfTheBuilder(t *testing.T) {
	// the plan is made for one key; the export given is another key with the same wanted files: its digest differs
	// first, and the refusal is the one of the export
	f := mgFixture(t, exporttest.P384, false)
	spec := aoSpec()
	spec.Variant = 1
	other := exporttest.Make(t, spec)
	_, err := mgVerify(f, f.plan, other.File, f.copies(), aoClock.Add(time.Minute))
	aoWantRefusal(t, err, ceremony.ReasonExportChanged)
	if _, err := ceremony.VerifyAdoptionPlan(nil, f.export, f.copies(), nil, mgEnv()); err == nil {
		t.Error("no plan was verified")
	}
}

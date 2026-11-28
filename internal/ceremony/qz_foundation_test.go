package ceremony_test

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The plan of an adoption is what the foundation plans (openpgp.PlanAdoption). The parameters are built here from
// the wanted files and from the basis of the key by the rules of the plan, written out again and not taken from
// the code under test; the plan document must then equal the plan of the foundation, entry by entry, and its facts
// must equal the basis.

// qzShape is a key and what the wanted files say about it.
type qzShape struct {
	name string
	spec func() qzSpec
	want qzWant
}

func qzShapes() []qzShape {
	other := qzUID{Raw: "Old Name <old@example.org>"}
	return []qzShape{
		{"the person's user ID alone", func() qzSpec { return qzBase() }, qzWant{}},
		{"the person's user ID is missing and is added", func() qzSpec { return qzBase(qzUID{Raw: "Old Name <old@example.org>"}) }, qzWant{}},
		{"a further wanted user ID is added", func() qzSpec { return qzBase() }, qzWant{Users: []qzWantedUser{{"Newer Name", "newer@example.org", false}}}},
		{"one user ID is retired", func() qzSpec { return qzBase(qzUID{Raw: qzPerson}, other) }, qzWant{Users: []qzWantedUser{{"Old Name", "old@example.org", true}}}},
		{"retired, and another added", func() qzSpec { return qzBase(qzUID{Raw: qzPerson}, other) }, qzWant{Users: []qzWantedUser{{"Old Name", "old@example.org", true}, {"Newer Name", "newer@example.org", false}}}},
		{"a user ID that the wanted files do not name", func() qzSpec {
			return qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Third Name <third@example.org>"})
		}, qzWant{}},
		{"a user ID outside ASCII", func() qzSpec { return qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Zoë Other <zoe@example.org>"}) }, qzWant{}},
		{"a user ID bound only by a weak hash", func() qzSpec {
			return qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Weak One <weak@example.org>", Weak: true})
		}, qzWant{}},
		{"the person's own user ID is weak", func() qzSpec { return qzBase(qzUID{Raw: qzPerson, Weak: true}) }, qzWant{}},
		{"a direct-key signature", func() qzSpec { s := qzBase(); s.Direct = true; return s }, qzWant{}},
		{"a weak direct-key signature", func() qzSpec { s := qzBase(); s.Direct, s.DirectWeak = true, true; return s }, qzWant{}},
		{"no subkey", func() qzSpec { s := qzBase(); s.Subkeys = exporttest.NoSubkey; return s }, qzWant{}},
		{"one subkey", func() qzSpec { s := qzBase(); s.Subkeys = exporttest.Encryption; return s }, qzWant{}},
		{"an expired key", func() qzSpec { s := qzBase(); s.EndsAfter = 100 * 24 * time.Hour; return s }, qzWant{}},
		{"flags that differ between kept user IDs and the person present", func() qzSpec {
			return qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Enc One <enc@example.org>", Encrypt: true})
		}, qzWant{}},
		{"more reasons", func() qzSpec { return qzBase() }, qzWant{Reasons: []string{"no-reason", "superseded", "retired"}}},
		{"the person new, kept user IDs that agree", func() qzSpec {
			return qzBase(qzUID{Raw: "Alpha One <alpha@example.org>"}, qzUID{Raw: "Beta Two <beta@example.org>"})
		}, qzWant{}},
		{"the first user ID has the primary mark and is not the person's", func() qzSpec {
			return qzBase(qzUID{Raw: "Alpha One <alpha@example.org>"}, qzUID{Raw: qzPerson, NoPrimary: true})
		}, qzWant{}},
	}
}

// qzKinds maps the kind of a planned signature to the word of the plan.
func qzKind(k openpgp.PlannedKind) string {
	switch k {
	case openpgp.PlannedSelfSignature, openpgp.PlannedDirectKey:
		return "primary-self-signature"
	case openpgp.PlannedUserIDRevocation:
		return "user-id-revocation"
	case openpgp.PlannedKeyRevocation:
		return "primary-revocation"
	}
	return "?"
}

// qzExpected builds the parameters of the foundation from the wanted files and the basis, by the rules of the
// adoption: the primary is the person's exact text; what the key lacks is added; a retirement is by exact text; the
// rest is kept; the weak ones are listed; the template is the first kept user ID when the person's user ID is new;
// the reasons are compromised, superseded, then the wanted extras in their order.
func qzExpected(w qzWant, b openpgp.ForeignBasis, at time.Time) (openpgp.AdoptionParams, []string) {
	person := qzPerson
	until := w.Until
	if until == "" {
		until = aoUntil
	}
	end, _ := time.Parse(time.DateOnly, until)
	have := map[string]bool{}
	for _, u := range b.UserIDs {
		have[u.Text] = true
	}
	retire := map[string]bool{}
	var retiring []string
	var adding []openpgp.NewIdentity
	want := []openpgp.NewIdentity{{Name: qzName, Address: qzAddr}}
	for _, u := range w.Users {
		id := openpgp.NewIdentity{Name: u.Name, Address: u.Addr}
		if u.Retire {
			retire[id.Text()] = true
			retiring = append(retiring, id.Text())
		} else {
			want = append(want, id)
		}
	}
	for _, id := range want {
		if !have[id.Text()] {
			adding = append(adding, id)
		}
	}
	p := openpgp.AdoptionParams{CeremonyTime: at, ExpiresAt: end, Adding: adding, Retiring: retiring, PrimaryUserID: person, ResignWeakDirect: b.DirectHave && b.DirectWeak}
	var order []string // the user IDs of the plan: the live ones of the key, then the new ones
	var firstKept string
	for _, u := range b.UserIDs {
		if u.Revoked {
			continue
		}
		order = append(order, u.Text)
		if retire[u.Text] {
			continue
		}
		if firstKept == "" {
			firstKept = u.Text
		}
		if u.Weak {
			p.ResignWeak = append(p.ResignWeak, u.Text)
		}
	}
	for _, id := range adding {
		order = append(order, id.Text())
	}
	if !have[person] && len(adding) > 0 {
		p.TemplateUserID = firstKept
	}
	p.Reasons = []openpgp.Reason{openpgp.Compromised, openpgp.Superseded}
	for _, r := range w.Reasons {
		var reason openpgp.Reason
		switch r {
		case "compromised":
			reason = openpgp.Compromised
		case "superseded":
			reason = openpgp.Superseded
		case "retired":
			reason = openpgp.Retired
		case "no-reason":
			reason = openpgp.NoReason
		}
		if !slices.ContainsFunc(p.Reasons, func(x openpgp.Reason) bool { return x.Text == reason.Text }) {
			p.Reasons = append(p.Reasons, reason)
		}
	}
	return p, order
}

// qzCompare checks the plan against the foundation and the basis.
func qzCompare(t *testing.T, file []byte, w qzWant, at time.Time) *ceremony.PlanOut {
	t.Helper()
	fk, err := openpgp.ReadForeignKey(file)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	b := fk.SigningBasis()
	params, order := qzExpected(w, b, at)
	foundation, err := openpgp.PlanAdoption(fk, params)
	if err != nil {
		t.Fatalf("the foundation refuses the parameters: %v", err)
	}
	p := qzMustPlan(t, file, w, at)
	a := p.Adoption
	// The facts equal the basis.
	end, _ := time.Parse(time.DateOnly, aoUntil)
	if w.Until != "" {
		end, _ = time.Parse(time.DateOnly, w.Until)
	}
	endBefore := "never"
	if !b.ExpiryEarliest.IsZero() {
		endBefore = b.ExpiryEarliest.UTC().Format(time.RFC3339)
	}
	sum := sha256Of(file)
	for name, c := range map[string][2]any{
		"fingerprint": {a.Fingerprint, b.Fingerprint}, "algorithm": {a.Algorithm, b.Algorithm.String()}, "created": {a.Created, fk.Primary.Created.UTC().Format(time.RFC3339)},
		"certificate": {a.CertificateSHA256, hex.EncodeToString(b.CertificateSHA256[:])}, "export": {a.ExportSHA256, sum}, "valid_until": {a.ValidUntil, end.Format(time.RFC3339)},
		"end_before": {a.EndBefore, endBefore}, "end_agree": {a.EndSourcesAgree, b.ExpiryAgree}, "direct": {a.DirectKey, b.DirectHave}, "protected": {a.SecretProtected, false},
		"subkeys": {len(a.Subkeys), len(b.Subkeys)}, "reasons": {strings.Join(a.Reasons, ","), reasonTexts(params.Reasons)},
	} {
		if c[0] != c[1] {
			t.Errorf("fact %s: the plan says %v, the basis says %v", name, c[0], c[1])
		}
	}
	for i, s := range b.Subkeys {
		if i < len(a.Subkeys) && (a.Subkeys[i].Fingerprint != s.Fingerprint || a.Subkeys[i].Revoked != s.Revoked || a.Subkeys[i].Weak != s.Weak || a.Subkeys[i].Algorithm != s.Algorithm.String()) {
			t.Errorf("subkey %d: %+v, basis %+v", i+1, a.Subkeys[i], s)
		}
	}
	if b.DirectHave && a.DirectEnd != qzEndWord(b.DirectEnd) || !b.DirectHave && a.DirectEnd != "" {
		t.Errorf("direct_end %q, the basis says have %v end %v", a.DirectEnd, b.DirectHave, b.DirectEnd)
	}
	// The user IDs: the live ones of the key in the order of the basis, then the new ones.
	if len(a.UserIDs) != len(order) {
		t.Fatalf("the plan has %d user IDs, want %d", len(a.UserIDs), len(order))
	}
	placeOf := map[string]int{}
	for i, text := range order {
		placeOf[text] = i + 1
		u := a.UserIDs[i]
		if u.SHA256 != sha256Of([]byte(text)) {
			t.Errorf("user ID %d: the digest %s is not that of its bytes", i+1, u.SHA256)
		}
		var bu *openpgp.ForeignBasisUserID
		for j := range b.UserIDs {
			if b.UserIDs[j].Text == text {
				bu = &b.UserIDs[j]
			}
		}
		if (u.Text != "") != qzPlain(text) || (u.Text != "" && u.Text != text) || (u.Text == "" && u.Escaped == "") {
			t.Errorf("user ID %d: text %q escaped %q for %q", i+1, u.Text, u.Escaped, text)
		}
		if bu == nil && (u.End != "" || u.WasPrimary) || bu != nil && (u.End != qzEndWord(bu.KeyExpires) || u.WasPrimary != bu.Primary) {
			t.Errorf("user ID %d: end %q was primary %v, the basis says %+v", i+1, u.End, u.WasPrimary, bu)
		}
		wantAction := "add"
		if bu != nil {
			wantAction = "keep"
			if slices.Contains(params.Retiring, text) {
				wantAction = "retire"
			}
		}
		if u.Action != wantAction || u.Primary != (text == qzPerson) {
			t.Errorf("user ID %d: action %s primary %v, want %s and %v", i+1, u.Action, u.Primary, wantAction, text == qzPerson)
		}
		named := text == qzPerson || slices.Contains(params.Retiring, text) || slices.ContainsFunc(params.Adding, func(n openpgp.NewIdentity) bool { return n.Text() == text })
		if u.Named != named {
			t.Errorf("user ID %d: named %v, want %v", i+1, u.Named, named)
		}
		if bu != nil && wantAction == "keep" && (u.Weak != bu.Weak || u.Tied != bu.Tied) {
			t.Errorf("user ID %d: weak %v tied %v, basis %v %v", i+1, u.Weak, u.Tied, bu.Weak, bu.Tied)
		}
	}
	// The signatures, in the order of the foundation, entry by entry.
	if len(a.UserIDs) > 0 && len(p.AdoptSignatures) != len(foundation.Signatures) {
		t.Fatalf("the plan has %d signatures, the foundation %d", len(p.AdoptSignatures), len(foundation.Signatures))
	}
	for i, f := range foundation.Signatures {
		s := p.AdoptSignatures[i]
		subject := "A"
		if f.Kind == openpgp.PlannedSelfSignature || f.Kind == openpgp.PlannedUserIDRevocation {
			subject = fmt.Sprintf("A/user-id-%d", placeOf[f.Subject])
		}
		if s.N != int64(i+1) || s.Kind != qzKind(f.Kind) || s.Subject != subject || s.Key != b.Fingerprint || s.SigType != int64(f.Type) || s.TBSSHA256 != hex.EncodeToString(f.TBSSHA256[:]) {
			t.Errorf("signature %d: %+v, the foundation plans kind %s subject %q type %#x digest %x", i+1, s, f.Kind, subject, f.Type, f.TBSSHA256)
		}
		switch f.Kind {
		case openpgp.PlannedKeyRevocation:
			if s.Reason != f.Reason.Text || s.Content != nil {
				t.Errorf("signature %d: reason %q, want %q", i+1, s.Reason, f.Reason.Text)
			}
		case openpgp.PlannedUserIDRevocation:
			if s.Reason != "no-longer-valid" || s.Content != nil {
				t.Errorf("signature %d: reason %q", i+1, s.Reason)
			}
		default:
			c := s.Content
			if c == nil {
				t.Errorf("signature %d has no content", i+1)
				continue
			}
			tpl := int64(0)
			if f.TemplateUserID != "" {
				tpl = int64(placeOf[f.TemplateUserID])
			}
			if c.End != f.End.UTC().Format(time.RFC3339) || c.FlagsWritten != f.FlagsWritten || c.KeyFlags != int64(f.KeyFlags) || c.FlagsTruncated != f.FlagsTruncated ||
				c.SourceWeak != f.SourceWeak || c.SourceTied != f.SourceTied || c.Primary != f.Primary || c.Template != tpl || len(c.Prefs) != len(f.Prefs) || len(c.Dropped) != len(f.Dropped) {
				t.Errorf("signature %d content %+v, the foundation plans %+v", i+1, c, f)
				continue
			}
			for j, pref := range f.Prefs {
				if c.Prefs[j].Type != int64(pref.Type) || c.Prefs[j].Data != hex.EncodeToString(pref.Data) {
					t.Errorf("signature %d preference %d: %+v, want %d %x", i+1, j+1, c.Prefs[j], pref.Type, pref.Data)
				}
			}
			for j, d := range f.Dropped {
				if c.Dropped[j] != int64(d) {
					t.Errorf("signature %d dropped %d: %d, want %d", i+1, j+1, c.Dropped[j], d)
				}
			}
		}
	}
	// Exactly one signature carries the primary mark, and it is the person's.
	marks := 0
	for _, s := range p.AdoptSignatures {
		if s.Content != nil && s.Content.Primary {
			marks++
			if want := fmt.Sprintf("A/user-id-%d", placeOf[qzPerson]); s.Subject != want {
				t.Errorf("the primary mark is on %s, want %s", s.Subject, want)
			}
		}
	}
	if marks != 1 {
		t.Errorf("%d signatures carry the primary mark", marks)
	}
	return p
}

func reasonTexts(rs []openpgp.Reason) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Text)
	}
	return strings.Join(out, ",")
}

func sha256Of(b []byte) string { return ceremonyDigest(string(b)) }

func TestThePlanEqualsWhatTheFoundationPlansForEveryAlgorithmAndShape(t *testing.T) {
	for _, algo := range []struct {
		name string
		a    exporttest.Algorithm
	}{{"P-384", exporttest.P384}, {"Ed25519", exporttest.Ed25519}, {"RSA-4096", exporttest.RSA4096}} {
		for _, sh := range qzShapes() {
			t.Run(algo.name+"/"+sh.name, func(t *testing.T) {
				spec := sh.spec()
				spec.Algo = algo.a
				k := qzMake(t, spec)
				p := qzCompare(t, k.File, sh.want, qzNow)
				qzShapeIsReal(t, sh.name, p)
				// A plan that is read back is the plan that was made.
				again, err := ceremony.ReadPlanOut(p.JSON)
				if err != nil || !bytes.Equal(again.JSON, p.JSON) {
					t.Errorf("round trip: %v", err)
				}
				// The same input is the same bytes.
				second := qzMustPlan(t, k.File, sh.want, qzNow)
				if !bytes.Equal(second.JSON, p.JSON) || second.SHA256 != p.SHA256 {
					t.Error("two plans of one input differ")
				}
			})
		}
	}
}

func TestThePlanDigestChangesWithTheClockTheEndAndAWantedUserID(t *testing.T) {
	k := qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Old Name <old@example.org>"}))
	base := qzMustPlan(t, k.File, qzWant{}, qzNow)
	for name, p := range map[string]*ceremony.PlanOut{
		"another clock":           qzMustPlan(t, k.File, qzWant{}, qzNow.Add(time.Second)),
		"another end":             qzMustPlan(t, k.File, qzWant{Until: "2029-11-25"}, qzNow),
		"one more wanted user ID": qzMustPlan(t, k.File, qzWant{Users: []qzWantedUser{{"Newer Name", "newer@example.org", false}}}, qzNow),
		"one more reason":         qzMustPlan(t, k.File, qzWant{Reasons: []string{"retired"}}, qzNow),
		"a retirement":            qzMustPlan(t, k.File, qzWant{Users: []qzWantedUser{{"Old Name", "old@example.org", true}}}, qzNow),
	} {
		if p.SHA256 == base.SHA256 || bytes.Equal(p.JSON, base.JSON) {
			t.Errorf("%s: the digest of the plan did not change", name)
		}
	}
	// With another clock every digest of the bytes to sign changes: the creation time is in the hashed area.
	later := qzMustPlan(t, k.File, qzWant{}, qzNow.Add(time.Hour))
	for i := range base.AdoptSignatures {
		if base.AdoptSignatures[i].TBSSHA256 == later.AdoptSignatures[i].TBSSHA256 {
			t.Errorf("signature %d signs the same bytes at another time", i+1)
		}
	}
	// A clock that differs by a fraction of a second is the same ceremony time in whole seconds.
	frac := ceremony.Env{Now: func() time.Time { return qzNow.Add(400 * time.Millisecond) }, Self: qzEnv(qzNow).Self}
	p, err := ceremony.MakeAdoptionPlan(aoMustFind(t, qzFiles(k.Fingerprint, qzWant{})), k.File, frac)
	if err != nil || !bytes.Equal(p.JSON, base.JSON) {
		t.Errorf("a fraction of a second changes the plan: %v", err)
	}
}

// qzShapeIsReal holds the plan to what the name of the shape says, so that a shape that the reader did not take as
// meant does not pass for the comparison with the foundation alone.
func qzShapeIsReal(t *testing.T, name string, p *ceremony.PlanOut) {
	t.Helper()
	a := p.Adoption
	count := func(f func(ceremony.AdoptUserID) bool) int {
		n := 0
		for _, u := range a.UserIDs {
			if f(u) {
				n++
			}
		}
		return n
	}
	var direct *ceremony.AdoptSignature
	for i := range p.AdoptSignatures {
		if p.AdoptSignatures[i].SigType == 0x1f {
			direct = &p.AdoptSignatures[i]
		}
	}
	switch name {
	case "the person's user ID is missing and is added", "the person new, kept user IDs that agree":
		if count(func(u ceremony.AdoptUserID) bool { return u.Action == "add" && u.Primary }) != 1 || p.AdoptSignatures[len(a.UserIDs)-1].Content.Template == 0 {
			t.Errorf("the person's user ID is not the new primary one with a template: %+v", a.UserIDs)
		}
	case "a further wanted user ID is added":
		if count(func(u ceremony.AdoptUserID) bool { return u.Action == "add" }) != 1 {
			t.Errorf("no user ID is added: %+v", a.UserIDs)
		}
	case "one user ID is retired", "retired, and another added":
		if count(func(u ceremony.AdoptUserID) bool { return u.Action == "retire" }) != 1 {
			t.Errorf("no user ID is retired: %+v", a.UserIDs)
		}
	case "a user ID that the wanted files do not name":
		if count(func(u ceremony.AdoptUserID) bool { return !u.Named }) != 1 {
			t.Errorf("a user ID is named that should not be: %+v", a.UserIDs)
		}
	case "a user ID outside ASCII":
		if count(func(u ceremony.AdoptUserID) bool { return u.Escaped != "" && u.Text == "" }) != 1 {
			t.Errorf("no user ID is escaped: %+v", a.UserIDs)
		}
	case "a user ID bound only by a weak hash", "the person's own user ID is weak":
		if count(func(u ceremony.AdoptUserID) bool { return u.Weak }) != 1 {
			t.Errorf("no user ID is weak: %+v", a.UserIDs)
		}
	case "a direct-key signature", "a weak direct-key signature":
		if !a.DirectKey || direct == nil || direct.Content == nil || direct.Content.SourceWeak != (name == "a weak direct-key signature") {
			t.Errorf("the direct-key signature: %+v", direct)
		}
	case "no subkey":
		if len(a.Subkeys) != 0 {
			t.Errorf("subkeys: %+v", a.Subkeys)
		}
	case "one subkey":
		if len(a.Subkeys) != 1 {
			t.Errorf("subkeys: %+v", a.Subkeys)
		}
	case "an expired key":
		if a.EndBefore >= "2026-11-26" || a.EndBefore == "never" {
			t.Errorf("the key does not end before the ceremony: %s", a.EndBefore)
		}
	case "the person's user ID alone":
		if a.DirectKey || a.EndBefore != "never" || direct != nil {
			t.Errorf("the plain key has an end or a direct-key signature: %+v", a)
		}
	case "more reasons":
		if strings.Join(a.Reasons, ",") != "compromised,superseded,no-reason,retired" {
			t.Errorf("reasons %v", a.Reasons)
		}
	case "the first user ID has the primary mark and is not the person's":
		if a.UserIDs[0].Primary || !a.UserIDs[1].Primary {
			t.Errorf("the primary: %+v", a.UserIDs)
		}
	}
}

// qzEndWord is an end as the plan says it: a time in UTC, or "never" for the zero time.
func qzEndWord(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

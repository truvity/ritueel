package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// The digest that a plan gives for each signature is the SHA-256 of the bytes that the finished signature
// hashed, which these tests build themselves from the packet (adqTBS), and what a planned entry shows is what
// the packet says in its hashed area, field by field.

// adqShape is a key of the tests with the parameters of an adoption of it, and what its sources say.
type adqShape struct {
	name string
	ak   *adKey
	p    openpgp.AdoptionParams
	// src is the newest signature of each user ID of the key, and direct the newest direct-key signature, for
	// the shapes that the kit made itself. They give what a plan must show.
	src    map[string]adqSig
	direct *adqSig
}

// adqNewest is the signature with the greatest time.
func adqNewest(sigs []adqSig) adqSig {
	best := sigs[0]
	for _, s := range sigs[1:] {
		if s.at > best.at {
			best = s
		}
	}
	return best
}

// adqRichSpec is a key with three user IDs of different sources, a direct-key signature of its own, a user
// attribute and the subkeys of the template.
func adqRichSpec() (adqSpec, adqSig) { return adqRichSpecLife(1000) }

// adqRichSpecLife is adqRichSpec with the end that the first user ID says, in seconds after the key was made. The
// direct-key signature says another set of flags than the user IDs, so that a plan cannot take one for the other,
// and still a key that signs.
func adqRichSpecLife(life uint32) (adqSpec, adqSig) {
	dk := adqSig{at: 40, extra: [][]byte{adqFlags(0x03), adqKeyLife(500), adqPref(11, 9, 7), adqPref(21, 8), adqPref(30, 1), adqSigLife(99), fkSubpacket(26, false, 'x')}}
	return adqSpec{
		direct: []adqSig{dk},
		users: []adqUID{
			{adqA, []adqSig{adqPlain(10), adqRichLife(30, true, life)}},
			{adqB, []adqSig{adqPlain(20)}},
			{adqC, []adqSig{{at: 25, extra: [][]byte{adqFlags(0)}}}},
		},
		attrs: 1,
	}, dk
}

// adqShapes are the keys of one algorithm that the tests of the digest run over.
func adqShapes(t testing.TB, b *fkBase) []adqShape {
	t.Helper()
	var out []adqShape
	for _, direct := range []bool{false, true} {
		name := "template"
		if direct {
			name = "template with a direct-key signature"
		}
		out = append(out, adqShape{name: name, ak: adMakeWith(t, b, adOpts{direct: direct}), p: adParams()})
	}
	spec, dk := adqRichSpec()
	rich := adqShape{name: "three sources, a direct-key signature and an attribute", ak: adqKey(t, b, spec), direct: &dk, src: map[string]adqSig{}}
	for _, u := range spec.users {
		rich.src[u.text] = adqNewest(u.sigs)
	}
	rich.p = adqBase(adqA, adqB, adqC)
	rich.p.Retiring = []string{adqB}
	rich.p.Adding = []openpgp.NewIdentity{adqNew, {Name: "Echo Tester", Address: "echo@example.org"}}
	rich.p.PrimaryUserID = "Echo Tester <echo@example.org>"
	rich.p.TemplateUserID = adqA
	rich.p.Reasons = []openpgp.Reason{openpgp.Superseded, openpgp.Compromised, openpgp.NoReason, openpgp.Retired}
	out = append(out, rich)
	single := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	sp := adqBase(adqA)
	sp.Adding = []openpgp.NewIdentity{adqNew}
	sp.Reasons = []openpgp.Reason{openpgp.Retired}
	out = append(out, adqShape{name: "one user ID", ak: single, p: sp, src: map[string]adqSig{adqA: adqPlain(10)}})
	return out
}

// adqExpected is the order of a plan that SPEC gives, made from the parameters and the key: the kept live user IDs
// by their text bytes, the new ones in the order given, the direct-key signature if the key has one, the
// retirements by their text bytes, the key revocations in the order of the reasons.
func adqExpected(ak *adKey, p openpgp.AdoptionParams) (kinds []openpgp.PlannedKind, subjects []string) {
	basis := ak.k.SigningBasis()
	var kept []string
	retiring := map[string]bool{}
	for _, r := range p.Retiring {
		retiring[r] = true
	}
	for _, u := range basis.UserIDs {
		if !u.Revoked && !retiring[u.Text] {
			kept = append(kept, u.Text)
		}
	}
	sort.Strings(kept)
	for _, k := range kept {
		kinds, subjects = append(kinds, openpgp.PlannedSelfSignature), append(subjects, k)
	}
	for _, n := range p.Adding {
		kinds, subjects = append(kinds, openpgp.PlannedSelfSignature), append(subjects, n.Name+" <"+n.Address+">")
	}
	if basis.DirectHave {
		kinds, subjects = append(kinds, openpgp.PlannedDirectKey), append(subjects, "")
	}
	r := slices.Clone(p.Retiring)
	sort.Strings(r)
	for _, x := range r {
		kinds, subjects = append(kinds, openpgp.PlannedUserIDRevocation), append(subjects, x)
	}
	for range p.Reasons {
		kinds, subjects = append(kinds, openpgp.PlannedKeyRevocation), append(subjects, "")
	}
	return kinds, subjects
}

// adqShown holds what a source says that a plan must show.
type adqShownSource struct {
	flagsWritten bool
	flags        byte
	prefs        []fkSP
	dropped      []byte
}

// adqExpect reads what a source signature of the kit says, from the subpackets that made it.
func adqExpect(t testing.TB, s adqSig) adqShownSource {
	t.Helper()
	var area []byte
	for _, e := range s.extra {
		area = append(area, e...)
	}
	sps, ok := fkReadSubpackets(area)
	if !ok {
		t.Fatal("the subpackets of a source do not read")
	}
	var out adqShownSource
	drop := map[byte]bool{}
	for _, sp := range sps {
		switch sp.typ {
		case 2, 9, 25, 33:
		case 27:
			out.flagsWritten, out.flags = true, sp.data[0]
		case 11, 21, 22, 23, 30, 39:
			if sp.crit || len(sp.data) > 32 {
				drop[sp.typ] = true
				continue
			}
			out.prefs = append(out.prefs, fkSP{typ: sp.typ, data: sp.data})
		default:
			drop[sp.typ] = true
		}
	}
	for typ := range drop {
		out.dropped = append(out.dropped, typ)
	}
	slices.Sort(out.dropped)
	return out
}

// adqCheckShown holds one finished packet to the entry of the plan that it was made from: every field of the
// entry is in the hashed area of the packet, and nothing is in the hashed area that the entry does not show.
func adqCheckShown(t testing.TB, b *fkBase, i int, ps openpgp.PlannedSignature, pkt []byte) {
	t.Helper()
	p := adqParseSig(t, pkt)
	fp := b.ent.PrimaryKey.Fingerprint
	fail := func(f string, a ...any) {
		t.Helper()
		t.Errorf("entry %d (%v): "+f, append([]any{i, ps.Kind}, a...)...)
	}
	if p.typ != ps.Type || p.algo != byte(b.want.ID) || p.hash != 9 {
		fail("the type, the algorithm or the hash of the packet is %d %d %d", p.typ, p.algo, p.hash)
	}
	// every subpacket appears once, none is critical but the key expiration time
	seen := map[byte]int{}
	for _, s := range p.hashedSP {
		seen[s.typ]++
		if s.crit != (s.typ == 9) {
			fail("the critical bit of subpacket %d is %v", s.typ, s.crit)
		}
	}
	for typ, n := range seen {
		if n != 1 {
			fail("subpacket %d appears %d times", typ, n)
		}
	}
	if c, ok := p.sub(2); !ok || len(c.data) != 4 || time.Unix(int64(uint32(c.data[0])<<24|uint32(c.data[1])<<16|uint32(c.data[2])<<8|uint32(c.data[3])), 0).UTC() != ps.Created.UTC() {
		fail("the creation time is not the shown one")
	}
	if f, ok := p.sub(33); !ok || !bytes.Equal(f.data, append([]byte{4}, fp...)) || p.hashedSP[len(p.hashedSP)-1].typ != 33 {
		fail("the issuer fingerprint is missing or not last")
	}
	if len(p.unhashSP) != 1 || p.unhashSP[0].typ != 16 || !bytes.Equal(p.unhashSP[0].data, fp[12:]) || p.unhashSP[0].crit {
		fail("the unhashed area is not the issuer key ID alone")
	}
	switch ps.Type {
	case 0x13, 0x1F:
		want := []byte{2}
		if ps.FlagsWritten {
			want = append(want, 27)
		}
		if ps.Primary {
			want = append(want, 25)
		}
		want = append(want, 9)
		for _, pr := range ps.Prefs {
			want = append(want, pr.Type)
		}
		want = append(want, 33)
		if got := p.hashedTypes(); !bytes.Equal(got, want) {
			fail("the hashed subpackets are %v, the entry shows %v", got, want)
		}
		if f, ok := p.sub(27); ok != ps.FlagsWritten || (ok && (len(f.data) != 1 || f.data[0] != ps.KeyFlags)) {
			fail("the key flags written (%v) are not the shown ones (%v, %#x)", ok, ps.FlagsWritten, ps.KeyFlags)
		}
		if !ps.FlagsWritten && ps.KeyFlags != 0 {
			fail("flags shown (%#x) that are not written", ps.KeyFlags)
		}
		if f, ok := p.sub(25); ok != ps.Primary || (ok && !bytes.Equal(f.data, []byte{1})) {
			fail("the primary flag is %v, the entry shows %v", ok, ps.Primary)
		}
		e, ok := p.sub(9)
		life := uint32(0)
		if ok && len(e.data) == 4 {
			life = uint32(e.data[0])<<24 | uint32(e.data[1])<<16 | uint32(e.data[2])<<8 | uint32(e.data[3])
		}
		if !ok || !b.ent.PrimaryKey.CreationTime.Add(time.Duration(life)*time.Second).Equal(ps.End) {
			fail("the end written is not the end shown")
		}
		var got []fkSP
		for _, s := range p.hashedSP {
			switch s.typ {
			case 11, 21, 22, 23, 30, 39:
				got = append(got, s)
			}
		}
		if len(got) != len(ps.Prefs) {
			fail("%d preferences written, %d shown", len(got), len(ps.Prefs))
		} else {
			for j, g := range got {
				if g.typ != ps.Prefs[j].Type || !bytes.Equal(g.data, ps.Prefs[j].Data) {
					fail("preference %d differs from the shown one", j)
				}
			}
		}
	case 0x30, 0x20, 0x28:
		if got := p.hashedTypes(); !bytes.Equal(got, []byte{2, 29, 33}) {
			fail("the hashed subpackets of a revocation are %v", got)
		}
		r, _ := p.sub(29)
		if len(r.data) < 1 || r.data[0] != ps.Reason.Code || string(r.data[1:]) != ps.Reason.Text || !ps.HasReason {
			fail("the reason is not the shown one")
		}
		if !ps.End.IsZero() || ps.KeyFlags != 0 || ps.FlagsWritten || ps.FlagsTruncated || len(ps.Prefs) != 0 || len(ps.Dropped) != 0 ||
			ps.Primary || ps.SourceWeak || ps.SourceTied || ps.TemplateUserID != "" {
			fail("a revocation shows what it does not say: %+v", ps)
		}
	default:
		fail("a type that no plan holds")
	}
}

func TestAdoptionDigestIsTheHashOfTheFinishedPacketForEveryKindAndKeyType(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		for _, sh := range adqShapes(t, b) {
			t.Run(sh.name, func(t *testing.T) {
				plan, ext := adqExtend(t, sh.ak, sh.p)
				pc := adqPieces(t, sh.ak.k.Certificate())
				// the order of SPEC
				wantKinds, wantSubjects := adqExpected(sh.ak, sh.p)
				if len(plan.Signatures) != len(wantKinds) {
					t.Fatalf("%d planned signatures, want %d", len(plan.Signatures), len(wantKinds))
				}
				for i, s := range plan.Signatures {
					if s.Kind != wantKinds[i] || s.Subject != wantSubjects[i] {
						t.Errorf("planned %d is %v, SPEC says %v (subject match: %v)", i, s.Kind, wantKinds[i], s.Subject == wantSubjects[i])
					}
					if !s.Created.Equal(sh.p.CeremonyTime) {
						t.Errorf("planned %d is created at %v", i, s.Created)
					}
				}
				// the planned digest is the hash of the finished packet, which verifies over SHA-384 of the same bytes
				adds := ext.Additions()
				n := 0
				for i, s := range plan.Signatures {
					var pkt []byte
					if s.Kind == openpgp.PlannedKeyRevocation {
						rev, err := openpgp.RevokeAdoptedKey(rand.Reader, sh.ak.a, s)
						if err != nil {
							t.Fatalf("RevokeAdoptedKey: %v", err)
						}
						pkt = rev.Signature()
						if rev.PlannedDigest() != s.TBSSHA256 {
							t.Errorf("entry %d: the revocation carries another digest", i)
						}
					} else {
						pkt = adds[n].Signature()
						if adds[n].PlannedDigest() != s.TBSSHA256 {
							t.Errorf("entry %d: the addition carries another digest", i)
						}
						n++
					}
					got, tbs := adqDigestOf(t, pc, s, pkt)
					if got != s.TBSSHA256 {
						t.Errorf("entry %d (%v): the digest of the finished packet is not the planned one", i, s.Kind)
					}
					if !adqSHA384Verifies(t, b, tbs, pkt) {
						t.Errorf("entry %d (%v): the signature does not verify over SHA-384 of the bytes", i, s.Kind)
					}
					adqCheckShown(t, b, i, s, pkt)
				}
				if n != len(adds) {
					t.Errorf("%d additions, %d non-revocation entries", len(adds), n)
				}
				// planning needs no signer and no export: the key read from its certificate gives the same plan
				k2, err := fkReadCertificate(sh.ak.k.Certificate())
				if err != nil {
					t.Fatal(err)
				}
				plan2, err := openpgp.PlanAdoption(k2, sh.p)
				if err != nil || !reflect.DeepEqual(plan2.Signatures, plan.Signatures) {
					t.Errorf("the plan from the kept certificate is another plan (%v)", err)
				}
				// every digest of a plan differs from the others: no two signatures hash the same bytes
				seen := map[[32]byte]int{}
				for i, s := range plan.Signatures {
					if j, dup := seen[s.TBSSHA256]; dup {
						t.Errorf("entries %d and %d have one digest", j, i)
					}
					seen[s.TBSSHA256] = i
				}
			})
		}
	})
}

// A subkey revocation: the digest covers the key and the subkey, and the content is a reason alone.
func TestAdoptionSubkeyRevocationDigestAndContentForEveryKeyType(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
		pc := adqPieces(t, ak.k.Certificate())
		for _, sub := range ak.k.SigningBasis().Subkeys {
			for _, r := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded, openpgp.Retired, openpgp.NoReason} {
				planned, err := openpgp.PlanSubkeyRevocation(ak.k, adqTime, sub.Fingerprint, r)
				if err != nil {
					t.Fatal(err)
				}
				rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, ak.a, planned)
				if err != nil {
					t.Fatal(err)
				}
				got, tbs := adqDigestOf(t, pc, planned, rev.Signature())
				if got != planned.TBSSHA256 || rev.PlannedDigest() != planned.TBSSHA256 || !adqSHA384Verifies(t, b, tbs, rev.Signature()) {
					t.Errorf("%s, %v: the digest of the packet is not the planned one", sub.Fingerprint, r)
				}
				adqCheckShown(t, b, 0, planned, rev.Signature())
				if rev.Fingerprint() != sub.Fingerprint || rev.Reason() != r || planned.Subject != sub.Fingerprint || planned.Type != 0x28 {
					t.Errorf("the subject, the reason or the type is wrong")
				}
			}
		}
	})
}

// What a plan shows is what its sources say: the flags and the preferences of each kept user ID, of the
// template for each new one, and of the direct-key signature of the key, as the kit wrote them.
func TestAdoptionPlanShowsWhatTheSourcesSay(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		for _, sh := range adqShapes(t, b) {
			if sh.src == nil {
				continue
			}
			t.Run(sh.name, func(t *testing.T) {
				plan, err := openpgp.PlanAdoption(sh.ak.k, sh.p)
				if err != nil {
					t.Fatal(err)
				}
				check := func(i int, what string, s adqSig) {
					e := adqExpect(t, s)
					ps := plan.Signatures[i]
					if ps.FlagsWritten != e.flagsWritten || ps.KeyFlags != e.flags || !slices.Equal(ps.Dropped, e.dropped) || len(ps.Prefs) != len(e.prefs) {
						t.Errorf("%s: flags %v %#x, dropped %v, %d preferences shown; the source says %+v", what, ps.FlagsWritten, ps.KeyFlags, ps.Dropped, len(ps.Prefs), e)
						return
					}
					for j, pr := range ps.Prefs {
						if pr.Type != e.prefs[j].typ || !bytes.Equal(pr.Data, e.prefs[j].data) {
							t.Errorf("%s: preference %d is not the source's", what, j)
						}
					}
				}
				for i, s := range plan.Signatures {
					switch {
					case s.Kind == openpgp.PlannedSelfSignature && !s.NewUserID:
						check(i, "kept "+hex.EncodeToString([]byte(s.Subject))[:8], sh.src[s.Subject])
						if s.TemplateUserID != "" {
							t.Errorf("a kept user ID shows a template")
						}
					case s.Kind == openpgp.PlannedSelfSignature:
						tpl := sh.p.TemplateUserID
						if tpl == "" {
							tpl = sh.p.PrimaryUserID
						}
						check(i, "new", sh.src[tpl])
						if s.TemplateUserID != tpl {
							t.Errorf("the template shown is %q", s.TemplateUserID)
						}
					case s.Kind == openpgp.PlannedDirectKey && sh.direct != nil:
						check(i, "direct", *sh.direct)
						if s.TemplateUserID != "" || s.Primary {
							t.Errorf("the direct-key signature shows a template or the primary flag")
						}
					}
				}
			})
		}
	})
}

// Changing any one parameter changes at least one digest or one field of the plan.
func TestAdoptionEveryParameterChangesThePlan(t *testing.T) {
	for _, name := range []string{"p384", "ed25519"} {
		b := fkNamed(t, name)
		spec, _ := adqRichSpec()
		ak := adqKey(t, b, spec)
		base := adqBase(adqA, adqB, adqC)
		base.Retiring = []string{adqB}
		base.Adding = []openpgp.NewIdentity{adqNew, {Name: "Echo Tester", Address: "echo@example.org"}}
		base.PrimaryUserID = adqA
		base.TemplateUserID = adqA
		base.Reasons = []openpgp.Reason{openpgp.Superseded, openpgp.Compromised}
		plan0, err := openpgp.PlanAdoption(ak.k, base)
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			what string
			edit func(p *openpgp.AdoptionParams)
		}{
			{"the ceremony time one second later", func(p *openpgp.AdoptionParams) { p.CeremonyTime = p.CeremonyTime.Add(time.Second) }},
			{"the end one second later", func(p *openpgp.AdoptionParams) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) }},
			{"the end one second earlier", func(p *openpgp.AdoptionParams) { p.ExpiresAt = p.ExpiresAt.Add(-time.Second) }},
			{"a letter of the new name", func(p *openpgp.AdoptionParams) { p.Adding[0].Name = "Delta Tesder" }},
			{"a letter of the new address", func(p *openpgp.AdoptionParams) { p.Adding[0].Address = "delta@example.net" }},
			{"the case of a letter of the new name", func(p *openpgp.AdoptionParams) { p.Adding[0].Name = "delta Tester" }},
			{"the order of the new user IDs", func(p *openpgp.AdoptionParams) { p.Adding[0], p.Adding[1] = p.Adding[1], p.Adding[0] }},
			{"the primary", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = adqC }},
			{"the primary, to a new one", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = adqN }},
			{"the template", func(p *openpgp.AdoptionParams) { p.TemplateUserID = adqC }},
			{"a retirement made a keeping", func(p *openpgp.AdoptionParams) { p.Retiring = nil }},
			{"a keeping made a retirement", func(p *openpgp.AdoptionParams) { p.Retiring = []string{adqB, adqC} }},
			{"the order of the reasons", func(p *openpgp.AdoptionParams) { p.Reasons = []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} }},
			{"a reason", func(p *openpgp.AdoptionParams) { p.Reasons = []openpgp.Reason{openpgp.Superseded, openpgp.Retired} }},
			{"a reason added", func(p *openpgp.AdoptionParams) { p.Reasons = append(p.Reasons, openpgp.NoReason) }},
			{"a reason dropped", func(p *openpgp.AdoptionParams) { p.Reasons = p.Reasons[:1] }},
			{"a new user ID dropped", func(p *openpgp.AdoptionParams) { p.Adding = p.Adding[:1] }},
		}
		for _, c := range cases {
			p := base
			p.Adding = slices.Clone(base.Adding)
			p.Retiring = slices.Clone(base.Retiring)
			p.Reasons = slices.Clone(base.Reasons)
			c.edit(&p)
			plan1, err := openpgp.PlanAdoption(ak.k, p)
			if err != nil {
				t.Errorf("%s, %s: the changed parameters are refused: %v", name, c.what, err)
				continue
			}
			if reflect.DeepEqual(plan0.Signatures, plan1.Signatures) {
				t.Errorf("%s, %s: the plan is the same", name, c.what)
			}
		}
		// a change that is none: the order of a list that is a set. The plan is the same, which is right.
		p := base
		p.Retiring = []string{adqB, adqC}
		q := p
		q.Retiring = []string{adqC, adqB}
		a, err1 := openpgp.PlanAdoption(ak.k, p)
		c, err2 := openpgp.PlanAdoption(ak.k, q)
		if err1 != nil || err2 != nil || !reflect.DeepEqual(a.Signatures, c.Signatures) {
			t.Errorf("%s: the order of Retiring changes the plan (%v %v)", name, err1, err2)
		}
	}
}

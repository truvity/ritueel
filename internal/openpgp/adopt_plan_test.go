package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // a version 4 fingerprint is a SHA-1
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	gpacket "github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/openpgp"
)

// adSubpackets lists the types of the hashed subpackets of a signature, with the first octet of the key flags
// when there is one.
func adSubpackets(t testing.TB, sig []byte) (types []byte, flags []byte) {
	t.Helper()
	_, hashed, _, ok := fkSigAreasOf(fkSplit(t, sig)[0].Body)
	hs, ok2 := fkReadSubpackets(hashed)
	if !ok || !ok2 {
		t.Fatal("the signature does not read")
	}
	for _, s := range hs {
		types = append(types, s.typ)
		if s.typ == 27 {
			flags = s.data
		}
	}
	return types, flags
}

func TestAdoptionPlanAndSignaturesAgreeForEveryKeyTypeAndBothShapes(t *testing.T) {
	for _, direct := range []bool{false, true} {
		name := "without a direct-key signature"
		if direct {
			name = "with a direct-key signature"
		}
		t.Run(name, func(t *testing.T) {
			fkEachBase(t, func(t *testing.T, b *fkBase) {
				ak := adMakeWith(t, b, adOpts{direct: direct})
				p := adParams()
				plan, err := openpgp.PlanAdoption(ak.k, p)
				if err != nil {
					t.Fatalf("PlanAdoption: %v", err)
				}
				wantKinds := []openpgp.PlannedKind{openpgp.PlannedSelfSignature, openpgp.PlannedSelfSignature}
				wantTypes := []byte{0x13, 0x13}
				wantSubjects := []string{fkUser, adThird}
				if direct {
					wantKinds, wantTypes, wantSubjects = append(wantKinds, openpgp.PlannedDirectKey), append(wantTypes, 0x1F), append(wantSubjects, "")
				}
				wantKinds = append(wantKinds, openpgp.PlannedUserIDRevocation, openpgp.PlannedKeyRevocation, openpgp.PlannedKeyRevocation)
				wantTypes = append(wantTypes, 0x30, 0x20, 0x20)
				wantSubjects = append(wantSubjects, adSecond, "", "")
				if len(plan.Signatures) != len(wantKinds) {
					t.Fatalf("the plan has %d signatures, want %d", len(plan.Signatures), len(wantKinds))
				}
				for i, s := range plan.Signatures {
					if s.Kind != wantKinds[i] || s.Type != wantTypes[i] || s.Subject != wantSubjects[i] || !s.Created.Equal(adTime) {
						t.Errorf("planned %d is %v type %#x subject %q", i, s.Kind, s.Type, s.Subject)
					}
				}
				first, third := plan.Signatures[0], plan.Signatures[1]
				if !third.NewUserID || !third.Primary || first.Primary || third.TemplateUserID != fkUser || first.TemplateUserID != "" {
					t.Errorf("the primary flag, the new mark or the template is wrong: %+v", third)
				}
				if !first.End.Equal(p.ExpiresAt) || first.FlagsWritten != fkRead(t, b.plain).SigningBasis().UserIDs[0].FlagsPresent {
					t.Errorf("the end or the flags shown are not the key's")
				}
				again, err := openpgp.PlanAdoption(ak.k, p)
				if err != nil || !reflect.DeepEqual(plan.Signatures, again.Signatures) {
					t.Errorf("planning twice gives two plans: %v", err)
				}

				ext := adExtend(t, ak, p)
				if !reflect.DeepEqual(ext.Plan().Signatures, plan.Signatures) {
					t.Fatal("the extension was made from another plan than PlanAdoption gives")
				}
				adds := ext.Additions()
				if want := len(plan.Signatures) - 2; len(adds) != want {
					t.Fatalf("%d additions, want %d", len(adds), want)
				}
				kd := adKeyData(t, ak)
				datas := [][][]byte{{adUserData(t, ak, fkUser)}, {adUserData(t, ak, adThird)}}
				if direct {
					datas = append(datas, [][]byte{kd})
				}
				datas = append(datas, [][]byte{adUserData(t, ak, adSecond)})
				for i, add := range adds {
					if add.PlannedDigest() != plan.Signatures[i].TBSSHA256 {
						t.Errorf("addition %d: the planned digest is not the plan's", i)
					}
					if got := adDigest(t, add.Signature(), datas[i]...); got != plan.Signatures[i].TBSSHA256 {
						t.Errorf("addition %d: the digest of what was signed is not the planned one", i)
					}
				}
				// what the plan shows is what is signed: the types of the subpackets, the flags, the primary flag
				for i, add := range adds {
					ps := plan.Signatures[i]
					if ps.Type != 0x13 && ps.Type != 0x1F {
						continue
					}
					types, flags := adSubpackets(t, add.Signature())
					if types[0] != 2 || types[len(types)-1] != 33 {
						t.Errorf("addition %d: the subpackets are %v", i, types)
					}
					if (flags != nil) != ps.FlagsWritten || (flags != nil && (len(flags) != 1 || flags[0] != ps.KeyFlags)) {
						t.Errorf("addition %d: the flags written are %v, the plan shows %v %#x", i, flags, ps.FlagsWritten, ps.KeyFlags)
					}
					if has25 := bytes.IndexByte(types, 25) >= 0; has25 != ps.Primary || (i == 1) != ps.Primary {
						t.Errorf("addition %d: the primary flag is %v", i, has25)
					}
					var prefs []byte
					for _, pr := range ps.Prefs {
						prefs = append(prefs, pr.Type)
					}
					for _, ty := range types {
						if ty == 11 || ty == 21 || ty == 22 || ty == 23 || ty == 30 || ty == 39 {
							if len(prefs) == 0 || prefs[0] != ty {
								t.Errorf("addition %d: preference %d is written and the plan shows %v", i, ty, prefs)
								break
							}
							prefs = prefs[1:]
						}
					}
				}
				// the revocations of the plan are made apart, from the planned entries, with the same digests
				for i := range []openpgp.Reason{openpgp.Compromised, openpgp.Superseded} {
					want := plan.Signatures[len(plan.Signatures)-2+i]
					rev, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, want)
					if err != nil {
						t.Fatalf("RevokeAdoptedKey: %v", err)
					}
					if rev.PlannedDigest() != want.TBSSHA256 || adDigest(t, rev.Signature(), kd) != want.TBSSHA256 || rev.Reason() != want.Reason {
						t.Errorf("revocation %d: the digest or the reason is not the planned one", i)
					}
				}
				// a planned entry that is not the one that the key and the reason give is refused
				bent := plan.Signatures[len(plan.Signatures)-1]
				bent.Reason = openpgp.Retired
				if r, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, bent); !errors.Is(err, openpgp.ErrParams) || r != nil {
					t.Errorf("a revocation with another reason than the plan's: %v", err)
				}
				bent = plan.Signatures[len(plan.Signatures)-1]
				bent.Created = bent.Created.Add(time.Second)
				if r, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, bent); !errors.Is(err, openpgp.ErrParams) || r != nil {
					t.Errorf("a revocation at another time than the plan's: %v", err)
				}
				if r, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, plan.Signatures[0]); !errors.Is(err, openpgp.ErrParams) || r != nil {
					t.Errorf("a self-signature given as a key revocation: %v", err)
				}
				cert := ak.k.Certificate()
				if _, err := pgp.ReadKeyRing(bytes.NewReader(cert)); err != nil {
					t.Fatal(err)
				}
				for _, add := range adds {
					if _, err := gpacket.Read(bytes.NewReader(add.Signature())); err != nil {
						t.Errorf("go-crypto does not read an addition: %v", err)
					}
				}
			})
		})
	}
}

// With no direct-key signature the key gets none; with one it gets one, from its own source.
func TestDirectKeySignatureOnlyForAKeyThatHasOne(t *testing.T) {
	b := fkNamed(t, "p384")
	for _, direct := range []bool{false, true} {
		ak := adMakeWith(t, b, adOpts{direct: direct})
		plan, err := openpgp.PlanAdoption(ak.k, adParams())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range plan.Signatures {
			if s.Kind == openpgp.PlannedDirectKey {
				n++
				// the source has no flags and no preferences: neither is taken from a user ID
				if s.FlagsWritten || len(s.Prefs) != 0 || s.TemplateUserID != "" || !s.End.Equal(adParams().ExpiresAt) {
					t.Errorf("the direct-key signature takes something from a user ID: %+v", s)
				}
			}
		}
		if n != map[bool]int{false: 0, true: 1}[direct] {
			t.Errorf("direct %v: %d direct-key signatures planned", direct, n)
		}
		basis := ak.k.SigningBasis()
		if basis.DirectHave != direct || basis.DirectFlagsPresent {
			t.Errorf("the basis says direct %v, flags present %v", basis.DirectHave, basis.DirectFlagsPresent)
		}
		p := adParams()
		p.ResignWeakDirect = true
		if pl, err := openpgp.PlanAdoption(ak.k, p); !errors.Is(err, openpgp.ErrParams) || pl != nil {
			t.Errorf("direct %v: ResignWeakDirect for a source that is not weak: %v", direct, err)
		}
	}
}

// The key flags are written exactly when the source had the subpacket, with the octet as read.
func TestKeyFlagsAreWrittenExactlyWhenTheSourceHadThem(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		for _, c := range []struct {
			name    string
			flags   int
			written bool
			octet   byte
		}{{"an explicit octet 0", adFlagsZero, true, 0}, {"no subpacket", adFlagsNone, false, 0}} {
			ak := adMakeWith(t, b, adOpts{flags: c.flags})
			basis := ak.k.SigningBasis()
			for _, u := range basis.UserIDs {
				if u.FlagsPresent != c.written || u.KeyFlags != c.octet {
					t.Fatalf("%s: the basis shows present %v octet %#x", c.name, u.FlagsPresent, u.KeyFlags)
				}
			}
			ext := adExtend(t, ak, adParams())
			for i, add := range ext.Additions()[:2] {
				ps := ext.Plan().Signatures[i]
				_, flags := adSubpackets(t, add.Signature())
				if ps.FlagsWritten != c.written || (flags != nil) != c.written || (c.written && flags[0] != c.octet) {
					t.Errorf("%s, signature %d: written %v, subpacket %v", c.name, i, ps.FlagsWritten, flags)
				}
			}
		}
	})
}

func TestAdoptionPlanRefuses(t *testing.T) {
	ak := adMake(t, fkNamed(t, "p384"))
	cases := []struct {
		name string
		edit func(p *openpgp.AdoptionParams)
	}{
		{"a ceremony time that is not after the newest signature", func(p *openpgp.AdoptionParams) { p.CeremonyTime = fkEpoch }},
		{"a ceremony time with a fraction of a second", func(p *openpgp.AdoptionParams) { p.CeremonyTime = adTime.Add(time.Millisecond) }},
		{"an end that is not after the ceremony", func(p *openpgp.AdoptionParams) { p.ExpiresAt = adTime }},
		{"an end more than 36 months after", func(p *openpgp.AdoptionParams) { p.ExpiresAt = adTime.AddDate(3, 0, 1) }},
		{"a retirement of a user ID that the key does not have", func(p *openpgp.AdoptionParams) { p.Retiring = []string{"Nobody <nobody@example.org>"} }},
		{"a retirement that leaves no user ID", func(p *openpgp.AdoptionParams) {
			p.Retiring, p.Adding, p.PrimaryUserID, p.TemplateUserID = []string{fkUser, adSecond}, nil, fkUser, ""
		}},
		{"a primary that is retired", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = adSecond }},
		{"a primary that is empty", func(p *openpgp.AdoptionParams) { p.PrimaryUserID = "" }},
		{"a new user ID that the key has", func(p *openpgp.AdoptionParams) {
			p.Adding = []openpgp.NewIdentity{{Name: "Second Person", Address: "second@example.org"}}
			p.PrimaryUserID = adSecond
		}},
		{"a new user ID outside ASCII", func(p *openpgp.AdoptionParams) { p.Adding[0].Name = "Thìrd Person" }},
		{"a new user ID with an angle bracket", func(p *openpgp.AdoptionParams) { p.Adding[0].Name = "Third <Person" }},
		{"a reason outside the four", func(p *openpgp.AdoptionParams) { p.Reasons = []openpgp.Reason{{Code: 7, Text: "x"}} }},
		{"a reason twice", func(p *openpgp.AdoptionParams) { p.Reasons = []openpgp.Reason{openpgp.Retired, openpgp.Retired} }},
		{"a name in ResignWeak that is not weak", func(p *openpgp.AdoptionParams) { p.ResignWeak = []string{fkUser} }},
		{"ResignWeakDirect for a key that has no direct-key signature", func(p *openpgp.AdoptionParams) { p.ResignWeakDirect = true }},
		// the template: named, kept, live, and nothing else
		{"a new primary and no template", func(p *openpgp.AdoptionParams) { p.TemplateUserID = "" }},
		{"a template that is retired", func(p *openpgp.AdoptionParams) { p.TemplateUserID = adSecond }},
		{"a template that the key does not have", func(p *openpgp.AdoptionParams) { p.TemplateUserID = adThird }},
		{"a template when nothing is added", func(p *openpgp.AdoptionParams) {
			p.Adding, p.PrimaryUserID, p.TemplateUserID = nil, fkUser, fkUser
		}},
		{"every old user ID retired and one added, with no template", func(p *openpgp.AdoptionParams) {
			p.Retiring, p.TemplateUserID = []string{fkUser, adSecond}, ""
		}},
		{"every old user ID retired and one added, with a retired one as the template", func(p *openpgp.AdoptionParams) {
			p.Retiring, p.TemplateUserID = []string{fkUser, adSecond}, adSecond
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := adParams()
			c.edit(&p)
			plan, err := openpgp.PlanAdoption(ak.k, p)
			ext, eerr := openpgp.ExtendAdopted(rand.Reader, ak.a, p)
			for _, e := range []error{err, eerr} {
				if !errors.Is(e, openpgp.ErrParams) {
					t.Errorf("the error is %v, want an ErrParams", e)
				}
				if e != nil && (strings.Contains(e.Error(), "second@") || strings.Contains(e.Error(), "Quokka")) {
					t.Errorf("the error names a user ID: %v", e)
				}
			}
			if plan != nil || ext != nil {
				t.Error("a plan or an extension is returned with the error")
			}
		})
	}
	if _, err := openpgp.PlanAdoption(nil, adParams()); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("a nil key: %v", err)
	}
	if _, err := openpgp.ExtendAdopted(nil, nil, adParams()); !errors.Is(err, openpgp.ErrParams) {
		t.Errorf("a nil issuer: %v", err)
	}
}

// The template defaults to the primary user ID only when the key has it and keeps it.
func TestTheTemplateDefaultsToTheExistingPrimary(t *testing.T) {
	ak := adMake(t, fkNamed(t, "ed25519"))
	p := adParams()
	p.PrimaryUserID, p.TemplateUserID = fkUser, ""
	plan, err := openpgp.PlanAdoption(ak.k, p)
	if err != nil {
		t.Fatal(err)
	}
	if got := plan.Signatures[1].TemplateUserID; got != fkUser || !plan.Signatures[0].Primary || plan.Signatures[1].Primary {
		t.Errorf("the template is %q", got)
	}
}

// The end of the key is at most 36 months after the ceremony by the month rule of the wanted files: the same
// day, or the last day of a shorter month.
func TestTheEndLimitIsThirtySixMonthsByTheMonthRuleOfTheWantedFiles(t *testing.T) {
	ak := adMake(t, fkNamed(t, "p384"))
	for _, c := range []struct{ start, limit string }{
		{"2028-02-29T10:00:00Z", "2031-02-28T10:00:00Z"},
		{"2024-02-29T00:00:00Z", "2027-02-28T00:00:00Z"},
		{"2026-08-31T12:30:00Z", "2029-08-31T12:30:00Z"},
		{"2025-11-30T23:59:59Z", "2028-11-30T23:59:59Z"},
		{"2025-05-31T08:00:00Z", "2028-05-31T08:00:00Z"},
		{"2027-02-28T08:00:00Z", "2030-02-28T08:00:00Z"},
		{"2026-11-27T08:00:00Z", "2029-11-27T08:00:00Z"},
	} {
		start, _ := time.Parse(time.RFC3339, c.start)
		limit, _ := time.Parse(time.RFC3339, c.limit)
		p := adParamsAt(start)
		p.ExpiresAt = limit
		if _, err := openpgp.PlanAdoption(ak.k, p); err != nil {
			t.Errorf("%s: the limit %s is refused: %v", c.start, c.limit, err)
		}
		p.ExpiresAt = limit.Add(time.Second)
		if _, err := openpgp.PlanAdoption(ak.k, p); !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("%s: one second after the limit is accepted (%v)", c.start, err)
		}
	}
}

func TestRevokeAdoptedSubkey(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adMake(t, b)
		subs := ak.k.SigningBasis().Subkeys
		if len(subs) == 0 {
			t.Fatal("the key has no subkey")
		}
		fp := subs[0].Fingerprint
		planned, err := openpgp.PlanSubkeyRevocation(ak.k, adTime, fp, openpgp.Superseded)
		if err != nil {
			t.Fatal(err)
		}
		rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, ak.a, planned)
		if err != nil {
			t.Fatal(err)
		}
		sub := fkSplit(t, ak.k.Certificate())
		var subBody []byte
		for _, p := range sub {
			sum := sha1.Sum(append([]byte{0x99, byte(len(p.Body) >> 8), byte(len(p.Body))}, p.Body...)) //nolint:gosec // a fingerprint
			if p.Tag == 14 && hex.EncodeToString(sum[:]) == fp {
				subBody = p.Body
				break
			}
		}
		keyBody := sub[0].Body
		data := [][]byte{
			append([]byte{0x99, byte(len(keyBody) >> 8), byte(len(keyBody))}, keyBody...),
			append([]byte{0x99, byte(len(subBody) >> 8), byte(len(subBody))}, subBody...),
		}
		if rev.PlannedDigest() != planned.TBSSHA256 || adDigest(t, rev.Signature(), data...) != planned.TBSSHA256 || rev.Fingerprint() != fp {
			t.Error("the planned digest is not the digest of what was signed")
		}
		for what, f := range map[string]string{"a fingerprint that is not in the certificate": strings.Repeat("0", 40), "an upper-case fingerprint": strings.ToUpper(fp)} {
			if _, err := openpgp.PlanSubkeyRevocation(ak.k, adTime, f, openpgp.Superseded); !errors.Is(err, openpgp.ErrParams) {
				t.Errorf("%s: %v", what, err)
			}
			bent := planned
			bent.Subject = f
			if r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, ak.a, bent); !errors.Is(err, openpgp.ErrParams) || r != nil {
				t.Errorf("%s: %v", what, err)
			}
		}
		if _, err := openpgp.PlanSubkeyRevocation(ak.k, adTime, fp, openpgp.Reason{Code: 9}); !errors.Is(err, openpgp.ErrParams) {
			t.Errorf("a reason outside the four: %v", err)
		}
		bent := planned
		bent.Reason = openpgp.Retired
		if r, err := openpgp.RevokeAdoptedSubkey(rand.Reader, ak.a, bent); !errors.Is(err, openpgp.ErrParams) || r != nil {
			t.Errorf("a planned entry that differs: %v", err)
		}
	})
}

// The basis that a key gives is the same whether it was read from its export or from its certificate, with the
// flags marks and the direct-key source that the plan reads.
func TestTheBasisFromTheCertificateEqualsTheOneFromTheExport(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		for _, o := range []adOpts{{}, {direct: true}, {flags: adFlagsZero}, {flags: adFlagsNone, direct: true}} {
			ak := adMakeWith(t, b, o)
			k2, err := fkReadCertificate(ak.k.Certificate())
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(ak.k.SigningBasis(), k2.SigningBasis()) {
				t.Errorf("%+v: the two bases differ", o)
			}
		}
	})
}

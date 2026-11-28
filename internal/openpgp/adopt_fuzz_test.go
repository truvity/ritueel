package openpgp_test

import (
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// FuzzAdoptionParameters gives the planning of an adoption any parameters against one fixed key: a key with
// user IDs of every kind of source (strong, held by SHA-1, revoked), a direct-key signature and an attribute.
// A refusal must be the package's parameter error with no plan; a plan must be in the order of the
// specification, must hold no subject twice, must have one primary flag, must be the plan that ExtendAdopted
// signs, and the extension must merge.
func FuzzAdoptionParameters(f *testing.F) {
	b := fkNamed(f, "p384")
	ak := adqKey(f, b, adqSpec{
		direct: []adqSig{{at: 40, extra: [][]byte{adqFlags(0x03), adqPref(21, 10)}}},
		attrs:  1,
		users: []adqUID{
			{adqA, []adqSig{adqPlain(10)}},
			{adqB, []adqSig{{at: 20, hash: adqSHA1, extra: [][]byte{adqFlags(0x03)}}}},
			{adqD, []adqSig{adqRich(24, true)}},
			{adqR, []adqSig{adqPlain(11), {typ: 0x30, at: 40, extra: [][]byte{adqReason(32, "no longer valid")}}}},
		},
	})
	texts := []string{adqA, adqB, adqD, adqR, adqN, "", adqC}
	pick := func(i uint8) string { return texts[int(i)%len(texts)] }
	reasons := []openpgp.Reason{openpgp.Compromised, openpgp.Superseded, openpgp.Retired, openpgp.NoReason, {Code: 9, Text: "x"}}
	// ceremony offset and end offset in seconds from the epoch of the kit, nanoseconds, a few picks, a mask of
	// the lists, the new name and address, and the reasons as bytes
	f.Add(int32(7*24*3600), int32(500*24*3600), int32(0), uint8(0), uint8(0), uint8(0), uint8(0), "Delta Tester", "delta@example.org", []byte{})
	f.Add(int32(7*24*3600), int32(500*24*3600), int32(0), uint8(0), uint8(4), uint8(0), uint8(0b0001), "Delta Tester", "delta@example.org", []byte{1, 0})
	f.Add(int32(7*24*3600), int32(500*24*3600), int32(1), uint8(3), uint8(2), uint8(1), uint8(0b0110), "Echo", "e@x", []byte{3, 3})
	f.Add(int32(41), int32(42), int32(0), uint8(1), uint8(1), uint8(1), uint8(0b1111), "", "", []byte{9})
	f.Fuzz(func(t *testing.T, ct, end, nanos int32, primary, template, tail uint8, mask uint8, name, addr string, rs []byte) {
		p := openpgp.AdoptionParams{
			CeremonyTime:     fkEpoch.Add(time.Duration(ct)*time.Second + time.Duration(nanos%2)*time.Nanosecond),
			ExpiresAt:        fkEpoch.Add(time.Duration(end) * time.Second),
			PrimaryUserID:    pick(primary),
			TemplateUserID:   pick(template),
			ResignWeakDirect: tail&1 != 0,
		}
		if tail&2 != 0 {
			p.TemplateUserID = ""
		}
		if tail&4 != 0 {
			p.Adding = append(p.Adding, openpgp.NewIdentity{Name: name, Address: addr})
		}
		if tail&8 != 0 {
			p.Adding = append(p.Adding, openpgp.NewIdentity{Name: "Echo Tester", Address: "echo@example.org"})
		}
		for i := 0; i < 4; i++ {
			if mask&(1<<i) != 0 {
				p.Retiring = append(p.Retiring, texts[i])
			}
		}
		switch {
		case mask&0x10 != 0: // a list that names what is not weak, a revoked one and one twice
			p.ResignWeak = []string{adqB, adqA, adqR, adqB}[:1+int(mask>>5)%4]
		case mask&0x20 == 0: // what the person confirmed
			p.ResignWeak = []string{adqB}
		}
		for _, r := range rs {
			p.Reasons = append(p.Reasons, reasons[int(r)%len(reasons)])
		}
		plan, err := openpgp.PlanAdoption(ak.k, p)
		if err != nil {
			if !errors.Is(err, openpgp.ErrParams) || plan != nil {
				t.Fatalf("a refusal that is not the parameter error, or with a plan: %v", err)
			}
			if ext, eerr := openpgp.ExtendAdopted(rand.Reader, ak.a, p); eerr == nil || ext != nil {
				t.Fatalf("the plan is refused (%v) and the extension is made", err)
			}
			return
		}
		rank := func(s openpgp.PlannedSignature) int {
			switch s.Kind {
			case openpgp.PlannedSelfSignature:
				if s.NewUserID {
					return 1
				}
				return 0
			case openpgp.PlannedDirectKey:
				return 2
			case openpgp.PlannedUserIDRevocation:
				return 3
			case openpgp.PlannedKeyRevocation:
				return 4
			}
			return 9
		}
		type id struct {
			k openpgp.PlannedKind
			s string
		}
		seen := map[id]bool{}
		primaries, last := 0, 0
		var sub string
		for i, s := range plan.Signatures {
			if r := rank(s); r < last || r == 9 {
				t.Fatalf("entry %d is out of order", i)
			} else {
				last = r
			}
			if s.Kind == openpgp.PlannedKeyRevocation {
				if !s.HasReason || seen[id{s.Kind, s.Reason.Text}] {
					t.Fatalf("a key revocation twice or with no reason")
				}
				seen[id{s.Kind, s.Reason.Text}] = true
			} else {
				if seen[id{s.Kind, s.Subject}] || (s.Kind == openpgp.PlannedSelfSignature && seen[id{openpgp.PlannedUserIDRevocation, s.Subject}]) {
					t.Fatalf("entry %d repeats a subject", i)
				}
				seen[id{s.Kind, s.Subject}] = true
			}
			if s.Primary {
				primaries++
				sub = s.Subject
			}
			if s.Subject == adqR || (s.Kind == openpgp.PlannedSelfSignature && s.Subject == "") {
				t.Fatalf("a revoked or an empty user ID is signed")
			}
		}
		if primaries != 1 || sub != p.PrimaryUserID {
			t.Fatalf("%d primary flags, on the chosen user ID: %v", primaries, sub == p.PrimaryUserID)
		}
		for _, s := range plan.Signatures {
			if s.Kind == openpgp.PlannedUserIDRevocation && seen[id{openpgp.PlannedSelfSignature, s.Subject}] {
				t.Fatalf("a user ID is both signed again and retired")
			}
		}
		ext, err := openpgp.ExtendAdopted(rand.Reader, ak.a, p)
		if err != nil {
			t.Fatalf("planned and not signed: %v", err)
		}
		if !reflect.DeepEqual(ext.Plan().Signatures, plan.Signatures) {
			t.Fatal("the extension is of another plan")
		}
		// every plan that is made can be signed and merged
		if _, err := openpgp.MergeAdoptionExport(ak.k, ext); err != nil {
			t.Fatalf("planned and signed, and the merge refuses: %v", err)
		}
	})
}

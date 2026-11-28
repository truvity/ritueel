package openpgp_test

import (
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// A user ID that already has the most signatures that the reader takes gets no plan, and no signature is made;
// one signature below the limit is planned, signed and merged.
func TestPlanHoldsTheMergedCertificateToTheLimitsOfTheReader(t *testing.T) {
	b := fkNamed(t, "ed25519")
	keyWith := func(n int) *adKey {
		var sigs []adqSig
		for i := 0; i < n; i++ {
			sigs = append(sigs, adqSig{at: 10 + i, extra: [][]byte{adqFlags(3)}})
		}
		return adqKey(t, b, adqSpec{users: []adqUID{{adqA, sigs}}})
	}
	params := func() openpgp.AdoptionParams {
		p := adqBase(adqA)
		p.CeremonyTime = adqSeconds(10 + 5000)
		p.ExpiresAt = p.CeremonyTime.AddDate(1, 0, 0)
		return p
	}
	full := keyWith(openpgp.MaxForeignSignatures)
	plan, err := openpgp.PlanAdoption(full.k, params())
	if !errors.Is(err, openpgp.ErrAdoptionLimit) || !errors.Is(err, openpgp.ErrParams) || plan != nil {
		t.Fatalf("a user ID with the most signatures: %v", err)
	}
	// the plan is refused before anything is signed
	if ext, err := openpgp.ExtendAdopted(rand.Reader, full.a, params()); !errors.Is(err, openpgp.ErrAdoptionLimit) || ext != nil {
		t.Errorf("ExtendAdopted: %v", err)
	}
	last := keyWith(openpgp.MaxForeignSignatures - 1)
	ext, err := openpgp.ExtendAdopted(rand.Reader, last.a, params())
	if err != nil {
		t.Fatalf("one below the limit: %v", err)
	}
	if _, err := openpgp.MergeAdoptionExport(last.k, ext); err != nil {
		t.Errorf("planned and signed, then the merge refuses: %v", err)
	}
}

// The bound of the size of a signature packet is never below the packet, and not far above it.
func TestTheSizeBoundOfASignatureIsAnUpperBoundForEveryKeyType(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adMake(t, b)
		ext := adExtend(t, ak, adParams())
		bounds, adds := openpgp.ExtensionSizeBounds(ext), ext.Additions()
		if len(bounds) != len(adds) {
			t.Fatalf("%d bounds for %d additions", len(bounds), len(adds))
		}
		for i, add := range adds {
			size := len(add.Signature())
			if na, ok := add.(*openpgp.NewUserID); ok {
				size += len(na.Packet())
			}
			if bounds[i] < size || bounds[i] > size+16 {
				t.Errorf("addition %d: the packet has %d bytes and the bound is %d", i, size, bounds[i])
			}
		}
	})
}

func TestANewNameOrAddressWithASpaceAtAnEndIsRefused(t *testing.T) {
	ak := adMake(t, fkNamed(t, "p384"))
	for _, c := range []openpgp.NewIdentity{
		{Name: "Third ", Address: "third@example.org"}, {Name: " Third", Address: "third@example.org"},
		{Name: "Third", Address: " third@example.org"}, {Name: "Third", Address: "third@example.org "},
		{Name: "", Address: "third@example.org"}, {Name: "Third", Address: ""}, {Name: "Third", Address: "no-at-sign"},
	} {
		p := adParams()
		p.Adding, p.PrimaryUserID = []openpgp.NewIdentity{c}, fkUser
		if plan, err := openpgp.PlanAdoption(ak.k, p); !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("%q: %v", c, err)
		}
	}
	p := adParams()
	plan, err := openpgp.PlanAdoption(ak.k, p)
	if err != nil || plan.Signatures[1].Subject != "Third Person <third@example.org>" {
		t.Errorf("the plain name: %v", err)
	}
}

// An entry planned at a time in one zone is equal, field by field, to the same entry planned in another, and
// the times that it shows are in UTC.
func TestPlannedTimesAreInUTCWhateverTheZoneOfTheCaller(t *testing.T) {
	ak := adMakeWith(t, fkNamed(t, "p384"), adOpts{direct: true})
	zone := time.FixedZone("elsewhere", 5*3600+1800)
	p := adParams()
	q := adParams()
	q.CeremonyTime, q.ExpiresAt = p.CeremonyTime.In(zone), p.ExpiresAt.In(zone)
	a, err := openpgp.PlanAdoption(ak.k, p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := openpgp.PlanAdoption(ak.k, q)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.Signatures, b.Signatures) || !reflect.DeepEqual(a.End, b.End) {
		t.Error("the plan of another zone differs")
	}
	for _, s := range b.Signatures {
		if s.Created.Location() != time.UTC || (!s.End.IsZero() && s.End.Location() != time.UTC) {
			t.Errorf("%v: a time is not in UTC", s.Kind)
		}
		if (s.Kind == openpgp.PlannedKeyRevocation || s.Kind == openpgp.PlannedUserIDRevocation) && !s.End.IsZero() {
			t.Errorf("%v sets an end", s.Kind)
		}
	}
	one, err := openpgp.PlanKeyRevocation(ak.k, q.CeremonyTime, openpgp.Compromised)
	if err != nil || !reflect.DeepEqual(one, b.Signatures[len(b.Signatures)-2]) {
		t.Errorf("the revocation planned alone differs: %v", err)
	}
}

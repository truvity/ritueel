package openpgp_test

import (
	"crypto"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// The charge that the snapshot holds is what the reader itself charged for the certificate (it is never below
// it), and it is the same from the export and from the kept certificate, for every key type, with a direct-key
// signature and subkeys that sign.
func TestTheSnapshotHoldsTheHashChargeOfTheCertificate(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		for _, o := range []adOpts{{}, {direct: true}} {
			ak := adMakeWith(t, b, o)
			cert := ak.k.Certificate()
			read, err := openpgp.ReaderHashCharge(cert)
			if err != nil {
				t.Fatal(err)
			}
			got := openpgp.SnapshotHashed(ak.k)
			if got < read || got > read+read/4 || got == 0 {
				t.Errorf("%+v: the snapshot holds %d and the reader charged %d", o, got, read)
			}
			k2, err := fkReadCertificate(cert)
			if err != nil {
				t.Fatal(err)
			}
			if openpgp.SnapshotHashed(k2) != got {
				t.Errorf("%+v: the kept certificate gives %d, the export %d", o, openpgp.SnapshotHashed(k2), got)
			}
		}
	})
}

// A key near the hashing budget: the plan is refused and the signer is never asked; just below, the plan is
// made, signed and merged.
func TestPlanHoldsTheHashingBudgetOfTheReader(t *testing.T) {
	b := fkNamed(t, "p384")
	probe := adMake(t, b)
	plan, err := openpgp.PlanAdoption(probe.k, adParams())
	if err != nil {
		t.Fatal(err)
	}
	add := openpgp.PlannedHashCharge(plan)
	calls := 0
	at := func(hashed int64) *adKey {
		ak := adMake(t, b)
		openpgp.SetSnapshotHashed(ak.k, hashed)
		// the issuer is made from the key as it stands, over a signer that counts its asks
		std := fkStdSigner(t, b)
		a, err := openpgp.NewAdoptedIssuer(ak.k, fkSigner{pub: std.Public, sign: func(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
			calls++
			return std.Sign(r, d, o)
		}})
		if err != nil {
			t.Fatal(err)
		}
		ak.a = a
		return ak
	}
	over := at(openpgp.MaxForeignHashedBytes - add + 1)
	if p, err := openpgp.PlanAdoption(over.k, adParams()); !errors.Is(err, openpgp.ErrAdoptionLimit) || p != nil {
		t.Fatalf("one byte over: %v", err)
	}
	if ext, err := openpgp.ExtendAdopted(rand.Reader, over.a, adParams()); !errors.Is(err, openpgp.ErrAdoptionLimit) || ext != nil || calls != 0 {
		t.Errorf("ExtendAdopted: %v, the signer was asked %d times", err, calls)
	}
	under := at(openpgp.MaxForeignHashedBytes - add)
	ext, err := openpgp.ExtendAdopted(rand.Reader, under.a, adParams())
	if err != nil {
		t.Fatalf("just below the budget: %v", err)
	}
	if _, err := openpgp.MergeAdoptionExport(under.k, ext); err != nil {
		t.Errorf("planned and signed, then the merge refuses: %v", err)
	}
}

// A photograph is hashed again for each of its signatures: the charge that the snapshot holds counts every one
// that the certificate writes, and is never below what the reader charged.
func TestTheHashChargeCountsEachSignatureOfAPhotograph(t *testing.T) {
	b := fkNamed(t, "ed25519")
	head := fkTemplateHead(t, b.file(t, fkProt{}))
	n := 200000
	photo := fkPacket{17, append([]byte{0xFF, byte((n + 1) >> 24), byte((n + 1) >> 16), byte((n + 1) >> 8), byte(n + 1), 1}, make([]byte, n)...)}
	ps := []fkPacket{head[0], head[1], head[2], photo}
	for i := 0; i < 5; i++ {
		ps = append(ps, fkPacket{2, fkAttrSig(t, b, photo.Body, 1000+i)})
	}
	k := fkRead(t, fkJoin(ps...))
	read, err := openpgp.ReaderHashCharge(k.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	got := openpgp.SnapshotHashed(k)
	if got < read || got < 5*2*int64(n) || got > read+read/10 {
		t.Errorf("the snapshot holds %d, the reader charged %d", got, read)
	}
}

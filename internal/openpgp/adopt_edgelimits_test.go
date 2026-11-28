package openpgp_test

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// The limits of the reader that a merged certificate must keep, each held at its edge: the signatures of the key,
// the signatures that the primary answers for, and the bytes. The packets (10000), the verifications (4096) and
// the hashed bytes cannot be reached from the plan with a key that the reader takes: the signatures that the
// primary answers for are at most 2048, a certificate holds at most 32 user IDs, 32 attributes and 64 subkeys, so
// the packets stay near 2200; the verifications need more than 680 bindings on subkeys with back-signatures that
// the kit cannot write; and the hashed bytes are bounded far below 512 MiB by those same counts.

func adqLimitRefused(t *testing.T, what string, ak *adKey, p openpgp.AdoptionParams, limit string) {
	t.Helper()
	plan, err := openpgp.PlanAdoption(ak.k, p)
	if !errors.Is(err, openpgp.ErrAdoptionLimit) || !errors.Is(err, openpgp.ErrParams) || plan != nil || !strings.Contains(err.Error(), limit) {
		t.Errorf("%s: %v", what, err)
	}
}

// The signatures of the key itself: a key with 1023 direct-key signatures gets a 1024th, and one with 1024 gets none.
func TestAdoptionLimitOfTheSignaturesOfTheKey(t *testing.T) {
	b := fkNamed(t, "ed25519")
	keyWith := func(n int) *adKey {
		var d []adqSig
		for i := 0; i < n; i++ {
			d = append(d, adqSig{at: 40 + i, extra: [][]byte{adqFlags(0x03)}})
		}
		return adqKey(t, b, adqSpec{direct: d, users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	}
	adqAccepts(t, "1023 signatures of the key", keyWith(openpgp.MaxForeignSignatures-1), adqBase(adqA))
	adqLimitRefused(t, "1024 signatures of the key", keyWith(openpgp.MaxForeignSignatures), adqBase(adqA), "MaxForeignSignatures")
}

// The signatures that the primary answers for, in the whole file: 2048.
func TestAdoptionLimitOfTheSignaturesThePrimaryAnswersFor(t *testing.T) {
	b := fkNamed(t, "ed25519")
	count := func(a, bb int) (*adKey, int) {
		mk := func(n int, from int) []adqSig {
			var out []adqSig
			for i := 0; i < n; i++ {
				out = append(out, adqSig{at: from + i, extra: [][]byte{adqFlags(0x03)}})
			}
			return out
		}
		ak := adqKey(t, b, adqSpec{users: []adqUID{{adqA, mk(a, 10)}, {adqB, mk(bb, 10)}, {adqC, mk(1, 10)}}})
		old := 0
		for _, p := range fkSplit(t, ak.k.Certificate()) {
			if p.Tag == 2 {
				old++
			}
		}
		return ak, old
	}
	// the signatures of the subkeys are in the count; find the counts that make the old ones 2045
	_, old0 := count(1000, 1020)
	a := 1000 + 2045 - old0
	if a < 1 || a >= openpgp.MaxForeignSignatures {
		t.Fatalf("the count of the user ID is %d", a)
	}
	ak, old := count(a, 1020)
	if old != 2045 {
		t.Fatalf("the old certificate has %d signatures", old)
	}
	// three user IDs are signed again: 2045 + 3 = 2048
	p := adqBase(adqA, adqB, adqC)
	p.CeremonyTime = adqSeconds(10 + 3000)
	p.ExpiresAt = p.CeremonyTime.AddDate(1, 0, 0)
	adqAccepts(t, "2048 signatures that the primary answers for", ak, p)
	ak, _ = count(a+1, 1020)
	adqLimitRefused(t, "2049 signatures that the primary answers for", ak, p, "MaxForeignClaimedSignatures")
	// retiring a user ID signs it as well, and a revocation is one more
	ak, _ = count(a, 1020)
	p.Retiring = []string{adqC}
	adqAccepts(t, "the same with one retired", ak, p)
	// a retirement is a signature too: one more old signature makes 2049 with it
	ak, _ = count(a+1, 1020)
	adqLimitRefused(t, "2049 with one retired", ak, p, "MaxForeignClaimedSignatures")
	p.Retiring = []string{adqC}
	ak, _ = count(a, 1020)
	// the revocations that are stored apart are not in the certificate
	p.Reasons = []openpgp.Reason{openpgp.Superseded, openpgp.Retired}
	adqAccepts(t, "the same with two key revocations made ahead", ak, p)
}

// The bytes of the certificate: 8 MiB, held at its edge by the size of one attribute. The size of the merged
// certificate is bounded from above by the sizes of the packets that the plan holds; the largest attribute that
// the plan takes gives a merged certificate that the merge takes, and is within what the bound can overstate.
func TestAdoptionLimitOfTheBytesOfTheCertificate(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a certificate of 8 MiB")
	}
	b := fkNamed(t, "ed25519")
	var users []adqUID
	var names []string
	for i := 0; i < 20; i++ {
		text := fmt.Sprintf("Person %02d <p%02d@example.org>", i, i)
		names = append(names, text)
		users = append(users, adqUID{text, []adqSig{adqPlain(10 + i)}})
	}
	sizes := func(m int) []int {
		s := make([]int, 8)
		for i := range s {
			s[i] = 1<<20 - 64
		}
		s[7] = m
		return s
	}
	p := adqBase(names...)
	// probe is the certificate with the last attribute of m bytes, read as a kept certificate, and whether the plan
	// takes it: -1 when the export cannot be read at all (the file is over the limit of the reader)
	probe := func(m int) (cert []byte, err error) {
		file := adqFile(t, b, adqSpec{users: users, attrs: 8, attrSizes: sizes(m)})
		k, rerr := openpgp.ReadForeignKey(file)
		if rerr != nil {
			return nil, rerr
		}
		cert = k.Certificate()
		kc, rerr := fkReadCertificate(cert)
		if rerr != nil {
			return cert, rerr
		}
		_, err = openpgp.PlanAdoption(kc, p)
		return cert, err
	}
	lo, hi := 0, 1<<20-64 // lo is taken by the plan, hi is not (or is not read)
	if _, err := probe(lo); err != nil {
		t.Fatalf("the smallest certificate is refused: %v", err)
	}
	if _, err := probe(hi); err == nil {
		t.Fatal("the largest certificate is taken: the edge is not in range")
	}
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if _, err := probe(mid); err == nil {
			lo = mid
		} else {
			hi = mid
		}
	}
	cert, err := probe(lo)
	if err != nil {
		t.Fatal(err)
	}
	_, err = probe(hi)
	if err == nil || (!errors.Is(err, openpgp.ErrAdoptionLimit) && !errors.Is(err, openpgp.ErrForeignKey)) {
		t.Fatalf("the next size: %v", err)
	}
	// the next size is refused by the plan when the export is read at all
	if cert2, rerr := probe(hi); rerr != nil && cert2 != nil && !strings.Contains(rerr.Error(), "MaxForeignKeyBytes") {
		t.Errorf("the next size is refused for another reason: %v", rerr)
	}
	kc, err := fkReadCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	a, err := openpgp.NewAdoptedIssuer(kc, fkStdSigner(t, b))
	if err != nil {
		t.Fatal(err)
	}
	ext, err := openpgp.ExtendAdopted(nil, a, p)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := openpgp.MergeAdoption(cert, fkDigest(cert), ext)
	if err != nil {
		t.Fatalf("the largest certificate that the plan takes is planned, signed and not merged: %v", err)
	}
	// the bound is the sizes of the packets, each at most 16 bytes over: the merged certificate is just under the limit
	var over int
	adds, bounds := ext.Additions(), openpgp.ExtensionSizeBounds(ext)
	for i, add := range adds {
		n := len(add.Signature())
		if na, ok := add.(*openpgp.NewUserID); ok {
			n += len(na.Packet())
		}
		over += bounds[i] - n
	}
	if gap := openpgp.MaxForeignKeyBytes - len(merged); gap < 0 || gap > over+1 {
		t.Errorf("the merged certificate is %d bytes under the limit, the bound can overstate by %d", gap, over)
	}
}

// The counts that the snapshot keeps for the limits are the same from the export and from the certificate that it
// writes, for every key of the kit.
func TestSnapshotCountsOfTheCertificateAreThoseOfTheExport(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		keys := map[string]*adKey{
			"template":         adMake(t, b),
			"template, direct": adMakeWith(t, b, adOpts{direct: true}),
			"flags 0":          adMakeWith(t, b, adOpts{flags: adFlagsZero}),
			"one user ID":      adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}}),
			"signatures that do not count": adqKey(t, b, adqSpec{direct: []adqSig{{at: 5, hash: adqSHA1}, {at: 6}},
				users: []adqUID{{adqA, []adqSig{adqPlain(10), {at: 11, hash: adqSHA1}, {typ: 0x30, at: 12, extra: [][]byte{adqReason(32, "x")}}}}, {adqB, []adqSig{adqPlain(13)}}}, attrs: 2}),
		}
		spec, _ := adqRichSpec()
		keys["rich"] = adqKey(t, b, spec)
		merged := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}, {adqB, []adqSig{adqPlain(11)}}}})
		cert, err := openpgp.MergeAdoptionExport(merged.k, adExtend(t, merged, func() openpgp.AdoptionParams {
			p := adqBase(adqA, adqB)
			p.Retiring = []string{adqB}
			return p
		}()))
		if err != nil {
			t.Fatal(err)
		}
		mk, err := fkReadCertificate(cert)
		if err != nil {
			t.Fatal(err)
		}
		keys["merged"] = &adKey{k: mk}
		for name, ak := range keys {
			kc, err := fkReadCertificate(ak.k.Certificate())
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if !reflect.DeepEqual(openpgp.SnapshotOf(ak.k), openpgp.SnapshotOf(kc)) {
				t.Errorf("%s: the snapshot of the certificate is not that of the export", name)
			}
			ks, p1, s1, u1, sk1 := openpgp.SnapshotCounts(ak.k)
			ks2, p2, s2, u2, sk2 := openpgp.SnapshotCounts(kc)
			if ks != ks2 || p1 != p2 || s1 != s2 || !reflect.DeepEqual(u1, u2) || !reflect.DeepEqual(sk1, sk2) {
				t.Errorf("%s: the counts differ: key %d/%d packets %d/%d bytes %d/%d users %v/%v subkeys %v/%v", name, ks, ks2, p1, p2, s1, s2, u1, u2, sk1, sk2)
			}
			if s1 != len(ak.k.Certificate()) {
				t.Errorf("%s: the size in the snapshot is %d, the certificate has %d bytes", name, s1, len(ak.k.Certificate()))
			}
			if !reflect.DeepEqual(ak.k.SigningBasis(), kc.SigningBasis()) {
				t.Errorf("%s: the basis differs", name)
			}
		}
	})
}

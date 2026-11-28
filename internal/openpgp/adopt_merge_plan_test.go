package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/openpgp"
)

// The merge of an adoption, for every shape of key: what it writes, what it keeps, what it accepts later, and
// what it refuses of an extension that has been changed.

// adqSubsequence tells whether every packet of old is in now, in order.
func adqSubsequence(old, now []fkPacket) bool {
	j := 0
	for _, p := range now {
		if j < len(old) && p.Tag == old[j].Tag && bytes.Equal(p.Body, old[j].Body) {
			j++
		}
	}
	return j == len(old)
}

func TestAdoptionMergeIsAFixpointKeepsEveryOldPacketAndIsReadByTheLibrary(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		for _, sh := range adqShapes(t, b) {
			t.Run(sh.name, func(t *testing.T) {
				plan, ext := adqExtend(t, sh.ak, sh.p)
				cert, err := openpgp.MergeAdoptionExport(sh.ak.k, ext)
				if err != nil {
					t.Fatalf("MergeAdoptionExport: %v", err)
				}
				// a fixpoint of the reader, read with a digest taken of the result
				k2, err := fkReadCertificate(cert)
				if err != nil || !bytes.Equal(k2.Certificate(), cert) {
					t.Fatalf("the merged certificate is not a fixpoint of the reader (%v)", err)
				}
				// every old packet is there in order
				if !adqSubsequence(fkSplit(t, sh.ak.k.Certificate()), fkSplit(t, cert)) {
					t.Error("a packet of the old certificate is not there in its order")
				}
				// the library reads one entity, with the new end on every live user ID and each retired one revoked
				ents, err := pgp.ReadKeyRing(bytes.NewReader(cert))
				if err != nil || len(ents) != 1 {
					t.Fatalf("go-crypto: %v", err)
				}
				e := ents[0]
				retired := map[string]bool{}
				for _, s := range plan.Signatures {
					if s.Kind == openpgp.PlannedUserIDRevocation {
						retired[s.Subject] = true
					}
				}
				live := 0
				for text, id := range e.Identities {
					if retired[text] {
						if len(id.Revocations) != 1 {
							t.Errorf("a retired user ID has %d revocations", len(id.Revocations))
						}
						continue
					}
					live++
					if id.SelfSignature == nil || id.SelfSignature.KeyLifetimeSecs == nil ||
						!e.PrimaryKey.CreationTime.Add(time.Duration(*id.SelfSignature.KeyLifetimeSecs)*time.Second).Equal(sh.p.ExpiresAt) {
						t.Errorf("go-crypto does not read the new end on a live user ID")
					}
				}
				if want := len(e.Identities) - len(retired); live != want {
					t.Errorf("%d live identities", live)
				}
				if got := e.PrimaryIdentity().Name; got != sh.p.PrimaryUserID {
					t.Errorf("the primary identity is %q, the plan says %q", got, sh.p.PrimaryUserID)
				}
				// the reader's own answer: one end, on which every source agrees
				basis := k2.SigningBasis()
				if !basis.ExpiryAny || !basis.ExpiryAgree || !basis.ExpiryEarliest.Equal(sh.p.ExpiresAt) || basis.PrimaryFlagged != 1 {
					t.Errorf("the basis of the merged key: end %v agree %v flagged %d", basis.ExpiryEarliest, basis.ExpiryAgree, basis.PrimaryFlagged)
				}
				if len(basis.Subkeys) != len(sh.ak.k.SigningBasis().Subkeys) || basis.DirectHave != sh.ak.k.SigningBasis().DirectHave {
					t.Errorf("the subkeys or the direct-key signature changed")
				}
				// the user attributes are not signed again, and stay
				attrs := func(c []byte) int {
					n := 0
					for _, p := range fkSplit(t, c) {
						if p.Tag == 17 {
							n++
						}
					}
					return n
				}
				if attrs(cert) != attrs(sh.ak.k.Certificate()) || plan.UserAttributes != attrs(cert) || ext.UserAttributes() != attrs(cert) {
					t.Errorf("the user attributes are %d, %d, %d", attrs(cert), plan.UserAttributes, ext.UserAttributes())
				}
				// accepted later with a held digest taken of it, and again by a second adoption of the merged key
				later := adqTime.Add(24 * time.Hour)
				k3, err := fkReadCertificate(cert)
				if err != nil {
					t.Fatal(err)
				}
				a3, err := openpgp.NewAdoptedIssuer(k3, fkStdSigner(t, b))
				if err != nil {
					t.Fatal(err)
				}
				p2 := openpgp.AdoptionParams{CeremonyTime: later, ExpiresAt: later.AddDate(1, 0, 0), PrimaryUserID: sh.p.PrimaryUserID}
				for _, u := range k3.SigningBasis().UserIDs {
					if u.Revoked {
						continue
					}
					if u.Weak {
						t.Errorf("a user ID that the adoption signed is still held by SHA-1")
					}
				}
				ext2, err := openpgp.ExtendAdopted(rand.Reader, a3, p2)
				if err != nil {
					t.Fatalf("the second adoption of the merged key: %v", err)
				}
				cert2, err := openpgp.MergeAdoption(cert, fkDigest(cert), ext2)
				if err != nil {
					t.Fatalf("the second merge: %v", err)
				}
				k4, err := fkReadCertificate(cert2)
				if err != nil || !k4.SigningBasis().ExpiryEarliest.Equal(p2.ExpiresAt) || !k4.SigningBasis().ExpiryAgree {
					t.Errorf("the second merge does not give the second end (%v)", err)
				}
				// the first extension does not merge into the second certificate
				if out, err := openpgp.MergeAdoption(cert2, fkDigest(cert2), ext); !errors.Is(err, openpgp.ErrExtensionOtherCertificate) || out != nil {
					t.Errorf("the first extension in the second certificate: %v", err)
				}
			})
		}
	})
}

// adqRefusedMerge holds that the merge of the extension into the key's export refuses with an ErrMerge and returns
// nothing.
func adqRefusedMerge(t *testing.T, what string, ak *adKey, ext *openpgp.Extension, kinds ...error) {
	t.Helper()
	out, err := openpgp.MergeAdoptionExport(ak.k, ext)
	if !errors.Is(err, openpgp.ErrMerge) || out != nil {
		t.Errorf("%s: %v (bytes returned: %v)", what, err, out != nil)
	}
	for _, k := range kinds {
		if !errors.Is(err, k) {
			t.Errorf("%s: %v is not %v", what, err, k)
		}
	}
	cert := ak.k.Certificate()
	if out, err := openpgp.MergeAdoption(cert, fkDigest(cert), ext); !errors.Is(err, openpgp.ErrMerge) || out != nil {
		t.Errorf("%s, by the held digest: %v (bytes returned: %v)", what, err, out != nil)
	}
}

func TestAdoptionMergeRefusesAChangedExtension(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		spec, _ := adqRichSpec()
		ak := adqKey(t, b, spec)
		p := adqBase(adqA, adqB, adqC)
		p.Retiring = []string{adqB}
		p.Adding = []openpgp.NewIdentity{adqNew}
		p.PrimaryUserID, p.TemplateUserID = adqN, adqA
		p.Reasons = []openpgp.Reason{openpgp.Superseded}
		ext := adExtend(t, ak, p)
		adds := ext.Additions()
		n := len(adds)
		if n != 5 {
			t.Fatalf("%d additions, want kept A and C, new, direct and the retirement", n)
		}
		if out, err := openpgp.MergeAdoptionExport(ak.k, ext); err != nil || out == nil {
			t.Fatalf("the whole extension is refused: %v", err)
		}
		for i := 0; i < n; i++ {
			adqRefusedMerge(t, "an addition dropped", ak, openpgp.ExtensionWithout(ext, i))
			adqRefusedMerge(t, "an addition repeated in the place of the next", ak, openpgp.ExtensionReplaced(ext, i, adds[(i+1)%n]))
			adqRefusedMerge(t, "an addition appended again", ak, openpgp.ExtensionAppended(ext, adds[i]))
			for j := i + 1; j < n; j++ {
				adqRefusedMerge(t, "two additions swapped", ak, openpgp.ExtensionSwapped(ext, i, j))
			}
		}
		// the reversed list
		rev := ext
		for i := 0; i < n/2; i++ {
			rev = openpgp.ExtensionSwapped(rev, i, n-1-i)
		}
		adqRefusedMerge(t, "the list reversed", ak, rev)
		// another plan of the same key: another time, another end, and another primary
		for _, edit := range []struct {
			what string
			f    func(q *openpgp.AdoptionParams)
		}{
			{"a second later", func(q *openpgp.AdoptionParams) { q.CeremonyTime = q.CeremonyTime.Add(time.Second) }},
			{"an end a second later", func(q *openpgp.AdoptionParams) { q.ExpiresAt = q.ExpiresAt.Add(time.Second) }},
			{"a month longer", func(q *openpgp.AdoptionParams) { q.ExpiresAt = q.ExpiresAt.AddDate(0, 1, 0) }},
			{"another primary", func(q *openpgp.AdoptionParams) { q.PrimaryUserID = adqA }},
		} {
			q := p
			edit.f(&q)
			other := adExtend(t, ak, q)
			oadds := other.Additions()
			plan0, plan1 := ext.Plan().Signatures, other.Plan().Signatures
			for i := 0; i < n; i++ {
				if plan0[i].TBSSHA256 == plan1[i].TBSSHA256 {
					continue // the same bytes are hashed: the same signature by another random number
				}
				adqRefusedMerge(t, "an addition of another plan ("+edit.what+")", ak, openpgp.ExtensionReplaced(ext, i, oadds[i]))
			}
			adqRefusedMerge(t, "the whole of another plan ("+edit.what+") as the extension, with the plan of the first",
				ak, func() *openpgp.Extension {
					e := ext
					for i := range oadds {
						e = openpgp.ExtensionReplaced(e, i, oadds[i])
					}
					return e
				}())
		}
		// an addition of another key
		bases := fkBases(t)
		for _, ob := range bases {
			if ob.name == b.name {
				continue
			}
			ok := adqKey(t, ob, spec)
			ofk := adExtend(t, ok, p).Additions()
			for i := 0; i < n; i++ {
				adqRefusedMerge(t, "an addition of another key", ak, openpgp.ExtensionReplaced(ext, i, ofk[i]))
			}
		}
		// a key revocation: in the place of an addition, and after them
		planned, err := openpgp.PlanKeyRevocation(ak.k, p.CeremonyTime, openpgp.Superseded)
		if err != nil {
			t.Fatal(err)
		}
		kr, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, planned)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			adqRefusedMerge(t, "a key revocation in the place of an addition", ak, openpgp.ExtensionReplaced(ext, i, kr))
		}
		adqRefusedMerge(t, "a key revocation after the additions", ak, openpgp.ExtensionAppended(ext, kr))
		// nil additions and an extension of nothing
		adqRefusedMerge(t, "a nil addition", ak, openpgp.ExtensionReplaced(ext, 0, nil))
		for _, e := range []*openpgp.Extension{nil, {}} {
			if out, err := openpgp.MergeAdoptionExport(ak.k, e); !errors.Is(err, openpgp.ErrParams) || out != nil {
				t.Errorf("no extension: %v", err)
			}
		}
	})
}

// The extension is bound to the certificate that its plan was made on.
func TestAdoptionMergeTakesNoOtherCertificateThanTheOneItWasMadeOn(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		mk := func(extra bool) *adKey {
			us := []adqUID{{adqA, []adqSig{adqPlain(10)}}, {adqB, []adqSig{adqPlain(11)}}}
			if extra {
				// one more live user ID, whose self-signature already has the end that the plan sets
				life := uint32(adqBase(adqA).ExpiresAt.Sub(fkEpoch) / time.Second)
				us = append(us, adqUID{adqC, []adqSig{{at: 12, extra: [][]byte{adqFlags(0x03), adqKeyLife(life)}}}})
			}
			return adqKey(t, b, adqSpec{users: us})
		}
		ak, more := mk(false), mk(true)
		p := adqBase(adqA)
		ext := adExtend(t, ak, p)
		refused := func(what string, cert []byte, digest openpgp.HeldDigest) {
			t.Helper()
			out, err := openpgp.MergeAdoption(cert, digest, ext)
			if !errors.Is(err, openpgp.ErrExtensionOtherCertificate) || !errors.Is(err, openpgp.ErrMerge) || out != nil {
				t.Errorf("%s: %v (bytes returned: %v)", what, err, out != nil)
			}
		}
		// the case of the second read: one more live user ID with the end of the plan
		mc := more.k.Certificate()
		refused("a certificate with one more live user ID", mc, fkDigest(mc))
		if out, err := openpgp.MergeAdoptionExport(more.k, ext); !errors.Is(err, openpgp.ErrExtensionOtherCertificate) || out != nil {
			t.Errorf("the export with one more live user ID: %v", err)
		}
		// the extension made for that key merges into it, and into no other
		extMore := adExtend(t, more, p)
		if _, err := openpgp.MergeAdoptionExport(more.k, extMore); err != nil {
			t.Fatalf("the extension of the larger key is refused by its own key: %v", err)
		}
		if out, err := openpgp.MergeAdoptionExport(ak.k, extMore); !errors.Is(err, openpgp.ErrExtensionOtherCertificate) || out != nil {
			t.Errorf("the extension of the larger key into the smaller: %v", err)
		}
		// a certificate that differs by one bit, anywhere, with its own digest and with the digest of the right one
		cert := ak.k.Certificate()
		for _, at := range []int{0, 1, 7, len(cert) / 3, len(cert) / 2, len(cert) - 1} {
			bad := bytes.Clone(cert)
			bad[at] ^= 0x01
			refused("a bit changed", bad, fkDigest(bad))
			// the base is checked before the digest and before the reading: the kind is the base's
			refused("a bit changed, with the digest of the right certificate", bad, fkDigest(cert))
		}
		// one packet removed, and the blocks reordered
		ps := fkSplit(t, cert)
		for i := 1; i < len(ps); i++ {
			cut := fkJoin(append(append([]fkPacket(nil), ps[:i]...), ps[i+1:]...)...)
			refused("one packet removed", cut, fkDigest(cut))
		}
		var subStart int
		for i, p := range ps {
			if p.Tag == 14 {
				subStart = i
				break
			}
		}
		blocks := [][]fkPacket{ps[:subStart], ps[subStart : subStart+2], ps[subStart+2:]}
		swapped := fkJoin(append(append(append([]fkPacket(nil), blocks[0]...), blocks[2]...), blocks[1]...)...)
		refused("the subkey blocks reordered", swapped, fkDigest(swapped))
		if len(ps) > 4 {
			ru := fkJoin(append([]fkPacket{ps[0], ps[3], ps[4], ps[1], ps[2]}, ps[5:]...)...)
			refused("the user ID blocks reordered", ru, fkDigest(ru))
		}
		// a whole other certificate, and a certificate of another key
		other := adqKey(t, b, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}}).k.Certificate()
		refused("a certificate of the same key with fewer user IDs", other, fkDigest(other))
		for _, ob := range fkBases(t) {
			if ob.name != b.name {
				oc := adqKey(t, ob, adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}, {adqB, []adqSig{adqPlain(11)}}}}).k.Certificate()
				refused("a certificate of another key", oc, fkDigest(oc))
			}
		}
		refused("no certificate", nil, fkDigest(nil))
		// the same certificate from the export and in its kept form: both are accepted and give one result
		fromExport, err := openpgp.MergeAdoptionExport(ak.k, ext)
		if err != nil {
			t.Fatal(err)
		}
		fromKept, err := openpgp.MergeAdoption(cert, fkDigest(cert), ext)
		if err != nil || !bytes.Equal(fromExport, fromKept) {
			t.Errorf("the kept form gives another result or is refused (%v)", err)
		}
		// an extension made by the issuer of the kept form has the same base as one of the export
		kept, err := fkReadCertificate(cert)
		if err != nil {
			t.Fatal(err)
		}
		ak2, err := openpgp.NewAdoptedIssuer(kept, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		extKept, err := openpgp.ExtendAdopted(rand.Reader, ak2, p)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := openpgp.MergeAdoptionExport(ak.k, extKept); err != nil || out == nil {
			t.Errorf("an extension of the kept form merges into the export: %v", err)
		}
		if out, err := openpgp.MergeAdoption(cert, fkDigest(cert), extKept); err != nil || out == nil {
			t.Errorf("an extension of the kept form merges into the kept form: %v", err)
		}
		if out, err := openpgp.MergeAdoptionExport(kept, ext); err != nil || out == nil {
			t.Errorf("an extension of the export merges into the kept form read as a key: %v", err)
		}
		// the held digest of another certificate is refused by the reader for the right one
		wrong := fkDigest(mc)
		if out, err := openpgp.MergeAdoption(cert, wrong, ext); !errors.Is(err, openpgp.ErrAdoptedCertificate) || out != nil {
			t.Errorf("a held digest of another certificate: %v", err)
		}
	})
}

// What Plan and Additions give is a copy: nothing that a caller changes in it reaches the extension.
func TestAdoptionExtensionPlanAndAdditionsAreDeepCopies(t *testing.T) {
	b := fkNamed(t, "p384")
	spec, _ := adqRichSpec()
	ak := adqKey(t, b, spec)
	p := adqBase(adqA, adqB, adqC)
	p.Adding = []openpgp.NewIdentity{adqNew}
	p.TemplateUserID = adqA
	p.Reasons = []openpgp.Reason{openpgp.Superseded, openpgp.Retired}
	ext := adExtend(t, ak, p)
	want := ext.Plan()
	var prefs int
	for _, s := range want.Signatures {
		prefs += len(s.Prefs) + len(s.Dropped)
	}
	if prefs == 0 {
		t.Fatal("the plan has no preference and no dropped type to change")
	}
	scribble := func(pl *openpgp.AdoptionPlan) {
		for i := range pl.Signatures {
			s := &pl.Signatures[i]
			for j := range s.Prefs {
				for k := range s.Prefs[j].Data {
					s.Prefs[j].Data[k] ^= 0xFF
				}
				s.Prefs[j].Type ^= 1
			}
			for j := range s.Dropped {
				s.Dropped[j] ^= 0xFF
			}
			s.Prefs, s.Dropped = nil, nil
			s.TBSSHA256[0] ^= 1
			s.Subject, s.Created, s.KeyFlags, s.Primary = "x", s.Created.Add(time.Hour), 0xFF, !s.Primary
		}
		pl.Signatures = pl.Signatures[:1]
		pl.End, pl.UserAttributes = time.Time{}, 99
	}
	got := ext.Plan()
	scribble(got)
	if !reflect.DeepEqual(ext.Plan(), want) {
		t.Error("changing what Plan returned changes the next Plan")
	}
	// the slices of the first copy and of the second are not one
	again := ext.Plan()
	for i := range again.Signatures {
		for j := range again.Signatures[i].Prefs {
			if len(want.Signatures[i].Prefs[j].Data) > 0 && &again.Signatures[i].Prefs[j].Data[0] == &want.Signatures[i].Prefs[j].Data[0] {
				t.Fatal("two plans share the bytes of a preference")
			}
		}
	}
	// the additions: the list, and the bytes of a signature
	adds := ext.Additions()
	sig := adds[0].Signature()
	for i := range sig {
		sig[i] ^= 0xFF
	}
	adds[0], adds[1] = nil, nil
	if a := ext.Additions(); a[0] == nil || a[1] == nil || bytes.Equal(a[0].Signature(), sig) {
		t.Error("changing the additions changes the extension")
	}
	if _, err := openpgp.MergeAdoptionExport(ak.k, ext); err != nil {
		t.Errorf("the extension does not merge after its copies were changed: %v", err)
	}
	if !reflect.DeepEqual(ext.Plan(), want) {
		t.Error("the merge changed the plan")
	}
}

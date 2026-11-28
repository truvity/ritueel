package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// adAdopt makes the adoption of the key with the parameters at the ceremony time given and merges it. With
// revoke set it also makes the compromised key revocation of the plan and returns it apart, as the adoption
// stores it.
func adAdopt(t *testing.T, ak *adKey, revoke bool, ct time.Time) (cert []byte, rev *openpgp.KeyRevocation) {
	t.Helper()
	p := adParamsAt(ct)
	ext := adExtend(t, ak, p)
	cert, err := openpgp.MergeAdoptionExport(ak.k, ext)
	if err != nil {
		t.Fatalf("MergeAdoptionExport: %v", err)
	}
	if revoke {
		planned, err := openpgp.PlanKeyRevocation(ak.k, ct, openpgp.Compromised)
		if err != nil {
			t.Fatal(err)
		}
		if rev, err = openpgp.RevokeAdoptedKey(rand.Reader, ak.a, planned); err != nil {
			t.Fatal(err)
		}
	}
	return cert, rev
}

func TestMergedAdoptionIsAFixpointAndReadsInTheLibraryWithTheNewEnd(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adMake(t, b)
		cert, _ := adAdopt(t, ak, false, adTime)
		k2, err := fkReadCertificate(cert)
		if err != nil {
			t.Fatalf("the merged certificate is not read: %v", err)
		}
		if !bytes.Equal(k2.Certificate(), cert) {
			t.Error("the merged certificate is not a fixpoint of the reader")
		}
		basis := k2.SigningBasis()
		if !basis.ExpiryAny || !basis.ExpiryAgree || !basis.ExpiryEarliest.Equal(adParams().ExpiresAt) {
			t.Errorf("the end of the key is %v (agree %v)", basis.ExpiryEarliest, basis.ExpiryAgree)
		}
		ents, err := pgp.ReadKeyRing(bytes.NewReader(cert))
		if err != nil || len(ents) != 1 {
			t.Fatalf("go-crypto: %v", err)
		}
		e := ents[0]
		if len(e.Identities) != 3 || len(e.Identities[adSecond].Revocations) != 1 || e.PrimaryIdentity().Name != adThird {
			t.Errorf("go-crypto sees %d user IDs, primary %q", len(e.Identities), e.PrimaryIdentity().Name)
		}
		if got := e.PrimaryKey.CreationTime.Add(time.Duration(*e.PrimaryIdentity().SelfSignature.KeyLifetimeSecs) * time.Second); !got.Equal(adParams().ExpiresAt) {
			t.Errorf("go-crypto reads the end %v", got)
		}
		// the packets of the old certificate are all there in order, and the user ID packet of the new one
		// stands before the first subkey
		old, now := fkSplit(t, ak.k.Certificate()), fkSplit(t, cert)
		j := 0
		for _, p := range now {
			if j < len(old) && p.Tag == old[j].Tag && bytes.Equal(p.Body, old[j].Body) {
				j++
			}
		}
		if j != len(old) {
			t.Error("a packet of the old certificate is not there in its order")
		}
		lastUID, firstSub := -1, len(now)
		for i, p := range now {
			if p.Tag == 13 {
				lastUID = i
			}
			if p.Tag == 14 && i < firstSub {
				firstSub = i
			}
		}
		if lastUID > firstSub || string(now[lastUID].Body) != adThird {
			t.Errorf("the new user ID is at %d, the first subkey at %d", lastUID, firstSub)
		}
	})
}

// What the outside verifiers say about the end of the key before and after an adoption, for a key with a
// direct-key signature and for one without.
func TestMergedAdoptionBySqvAndGpgvForBothShapesOfKey(t *testing.T) {
	for _, direct := range []bool{false, true} {
		name := "without a direct-key signature"
		if direct {
			name = "with a direct-key signature"
		}
		t.Run(name, func(t *testing.T) {
			fkEachBase(t, func(t *testing.T, b *fkBase) {
				ak := adMakeWith(t, b, adOpts{direct: direct})
				fp := ak.k.Primary.Fingerprint
				msg := []byte("a message of the person\n")
				sign := func(at time.Time) []byte {
					sig, err := openpgp.DetachedSignatureFor(rand.Reader, ak.a, at, msg)
					if err != nil {
						t.Fatal(err)
					}
					return sig
				}
				t.Run("sqv takes a signature before the new end and refuses one after it", func(t *testing.T) {
					cert, _ := adAdopt(t, ak, false, adTime)
					end := adParams().ExpiresAt
					before, after := adTime.Add(24*time.Hour), end.Add(time.Hour)
					if err := verifier.SQVVerify(t, cert, sign(before), msg, fp, end.Add(2*time.Hour)); err != nil {
						t.Errorf("sqv refuses a signature before the new end: %v", err)
					}
					if err := verifier.SQVVerify(t, cert, sign(after), msg, fp, end.Add(2*time.Hour)); err == nil {
						t.Error("sqv accepts a signature after the new end")
					}
					// the control: the key had no end before, and the old certificate takes the later signature
					if err := verifier.SQVVerify(t, ak.k.Certificate(), sign(after), msg, fp, end.Add(2*time.Hour)); err != nil {
						t.Errorf("the old certificate refuses the later signature: %v", err)
					}
				})
				t.Run("gpgv sees the new end, which is past now, and takes the old certificate", func(t *testing.T) {
					cert, _ := adAdopt(t, ak, false, adTime)
					sig := sign(adTime.Add(24 * time.Hour))
					if err := verifier.GPGVVerify(t, ak.k.Certificate(), sig, msg, fp); err != nil {
						t.Fatalf("the control does not start from an acceptance: %v", err)
					}
					status, _ := verifier.GPGVStatus(t, cert, sig, msg)
					if !hasStatus(status, "EXPKEYSIG") || !hasStatus(status, "KEYEXPIRED") {
						t.Errorf("gpgv status %q, want EXPKEYSIG after the end", status)
					}
				})
				t.Run("a key revocation that is stored apart, put right after the primary by hand", func(t *testing.T) {
					now := time.Now().UTC().Truncate(time.Second)
					ct, at := now.Add(-2*time.Hour), now.Add(-time.Hour)
					good, rev := adAdopt(t, ak, true, ct)
					sig := sign(at)
					if err := verifier.GPGVVerify(t, good, sig, msg, fp); err != nil {
						t.Fatalf("the control does not start from an acceptance: %v", err)
					}
					revoked := fkWithKeySig(t, good, rev.Signature())
					status, _ := verifier.GPGVStatus(t, revoked, sig, msg)
					if !hasStatus(status, "REVKEYSIG") {
						t.Errorf("gpgv status %q, want REVKEYSIG", status)
					}
					if err := verifier.SQVVerify(t, revoked, sig, msg, fp, now); err == nil {
						t.Error("sqv accepts a signature by a key with a compromised revocation")
					}
				})
			})
		})
	}
}

func TestMergeWithTheHeldDigestAndASubkeyRevocation(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adMake(t, b)
		cert, _ := adAdopt(t, ak, false, adTime)
		k2, err := fkReadCertificate(cert)
		if err != nil {
			t.Fatal(err)
		}
		a2, err := openpgp.NewAdoptedIssuer(k2, fkStdSigner(t, b))
		if err != nil {
			t.Fatal(err)
		}
		fp := k2.SigningBasis().Subkeys[0].Fingerprint
		planned, err := openpgp.PlanSubkeyRevocation(k2, adTime.Add(time.Hour), fp, openpgp.Superseded)
		if err != nil {
			t.Fatal(err)
		}
		rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, a2, planned)
		if err != nil {
			t.Fatal(err)
		}
		next, err := openpgp.MergeLoose(cert, fkDigest(cert), rev)
		if err != nil {
			t.Fatalf("MergeLoose: %v", err)
		}
		k3, err := fkReadCertificate(next)
		if err != nil || !k3.SigningBasis().Subkeys[slices.IndexFunc(k3.SigningBasis().Subkeys, func(s openpgp.ForeignBasisSubkey) bool { return s.Fingerprint == fp })].Revoked {
			t.Errorf("the subkey is not revoked in the merged certificate (%v)", err)
		}
		// a digest that is not the certificate's is refused before anything is read
		other := fkDigest(ak.k.Certificate())
		if out, err := openpgp.MergeLoose(cert, other, rev); !errors.Is(err, openpgp.ErrAdoptedCertificate) || out != nil {
			t.Errorf("a wrong digest: %v", err)
		}
	})
}

func TestMergeRefuses(t *testing.T) {
	ak := adMake(t, fkNamed(t, "p384"))
	ext := adExtend(t, ak, adParams())
	adds := ext.Additions()
	cert, _ := adAdopt(t, ak, false, adTime)

	refused := func(what string, out []byte, err error, kind error) {
		t.Helper()
		if !errors.Is(err, kind) || out != nil {
			t.Errorf("%s: %v (bytes returned: %v)", what, err, out != nil)
		}
	}
	// the same additions again: every packet is there already
	out, err := openpgp.MergeLoose(cert, fkDigest(cert), adds...)
	refused("the same additions twice", out, err, openpgp.ErrMerge)
	out, err = openpgp.MergeLooseExport(ak.k, adds[0], adds[0])
	refused("one addition given twice", out, err, openpgp.ErrMerge)
	out, err = openpgp.MergeLooseExport(ak.k)
	refused("no addition", out, err, openpgp.ErrParams)
	out, err = openpgp.MergeLooseExport(ak.k, nil)
	refused("a nil addition", out, err, openpgp.ErrParams)
	out, err = openpgp.MergeLooseExport(nil, adds[0])
	refused("no key", out, err, openpgp.ErrParams)
	// additions of another key: the issuer is not the primary of the certificate
	other := adMake(t, fkNamed(t, "ed25519"))
	otherExt := adExtend(t, other, adParams())
	out, err = openpgp.MergeLooseExport(ak.k, otherExt.Additions()[0])
	refused("a signature of another key", out, err, openpgp.ErrMerge)
	planned, err := openpgp.PlanSubkeyRevocation(other.k, adTime, other.k.SigningBasis().Subkeys[0].Fingerprint, openpgp.Retired)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := openpgp.RevokeAdoptedSubkey(rand.Reader, other.a, planned)
	if err != nil {
		t.Fatal(err)
	}
	out, err = openpgp.MergeLooseExport(ak.k, rev)
	refused("a subkey that the certificate does not have", out, err, openpgp.ErrMerge)

	// a key revocation is stored apart and never merged
	krPlan, err := openpgp.PlanKeyRevocation(ak.k, adTime, openpgp.Compromised)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, krPlan)
	if err != nil {
		t.Fatal(err)
	}
	out, err = openpgp.MergeLooseExport(ak.k, kr)
	refused("a key revocation", out, err, openpgp.ErrKeyRevocationNotMerged)
	out, err = openpgp.MergeLooseExport(ak.k, append(adds, kr)...)
	refused("a key revocation with the rest of an adoption", out, err, openpgp.ErrMerge)
}

// The merge of an adoption takes the whole extension and matches it to its plan one to one.
func TestMergeAdoptionMatchesTheExtensionToItsPlan(t *testing.T) {
	ak := adMakeWith(t, fkNamed(t, "p384"), adOpts{direct: true})
	ext := adExtend(t, ak, adParams())
	n := len(ext.Additions())
	if n != 4 {
		t.Fatalf("%d additions", n)
	}
	refused := func(what string, e *openpgp.Extension) {
		t.Helper()
		out, err := openpgp.MergeAdoptionExport(ak.k, e)
		if !errors.Is(err, openpgp.ErrMerge) || out != nil {
			t.Errorf("%s: %v (bytes returned: %v)", what, err, out != nil)
		}
	}
	for i, what := range []string{"a dropped self-signature", "a dropped new user ID", "a dropped direct-key signature", "a dropped retirement"} {
		refused(what, openpgp.ExtensionWithout(ext, i))
	}
	refused("two additions swapped", openpgp.ExtensionSwapped(ext, 0, 1))
	// a signature of another plan of the same key: the digest of what it signs is not the planned one
	p2 := adParams()
	p2.ExpiresAt = p2.ExpiresAt.Add(24 * time.Hour)
	ext2 := adExtend(t, ak, p2)
	// (the retirement does not carry the end, so that of the other plan is the same signature of the same content)
	for i := 0; i < n-1; i++ {
		refused("an addition of another plan", openpgp.ExtensionReplaced(ext, i, ext2.Additions()[i]))
	}
	// an addition of another key
	other := adMakeWith(t, fkNamed(t, "ed25519"), adOpts{direct: true})
	refused("an addition of another key", openpgp.ExtensionReplaced(ext, 0, adExtend(t, other, adParams()).Additions()[0]))
	// an addition of the wrong kind for its place
	refused("a retirement in the place of a self-signature", openpgp.ExtensionReplaced(ext, 0, ext.Additions()[3]))
	if out, err := openpgp.MergeAdoptionExport(ak.k, nil); !errors.Is(err, openpgp.ErrParams) || out != nil {
		t.Errorf("no extension: %v", err)
	}
	if out, err := openpgp.MergeAdoptionExport(ak.k, &openpgp.Extension{}); !errors.Is(err, openpgp.ErrParams) || out != nil {
		t.Errorf("an empty extension: %v", err)
	}
	// the whole extension merges, and again by the held digest of the result
	cert, err := openpgp.MergeAdoptionExport(ak.k, ext)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := openpgp.MergeAdoption(cert, fkDigest(cert), ext); !errors.Is(err, openpgp.ErrMerge) || out != nil {
		t.Errorf("the same extension merged into its own result: %v", err)
	}
	if out, err := openpgp.MergeAdoption(ak.k.Certificate(), fkDigest(ak.k.Certificate()), ext); err != nil || !bytes.Equal(out, cert) {
		t.Errorf("the extension merged by the digest of the export's certificate: %v", err)
	}
}

// An extension is bound to the certificate that its plan was made on. A base that also holds a live user ID that
// the plan never saw, with the end that the plan sets, would pass every other check.
func TestMergeAdoptionTakesNoOtherCertificateThanTheOneThePlanWasMadeOn(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak := adMake(t, b)
		wider := adMakeWith(t, b, adOpts{extra: true})
		if bytes.Equal(ak.k.Certificate(), wider.k.Certificate()) || ak.k.Primary.Fingerprint != wider.k.Primary.Fingerprint {
			t.Fatal("the wider key is not the same key with one more user ID")
		}
		ext := adExtend(t, ak, adParams())
		out, err := openpgp.MergeAdoptionExport(wider.k, ext)
		if !errors.Is(err, openpgp.ErrExtensionOtherCertificate) || !errors.Is(err, openpgp.ErrMerge) || out != nil {
			t.Errorf("the export of the wider key: %v", err)
		}
		cert := wider.k.Certificate()
		out, err = openpgp.MergeAdoption(cert, fkDigest(cert), ext)
		if !errors.Is(err, openpgp.ErrExtensionOtherCertificate) || out != nil {
			t.Errorf("the certificate of the wider key: %v", err)
		}
		// the refusal comes before the digest is looked at
		out, err = openpgp.MergeAdoption(cert, fkDigest(ak.k.Certificate()), ext)
		if !errors.Is(err, openpgp.ErrExtensionOtherCertificate) || out != nil {
			t.Errorf("a wrong digest of the wider key: %v", err)
		}
		// the extension made on the wider key merges into it
		if _, err := openpgp.MergeAdoptionExport(wider.k, adExtend(t, wider, adParams())); err != nil {
			t.Errorf("the extension of the wider key into the wider key: %v", err)
		}
	})
}

// The plan that an extension gives is a copy that shares nothing with it.
func TestTheExtensionPlanIsADeepCopy(t *testing.T) {
	ak := adMake(t, fkNamed(t, "p384"))
	ext := adExtend(t, ak, adParams())
	first := ext.Plan()
	n := 0
	for i := range first.Signatures {
		for j := range first.Signatures[i].Prefs {
			first.Signatures[i].Prefs[j].Data[0] ^= 0xFF
			n++
		}
		for j := range first.Signatures[i].Dropped {
			first.Signatures[i].Dropped[j] ^= 0xFF
			n++
		}
		first.Signatures[i].Prefs = nil
	}
	if n == 0 {
		t.Fatal("the plan has no preference or dropped type to change")
	}
	second := ext.Plan()
	want, err := openpgp.PlanAdoption(ak.k, adParams())
	if err != nil || !reflect.DeepEqual(second.Signatures, want.Signatures) {
		t.Errorf("a change of the copy reached the extension (%v)", err)
	}
}

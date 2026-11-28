package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// What the programs that did not build the packets say about an adopted key: sqv and gpgv (through
// internal/verifier) about signatures by the key, and go-crypto about its user IDs. Neither sqv nor gpgv names a
// user ID, so a retired user ID is seen only by the library and by the reader of the package.

// adqNowShape is the rich key adopted at a ceremony two hours ago, with a retired user ID, a new primary, a
// direct-key signature and an attribute, so that gpgv, which reads the clock, finds the key valid now.
func adqNowShape(t *testing.T, b *fkBase, reasons ...openpgp.Reason) (ak *adKey, p openpgp.AdoptionParams) {
	t.Helper()
	spec, _ := adqRichSpecLife(1 << 30)
	ak = adqKey(t, b, spec)
	now := time.Now().UTC().Truncate(time.Second)
	p = adqBase(adqA, adqB, adqC)
	p.CeremonyTime, p.ExpiresAt = now.Add(-2*time.Hour), now.Add(-2*time.Hour).AddDate(2, 0, 0)
	p.Retiring = []string{adqB}
	p.Adding = []openpgp.NewIdentity{adqNew}
	p.PrimaryUserID, p.TemplateUserID = adqN, adqA
	p.Reasons = reasons
	return ak, p
}

func TestAdoptionOutsideVerifiersSeeTheNewEndAndTheUserIDs(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		ak, p := adqNowShape(t, b)
		ext := adExtend(t, ak, p)
		cert, err := openpgp.MergeAdoptionExport(ak.k, ext)
		if err != nil {
			t.Fatal(err)
		}
		fp := ak.k.Primary.Fingerprint
		msg := []byte("a message of the holder\n")
		sign := func(at time.Time) []byte {
			sig, err := openpgp.DetachedSignatureFor(rand.Reader, ak.a, at, msg)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
		now := time.Now().UTC()
		before, after := p.CeremonyTime.Add(30*time.Minute), p.ExpiresAt.Add(time.Hour)
		old := ak.k.Certificate()
		// sqv: a signature by the key at a time before the new end, and one after it
		sqvAt := p.ExpiresAt.Add(2 * time.Hour)
		if err := verifier.SQVVerify(t, cert, sign(before), msg, fp, sqvAt); err != nil {
			t.Errorf("sqv refuses a signature before the new end: %v", err)
		}
		if err := verifier.SQVVerify(t, cert, sign(after), msg, fp, sqvAt); err == nil {
			t.Error("sqv accepts a signature after the new end")
		}
		// the old certificate is the control: it has no end, and takes the later signature
		if err := verifier.SQVVerify(t, old, sign(after), msg, fp, sqvAt); err != nil {
			t.Errorf("the old certificate refuses the later signature: %v", err)
		}
		// sqv does not name a user ID: the retired one changes nothing it says; the library does see it
		ents, err := pgp.ReadKeyRing(bytes.NewReader(cert))
		if err != nil || len(ents) != 1 {
			t.Fatalf("go-crypto: %v", err)
		}
		e := ents[0]
		if id, ok := e.Identities[adqN]; !ok || id.SelfSignature == nil || id.SelfSignature.IsPrimaryId == nil || !*id.SelfSignature.IsPrimaryId || len(id.Revocations) != 0 {
			t.Errorf("the new user ID is not there, valid and primary for go-crypto")
		}
		if id, ok := e.Identities[adqB]; !ok || len(id.Revocations) != 1 {
			t.Errorf("the retired user ID is not seen as revoked by go-crypto")
		}
		// gpgv reads the clock: the key is valid now, and the signature of an hour ago is good, with the old
		// certificate and with the new one
		recent := sign(now.Add(-time.Hour).Truncate(time.Second))
		for name, c := range map[string][]byte{"new": cert, "old": old} {
			if err := verifier.GPGVVerify(t, c, recent, msg, fp); err != nil {
				t.Errorf("gpgv refuses a recent signature with the %s certificate: %v", name, err)
			}
		}
		status, _ := verifier.GPGVStatus(t, cert, recent, msg)
		if hasStatus(status, "REVKEYSIG") || hasStatus(status, "EXPKEYSIG") || hasStatus(status, "KEYEXPIRED") || !hasStatus(status, "GOODSIG") {
			t.Errorf("gpgv status %q for the merged certificate", status)
		}
		t.Logf("MEASURE %s: gpgv status words %v", b.name, adqFirstWords(status))
		// the armoured form is read back to the same bytes, and the key is the same
		text, err := openpgp.ArmourPublicKey(cert)
		if err != nil {
			t.Fatal(err)
		}
		blk, err := armor.Decode(bytes.NewReader(text))
		if err != nil || blk.Type != "PGP PUBLIC KEY BLOCK" {
			t.Fatalf("go-crypto armour: %v", err)
		}
		if got := mustRead(t, blk.Body); !bytes.Equal(got, cert) {
			t.Error("go-crypto reads other bytes from the armoured merged certificate")
		}
		back, err := pgp.ReadArmoredKeyRing(bytes.NewReader(text))
		if err != nil || len(back) != 1 || len(back[0].Identities) != len(e.Identities) {
			t.Errorf("the armoured certificate is not read as the same key: %v", err)
		}
		// the lines are base64 of 64 characters and the CRC is the CRC-24 of the bytes
		lines := strings.Split(strings.TrimSpace(string(text)), "\n")
		raw, err := base64.StdEncoding.DecodeString(strings.Join(lines[2:len(lines)-2], ""))
		if err != nil || !bytes.Equal(raw, cert) {
			t.Errorf("the lines do not decode to the certificate: %v", err)
		}
	})
}

func adqFirstWords(lines []string) []string {
	var out []string
	for _, l := range lines {
		w, _, _ := strings.Cut(l, " ")
		out = append(out, w)
	}
	return out
}

// A key revocation that the adoption made ahead, put right after the primary by hand: what each reason says to
// the verifiers about a signature before and after it.
func TestAdoptionKeyRevocationReasonsBySqvAndGpgv(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		for _, r := range []struct {
			r    openpgp.Reason
			soft bool
		}{{openpgp.Compromised, false}, {openpgp.Superseded, true}, {openpgp.Retired, true}, {openpgp.NoReason, false}} {
			t.Run(r.r.Text, func(t *testing.T) {
				ak, p := adqNowShape(t, b, r.r)
				ext := adExtend(t, ak, p)
				good, err := openpgp.MergeAdoptionExport(ak.k, ext)
				if err != nil {
					t.Fatal(err)
				}
				planned := ext.Plan().Signatures[len(ext.Plan().Signatures)-1]
				rev, err := openpgp.RevokeAdoptedKey(rand.Reader, ak.a, planned)
				if err != nil {
					t.Fatal(err)
				}
				revoked := fkWithKeySig(t, good, rev.Signature())
				fp := ak.k.Primary.Fingerprint
				msg := []byte("a message\n")
				sign := func(at time.Time) []byte {
					s, err := openpgp.DetachedSignatureFor(rand.Reader, ak.a, at, msg)
					if err != nil {
						t.Fatal(err)
					}
					return s
				}
				early, late := p.CeremonyTime.Add(-time.Hour), p.CeremonyTime.Add(time.Hour)
				now := time.Now().UTC()
				earlyErr := verifier.SQVVerify(t, revoked, sign(early), msg, fp, now)
				lateErr := verifier.SQVVerify(t, revoked, sign(late), msg, fp, now)
				t.Logf("MEASURE %s %s: sqv before the revocation accepted=%v, after accepted=%v", b.name, r.r.Text, earlyErr == nil, lateErr == nil)
				if lateErr == nil {
					t.Error("sqv accepts a signature made after the revocation")
				}
				if r.r == openpgp.Compromised && earlyErr == nil {
					t.Error("sqv accepts a signature made before a compromised revocation")
				}
				if r.soft && earlyErr != nil {
					t.Errorf("sqv refuses a signature made before a soft revocation: %v", earlyErr)
				}
				// the merged certificate without the revocation is the control
				if err := verifier.SQVVerify(t, good, sign(early), msg, fp, now); err != nil {
					t.Errorf("the control is refused: %v", err)
				}
				status, _ := verifier.GPGVStatus(t, revoked, sign(early), msg)
				t.Logf("MEASURE %s %s: gpgv status words %v", b.name, r.r.Text, adqFirstWords(status))
				if r.r == openpgp.Compromised && !hasStatus(status, "REVKEYSIG") {
					t.Errorf("gpgv status %q, want REVKEYSIG", status)
				}
			})
		}
	})
}

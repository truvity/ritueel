package ceremony_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/verifier"
)

// The make step with the real store: the key file and the revocation files of the passphrase mode, under one new
// passphrase, and the certificate that comes out. Each real save of a key file costs about a second (scrypt), so the
// whole step runs once for a key of P-384 and once for one of RSA-4096.

// mgCapture is the software store that keeps the key it opened, so that a test sees that the step closed it.
type mgCapture struct {
	*software.Store
	key *software.AdoptedKey
}

func (c *mgCapture) OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error) {
	k, err := c.Store.OpenAdopted(ctx, label, want)
	c.key = k
	return k, err
}

func TestMakeAdoptionP384KeepsTheKeyAndMakesTheCertificate(t *testing.T) {
	mgMakeWhole(t, exporttest.P384, true)
}

func TestMakeAdoptionRSA4096KeepsTheKeyAndMakesTheCertificate(t *testing.T) {
	mgMakeWhole(t, exporttest.RSA4096, false)
}

func mgMakeWhole(t *testing.T, algo exporttest.Algorithm, protect bool) {
	f := mgFixture(t, algo, protect)
	exportSum := sha256.Sum256(f.export)
	v := f.verify(t)
	bundle, keys := mgDirs(t)
	src := &mgSource{}
	st := &mgCapture{Store: mgSessionStore(t, bundle, keys, src)}
	tr := newMgTrace()
	made, err := ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: mgEnv(), Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: tr})
	if err != nil {
		t.Fatalf("MakeAdoption: %v", err)
	}
	p := f.plan
	if st.key == nil || st.key.Public() != nil {
		t.Error("the key that the store opened was not closed")
	}
	// the key file and one file for each reason stand in the key directory, and nothing else
	wantFiles := []string{"A.openpgp.key.age", "A.revocation.compromised.pgp.age", "A.revocation.superseded.pgp.age"}
	if got := mgFiles(t, keys); strings.Join(got, ",") != strings.Join(wantFiles, ",") {
		t.Errorf("the key directory holds %v, want %v", got, wantFiles)
	}
	if got := mgFiles(t, bundle); len(got) != 0 {
		t.Errorf("the step wrote into the bundle: %v", got)
	}
	// the passphrase of the exported file was asked when it is protected, and the new one for every write
	if (src.asked[software.Import] > 0) != protect || src.asked[software.Choose] != 1 || src.asked[software.KeyFile] != 0 {
		t.Errorf("asked: %v", src.asked)
	}
	// the key file and the revocations open with the new passphrase, and nothing else is needed
	reopen := mgStore(t, bundle, keys, &mgSource{})
	key, err := reopen.OpenAdopted(context.Background(), "A", mgExpect(t, f))
	if err != nil {
		t.Fatalf("the key file does not open with the new passphrase: %v", err)
	}
	defer func() { _ = key.Close() }()
	if len(made.Revocations) != 2 || made.Revocations[0].Reason != "compromised" || made.Revocations[1].Reason != "superseded" {
		t.Fatalf("revocations: %+v", made.Revocations)
	}
	for _, r := range made.Revocations {
		got, err := reopen.ReadRevocation(context.Background(), "A", r.Reason)
		if err != nil || hex.EncodeToString(mgSum(got)) != r.SHA256 {
			t.Errorf("the stored revocation %s: %v", r.Reason, err)
		}
	}
	// the certificate reads back as a later ceremony reads it, with the new end
	rk, err := openpgp.ReadForeignCertificate(made.Certificate, mgHeld(t, made.CertificateSHA256))
	if err != nil {
		t.Fatalf("the certificate does not read back: %v", err)
	}
	b := rk.SigningBasis()
	if !b.ExpiryEarliest.Equal(aoUntilTime()) || !b.ExpiryAgree || b.Revoked || rk.Primary.Fingerprint != f.key.Fingerprint {
		t.Errorf("the certificate: end %v, agree %v, revoked %v", b.ExpiryEarliest, b.ExpiryAgree, b.Revoked)
	}
	var live, retired int
	for _, u := range b.UserIDs {
		if u.Revoked {
			retired++
		} else {
			live++
		}
	}
	if live != 2 || retired != 1 || len(b.Subkeys) != 2 {
		t.Errorf("user IDs: %d live, %d retired; %d subkeys", live, retired, len(b.Subkeys))
	}
	if made.CertificateSHA256 != hex.EncodeToString(mgSum(made.Certificate)) || !bytes.Contains(made.Armoured, []byte("BEGIN PGP PUBLIC KEY BLOCK")) {
		t.Error("the digest or the armoured form of the certificate")
	}
	// the journal holds one line for each signature of the plan, in order, with the key's fingerprint
	if tr.births.count() != 0 || tr.sigs.count() != len(p.AdoptSignatures) || len(made.Journal.Lines) != len(p.AdoptSignatures) {
		t.Fatalf("journal: %d birth lines, %d signature lines, want none and %d", tr.births.count(), tr.sigs.count(), len(p.AdoptSignatures))
	}
	for i, raw := range tr.sigs.lines {
		l, err := files.ReadSignatureLine(raw)
		s := p.AdoptSignatures[i]
		if err != nil || l.N != s.N || l.Kind != s.Kind || l.Key != f.key.Fingerprint || made.Signatures[i].SignatureSHA256 != l.SignatureSHA256 {
			t.Errorf("line %d: %v %+v", i+1, err, l)
		}
	}
	// nothing secret is in what came back: not a passphrase, and the exported file is as it was
	for _, secret := range []string{mgNewPass, mgExportPass} {
		for _, line := range tr.sigs.lines {
			if bytes.Contains(line, []byte(secret)) {
				t.Error("a passphrase is in a journal line")
			}
		}
		if bytes.Contains(made.Certificate, []byte(secret)) || bytes.Contains(made.Armoured, []byte(secret)) {
			t.Error("a passphrase is in the certificate")
		}
	}
	if sha256.Sum256(f.export) != exportSum {
		t.Error("the exported file changed")
	}
	// what sqv says, which did not build the packets: a signature of the KEPT key before the new end is good with the
	// new certificate, and one after the new end is not
	msg := []byte("a message of the holder\n")
	end := aoUntilTime()
	before, after := aoClock.Add(time.Hour), end.Add(time.Hour)
	if err := verifier.SQVVerify(t, made.Certificate, mgDetached(t, key, f.key.Fingerprint, before, msg), msg, f.key.Fingerprint, end.Add(2*time.Hour)); err != nil {
		t.Errorf("sqv refuses a signature of the kept key before the new end: %v", err)
	}
	if err := verifier.SQVVerify(t, made.Certificate, mgDetached(t, key, f.key.Fingerprint, after, msg), msg, f.key.Fingerprint, end.Add(2*time.Hour)); err == nil {
		t.Error("sqv accepts a signature after the new end")
	}
	// a plan is made once
	_, err = ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: mgEnv(), Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
	var mk *ceremony.MakeError
	if err == nil || !asMakeError(err, &mk) || mk.Step != "input" {
		t.Errorf("a second make of the same plan: %v", err)
	}
	if got := mgFiles(t, keys); len(got) != 3 {
		t.Errorf("the key directory holds %v after the second make", got)
	}
}

func mgSum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func mgHeld(t testing.TB, digest string) openpgp.HeldDigest {
	t.Helper()
	h, err := openpgp.ParseHeldDigest(digest)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

//go:build linux

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// quSwapCertificate puts into the trust set of the bundle another certificate of the same key, as the reader writes it from an
// export that is revoked or not and that ends at the end of the adopted key or has no end, with the armoured form, the folder name
// and the record all agreeing, so that the history is clean and the bundle says what that certificate says.
func quSwapCertificate(t *testing.T, c *quCase, fx *quFx, revoked, ends bool) {
	t.Helper()
	pgpPath, _ := quTrust(t, c.bundle)
	end, err := time.Parse(time.RFC3339, rcEnd)
	if err != nil {
		t.Fatal(err)
	}
	var life time.Duration
	if ends {
		life = end.Sub(exporttest.Epoch)
	}
	k := exporttest.Make(t, exporttest.Spec{
		Variant: 0, Revoked: revoked, EndsAfter: life,
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}},
		Subkeys:    exporttest.EncryptionAndSigning,
	})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	cert := fk.Certificate()
	fk.Wipe()
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	digest := files.Digest(cert)
	oldDir := filepath.Dir(pgpPath)
	newDir := filepath.Join(filepath.Dir(oldDir), "1-"+digest[:8])
	if err := os.Rename(oldDir, newDir); err != nil {
		t.Fatal(err)
	}
	fp := fx.fingerprint
	quWrite(t, filepath.Join(newDir, fp+".pgp"), cert)
	quWrite(t, filepath.Join(newDir, fp+".asc"), armoured)
	rp := quRecordPath(t, c.bundle)
	rec, err := files.ReadRecord(quRead(t, rp))
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range rec.Artifacts {
		switch {
		case strings.HasSuffix(a.Path, ".pgp") && strings.HasPrefix(a.Path, "trust/"):
			rec.Artifacts[i].Path, rec.Artifacts[i].SHA256 = "trust/1-"+digest[:8]+"/"+fp+".pgp", digest
		case strings.HasSuffix(a.Path, ".asc") && strings.HasPrefix(a.Path, "trust/"):
			rec.Artifacts[i].Path, rec.Artifacts[i].SHA256 = "trust/1-"+digest[:8]+"/"+fp+".asc", files.Digest(armoured)
		}
	}
	rb, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, rp, rb)
}

// D. The clock, which the command takes from its environment: the end of the key is 2029-11-20T00:00:00Z, and a key whose end is
// less than 30 days from now (the end itself counts) does not pass; 30 days to the second does. A key that is revoked does not
// pass, and an attempt that is open does not pass.
func quClock(t *testing.T, fx *quFixtures) {
	end, err := time.Parse(time.RFC3339, rcEnd)
	if err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	cases := []struct {
		name  string
		now   time.Time
		words string // "" for a pass
	}{
		{"a year before the end", end.Add(-365 * day), ""},
		{"31 days before the end", end.Add(-31 * day), ""},
		{"30 days and one second before the end", end.Add(-30*day - time.Second), ""},
		{"exactly 30 days before the end", end.Add(-30 * day), ""},
		{"30 days less one second before the end", end.Add(-30*day + time.Second), "the key ends on 2029-11-20, within 30 days"},
		{"29 days before the end", end.Add(-29 * day), "the key ends on 2029-11-20, within 30 days"},
		{"one day before the end", end.Add(-day), "the key ends on 2029-11-20, within 30 days"},
		{"one second before the end", end.Add(-time.Second), "the key ends on 2029-11-20, within 30 days"},
		{"at the end", end, "the key ended on 2029-11-20"},
		{"one second after the end", end.Add(time.Second), "the key ended on 2029-11-20"},
		{"a year after the end", end.Add(365 * day), "the key ended on 2029-11-20"},
	}
	// The step 4 is judged from the certificate and the clock alone. Every boundary is run on a copy whose key directory holds no sealed file, so that the
	// steps 5 and 6 fail at once and no derivation of the passphrase is paid, and the step 4 is held (its result and its words); the whole copy is run for
	// a pass and for a failure of the step 4, where the other steps are held not to depend on the clock.
	whole := map[string]bool{"a year before the end": true, "one day before the end": true}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := fx.main.clone(t)
			call := qtNewCall()
			call.Now = tc.now
			if !whole[tc.name] {
				for _, name := range []string{quKeyFile, quRevComp, quRevSupe} {
					if err := os.Remove(filepath.Join(c.keys, name)); err != nil {
						t.Fatal(err)
					}
				}
				r := c.jsonCall(call, adNewPass, quAccept23...)
				ok := r.res.code == ExitRefused && r.results[0] == quPassed && r.results[4] == quFailed && r.results[5] == quFailed
				if tc.words == "" {
					ok = ok && r.results[3] == quPassed
				} else {
					ok = ok && r.results[3] == quFailed && r.reasons[3] == tc.words && strings.Contains(r.codes, "key-ending")
				}
				if !ok {
					t.Errorf("(%d) %v %q %s", int(r.res.code), r.results, r.reasons[3], r.codes)
				}
				return
			}
			r := c.jsonCall(call, adNewPass, quAccept23...)
			if tc.words == "" {
				r.want(t, ExitOK, quAllOK, quNoCodes)
				return
			}
			r.want(t, ExitRefused, quFail(4), "[key-ending]")
			if r.reasons[3] != tc.words {
				t.Errorf("the words are %q, want %q", r.reasons[3], tc.words)
			}
			// the other steps do not depend on the clock
			quWords(t, c, tc.name, append(r.reasons[:], r.res.stderr)...)
		})
	}

	t.Run("a key that is revoked", func(t *testing.T) {
		c := fx.main.clone(t)
		quSwapCertificate(t, c, fx.main, true, true)
		if h := c.do(nil, "--dir", c.bundle, "check", "history"); h.code != ExitOK {
			t.Fatalf("check history: %d %s %s", int(h.code), h.stdout, h.stderr)
		}
		r := c.json(adNewPass)
		if r.results[0] != quPassed {
			t.Fatalf("the history of the bundle with the revoked certificate: %v %q", r.results, r.reasons)
		}
		r.want(t, ExitRefused, quFail(4), "[key-ending]")
		if r.reasons[3] != "the key is revoked" {
			t.Errorf("the words are %q", r.reasons[3])
		}
	})
	t.Run("an attempt that is open, and the key ends too", func(t *testing.T) {
		c := fx.main.clone(t)
		b := quRead(t, filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "attempt.json"))
		if err := os.MkdirAll(filepath.Join(c.bundle, "history", "20261121T000000Z-apply"), 0o755); err != nil {
			t.Fatal(err)
		}
		quWrite(t, filepath.Join(c.bundle, "history", "20261121T000000Z-apply", "attempt.json"), b)
		call := qtNewCall()
		call.Now = end.Add(-day)
		r := c.jsonCall(call, adNewPass, quAccept23...)
		r.want(t, ExitRefused, quFail(4), "[attempt-open key-ending]")
		if want := "1 ceremony attempt is open: no record settles it; the key ends on 2029-11-20, within 30 days"; r.reasons[3] != want {
			t.Errorf("the words are %q, want %q", r.reasons[3], want)
		}
		_ = fmt.Sprint
	})
}

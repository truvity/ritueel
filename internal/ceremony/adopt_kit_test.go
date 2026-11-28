package ceremony_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The kit of the tests of the plan of an adoption. Every key is made at run time by the test support package
// exporttest; the names of the helpers start with ao.

const (
	aoPersonName = "Quokka Tester"
	aoPersonAddr = "quokka@example.org"
	aoPerson     = aoPersonName + " <" + aoPersonAddr + ">"
	aoUntil      = "2029-11-26"
)

// aoClock is the ceremony time of the tests: well after the signatures of the keys that exporttest makes.
var aoClock = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

var aoProgram = buildinfo.Program{Version: "v0.0.0-test", OSArch: "linux/amd64", SHA256: strings.Repeat("cd", 32)}

const aoSettings = `version: 1
kind: personal
person:
  name: Quokka Tester
  address: quokka@example.org
policy:
  stores: [openpgp-card]
  min_firmware: 5.7.0
  pin_policy: [once]
  require_name_constraints: true
  validity_months: 13
`

// aoRoot is the wanted root file of a person who adopts the key with the fingerprint fp, with extra lines after
// the keys (an encryption switch and the revocation reasons, for one).
func aoRoot(fp string, extra string) string {
	return fmt.Sprintf("version: 1\nkind: openpgp\nencryption: false\n%skeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: %q}\n", extra, fp, aoUntil)
}

// aoFiles is the file set of a personal bundle that adopts the key fp.
func aoFiles(fp string) map[string]string {
	return map[string]string{"ritueel.yaml": aoSettings, "want/roots/openpgp.yaml": aoRoot(fp, "")}
}

// aoSpec is a key with the person's own user ID alone.
func aoSpec(ids ...exporttest.Identity) exporttest.Spec {
	if len(ids) == 0 {
		ids = []exporttest.Identity{{Name: aoPersonName, Email: aoPersonAddr}}
	}
	return exporttest.Spec{Identities: ids, Subkeys: exporttest.EncryptionAndSigning}
}

func aoClockEnv() ceremony.Env {
	return ceremony.Env{Now: func() time.Time { return aoClock }, Self: func() (buildinfo.Program, error) { return aoProgram, nil }}
}

// aoFind runs Find on the files, with the clock of the tests.
func aoFind(t testing.TB, files map[string]string) (*ceremony.Found, string, error) {
	t.Helper()
	dir := pfWrite(t, files)
	f, err := ceremony.Find(context.Background(), ceremony.FindInput{FS: pfOpen(t, dir), Now: aoClockEnv().Now})
	return f, dir, err
}

// aoMustFind is Find that must find the adoption.
func aoMustFind(t testing.TB, files map[string]string) *ceremony.Found {
	t.Helper()
	f, _, err := aoFind(t, files)
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if !f.Adopts() {
		t.Fatalf("Find found %+v, want the adoption", f.Applies)
	}
	return f
}

// aoPlan makes the plan of the files and the export, and fails when it is refused.
func aoPlan(t testing.TB, files map[string]string, export []byte) *ceremony.PlanOut {
	t.Helper()
	p, err := ceremony.MakeAdoptionPlan(aoMustFind(t, files), export, aoClockEnv())
	if err != nil {
		t.Fatalf("MakeAdoptionPlan: %v", err)
	}
	return p
}

// ceremonyDigest is the SHA-256 of a text in lower-case hexadecimal.
func ceremonyDigest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// aoUntilTime is the new end that the wanted file asks for.
func aoUntilTime() time.Time { return time.Date(2029, 11, 26, 0, 0, 0, 0, time.UTC) }

// groupedFP is a fingerprint in capitals, in groups of four with two spaces in the middle.
func groupedFP(fp string) string {
	up := strings.ToUpper(fp)
	var parts []string
	for i := 0; i < len(up); i += 4 {
		parts = append(parts, up[i:i+4])
	}
	return strings.Join(parts[:5], " ") + "  " + strings.Join(parts[5:], " ")
}

// aoWantRefusal fails unless err is a refusal (exit code 3) with the one reason code, whose text holds every word
// of words, says that nothing was written and is printable ASCII.
func aoWantRefusal(t testing.TB, err error, code string, words ...string) {
	t.Helper()
	var refused *ceremony.RefusedError
	if !errors.As(err, &refused) || len(refused.Reasons) != 1 || refused.Reasons[0] != code {
		t.Fatalf("err = %v (%s), want the refusal %s", err, pfKind(err), code)
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the refusal %s lacks %q: %v", code, w, err)
		}
	}
	if !strings.HasSuffix(err.Error(), "nothing was written") || !pfPrintable(err.Error()) {
		t.Errorf("the refusal %s: %v", code, err)
	}
}

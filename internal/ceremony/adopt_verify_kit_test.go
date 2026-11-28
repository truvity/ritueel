package ceremony_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/wanted"
)

// The kit of the tests of the verification of a saved plan of an adoption, and of the make step after it. The names
// start with mg.

const mgExportPass = "export passphrase of the test"

// mgFix is an adoption that is planned: the key, the wanted files, the export and the plan.
type mgFix struct {
	key    *exporttest.Key
	files  map[string]string
	export []byte
	plan   *ceremony.PlanOut
}

// mgUsers are the wanted user IDs: one added and one retired.
const mgUsers = "  - {name: Newer Name, address: newer@example.org}\n  - {name: Old Name, address: old@example.org, retire: true}\n"

// mgFixture makes the key of an algorithm with the person's user ID and an old one, protected by mgExportPass when
// protect is set, and plans its adoption: the person's user ID is kept, a new one is added and the old one retired.
func mgFixture(t testing.TB, algo exporttest.Algorithm, protect bool) *mgFix {
	t.Helper()
	spec := aoSpec(exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}, exporttest.Identity{Name: "Old Name", Email: "old@example.org"})
	spec.Algorithm = algo
	if protect {
		spec.Passphrase = mgExportPass
	}
	k := exporttest.Make(t, spec)
	files := aoWithUsers(k.Fingerprint, mgUsers)
	return &mgFix{key: k, files: files, export: k.File, plan: aoPlan(t, files, k.File)}
}

// copies are the copies of the wanted files that the plan folder would hold.
func (f *mgFix) copies() []wanted.File {
	var out []wanted.File
	for _, l := range f.plan.Wanted {
		data := []byte(f.files[l.Path])
		sum := sha256.Sum256(data)
		out = append(out, wanted.File{Path: l.Path, Data: data, SHA256: hex.EncodeToString(sum[:])})
	}
	return out
}

// mgEnv is the clock of the run: ten minutes after the ceremony time of the plan.
func mgEnv() ceremony.Env {
	return ceremony.Env{Now: func() time.Time { return aoClock.Add(10 * time.Minute) }}
}

// verify verifies the plan with the export and the copies.
func (f *mgFix) verify(t testing.TB) *ceremony.VerifiedAdoption {
	t.Helper()
	v, err := ceremony.VerifyAdoptionPlan(f.plan, f.export, f.copies(), f.plan.LeavesOut, mgEnv())
	if err != nil {
		t.Fatalf("VerifyAdoptionPlan: %v", err)
	}
	t.Cleanup(v.Wipe)
	return v
}

package ceremony_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/wanted"
)

// The kit of the tests of the verification and of the make step of an adoption that are written from the brief of
// the quality checks. The names of the helpers start with qm.

// The passphrases of the tests: the one that the export is protected with, and the one that the key file and the
// stored revocations get.
const (
	qmExportPass = "the export passphrase of qm"
	qmNewPass    = "a different phrase for the kept key"
)

// qmCase is one adoption that the tests plan: a key, the wanted files and what the export is protected with.
type qmCase struct {
	name    string
	algo    exporttest.Algorithm
	protect bool
	ids     []exporttest.Identity
	mod     func(*exporttest.Spec)
	files   func(fp string) map[string]string
}

// qmFix is a case that was planned.
type qmFix struct {
	c      qmCase
	key    *exporttest.Key
	files  map[string]string
	export []byte
	plan   *ceremony.PlanOut
}

var (
	qmPerson = exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	qmOld    = exporttest.Identity{Name: "Old Name", Email: "old@example.org"}
)

const qmUsersAddRetire = "  - {name: Newer Name, address: newer@example.org}\n  - {name: Old Name, address: old@example.org, retire: true}\n"

// qmCases are the good plans: the three key types, user IDs that are kept, added and retired, two reasons and four, a
// protected and an unprotected export, a key with a direct-key signature, and a key whose source is a weak signature.
func qmCases() []qmCase {
	return []qmCase{
		{
			name: "p384-protected-keep-add-retire", algo: exporttest.P384, protect: true,
			ids:   []exporttest.Identity{qmPerson, qmOld},
			files: func(fp string) map[string]string { return aoWithUsers(fp, qmUsersAddRetire) },
		},
		{
			name: "rsa4096-unprotected-keep-only-four-reasons", algo: exporttest.RSA4096, protect: false,
			ids: []exporttest.Identity{qmPerson},
			files: func(fp string) map[string]string {
				f := aoFiles(fp)
				f["want/roots/openpgp.yaml"] = aoRoot(fp, "revocation_reasons: [retired, no-reason]\n")
				return f
			},
		},
		{
			name: "ed25519-unprotected-add-only", algo: exporttest.Ed25519, protect: false,
			ids: []exporttest.Identity{qmPerson, {Name: "Other One", Email: "other@example.org"}},
			files: func(fp string) map[string]string {
				return aoWithUsers(fp, "  - {name: Third One, address: third@example.org}\n")
			},
		},
		{
			name: "p384-direct-key-protected", algo: exporttest.P384, protect: true,
			ids:   []exporttest.Identity{qmPerson, qmOld},
			mod:   func(s *exporttest.Spec) { s.DirectKey = true },
			files: func(fp string) map[string]string { return aoWithUsers(fp, qmUsersAddRetire) },
		},
		{
			name: "p384-weak-source-expired-key", algo: exporttest.P384, protect: false,
			ids:   []exporttest.Identity{qmPerson, {Name: "Weak One", Email: "weak@example.org", Weak: true}},
			mod:   func(s *exporttest.Spec) { s.EndsAfter = 720 * 24 * time.Hour },
			files: aoFiles,
		},
		{
			name: "p384-leaves-out-delegation-and-encryption", algo: exporttest.P384, protect: false,
			ids: []exporttest.Identity{qmPerson},
			files: func(fp string) map[string]string {
				f := aoFiles(fp)
				f["want/roots/openpgp.yaml"] = strings.Replace(f["want/roots/openpgp.yaml"], "encryption: false", "encryption: true", 1)
				f["want/cards/day-ana.yaml"] = pnCard
				f["want/delegations/daily.yaml"] = pnSign
				return f
			},
		},
	}
}

// qmBuild plans a case.
func qmBuild(t testing.TB, c qmCase) *qmFix {
	t.Helper()
	spec := aoSpec(c.ids...)
	spec.Algorithm = c.algo
	if c.protect {
		spec.Passphrase = qmExportPass
	}
	if c.mod != nil {
		c.mod(&spec)
	}
	k := exporttest.Make(t, spec)
	files := c.files(k.Fingerprint)
	return &qmFix{c: c, key: k, files: files, export: k.File, plan: aoPlan(t, files, k.File)}
}

// qmDefault is the plan that most tests use: a P-384 key, protected, one user ID kept, one added and one retired.
func qmDefault(t testing.TB) *qmFix { return qmBuild(t, qmCases()[0]) }

// copies are the copies of the wanted files that the plan folder holds.
func (f *qmFix) copies() []wanted.File {
	var out []wanted.File
	for _, l := range f.plan.Wanted {
		data := []byte(f.files[l.Path])
		sum := sha256.Sum256(data)
		out = append(out, wanted.File{Path: l.Path, Data: data, SHA256: hex.EncodeToString(sum[:])})
	}
	return out
}

func qmClock(at time.Time) ceremony.Env { return ceremony.Env{Now: func() time.Time { return at }} }

// qmAfter is a clock a little after the ceremony time of the plan.
func qmAfter(f *qmFix) ceremony.Env { return qmClock(f.plan.Time.Add(10 * time.Minute)) }

// verify verifies the plan of the fixture at the clock, with its own export and copies.
func (f *qmFix) verify(at time.Time) (*ceremony.VerifiedAdoption, error) {
	return qmVA(f, f.plan, f.export, f.copies(), qmClock(at))
}

// mustVerify verifies the plan and wipes the value at the end of the test.
func (f *qmFix) mustVerify(t testing.TB) *ceremony.VerifiedAdoption {
	t.Helper()
	v, err := qmVA(f, f.plan, f.export, f.copies(), qmAfter(f))
	if err != nil {
		t.Fatalf("VerifyAdoptionPlan: %v", err)
	}
	t.Cleanup(v.Wipe)
	return v
}

// qmUserIDWords are the names and addresses of the user IDs of the cases: the text of a refusal must show none of them.
var qmUserIDWords = []string{
	"Quokka", "quokka@", "Old Name", "old@example", "Newer", "newer@example", "Other One", "other@example", "Third One", "third@example",
	"Weak One", "weak@example",
}

// qmNoUserID fails when a text shows the text of a user ID.
func qmNoUserID(t testing.TB, text string) {
	t.Helper()
	for _, w := range qmUserIDWords {
		if strings.Contains(text, w) {
			t.Errorf("a refusal shows a part of a user ID (%q): %s", w, text)
		}
	}
}

// qmRefusal fails unless err is a refusal with one of the reason codes. It returns the text.
func qmRefusal(t testing.TB, err error, codes ...string) string {
	t.Helper()
	var r *ceremony.RefusedError
	if !errors.As(err, &r) || len(r.Reasons) != 1 {
		t.Fatalf("err = %v, want a refusal with one of %v", err, codes)
	}
	ok := false
	for _, c := range codes {
		ok = ok || r.Reasons[0] == c
	}
	if !ok {
		t.Fatalf("the reason is %s, want one of %v: %v", r.Reasons[0], codes, err)
	}
	if !strings.HasSuffix(err.Error(), "nothing was written") || !pfPrintable(err.Error()) {
		t.Errorf("the refusal is not whole and printable: %v", err)
	}
	qmNoUserID(t, err.Error())
	return err.Error()
}

// ---- the files that a run leaves

// qmSnap is a listing of a folder: every path with the digest of its bytes, a link, a folder or another kind.
func qmSnap(t testing.TB, dir string) map[string]string { return tree(t, dir) }

// qmSame fails when the two listings differ.
func qmSame(t testing.TB, what string, before, after map[string]string) {
	t.Helper()
	sameTree(t, what, before, after)
}

// qmWorld is a parent folder with the places of an adoption run: the bundle, the key directory (with a file of
// another kind that stands there already), the plan folder (the plan and the copies of the wanted files) and the
// folder of the exported file.
type qmWorld struct {
	parent, bundle, keys, plan, exportDir string
	exportPath                            string
}

func qmMakeWorld(t testing.TB, f *qmFix) *qmWorld {
	t.Helper()
	parent := t.TempDir()
	w := &qmWorld{parent: parent}
	w.bundle, w.keys, w.plan, w.exportDir = filepath.Join(parent, "bundle"), filepath.Join(parent, "keys"), filepath.Join(parent, "plan"), filepath.Join(parent, "export")
	for _, d := range []string{w.bundle, w.keys, w.plan, w.exportDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	w.exportPath = filepath.Join(w.exportDir, "my-secret-key-export.bin")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(w.exportPath, f.export, 0o600))
	must(os.WriteFile(filepath.Join(w.plan, "plan.json"), f.plan.JSON, 0o600))
	for _, c := range f.copies() {
		p := filepath.Join(w.plan, "wanted", filepath.FromSlash(c.Path))
		must(os.MkdirAll(filepath.Dir(p), 0o700))
		must(os.WriteFile(p, c.Data, 0o600))
	}
	must(os.WriteFile(filepath.Join(w.keys, "notes.txt"), []byte("not a key file"), 0o600))
	return w
}

// ---- the source of passphrases

// ---- the journals

// ---- the context that ends after a number of asks

// ---- the store that keeps files in a key directory and fails where the test says

func qmDigest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// qmVA is VerifyAdoptionPlan with what the find step gives at the run: the entries that the plan leaves out.
func qmVA(f *qmFix, p *ceremony.PlanOut, export []byte, copies []wanted.File, env ceremony.Env) (*ceremony.VerifiedAdoption, error) {
	return ceremony.VerifyAdoptionPlan(p, export, copies, f.plan.LeavesOut, env)
}

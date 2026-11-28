package ceremony_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/wanted"
)

// The kit of the tests of the adoptions of several kinds: made once for the test binary, with the fake store that opens
// a real key file, for the three kinds of key that the support package makes, with user IDs that are kept, added and
// retired, with and without a direct-key signature and with two and four reasons of revocation. The names start with qr.

// qrCfg is one adoption to make.
type qrCfg struct {
	name   string
	algo   exporttest.Algorithm
	direct bool
	// ids are the user IDs that the export holds, the person's first; users are the lines of want/openpgp.yaml.
	ids   []exporttest.Identity
	users string
	// reasons is the line of revocation_reasons of the wanted root file, or "".
	reasons string
}

var (
	qrPerson = exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	qrOld    = exporttest.Identity{Name: "Old Name", Email: "old@example.org"}
	qrOther  = exporttest.Identity{Name: "Third Name", Email: "third@example.org"}

	qrFour = "revocation_reasons: [retired, no-reason]\n"
)

// qrCfgs are the adoptions that the tests of the artifacts, the journals, the record and the history run over.
var qrCfgs = []qrCfg{
	{name: "p384 the person's user ID kept", algo: exporttest.P384, ids: []exporttest.Identity{qrPerson}},
	{name: "p384 kept, added and retired, a direct-key signature, four reasons", algo: exporttest.P384, direct: true, reasons: qrFour,
		ids: []exporttest.Identity{qrPerson, qrOld, qrOther}, users: mgUsers},
	{name: "p384 kept, added and retired", algo: exporttest.P384, ids: []exporttest.Identity{qrPerson, qrOld}, users: mgUsers},
	{name: "rsa 4096 kept and added", algo: exporttest.RSA4096, ids: []exporttest.Identity{qrPerson},
		users: "  - {name: Newer Name, address: newer@example.org}\n"},
	{name: "ed25519 kept and retired, four reasons", algo: exporttest.Ed25519, reasons: qrFour, ids: []exporttest.Identity{qrPerson, qrOld},
		users: "  - {name: Old Name, address: old@example.org, retire: true}\n"},
	{name: "p384 a direct-key signature, the person's user ID kept", algo: exporttest.P384, direct: true, ids: []exporttest.Identity{qrPerson}},
}

// qrAdoption is an adoption that was made.
type qrAdoption struct {
	cfg qrCfg
	*aaMadeOnce
	// revs are the revocation packets that the fake store kept, by reason.
	revs map[string][]byte
}

var (
	qrMu    sync.Mutex
	qrCache = map[string]*qrAdoption{}
)

// qrMade returns the adoption of the configuration at i, made once.
func qrMade(t testing.TB, i int) *qrAdoption {
	t.Helper()
	qrMu.Lock()
	defer qrMu.Unlock()
	c := qrCfgs[i]
	if q, ok := qrCache[c.name]; ok {
		return q
	}
	spec := exporttest.Spec{Algorithm: c.algo, Identities: c.ids, Subkeys: exporttest.EncryptionAndSigning, DirectKey: c.direct}
	k := exporttest.Make(t, spec)
	fs := aoFiles(k.Fingerprint)
	if c.users != "" {
		fs = aoWithUsers(k.Fingerprint, c.users)
	}
	fs["want/roots/openpgp.yaml"] = aoRoot(k.Fingerprint, c.reasons)
	plan := aoPlan(t, fs, k.File)
	var copies []wanted.File
	for _, l := range plan.Wanted {
		data := []byte(fs[l.Path])
		sum := sha256.Sum256(data)
		copies = append(copies, wanted.File{Path: l.Path, Data: data, SHA256: hex.EncodeToString(sum[:])})
	}
	v, err := ceremony.VerifyAdoptionPlan(plan, k.File, copies, plan.LeavesOut, mgEnv())
	if err != nil {
		t.Fatalf("%s: VerifyAdoptionPlan: %v", c.name, err)
	}
	fake, ctx := qrFakeFor(t, c.algo)
	made, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: plan.SHA256, Label: "A", Trace: newMgTrace()})
	if err != nil {
		t.Fatalf("%s: MakeAdoption: %v", c.name, err)
	}
	q := &qrAdoption{cfg: c, aaMadeOnce: &aaMadeOnce{plan: plan, made: made, copies: copies}, revs: fake.revs}
	qrCache[c.name] = q
	return q
}

var (
	qrKeptMu    sync.Mutex
	qrKeptFiles = map[exporttest.Algorithm][]byte{}
)

// qrKeptKeyFile keeps the key of an algorithm in a key file, once for the test binary: scrypt makes each real save take
// about a second. The key of the file is the key that exporttest makes for the algorithm, whatever its user IDs.
func qrKeptKeyFile(t testing.TB, algo exporttest.Algorithm) []byte {
	t.Helper()
	if algo == exporttest.P384 {
		return mgKeptKeyFile(t)
	}
	qrKeptMu.Lock()
	defer qrKeptMu.Unlock()
	if b, ok := qrKeptFiles[algo]; ok {
		return b
	}
	k := exporttest.Make(t, exporttest.Spec{Algorithm: algo, Identities: []exporttest.Identity{qrPerson}, Subkeys: exporttest.EncryptionAndSigning})
	dir := t.TempDir()
	bundle, keys := filepath.Join(dir, "bundle"), filepath.Join(dir, "keys")
	for _, d := range []string{bundle, keys} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	st, err := software.Open(software.Config{KeyDir: keys, BundleDir: bundle, Mode: software.ModePassphrase, Passphrases: &mgSource{}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	if err := st.SaveAdopted(context.Background(), "A", fk); err != nil {
		t.Fatalf("keeping the key once: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(keys, "A.openpgp.key.age"))
	if err != nil {
		t.Fatal(err)
	}
	qrKeptFiles[algo] = b
	return b
}

// qrFakeFor is the fake store of the make step over the kept key file of an algorithm.
func qrFakeFor(t testing.TB, algo exporttest.Algorithm) (*mgFake, context.Context) {
	t.Helper()
	file := qrKeptKeyFile(t, algo)
	bundle, keys := mgDirs(t)
	if err := os.WriteFile(filepath.Join(keys, "A.openpgp.key.age"), file, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &mgFake{t: t, real: mgStore(t, bundle, keys, &mgSource{}), cancel: cancel}, ctx
}

// qrStart makes a bundle with the plan folder, the attempt and the journal of the signatures of an adoption.
func qrStart(t testing.TB, q *qrAdoption) *aaRun {
	t.Helper()
	return qrStartWith(t, q, q.plan.JSON, q.made.Journal.Lines)
}

// qrStartWith is qrStart for the bytes of a plan and the lines of the journal that a test gives.
func qrStartWith(t testing.TB, q *qrAdoption, planJSON []byte, lines [][]byte) *aaRun {
	t.Helper()
	b := newBundle(t)
	f, err := ceremony.NewFolder(b.w, q.plan.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WritePlan(planJSON, q.copies); err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	tr, err := f.Start(files.Attempt{Version: 1, Ceremony: q.plan.Name, PlanSHA256: files.Digest(planJSON), Root: "A", StartedAt: "2026-11-26T12:10:00Z"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	for _, line := range lines {
		if err := tr.Signatures().Append(line); err != nil {
			t.Fatal(err)
		}
	}
	return &aaRun{t: t, b: b, a: q.aaMadeOnce, folder: f, trace: tr}
}

// qrWhole takes the bundle of an adoption to the end, as a run does, and returns it with the bytes of the record.
func qrWhole(t testing.TB, q *qrAdoption) (*aaRun, []byte) {
	t.Helper()
	r := qrStart(t, q)
	return r, r.whole()
}

// qrEach runs fn as a subtest for each adoption of the kit.
func qrEach(t *testing.T, fn func(t *testing.T, q *qrAdoption)) {
	t.Helper()
	for i := range qrCfgs {
		t.Run(strings.ReplaceAll(qrCfgs[i].name, " ", "_"), func(t *testing.T) { fn(t, qrMade(t, i)) })
	}
}

package ceremony_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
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

// qmNames lists the names in a folder, sorted.
func qmNames(t testing.TB, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if e.Name() != "notes.txt" {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// ---- the kept key, made once

var (
	qmKeptMu    sync.Mutex
	qmKeptFiles = map[string][]byte{}
)

// qmKeptKeyFile is the file A.openpgp.key.age of the key of the fixture, kept once for the test binary under qmNewPass
// (the real software store keeps it): each real keeping costs about a second of scrypt.
func qmKeptKeyFile(t testing.TB, f *qmFix) []byte {
	t.Helper()
	qmKeptMu.Lock()
	defer qmKeptMu.Unlock()
	if b, ok := qmKeptFiles[f.key.Fingerprint]; ok {
		return b
	}
	dir := t.TempDir()
	bundle, keys := filepath.Join(dir, "bundle"), filepath.Join(dir, "keys")
	for _, d := range []string{bundle, keys} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	st, err := software.Open(software.Config{KeyDir: keys, BundleDir: bundle, Mode: software.ModePassphrase, Passphrases: &qmSource{}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	fk, err := openpgp.ReadForeignKey(f.export)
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
	qmKeptFiles[f.key.Fingerprint] = b
	return b
}

// ---- the source of passphrases

// qmAsk is one ask of the source.
type qmAsk struct {
	Role  software.Role
	Label string
	File  software.FileKind
}

// qmSource answers the import role with the passphrase of the export and every other role with the new one, records
// each ask in order, and keeps every slice that it gave so that a test can see that the store cleared it. A role in
// wrong answers the new passphrase's opposite.
type qmSource struct {
	mu    sync.Mutex
	asks  []qmAsk
	gave  [][]byte
	wrong map[software.Role]string
}

func (s *qmSource) Passphrase(_ context.Context, p software.Purpose) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asks = append(s.asks, qmAsk{Role: p.Role, Label: p.Label, File: p.File})
	pass := qmNewPass
	switch {
	case s.wrong[p.Role] != "":
		pass = s.wrong[p.Role]
	case p.Role == software.Import:
		pass = qmExportPass
	}
	b := []byte(pass)
	s.gave = append(s.gave, b)
	return b, nil
}

func (s *qmSource) roles() []software.Role {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []software.Role
	for _, a := range s.asks {
		out = append(out, a.Role)
	}
	return out
}

// ---- the journals

// qmJournal is a journal in memory that refuses the line number failAt (from 1) when it is not zero, and calls
// after with the number of lines that it holds when it accepted one.
type qmJournal struct {
	mu     sync.Mutex
	failAt int
	lines  [][]byte
	calls  int
	after  func(n int)
}

func (j *qmJournal) Append(line []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.calls++
	if j.failAt != 0 && j.calls == j.failAt {
		return errors.New("test: the journal refuses the line")
	}
	j.lines = append(j.lines, bytes.Clone(line))
	if j.after != nil {
		j.after(len(j.lines))
	}
	return nil
}

func (j *qmJournal) count() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.lines)
}

type qmTrace struct{ births, sigs *qmJournal }

func qmNewTrace() *qmTrace { return &qmTrace{births: &qmJournal{}, sigs: &qmJournal{}} }

func (t *qmTrace) Births() ceremony.Journal     { return t.births }
func (t *qmTrace) Signatures() ceremony.Journal { return t.sigs }

// ---- the context that ends after a number of asks

// qmCtx is a context that is done after Err was called n times: it ends the run between two actions without any
// clock, and it counts the asks.
type qmCtx struct {
	context.Context
	left  atomic.Int64
	asked atomic.Int64
}

func qmCtxAfter(n int) *qmCtx {
	c := &qmCtx{Context: context.Background()}
	c.left.Store(int64(n))
	return c
}

func (c *qmCtx) Err() error {
	c.asked.Add(1)
	if c.left.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func (c *qmCtx) Done() <-chan struct{} {
	ch := make(chan struct{})
	if c.left.Load() < 0 {
		close(ch)
	}
	return ch
}

// ---- the store that keeps files in a key directory and fails where the test says

// qmStore is an AdoptStore over a key directory. It writes the files that the software store writes (the key file
// that was kept once, and a file for each revocation holding its packet) without the scrypt of the real writes, opens
// the key file for real, and fails or tampers at the points that a test sets. It records the calls.
type qmStore struct {
	t    testing.TB
	fix  *qmFix
	keys string
	real *software.Store

	notOne      bool   // the store says that it has no session of one new passphrase
	failSave    error  // SaveAdopted fails
	saveLeaves  bool   // ... after it wrote the key file
	failOpen    error  // OpenAdopted fails
	failRevSave string // SaveRevocation of this reason fails
	revLeaves   bool   // ... after it wrote the file
	tamperRead  string // ReadRevocation of this reason gives another packet
	failRevRead string // ReadRevocation of this reason fails
	panicOpen   bool
	panicSave   bool
	openOther   *qmFix // OpenAdopted gives the key of another fixture, which a file of its own holds
	onSave      func() // called when SaveAdopted starts
	onOpened    func() // called when OpenAdopted has opened the key

	mu     sync.Mutex
	calls  []string
	opened []*software.AdoptedKey
}

func (s *qmStore) OneNewPassphrase() bool { return !s.notOne }

func (s *qmStore) record(c string) {
	s.mu.Lock()
	s.calls = append(s.calls, c)
	s.mu.Unlock()
}

func (s *qmStore) SaveAdopted(_ context.Context, label string, fk *openpgp.ForeignKey) error {
	s.record("save")
	if s.panicSave {
		panic("test: the store panics")
	}
	if s.onSave != nil {
		s.onSave()
	}
	if fk == nil || fk.Wiped() {
		return errors.New("test: no key")
	}
	if _, err := os.Stat(filepath.Join(s.keys, label+".openpgp.key.age")); err == nil {
		return fmt.Errorf("%w: the file %s.openpgp.key.age stands there", software.ErrKeyExists, label)
	}
	if s.failSave != nil && !s.saveLeaves {
		return s.failSave
	}
	if err := os.WriteFile(filepath.Join(s.keys, label+".openpgp.key.age"), qmKeptKeyFile(s.t, s.fix), 0o600); err != nil {
		return err
	}
	return s.failSave
}

func (s *qmStore) OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error) {
	s.record("open")
	if s.panicOpen {
		panic("test: the store panics")
	}
	if s.failOpen != nil {
		return nil, s.failOpen
	}
	if s.openOther != nil {
		dir := s.t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, label+".openpgp.key.age"), qmKeptKeyFile(s.t, s.openOther), 0o600); err != nil {
			return nil, err
		}
		st, err := software.Open(software.Config{KeyDir: dir, BundleDir: s.t.TempDir(), Mode: software.ModePassphrase, Passphrases: &qmSource{}})
		if err != nil {
			return nil, err
		}
		s.t.Cleanup(func() { _ = st.Close() })
		k, err := st.OpenAdopted(ctx, label, qmExpectOf(s.t, s.openOther))
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.opened = append(s.opened, k)
		s.mu.Unlock()
		return k, nil
	}
	k, err := s.real.OpenAdopted(ctx, label, want)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.opened = append(s.opened, k)
	s.mu.Unlock()
	if s.onOpened != nil {
		s.onOpened()
	}
	return k, nil
}

func (s *qmStore) SaveRevocation(label, reason string, sig []byte) error {
	s.record("save-revocation-" + reason)
	if _, err := os.Stat(filepath.Join(s.keys, label+".revocation."+reason+".pgp.age")); err == nil {
		return fmt.Errorf("%w: the file %s.revocation.%s.pgp.age stands there", software.ErrKeyExists, label, reason)
	}
	if reason == s.failRevSave && !s.revLeaves {
		return errors.New("test: the store refuses the revocation")
	}
	if err := os.WriteFile(filepath.Join(s.keys, label+".revocation."+reason+".pgp.age"), sig, 0o600); err != nil {
		return err
	}
	if reason == s.failRevSave {
		return errors.New("test: the store refuses the revocation")
	}
	return nil
}

func (s *qmStore) ReadRevocation(_ context.Context, label, reason string) ([]byte, error) {
	s.record("read-revocation-" + reason)
	if reason == s.failRevRead {
		return nil, errors.New("test: the store cannot read the revocation")
	}
	b, err := os.ReadFile(filepath.Join(s.keys, label+".revocation."+reason+".pgp.age"))
	if err != nil {
		return nil, err
	}
	if reason == s.tamperRead {
		b[len(b)-1] ^= 1
	}
	return b, nil
}

func (s *qmStore) count(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// qmNewStore makes the store over a fresh key directory of the world, with the real software store that opens the key
// file there. The key directory is the one of the world.
func qmNewStore(t testing.TB, w *qmWorld, f *qmFix) *qmStore {
	t.Helper()
	st, err := software.Open(software.Config{KeyDir: w.keys, BundleDir: w.bundle, Mode: software.ModePassphrase, Passphrases: &qmSource{}})
	if err != nil {
		t.Fatalf("software.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &qmStore{t: t, fix: f, keys: w.keys, real: st}
}

// qmRun is one run of MakeAdoption in a world.
type qmRun struct {
	f      *qmFix
	w      *qmWorld
	v      *ceremony.VerifiedAdoption
	st     *qmStore
	tr     *qmTrace
	made   *ceremony.AdoptionMade
	err    error
	before map[string]string // the listing of the parent before the run
	exp    string            // the digest of the exported file before the run
}

// qmDo runs the make step of the fixture, in a new world, with the clock at ten minutes after the plan, after set
// changed the store or the journals.
func qmDo(t *testing.T, f *qmFix, ctx context.Context, set func(st *qmStore, tr *qmTrace)) *qmRun {
	t.Helper()
	return qmDoEnv(t, f, ctx, qmAfter(f), set)
}

func qmDoEnv(t *testing.T, f *qmFix, ctx context.Context, env ceremony.Env, set func(st *qmStore, tr *qmTrace)) *qmRun {
	t.Helper()
	return qmDoValue(t, f, f.mustVerify(t), ctx, env, set)
}

// qmDoValue is qmDoEnv for a verified value that the caller made.
func qmDoValue(t *testing.T, f *qmFix, v *ceremony.VerifiedAdoption, ctx context.Context, env ceremony.Env, set func(st *qmStore, tr *qmTrace)) *qmRun {
	t.Helper()
	w := qmMakeWorld(t, f)
	st, tr := qmNewStore(t, w, f), qmNewTrace()
	if set != nil {
		set(st, tr)
	}
	r := &qmRun{f: f, w: w, v: v, st: st, tr: tr, before: qmSnap(t, w.parent), exp: qmDigest(f.export)}
	r.made, r.err = ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: env, Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: tr})
	t.Cleanup(func() {
		for _, k := range st.opened {
			_ = k.Close()
		}
	})
	return r
}

func qmDigest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// qmFixedWords are the words that every stop of the make step says, whatever the step.
var qmFixedWords = []string{"no certificate, no root file and no record was written by this step", "the exported file was not touched", "ritueel deleted nothing", "the journal of signatures holds "}

// qmUnsaidWords are words that a stop does not say: what to do next is the caller's, and nothing says "retried".
var qmUnsaidWords = []string{"start again", "fresh key directory", "make a new plan", "nothing was retried", "keep "}

// qmStopped fails unless err is a stop of the make step at step, with a text that holds every word and the fixed
// words, in printable ASCII.
func qmStopped(t testing.TB, err error, step string, words ...string) {
	t.Helper()
	var st *ceremony.StoppedError
	if !errors.As(err, &st) || st.Step != step || !st.Attempt {
		t.Fatalf("err = %v, want a stop at %s", err, step)
	}
	for _, w := range append(slices.Clone(qmFixedWords), words...) {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the stop at %s lacks %q: %v", step, w, err)
		}
	}
	for _, w := range qmUnsaidWords {
		if strings.Contains(err.Error(), w) {
			t.Errorf("the stop at %s says %q, which is the caller's to say: %v", step, w, err)
		}
	}
	if !pfPrintable(err.Error()) {
		t.Errorf("the stop is not printable ASCII: %v", err)
	}
}

// qmExpectOf is what the key file of a fixture holds, from its export.
func qmExpectOf(t testing.TB, f *qmFix) software.Expect {
	t.Helper()
	fk, err := openpgp.ReadForeignKey(f.export)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	return software.Expect{Fingerprint: fk.Primary.Fingerprint, Created: fk.Primary.Created, Cert: fk.Certificate()}
}

// qmVA is VerifyAdoptionPlan with what the find step gives at the run: the entries that the plan leaves out.
func qmVA(f *qmFix, p *ceremony.PlanOut, export []byte, copies []wanted.File, env ceremony.Env) (*ceremony.VerifiedAdoption, error) {
	return ceremony.VerifyAdoptionPlan(p, export, copies, f.plan.LeavesOut, env)
}

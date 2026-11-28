package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// More of the kit, for the tests of the make step of an adoption.

const mgNewPass = "a new passphrase for the key file"

// mgSource answers each role with the passphrase of the test and counts the asks.
type mgSource struct {
	mu    sync.Mutex
	asked map[software.Role]int
}

func (s *mgSource) Passphrase(_ context.Context, p software.Purpose) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.asked == nil {
		s.asked = map[software.Role]int{}
	}
	s.asked[p.Role]++
	if p.Role == software.Import {
		return []byte(mgExportPass), nil
	}
	return []byte(mgNewPass), nil
}

// mgJournal is a journal in memory that refuses the line number failAt (from 1) when it is not zero.
type mgJournal struct {
	mu     sync.Mutex
	failAt int
	lines  [][]byte
	calls  int
	// after is called with the number of lines when a line was accepted.
	after func(n int)
}

func (j *mgJournal) Append(line []byte) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.calls++
	if j.failAt != 0 && j.calls == j.failAt {
		return errors.New("test: the journal refuses the line")
	}
	j.lines = append(j.lines, append([]byte(nil), line...))
	if j.after != nil {
		j.after(len(j.lines))
	}
	return nil
}

func (j *mgJournal) count() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.lines)
}

// mgTrace is a trace over two journals in memory.
type mgTrace struct{ births, sigs *mgJournal }

func newMgTrace() *mgTrace { return &mgTrace{births: &mgJournal{}, sigs: &mgJournal{}} }

func (t *mgTrace) Births() ceremony.Journal     { return t.births }
func (t *mgTrace) Signatures() ceremony.Journal { return t.sigs }

// mgDirs are a bundle folder and a key directory.
func mgDirs(t testing.TB) (bundle, keys string) {
	t.Helper()
	return t.TempDir(), t.TempDir()
}

// mgSessionStore opens the software store with a session of one new passphrase around the source, as a run does.
func mgSessionStore(t testing.TB, bundle, keys string, src software.PassphraseSource) *software.Store {
	t.Helper()
	sess, err := software.NewSession(src, software.ZeroIsChosen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return mgStore(t, bundle, keys, sess)
}

// mgStore opens the software store of the passphrase mode over a key directory.
func mgStore(t testing.TB, bundle, keys string, src software.PassphraseSource) *software.Store {
	t.Helper()
	st, err := software.Open(software.Config{KeyDir: keys, BundleDir: bundle, Mode: software.ModePassphrase, Passphrases: src})
	if err != nil {
		t.Fatalf("software.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// mgFiles lists the names in a folder, sorted.
func mgFiles(t testing.TB, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// mgExpect is what a key file must hold, from the plan.
func mgExpect(t testing.TB, f *mgFix) software.Expect {
	t.Helper()
	fk, err := openpgp.ReadForeignKey(f.export)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	return software.Expect{Fingerprint: fk.Primary.Fingerprint, Created: fk.Primary.Created, Cert: fk.Certificate()}
}

// mgDetached makes a detached signature (type 0x00, version 4, SHA-384) at a time over msg through the signer of
// the kept key file, which is the signer that the ceremony used. The packet is written here by hand from RFC 9580,
// section 5.2, since go-crypto signs only through its own key types; the verifier that reads it did not make it.
func mgDetached(t testing.TB, signer crypto.Signer, fingerprint string, at time.Time, msg []byte) []byte {
	t.Helper()
	fp, err := hex.DecodeString(fingerprint)
	if err != nil || len(fp) != 20 {
		t.Fatal("the fingerprint")
	}
	var algo byte
	switch signer.Public().(type) {
	case *rsa.PublicKey:
		algo = 1
	case *ecdsa.PublicKey:
		algo = 19
	default:
		t.Fatalf("a public key of the type %T", signer.Public())
	}
	sub := func(typ byte, data ...byte) []byte { return append([]byte{byte(len(data) + 1), typ}, data...) }
	created := binary.BigEndian.AppendUint32(nil, uint32(at.Unix()))
	hashed := append(sub(2, created...), sub(33, append([]byte{4}, fp...)...)...)
	unhashed := sub(16, fp[12:]...)
	head := append([]byte{4, 0x00, algo, 9}, binary.BigEndian.AppendUint16(nil, uint16(len(hashed)))...)
	head = append(head, hashed...)
	h := sha512.New384()
	h.Write(msg)
	h.Write(head)
	h.Write([]byte{4, 0xff})
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(head))))
	digest := h.Sum(nil)
	raw, err := signer.Sign(nil, digest, crypto.SHA384)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	mpi := func(b []byte) []byte {
		b = bytes.TrimLeft(b, "\x00")
		bits := 0
		if len(b) > 0 {
			bits = (len(b)-1)*8 + bitsLen(b[0])
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(bits)), b...)
	}
	var values []byte
	if algo == 1 {
		values = mpi(raw)
	} else {
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(raw, &rs); err != nil {
			t.Fatal(err)
		}
		values = append(mpi(rs.R.Bytes()), mpi(rs.S.Bytes())...)
	}
	body := slices.Concat(head, binary.BigEndian.AppendUint16(nil, uint16(len(unhashed))), unhashed)
	body = append(body, digest[:2]...)
	body = append(body, values...)
	// one packet: the new-format header, tag 2, with a two-octet length
	n := len(body)
	if n < 192 {
		return append([]byte{0xc2, byte(n)}, body...)
	}
	return append([]byte{0xc2, byte((n-192)>>8) + 192, byte(n - 192)}, body...)
}

func bitsLen(b byte) int {
	n := 0
	for ; b != 0; b >>= 1 {
		n++
	}
	return n
}

// mgStopped fails unless err is a stop at step and its text holds every word.
func mgStopped(t testing.TB, err error, step string, words ...string) {
	t.Helper()
	var st *ceremony.StoppedError
	if !errors.As(err, &st) || st.Step != step || !st.Attempt {
		t.Fatalf("err = %v, want a stop at %s", err, step)
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the stop at %s lacks %q: %v", step, w, err)
		}
	}
	for _, w := range []string{"no certificate, no root file and no record was written", "the exported file was not touched", "ritueel deleted nothing", "the journal of signatures holds "} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the stop at %s lacks the fixed words %q: %v", step, w, err)
		}
	}
	if !pfPrintable(err.Error()) {
		t.Errorf("the stop is not printable ASCII: %v", err)
	}
}

// mgKept is a key file that was kept once for the test binary, so that a test with a fake store opens a real key
// without keeping it again: scrypt makes each real save take about a second.
var (
	mgKeptOnce sync.Once
	mgKeptFile []byte
	mgKeptErr  error
)

// mgKeptKeyFile returns the file A.openpgp.key.age of the key of mgFixture(P384, protected), kept under mgNewPass.
func mgKeptKeyFile(t testing.TB) []byte {
	t.Helper()
	mgKeptOnce.Do(func() {
		f := mgFixture(t, exporttest.P384, true)
		dir := t.TempDir()
		bundle, keys := filepath.Join(dir, "bundle"), filepath.Join(dir, "keys")
		for _, d := range []string{bundle, keys} {
			if mgKeptErr = os.Mkdir(d, 0o700); mgKeptErr != nil {
				return
			}
		}
		st, err := software.Open(software.Config{KeyDir: keys, BundleDir: bundle, Mode: software.ModePassphrase, Passphrases: &mgSource{}})
		if err != nil {
			mgKeptErr = err
			return
		}
		defer func() { _ = st.Close() }()
		fk, err := openpgp.ReadForeignKey(f.export)
		if err != nil {
			mgKeptErr = err
			return
		}
		defer fk.Wipe()
		if mgKeptErr = st.SaveAdopted(context.Background(), "A", fk); mgKeptErr != nil {
			return
		}
		mgKeptFile, mgKeptErr = os.ReadFile(filepath.Join(keys, "A.openpgp.key.age"))
	})
	if mgKeptErr != nil {
		t.Fatalf("keeping the key once: %v", mgKeptErr)
	}
	return mgKeptFile
}

// mgFake is a store for the stops: it opens the one kept key file for real, and keeps the revocations in memory;
// each step can be made to fail or to end the context.
type mgFake struct {
	t      testing.TB
	real   *software.Store
	cancel context.CancelFunc

	failSave      error
	failOpen      error
	failRevSave   string // the reason whose revocation is refused
	failRevRead   string // the reason whose revocation reads back as another packet
	panicOnSave   bool
	notOne        bool // the store says that it has no session of one passphrase
	enter         chan struct{}
	release       chan struct{}
	cancelOnOpen  bool
	saved         bool
	opened        *software.AdoptedKey
	revs          map[string][]byte
	revOrder      []string
	revSaveCalled []string
}

func (s *mgFake) OneNewPassphrase() bool { return !s.notOne }

func (s *mgFake) SaveAdopted(_ context.Context, _ string, fk *openpgp.ForeignKey) error {
	if s.enter != nil {
		s.enter <- struct{}{}
		<-s.release
	}
	if s.panicOnSave {
		panic("test: the store panics")
	}
	if s.failSave != nil {
		return s.failSave
	}
	if fk == nil || fk.Wiped() {
		return errors.New("test: no key")
	}
	s.saved = true
	return nil
}

func (s *mgFake) OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error) {
	if s.failOpen != nil {
		return nil, s.failOpen
	}
	k, err := s.real.OpenAdopted(ctx, label, want)
	if err != nil {
		return nil, err
	}
	s.opened = k
	if s.cancelOnOpen {
		s.cancel()
	}
	return k, nil
}

func (s *mgFake) SaveRevocation(_, reason string, sig []byte) error {
	s.revSaveCalled = append(s.revSaveCalled, reason)
	if reason == s.failRevSave {
		return errors.New("test: the store refuses the revocation")
	}
	if s.revs == nil {
		s.revs = map[string][]byte{}
	}
	s.revs[reason] = append([]byte(nil), sig...)
	s.revOrder = append(s.revOrder, reason)
	return nil
}

func (s *mgFake) ReadRevocation(_ context.Context, _, reason string) ([]byte, error) {
	b := append([]byte(nil), s.revs[reason]...)
	if reason == s.failRevRead {
		b[len(b)-1] ^= 1
	}
	return b, nil
}

// mgFakeFor makes a fake store whose real store opens the kept key file in a fresh key directory.
func mgFakeFor(t testing.TB) (*mgFake, context.Context) {
	t.Helper()
	file := mgKeptKeyFile(t)
	bundle, keys := mgDirs(t)
	if err := os.WriteFile(filepath.Join(keys, "A.openpgp.key.age"), file, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &mgFake{t: t, real: mgStore(t, bundle, keys, &mgSource{}), cancel: cancel}, ctx
}

func asMakeError(err error, target **ceremony.MakeError) bool { return errors.As(err, target) }

func mgEnvAt(at time.Time) func() time.Time { return func() time.Time { return at } }

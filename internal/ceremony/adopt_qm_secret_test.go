package ceremony_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	pgpecdsa "github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
)

// The passphrases and the secret of the key: how often and in what order the source is asked, what stands on disk
// when it answers the opening of the key file with another passphrase than the one that wrote it, and that no
// passphrase, no number of the secret and no name or path of the exported file is in what the step gives or writes.

// qmSecretNumbers are the numbers of the secret of an export: the scalar of an ECDSA key, the exponent and the primes of
// an RSA key, the seed of an Ed25519 key, in the byte form that the key types give.
func qmSecretNumbers(t testing.TB, f *qmFix) [][]byte {
	t.Helper()
	ents, err := pgp.ReadKeyRing(bytes.NewReader(f.export))
	if err != nil || len(ents) != 1 {
		t.Fatalf("the export does not read as a key ring: %v", err)
	}
	pk := ents[0].PrivateKey
	if pk.Encrypted {
		if err := pk.Decrypt([]byte(qmExportPass)); err != nil {
			t.Fatalf("the export does not open with the passphrase of the test: %v", err)
		}
	}
	switch k := pk.PrivateKey.(type) {
	case *pgpecdsa.PrivateKey:
		return [][]byte{k.D.Bytes()}
	case *rsa.PrivateKey:
		out := [][]byte{k.D.Bytes()}
		for _, p := range k.Primes {
			out = append(out, p.Bytes())
		}
		return out
	case *eddsa.PrivateKey:
		return [][]byte{bytes.Clone(k.D)}
	}
	t.Fatalf("a secret key of the type %T", pk.PrivateKey)
	return nil
}

// qmNeedles are the forms in which a secret may be written: raw, in hexadecimal in both cases, and in Base64 (standard
// and URL alphabets) in the three alignments that a part of a longer text can have.
func qmNeedles(secrets ...[]byte) [][]byte {
	var out [][]byte
	for _, s := range secrets {
		if len(s) < 8 {
			continue
		}
		out = append(out, bytes.Clone(s), []byte(hex.EncodeToString(s)), []byte(strings.ToUpper(hex.EncodeToString(s))))
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			for pad, drop := range []int{0, 2, 3} {
				text := enc.EncodeToString(append(make([]byte, pad), s...))
				text = text[drop : len(text)-1] // the first characters hold the padding bytes, the last holds the end
				out = append(out, []byte(text))
			}
		}
	}
	return out
}

// qmFindNeedle names the first needle that the data holds, without showing it.
func qmFindNeedle(data []byte, needles [][]byte) (int, bool) {
	for i, n := range needles {
		if len(n) > 0 && bytes.Contains(data, n) {
			return i, true
		}
	}
	return 0, false
}

// qmScan fails when any of the pieces holds a needle.
func qmScan(t testing.TB, what string, needles [][]byte, pieces ...[]byte) {
	t.Helper()
	for i, p := range pieces {
		if n, found := qmFindNeedle(p, needles); found {
			t.Errorf("%s (piece %d) holds a secret or a passphrase (needle %d)", what, i, n)
		}
	}
}

// qmEverythingOf is every text that a run gave or wrote outside the encrypted files, and the encrypted ones too.
func qmEverythingOf(t testing.TB, r *qmRun, extra ...string) [][]byte {
	t.Helper()
	var out [][]byte
	out = append(out, r.tr.sigs.lines...)
	if r.err != nil {
		out = append(out, []byte(r.err.Error()), []byte(fmt.Sprintf("%v|%+v|%#v|%s", r.err, r.err, r.err, r.err)))
	}
	if r.made != nil {
		m := r.made
		out = append(out, m.Certificate, m.Armoured, []byte(fmt.Sprintf("%v|%+v|%#v", m, m, m)), []byte(m.CertificateSHA256))
		out = append(out, m.Journal.Lines...)
	}
	out = append(out, []byte(fmt.Sprintf("%v|%+v|%#v", r.v, r.v, r.v)), []byte(fmt.Sprintf("%v|%+v", r.v.Plan(), r.v.Plan())))
	for _, e := range extra {
		out = append(out, []byte(e))
	}
	err := filepath.WalkDir(r.w.parent, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		if filepath.Base(p) == "my-secret-key-export.bin" { // the export holds the secret: that is what it is
			return nil
		}
		out = append(out, b, []byte(p)) // the bytes and the name of the file
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// qmRealStore is the real software store over the key directory of the world.
func qmRealStore(t testing.TB, w *qmWorld, src software.PassphraseSource) *software.Store {
	t.Helper()
	st, err := software.Open(software.Config{KeyDir: w.keys, BundleDir: w.bundle, Mode: software.ModePassphrase, Passphrases: src})
	if err != nil {
		t.Fatalf("software.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// qmCapture is the real store that keeps the keys that it opened, so that a test sees that they were closed.
type qmCapture struct {
	*software.Store
	keys []*software.AdoptedKey
}

func (c *qmCapture) OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error) {
	k, err := c.Store.OpenAdopted(ctx, label, want)
	if k != nil {
		c.keys = append(c.keys, k)
	}
	return k, err
}

// qmReal is an adoption over the real store, with a source of passphrases in a session of one new passphrase, as the
// run of an adoption builds it.
type qmReal struct {
	f    *qmFix
	w    *qmWorld
	v    *ceremony.VerifiedAdoption
	src  *qmSource
	sess *software.Session
	st   *qmCapture
	tr   *qmTrace
	made *ceremony.AdoptionMade
	err  error
	pre  map[string]string
}

func qmNewReal(t *testing.T, f *qmFix, mode software.ZeroRole) *qmReal {
	t.Helper()
	w := qmMakeWorld(t, f)
	src := &qmSource{}
	sess, err := software.NewSession(src, mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return &qmReal{f: f, w: w, v: f.mustVerify(t), src: src, sess: sess, st: &qmCapture{Store: qmRealStore(t, w, sess)}, tr: qmNewTrace(), pre: qmSnap(t, w.parent)}
}

// make runs the make step once, with the confirmation that the plan has.
func (r *qmReal) make(ctx context.Context) (*ceremony.AdoptionMade, error) {
	r.made, r.err = ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: qmAfter(r.f), Store: r.st, Plan: r.v, Confirmed: r.f.plan.SHA256, Label: "A", Trace: r.tr})
	return r.made, r.err
}

// run is the run as the checks of every run see it.
func (r *qmReal) run() *qmRun {
	return &qmRun{f: r.f, w: r.w, v: r.v, st: &qmStore{opened: r.st.keys, keys: r.w.keys}, tr: r.tr, made: r.made, err: r.err, before: r.pre, exp: qmDigest(r.f.export)}
}

// qmCheckRealRun scans everything that the real run gave or wrote for the passphrases, the numbers of the secret, and
// the name and the path of the exported file.
func qmCheckRealRun(t *testing.T, r *qmReal, extra ...string) {
	t.Helper()
	needles := qmNeedles(append(qmSecretNumbers(t, r.f), []byte(qmNewPass), []byte(qmExportPass))...)
	needles = append(needles, []byte("my-secret-key-export"), []byte(r.w.exportPath), []byte(r.w.exportDir))
	for _, e := range extra {
		needles = append(needles, []byte(e))
	}
	for _, k := range r.st.keys {
		if k.Public() != nil {
			t.Error("a key that the store opened was not closed")
		}
	}
	qmScan(t, "what the run gave or wrote", needles, qmEverythingOf(t, r.run())...)
	after := qmSnap(t, r.w.parent)
	for path, was := range r.pre {
		if now := after[path]; now != was {
			t.Errorf("%s changed", path)
		}
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// qmExpect is what the key file must hold, from the export.
func qmExpect(t testing.TB, f *qmFix) software.Expect { return qmExpectOf(t, f) }

// With the session of one new passphrase around the source, the source is asked for the passphrase of the export once, first
// (when it is protected), and for the new one once, and for nothing else, whatever the number of the files that are
// written and opened: every opening is answered with the chosen passphrase. Every stored file opens with it, and
// not with the passphrase of the export; every slice that the source gave is cleared at the end; and nothing secret is
// in anything that the run gave or wrote.
func TestQmTheSourceIsAskedForTheExportOnceAndTheNewPassphraseOnceForTheWholeRun(t *testing.T) {
	f := qmDefault(t)
	r := qmNewReal(t, f, software.ZeroIsChosen)
	if _, err := r.make(context.Background()); err != nil {
		t.Fatalf("MakeAdoption: %v", err)
	}
	if got, want := r.src.roles(), []software.Role{software.Import, software.Choose}; !slices.Equal(got, want) {
		t.Errorf("the roles asked: %v, want %v", got, want)
	}
	for _, a := range r.src.asks {
		if a.Label != "A" || a.File != software.FileOpenPGP {
			t.Errorf("an ask for %+v", a)
		}
	}
	_ = r.sess.Close()
	for i, b := range r.src.gave {
		if !allZero(b) {
			t.Errorf("the passphrase given at the ask %d is still held after the session was closed", i+1)
		}
	}
	qmCheckRealRun(t, r)
	qmCheckRun(t, r.run())
	// every stored file opens with the passphrase that the test chose, and not with the passphrase of the export
	reopen := qmRealStore(t, r.w, &qmSource{})
	key, err := reopen.OpenAdopted(context.Background(), "A", qmExpect(t, f))
	if err != nil {
		t.Fatalf("the key file does not open with the passphrase that was chosen: %v", err)
	}
	_ = key.Close()
	for _, reason := range f.plan.Adoption.Reasons {
		if b, err := reopen.ReadRevocation(context.Background(), "A", reason); err != nil || len(b) == 0 {
			t.Errorf("the revocation %s does not open with the passphrase that was chosen: %v", reason, err)
		}
	}
	wrong := qmRealStore(t, r.w, &qmSource{wrong: map[software.Role]string{software.KeyFile: qmExportPass}})
	if k, err := wrong.OpenAdopted(context.Background(), "A", qmExpect(t, f)); err == nil || !errors.Is(err, software.ErrWrongPassphrase) {
		if k != nil {
			_ = k.Close()
		}
		t.Errorf("the key file opens with the passphrase of the export: %v", err)
	}
}

// An export that is not protected asks the source for the new passphrase only.
func TestQmAnUnprotectedExportAsksTheSourceForTheNewPassphraseOnly(t *testing.T) {
	f := qmBuild(t, qmCases()[2])
	r := qmNewReal(t, f, software.ZeroIsChosen)
	if _, err := r.make(context.Background()); err != nil {
		t.Fatalf("MakeAdoption: %v", err)
	}
	if got, want := r.src.roles(), []software.Role{software.Choose}; !slices.Equal(got, want) {
		t.Errorf("the roles asked: %v, want %v", got, want)
	}
	qmCheckRealRun(t, r)
	qmCheckRun(t, r.run())
}

// A store whose source is not the session of one new passphrase is refused before anything is written and before the
// source is asked: a source with no session, and a session of the other modes.
func TestQmAStoreWithoutTheSessionOfOneNewPassphraseIsRefusedAtTheInput(t *testing.T) {
	f := qmDefault(t)
	for name, build := range map[string]func(t *testing.T, w *qmWorld, src *qmSource) software.PassphraseSource{
		"no session": func(_ *testing.T, _ *qmWorld, src *qmSource) software.PassphraseSource { return src },
		"a session that remembers the opening": func(t *testing.T, _ *qmWorld, src *qmSource) software.PassphraseSource {
			s, err := software.NewSession(src, software.ZeroIsRemembered)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
		"a session that passes the opening through": func(t *testing.T, _ *qmWorld, src *qmSource) software.PassphraseSource {
			s, err := software.NewSession(src, software.ZeroPassesThrough)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := qmMakeWorld(t, f)
			src := &qmSource{}
			st := &qmCapture{Store: qmRealStore(t, w, build(t, w, src))}
			if st.OneNewPassphrase() {
				t.Fatal("the store says that it has one new passphrase")
			}
			before := qmSnap(t, w.parent)
			v := f.mustVerify(t)
			_, err := ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: qmAfter(f), Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: qmNewTrace()})
			var mk *ceremony.MakeError
			if !errors.As(err, &mk) || mk.Step != "input" || !strings.Contains(err.Error(), "one new passphrase") {
				t.Errorf("err = %v, want a refusal at the input about one new passphrase", err)
			}
			if len(src.asks) != 0 {
				t.Errorf("the source was asked %v", src.roles())
			}
			qmSame(t, name, before, qmSnap(t, w.parent))
		})
	}
}

// A typing mistake costs nothing: the wrong passphrase of the export is found before anything is written, the key
// directory is as it was (not even a temporary file), no line is written, and the same verified value is made after the
// source forgets the wrong passphrase and gives the right one. The session remembers the wrong answer until it is told
// to forget it, so a retry without a forget fails the same way and asks the source nothing; and a person may try as many
// times as they like.
func TestQmATypingMistakeCostsNothingAndAGuessingLoopIsPossible(t *testing.T) {
	f := qmDefault(t)
	r := qmNewReal(t, f, software.ZeroIsChosen)
	r.src.wrong = map[software.Role]string{software.Import: "a wrong phrase for the export"}
	wrongNeedle := "a wrong phrase for the export"
	empty := func(what string) {
		t.Helper()
		if got := qmNames(t, r.w.keys); len(got) != 0 {
			t.Fatalf("%s: the key directory holds %v", what, got)
		}
		qmSame(t, what, r.pre, qmSnap(t, r.w.parent))
		if r.tr.sigs.count() != 0 || r.tr.births.count() != 0 {
			t.Errorf("%s: a journal line was written", what)
		}
	}
	try := func(what string) {
		t.Helper()
		// before an attempt: the passphrase is tried through the session and found wrong
		protected, err := r.v.CheckExportPassphrase(context.Background(), r.sess, f.plan.SHA256)
		var ep *ceremony.ExportPassphraseError
		if !protected || !errors.Is(err, ceremony.ErrExportPassphrase) || !errors.As(err, &ep) {
			t.Fatalf("%s: CheckExportPassphrase: %v %v", what, protected, err)
		}
		_, err = r.make(context.Background())
		var stop *ceremony.StoppedError
		if !errors.Is(err, ceremony.ErrExportPassphrase) || errors.As(err, &stop) || !errors.As(err, &ep) {
			t.Fatalf("%s: MakeAdoption: %v, want ErrExportPassphrase and no stop", what, err)
		}
		if strings.Contains(err.Error(), wrongNeedle) || !strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("%s: the text of the error: %v", what, err)
		}
		empty(what)
	}
	try("the first mistake")
	// without a forget the session answers with the wrong passphrase again and the source is not asked
	asked := len(r.src.asks)
	try("a retry with no forget")
	if len(r.src.asks) != asked {
		t.Errorf("the source was asked again without a forget: %v", r.src.roles())
	}
	// a guessing loop: the source is asked for each guess, the value is never spent
	for i := 0; i < 3; i++ {
		if err := r.sess.Forget(software.Import); err != nil {
			t.Fatal(err)
		}
		r.src.wrong = map[software.Role]string{software.Import: fmt.Sprintf("guess number %d for the export", i)}
		wrongNeedle = r.src.wrong[software.Import]
		try(fmt.Sprintf("guess %d", i))
	}
	// the right one: the same value is made, and the key directory holds the three files
	if err := r.sess.Forget(software.Import); err != nil {
		t.Fatal(err)
	}
	r.src.wrong = nil
	if protected, err := r.v.CheckExportPassphrase(context.Background(), r.sess, f.plan.SHA256); !protected || err != nil {
		t.Fatalf("the right passphrase: %v %v", protected, err)
	}
	if _, err := r.make(context.Background()); err != nil {
		t.Fatalf("MakeAdoption after the retries: %v", err)
	}
	roles := r.src.roles()
	imports := 0
	for _, role := range roles {
		if role == software.Import {
			imports++
		}
	}
	if imports != 5 || roles[len(roles)-1] != software.Choose {
		t.Errorf("the source was asked for the export %d times in %v, want one ask for each of the five tries", imports, roles)
	}
	qmCheckRealRun(t, r, "a wrong phrase for the export", "guess number 0 for the export", "guess number 1 for the export", "guess number 2 for the export")
	qmCheckRun(t, r.run())
}

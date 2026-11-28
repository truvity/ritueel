//go:build linux

package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	quKeyFile   = "A.openpgp.key.age"
	quRevComp   = "A.revocation.compromised.pgp.age"
	quRevSupe   = "A.revocation.superseded.pgp.age"
	quFormWords = "is not of the form that ritueel keeps, or is damaged"
)

// quPlace puts the bytes under the name in the copy of the key directory, in place of whatever stands there.
func quPlace(t *testing.T, c *quCase, name string, b []byte) {
	t.Helper()
	quWrite(t, filepath.Join(c.keys, name), b)
}

// B, the key file. A copy whose key file is not the adopted key, opened, whole and under the passphrase never passes: another key,
// the same key under another passphrase, a file cut at every class of length, a bit changed at many places, the other form of key
// file, a revocation file, a link, a folder, an empty file and a huge one. Each is not passed, at the step 5 (or, when the file does
// not open at all, the refusal wrong-passphrase), with plain words.
func quFalsePassKeyFiles(t *testing.T, fx *quFixtures) {
	orig := quRead(t, filepath.Join(fx.main.keys, quKeyFile))

	specs := []quSpec{
		{name: "the key file of another key", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quRead(t, filepath.Join(fx.other.keys, quKeyFile)))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: "holds another key than the adopted one: its fingerprint, creation time or public part differ"},
		{name: "the key file of the same key under another passphrase, typed with the first", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quRead(t, filepath.Join(fx.same.keys, quKeyFile)))
		}, code: ExitBackend, codes: "[wrong-passphrase]"},
		{name: "the key directory of the same key under another passphrase, typed with the first", edit: func(t *testing.T, c *quCase) {
			quReplaceKeyDir(t, c, fx.same)
		}, code: ExitBackend, codes: "[wrong-passphrase]"},
		{name: "the key file of the same key under another passphrase, typed with that one: the revocation files do not open", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quRead(t, filepath.Join(fx.same.keys, quKeyFile)))
		}, pass: quPass2, res: quFail(6), codes: "[revocation-file]", step: 6,
			words: "the revocation file for compromised did not open with the passphrase that opened another file of the copy; the revocation file for superseded did not open with the passphrase that opened another file of the copy"},
		{name: "the whole key directory of the same key adopted again, typed with its passphrase: the revocations are other signatures", edit: func(t *testing.T, c *quCase) {
			quReplaceKeyDir(t, c, fx.same)
		}, pass: quPass2, res: quFail(6), codes: "[revocation-file]", step: 6,
			words: "the revocation file for compromised is not the revocation whose digest the bundle holds; the revocation file for superseded is not the revocation whose digest the bundle holds"},
		{name: "the key file is the test form only", edit: func(t *testing.T, c *quCase) {
			if err := os.Remove(filepath.Join(c.keys, quKeyFile)); err != nil {
				t.Fatal(err)
			}
			quPlace(t, c, "A.openpgp.key.asc", fx.main.file)
		}, res: quFail(5), codes: "[key-file]", step: 5, words: "the key file is a file of a test root, not an encrypted file of the key store"},
		{name: "the key file is a revocation file", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quRead(t, filepath.Join(c.keys, quRevComp)))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "the key file is a link to the right file elsewhere", edit: func(t *testing.T, c *quCase) {
			elsewhere := filepath.Join(t.TempDir(), "elsewhere")
			quWrite(t, elsewhere, orig)
			quLink(t, elsewhere, filepath.Join(c.keys, quKeyFile))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "the key file is a folder", edit: func(t *testing.T, c *quCase) {
			quFolder(t, filepath.Join(c.keys, quKeyFile))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "the key file is empty", edit: func(t *testing.T, c *quCase) { quPlace(t, c, quKeyFile, nil) },
			res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		// the key file over the largest size, a little over and a sparse file of 300 MiB, is held by the group words (a key file is judged by its size
		// before it is read: the limit is read whole, one byte over and 1 MiB to 512 MiB are not, each failing the step 5 with these words)
		{name: "the key file is not there but a file of another label is", edit: func(t *testing.T, c *quCase) {
			if err := os.Rename(filepath.Join(c.keys, quKeyFile), filepath.Join(c.keys, "B.openpgp.key.age")); err != nil {
				t.Fatal(err)
			}
		}, res: quFail(5), codes: "[key-file]", step: 5, words: "the key file is not in the copy"},
	}
	// the key file cut at each class of length: one byte, in the first line, in the header, in the body, one byte short (nothing is the empty file
	// above; every cut is held at the key store)
	for _, n := range []int{1, 20, 60, len(orig) / 2, len(orig) - 1} {
		specs = append(specs, quSpec{name: fmt.Sprintf("the key file cut to %d of %d bytes", n, len(orig)),
			edit: func(t *testing.T, c *quCase) { quPlace(t, c, quKeyFile, orig[:n]) },
			res:  quFail(5), codes: "[key-file]", step: 5, words: quFormWords})
	}
	quHold(t, fx.main, specs)

	// One bit changed in each class of byte of the file: the file does not open with the passphrase (exit code 4, the passphrase is not asked
	// again) or is damaged (the step 5 fails), and never passes. The classes are those of the form of the sealed file (quSealedClasses); the
	// sweep of every byte, of every cut and of a byte added is made at the key store, where the work factor can be lowered
	// (TestQuEveryChangeOfTheKeyFileOfAnAdoptedKeyIsRefused in internal/keystore/software).
	for _, cl := range quSealedClasses(t, orig) {
		t.Run("one bit changed in "+cl.name, func(t *testing.T) {
			c := fx.main.clone(t)
			quPlace(t, c, quKeyFile, quFlip(orig, cl.at))
			r := c.json(adNewPass)
			switch {
			case r.res.code == ExitBackend && r.codes == "[wrong-passphrase]":
				quWords(t, c, "wrong passphrase", r.res.stderr)
			case r.res.code == ExitRefused && r.results == quFail(5) && r.codes == "[key-file]" && r.verdict == "not-passed":
				quWords(t, c, "damaged", append(r.reasons[:], r.res.stderr)...)
			default:
				t.Errorf("(%d) %v %s %q %q", int(r.res.code), r.results, r.codes, r.reasons, r.res.stderr)
			}
		})
	}
}

// quSealedClass is one class of byte of a sealed file (an age file under a passphrase): the line of the version, the salt of the stanza, its
// body, the MAC, and the first, a middle and the last byte of the payload. (The word of the stanza, the work factor, the dashes before the
// MAC and the nonce are held by the sweep of every byte at the key store.)
type quSealedClass struct {
	name string
	at   int
}

func quSealedClasses(t testing.TB, file []byte) []quSealedClass {
	t.Helper()
	lines := strings.SplitN(string(file), "\n", 4)
	hdr := bytes.Index(file, []byte("\n--- "))
	if len(lines) < 4 || hdr < 0 {
		t.Fatalf("the file is not an age file: %q", file[:min(len(file), 40)])
	}
	end := hdr + 1 + bytes.IndexByte(file[hdr+1:], '\n') + 1
	l0, l1, l2 := len(lines[0]), len(lines[1]), len(lines[2])
	return []quSealedClass{
		{"the version line", 5},
		{"the salt", l0 + 1 + len("-> scrypt ") + 3},
		{"the body of the stanza", l0 + 1 + l1 + 1 + min(2, l2-1)},
		{"the MAC", end - 1 - 5},
		{"the first byte of the payload", end + 16},
		{"the middle of the payload", end + 16 + (len(file)-end-16)/2},
		{"the last byte, the tag of the last chunk", len(file) - 1},
	}
}

// quReplaceKeyDir puts every file of the key directory of another adoption in the copy, and nothing else.
func quReplaceKeyDir(t *testing.T, c *quCase, from *quFx) {
	t.Helper()
	if err := os.RemoveAll(c.keys); err != nil {
		t.Fatal(err)
	}
	rcCopyTree(t, from.keys, c.keys)
}

func quLink(t *testing.T, to, name string) {
	t.Helper()
	_ = os.Remove(name)
	if err := os.Symlink(to, name); err != nil {
		t.Fatal(err)
	}
}

func quFolder(t *testing.T, name string) {
	t.Helper()
	_ = os.RemoveAll(name)
	if err := os.Mkdir(name, 0o700); err != nil {
		t.Fatal(err)
	}
}

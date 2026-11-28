package ceremony_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/trustset"
)

// The personal trust set on a real folder: written whole, written twice, written with a fault at each point, and then
// damaged on the disk in every way that a person or a program can, and judged by CheckAdoptedSet.

// qrSetRun is a bundle with the whole of an adoption written into it, and the arguments of the check of its set.
type qrSetRun struct {
	*aaRun
	q       *qrAdoption
	dir, fp string // the folder and the fingerprint that the check is given
	sha     string // the digest of the certificate that the check is given
}

func qrSetStart(t testing.TB, q *qrAdoption) *qrSetRun {
	t.Helper()
	r := qrStart(t, q)
	r.journals()
	r.artifacts()
	return &qrSetRun{aaRun: r, q: q, dir: r.arts.SetDir, fp: q.plan.Adoption.Fingerprint, sha: q.made.CertificateSHA256}
}

func (r *qrSetRun) pgp() string {
	return filepath.Join(r.setDir(), r.q.plan.Adoption.Fingerprint+".pgp")
}
func (r *qrSetRun) asc() string {
	return filepath.Join(r.setDir(), r.q.plan.Adoption.Fingerprint+".asc")
}

// check is CheckAdoptedSet on the folder, with the arguments that the damage left.
func (r *qrSetRun) check() error { return ceremony.CheckAdoptedSet(r.b.raw, r.dir, r.fp, r.sha) }

func qrDigest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func qrRead(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func qrReadDir(t testing.TB, path string) []os.DirEntry {
	t.Helper()
	e, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func qrInfo(t testing.TB, e os.DirEntry) os.FileInfo {
	t.Helper()
	i, err := e.Info()
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func qrOK(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func qrFlip(t testing.TB, path string, at int) {
	t.Helper()
	b := qrRead(t, path)
	b[at%len(b)] ^= 1
	aaWrite(t, path, b)
}

func TestThePersonalTrustSetOfEveryKindOfAdoptionIsWrittenWholeOnceAndPassesItsCheck(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		r := qrSetStart(t, q)
		if err := r.check(); err != nil {
			t.Fatalf("CheckAdoptedSet: %v", err)
		}
		// the two files with the mode of a trust set, in a folder that holds nothing else
		ents := qrReadDir(t, r.setDir())
		if len(ents) != 2 {
			t.Fatalf("the set holds %v", ents)
		}
		for _, e := range ents {
			info := qrInfo(t, e)
			if info.Mode() != trustset.FileMode {
				t.Errorf("%s has the mode %v, want %v", e.Name(), info.Mode(), trustset.FileMode)
			}
		}
		// the bytes on the disk are the bytes that were made
		if !bytes.Equal(qrRead(t, r.pgp()), q.made.Certificate) || !bytes.Equal(qrRead(t, r.asc()), q.made.Armoured) {
			t.Error("the files of the set are not the certificate and its armoured form that were made")
		}
		// a second write changes nothing, and a third does not either
		for i := 0; i < 2; i++ {
			if err := r.arts.WriteSet(r.b.w); err == nil {
				t.Fatal("the set was written over a set")
			}
		}
		if err := r.check(); err != nil {
			t.Errorf("CheckAdoptedSet after the second write: %v", err)
		}
	})
}

// A write that fails at each of its steps leaves a folder that is not taken for a set: the set is at its name whole, or
// it is not at its name at all, and whatever else stands has the name of a temporary folder.
func TestAFailingWriteOfThePersonalTrustSetNeverLeavesAFolderThatIsTakenForASet(t *testing.T) {
	q := qrMade(t, 2)
	arts, err := ceremony.BuildAdoptedArtifacts(q.plan, q.made)
	if err != nil {
		t.Fatal(err)
	}
	failed, whole := 0, 0
	for n := 1; n < 200; n++ {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "trust"), 0o755); err != nil {
			t.Fatal(err)
		}
		b := openBundle(t, dir, n)
		werr := arts.WriteSet(b.w)
		set := filepath.Join(dir, filepath.FromSlash(arts.SetDir))
		cerr := ceremony.CheckAdoptedSet(b.raw, arts.SetDir, q.plan.Adoption.Fingerprint, q.made.CertificateSHA256)
		_, serr := os.Lstat(set)
		if werr == nil {
			if cerr != nil || b.r.failed {
				t.Fatalf("a write with no error: the check says %v, a fault was injected: %t", cerr, b.r.failed)
			}
			whole++
			break // the fault was not reached: this is the end of the sweep
		}
		failed++
		switch {
		case serr == nil && cerr != nil:
			t.Errorf("fault at call %d: a folder stands at the name of the set and it is not a set: %v", n, cerr)
		case serr != nil && cerr == nil:
			t.Errorf("fault at call %d: the check accepts a set that is not there", n)
		}
		// everything else under trust/ is a temporary folder: a name that is no set name
		ents := qrReadDir(t, filepath.Join(dir, "trust"))
		for _, e := range ents {
			if filepath.Join(dir, "trust", e.Name()) == set {
				continue
			}
			if strings.HasPrefix(e.Name(), "1-") {
				t.Errorf("fault at call %d: %s stands in trust/ with the name of a set", n, e.Name())
			}
			if err := ceremony.CheckAdoptedSet(b.raw, "trust/"+e.Name(), q.plan.Adoption.Fingerprint, q.made.CertificateSHA256); err == nil {
				t.Errorf("fault at call %d: the leftover %s is taken for a set", n, e.Name())
			}
		}
	}
	if failed < 5 || whole != 1 {
		t.Errorf("%d faults were injected and %d writes were whole: the sweep did not reach the end of the write", failed, whole)
	}
}

// qrSetDamage is one damage of the disk, and what CheckAdoptedSet is expected to say about it.
type qrSetDamage struct {
	name string
	do   func(t *testing.T, r *qrSetRun)
	// accepted says that the check takes the damaged set for the set, pinned here as it is. Only the modes are so: a bundle
	// lives in a git repository, which keeps no mode but the executable bit, so a check of the modes would fail on an
	// honest clone, and the check of the set does not look at them.
	accepted bool
	// sameKey says that the damage needs another adoption of the same key, which only the keys of P-384 have in the kit.
	sameKey bool
}

func qrSetDamages() []qrSetDamage {
	other := func(t *testing.T, r *qrSetRun) *qrAdoption { return qrOtherKey(t, r.q) }
	rename := func(t *testing.T, r *qrSetRun, fp string) {
		for _, ext := range []string{".pgp", ".asc"} {
			if err := os.Rename(filepath.Join(r.setDir(), r.fp+ext), filepath.Join(r.setDir(), fp+ext)); err != nil {
				t.Fatal(err)
			}
		}
	}
	linkInPlace := func(path string) func(t *testing.T, r *qrSetRun) {
		return func(t *testing.T, r *qrSetRun) {
			// a link whose target holds the right bytes, outside the set, in the bundle
			target := filepath.Join(r.b.dir, "elsewhere-"+filepath.Base(path))
			aaWrite(t, target, qrRead(t, path))
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}
	}
	armour := func(edit func(a []byte) []byte) func(t *testing.T, r *qrSetRun) {
		return func(t *testing.T, r *qrSetRun) { aaWrite(t, r.asc(), edit(qrRead(t, r.asc()))) }
	}
	replaceOnce := func(old, new string) func(a []byte) []byte {
		return func(a []byte) []byte {
			if !bytes.Contains(a, []byte(old)) {
				panic("the armoured form has no " + old)
			}
			return bytes.Replace(a, []byte(old), []byte(new), 1)
		}
	}
	return []qrSetDamage{
		// what is in the folder
		{name: "an extra file", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, filepath.Join(r.setDir(), "notes.txt"), []byte("x")) }},
		{name: "an extra file that is hidden", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, filepath.Join(r.setDir(), ".hidden"), []byte("x")) }},
		{name: "an extra empty folder", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Mkdir(filepath.Join(r.setDir(), "more"), 0o755)) }},
		{name: "a root list", do: func(t *testing.T, r *qrSetRun) {
			aaWrite(t, filepath.Join(r.setDir(), trustset.RootListFile), []byte("{}"))
		}},
		{name: "a keyring", do: func(t *testing.T, r *qrSetRun) {
			aaWrite(t, filepath.Join(r.setDir(), trustset.KeyringFile), []byte("x"))
		}},
		{name: "the certificate missing", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Remove(r.pgp())) }},
		{name: "the armoured form missing", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Remove(r.asc())) }},
		{name: "both files missing", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Remove(r.pgp()))
			qrOK(t, os.Remove(r.asc()))
		}},
		{name: "a folder in place of the certificate", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Remove(r.pgp()))
			qrOK(t, os.Mkdir(r.pgp(), 0o755))
		}},
		{name: "a folder in place of the armoured form", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Remove(r.asc()))
			qrOK(t, os.Mkdir(r.asc(), 0o755))
		}},
		{name: "a link in place of the certificate", do: func(t *testing.T, r *qrSetRun) { linkInPlace(r.pgp())(t, r) }},
		{name: "a link in place of the armoured form", do: func(t *testing.T, r *qrSetRun) { linkInPlace(r.asc())(t, r) }},
		{name: "a link to the other file in place of the certificate", do: func(t *testing.T, r *qrSetRun) {
			qrOK(t, os.Remove(r.pgp()))
			qrOK(t, os.Symlink(r.asc(), r.pgp()))
		}},
		{name: "a link in place of the set folder", do: func(t *testing.T, r *qrSetRun) {
			target := filepath.Join(r.b.dir, "elsewhere")
			qrOK(t, os.Rename(r.setDir(), target))
			qrOK(t, os.Symlink(target, r.setDir()))
		}},
		{name: "a link in place of the trust folder", do: func(t *testing.T, r *qrSetRun) {
			trust := filepath.Join(r.b.dir, "trust")
			qrOK(t, os.Rename(trust, filepath.Join(r.b.dir, "trust-elsewhere")))
			qrOK(t, os.Symlink(filepath.Join(r.b.dir, "trust-elsewhere"), trust))
		}},
		{name: "the set folder missing", do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.RemoveAll(r.setDir())) }},
		// the mode
		{name: "the certificate with the mode 0600", accepted: true, do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Chmod(r.pgp(), 0o600)) }},
		{name: "the certificate with the mode 0666", accepted: true, do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Chmod(r.pgp(), 0o666)) }},
		{name: "the armoured form with the mode 0755", accepted: true, do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Chmod(r.asc(), 0o755)) }},
		{name: "the set folder with the mode 0777", accepted: true, do: func(t *testing.T, r *qrSetRun) { qrOK(t, os.Chmod(r.setDir(), 0o777)) }},
		// the certificate
		{name: "one byte of the certificate changed", do: func(t *testing.T, r *qrSetRun) { qrFlip(t, r.pgp(), 10) }},
		{name: "the last byte of the certificate changed", do: func(t *testing.T, r *qrSetRun) { qrFlip(t, r.pgp(), -1+len(r.q.made.Certificate)) }},
		{name: "a byte added to the certificate", do: func(t *testing.T, r *qrSetRun) {
			aaWrite(t, r.pgp(), append(r.q.made.Certificate[:len(r.q.made.Certificate):len(r.q.made.Certificate)], 0))
		}},
		{name: "the certificate cut short", do: func(t *testing.T, r *qrSetRun) {
			aaWrite(t, r.pgp(), r.q.made.Certificate[:len(r.q.made.Certificate)-1])
		}},
		{name: "the certificate of another key under the right names", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, r.pgp(), other(t, r).made.Certificate) }},
		{name: "the certificate of another key, its digest given, under the right names", do: func(t *testing.T, r *qrSetRun) {
			o := other(t, r)
			aaWrite(t, r.pgp(), o.made.Certificate)
			r.sha = o.made.CertificateSHA256
		}},
		{name: "the certificate of another key, its digest, its fingerprint and its folder given", do: func(t *testing.T, r *qrSetRun) {
			// the files of the other key are in this key's folder under this key's names, and the caller holds the
			// other key's digest and name of folder: the folder is not the one that the digest names
			o := other(t, r)
			aaWrite(t, r.pgp(), o.made.Certificate)
			aaWrite(t, r.asc(), o.made.Armoured)
			r.sha, r.fp = o.made.CertificateSHA256, o.plan.Adoption.Fingerprint
		}},
		{name: "the right certificate under the names of another fingerprint", do: func(t *testing.T, r *qrSetRun) {
			rename(t, r, strings.Repeat("c", 40))
		}},
		{name: "the right certificate under the names of another fingerprint, which the caller expects", do: func(t *testing.T, r *qrSetRun) {
			rename(t, r, strings.Repeat("c", 40))
			r.fp = strings.Repeat("c", 40)
		}},
		{name: "the files of another key under its names", do: func(t *testing.T, r *qrSetRun) {
			o := other(t, r)
			qrOK(t, os.Remove(r.pgp()))
			qrOK(t, os.Remove(r.asc()))
			aaWrite(t, filepath.Join(r.setDir(), o.plan.Adoption.Fingerprint+".pgp"), o.made.Certificate)
			aaWrite(t, filepath.Join(r.setDir(), o.plan.Adoption.Fingerprint+".asc"), o.made.Armoured)
		}},
		{name: "the set folder under another digest, given as its folder", do: func(t *testing.T, r *qrSetRun) {
			name := "trust/1-00000000"
			qrOK(t, os.Rename(r.setDir(), filepath.Join(r.b.dir, filepath.FromSlash(name))))
			r.dir = name
		}},
		{name: "the set folder under another sequence, given as its folder", do: func(t *testing.T, r *qrSetRun) {
			name := "trust/2-" + r.sha[:8]
			qrOK(t, os.Rename(r.setDir(), filepath.Join(r.b.dir, filepath.FromSlash(name))))
			r.dir = name
		}},
		{name: "the certificate and the armoured form of another adoption of the same key", sameKey: true, do: func(t *testing.T, r *qrSetRun) {
			for i := range qrCfgs {
				if o := qrMade(t, i); o.plan.Adoption.Fingerprint == r.fp && o.made.CertificateSHA256 != r.sha {
					aaWrite(t, r.pgp(), o.made.Certificate)
					aaWrite(t, r.asc(), o.made.Armoured)
					return
				}
			}
			t.Fatal("the kit holds one adoption of this key")
		}},
		{name: "a wrong digest given", do: func(t *testing.T, r *qrSetRun) { r.sha = strings.Repeat("1", 64) }},
		{name: "the digest of the changed certificate given, with its folder", do: func(t *testing.T, r *qrSetRun) {
			changed := slices.Concat(r.q.made.Certificate, []byte{0})
			aaWrite(t, r.pgp(), changed)
			r.sha = qrDigest(changed)
			name := "trust/1-" + r.sha[:8]
			qrOK(t, os.Rename(r.setDir(), filepath.Join(r.b.dir, filepath.FromSlash(name))))
			r.dir = name
		}},
		{name: "the digest of the changed certificate given, with the old folder", do: func(t *testing.T, r *qrSetRun) {
			changed := slices.Concat(r.q.made.Certificate, []byte{0})
			aaWrite(t, r.pgp(), changed)
			r.sha = qrDigest(changed)
		}},
		// the armoured form
		{name: "the armoured form with a header line", do: armour(replaceOnce("-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: not the one that was made\n"))},
		{name: "the armoured form with another Version line", do: armour(func(a []byte) []byte {
			return bytes.Replace(a, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: Another 9.9\n"), 1)
		})},
		{name: "the armoured form with a wrong checksum", do: armour(func(a []byte) []byte {
			i := bytes.LastIndex(a, []byte("\n=")) + 2
			b := slices.Clone(a)
			b[i] = 'A'
			if a[i] == 'A' {
				b[i] = 'B'
			}
			return b
		})},
		{name: "the armoured form with no checksum", do: armour(func(a []byte) []byte {
			i := bytes.LastIndex(a, []byte("\n=")) + 1
			j := bytes.Index(a[i:], []byte("\n")) + i + 1
			return slices.Concat(a[:i], a[j:])
		})},
		{name: "the armoured form with text before it", do: armour(func(a []byte) []byte { return append([]byte("a note before the block\n"), a...) })},
		{name: "the armoured form with text after it", do: armour(func(a []byte) []byte { return append(slices.Clone(a), []byte("a note after the block\n")...) })},
		{name: "the armoured form with the block twice", do: armour(func(a []byte) []byte { return slices.Concat(a, a) })},
		{name: "the armoured form with the armour of another certificate after it", do: func(t *testing.T, r *qrSetRun) {
			aaWrite(t, r.asc(), slices.Concat(r.q.made.Armoured, qrOtherKey(t, r.q).made.Armoured))
		}},
		{name: "the armoured form with a block of a secret key after it", do: func(t *testing.T, r *qrSetRun) {
			k := exporttest.Make(t, exporttest.Spec{Algorithm: exporttest.P384, Identities: []exporttest.Identity{qrPerson}})
			aaWrite(t, r.asc(), slices.Concat(r.q.made.Armoured, exporttest.Armour(t, k.File)))
		}},
		{name: "the armoured form with no line feed at its end", do: armour(func(a []byte) []byte { return bytes.TrimRight(a, "\n") })},
		{name: "the armoured form with line ends of two bytes", do: armour(func(a []byte) []byte { return bytes.ReplaceAll(a, []byte("\n"), []byte("\r\n")) })},
		{name: "the armoured form with blank lines before the block", do: armour(func(a []byte) []byte { return append([]byte("\n\n\n"), a...) })},
		{name: "the armoured form of a private key block", do: armour(func(a []byte) []byte {
			a = bytes.Replace(a, []byte("PUBLIC KEY BLOCK"), []byte("PRIVATE KEY BLOCK"), 2)
			return a
		})},
		{name: "the armoured form of a signature block", do: armour(func(a []byte) []byte { return bytes.Replace(a, []byte("PUBLIC KEY BLOCK"), []byte("SIGNATURE"), 2) })},
		{name: "the armoured form of another certificate", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, r.asc(), qrOtherKey(t, r.q).made.Armoured) }},
		{name: "the armoured form of the same key with another set of user IDs", sameKey: true, do: func(t *testing.T, r *qrSetRun) {
			for i := range qrCfgs {
				if o := qrMade(t, i); o.plan.Adoption.Fingerprint == r.fp && o.cfg.name != r.q.cfg.name && !bytes.Equal(o.made.Armoured, r.q.made.Armoured) {
					aaWrite(t, r.asc(), o.made.Armoured)
					return
				}
			}
			t.Fatal("the kit holds one adoption of this key")
		}},
		{name: "the armoured form of the binary certificate", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, r.asc(), r.q.made.Certificate) }},
		{name: "an empty armoured form", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, r.asc(), nil) }},
		{name: "an empty certificate", do: func(t *testing.T, r *qrSetRun) { aaWrite(t, r.pgp(), nil) }},
	}
}

func TestThePersonalTrustSetCheckJudgesEveryDamageOfTheDiskAsPinned(t *testing.T) {
	for _, d := range qrSetDamages() {
		t.Run(strings.ReplaceAll(d.name, " ", "_"), func(t *testing.T) {
			// the damages are of the kinds of key by turns, so that each kind meets each damage over the suite
			for _, i := range []int{0, 3, 4} {
				q := qrMade(t, i)
				if d.sameKey && qrCfgs[i].algo != exporttest.P384 {
					continue
				}
				r := qrSetStart(t, q)
				d.do(t, r)
				err := r.check()
				if d.accepted {
					if err != nil {
						t.Errorf("%s: the damage was taken for a set before (pinned as accepted), now refused: %v", q.cfg.name, err)
					}
					continue
				}
				qrReadable(t, d.name+" ("+q.cfg.name+")", err)
			}
		})
	}
}

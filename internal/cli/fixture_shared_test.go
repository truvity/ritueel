//go:build linux

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Shared adoptions. An adoption in a test costs seconds (about seven derivations of a passphrase at the real work factor), and the package made about ninety of
// a handful of distinct ones. The fixtures that are the same adoption (rcAdopt, chAdoptTwo, chAdoptTwoRetired, qvAdoptWith) are made once for each kind in the
// test binary, in a folder that TestMain owns and removes, and each caller gets its own copy of the bundle, of the key directory and of the exported file, in
// the folders of its own test, with the paths, the modes and the bytes of the original. A test that is about the adoption itself (its transcript, a second
// adoption on purpose, the real flow, a clock or inputs of its own) uses the real functions (rcAdoptReal and the others) and shares nothing.
//
// The original is never given to a caller, and it is guarded: a digest of its whole tree (paths, modes, bytes) is taken when it is made, and TestMain compares it
// at the end; a difference fails the binary and names the first path that differs.

// sharedAdoption is one adoption that was made and put aside.
type sharedAdoption struct {
	dir  string // the folder of the original, under the root of the binary
	fx   rcFixture
	tree map[string]string
}

var (
	sharedRoot string
	sharedMade = map[string]*sharedAdoption{}
	sharedKeys []string // the keys of sharedMade in the order they were made
)

func init() {
	testMainSetup = append(testMainSetup, func() error {
		d, err := os.MkdirTemp("", "ritueel-cli-shared-fixtures-")
		sharedRoot = d
		return err
	})
	testMainDone = append(testMainDone, func() error {
		err := sharedVerify()
		if sharedRoot != "" {
			_ = os.RemoveAll(sharedRoot)
		}
		return err
	})
}

// sharedAdopted gives the caller its own copy of the adoption of the kind: the first call for a kind makes it with build (in the folders of that test), puts the
// original aside and digests it; every call, the first too, returns a copy.
func sharedAdopted(t *testing.T, kind string, build func(t *testing.T) *rcFixture) *rcFixture {
	t.Helper()
	a := sharedMade[kind]
	if a == nil {
		if sharedRoot == "" {
			t.Fatal("the folder of the shared fixtures is not there: TestMain makes it")
		}
		a = sharedFreeze(t, kind, build(t))
		sharedMade[kind] = a
		sharedKeys = append(sharedKeys, kind)
	}
	return a.give(t)
}

// sharedFreeze copies a fresh adoption into the folder of the binary and digests the copy.
func sharedFreeze(t *testing.T, kind string, src *rcFixture) *sharedAdoption {
	t.Helper()
	dir := filepath.Join(sharedRoot, fmt.Sprintf("%02d", len(sharedMade)))
	a := &sharedAdoption{dir: dir, fx: *src}
	a.fx.secret = bytes.Clone(src.secret)
	a.fx.bundle, a.fx.keys, a.fx.export = filepath.Join(dir, "bundle"), filepath.Join(dir, "keys"), ""
	sharedCopy(t, src.bundle, a.fx.bundle)
	sharedCopy(t, src.keys, a.fx.keys)
	if src.export != "" {
		a.fx.export = filepath.Join(dir, "export", filepath.Base(src.export))
		sharedCopy(t, src.export, a.fx.export)
	}
	tree, err := sharedTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	a.tree = tree
	return a
}

// give is a copy of the original in the folders of the test: the bundle in a folder of its own, the key directory as keys in another, and the export in a third.
func (a *sharedAdoption) give(t *testing.T) *rcFixture {
	t.Helper()
	fx := a.fx
	fx.secret = bytes.Clone(a.fx.secret)
	fx.bundle = t.TempDir()
	sharedCopy(t, a.fx.bundle, fx.bundle)
	fx.keys = filepath.Join(t.TempDir(), "keys")
	sharedCopy(t, a.fx.keys, fx.keys)
	if a.fx.export != "" {
		fx.export = filepath.Join(t.TempDir(), filepath.Base(a.fx.export))
		sharedCopy(t, a.fx.export, fx.export)
	}
	return &fx
}

// sharedCopy copies a file or a folder with the exact modes of every entry (not the modes that the umask leaves), onto dst, which is made when it is not there.
func sharedCopy(t testing.TB, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := os.MkdirAll(to, 0o700); err != nil {
				return err
			}
		case info.Mode().IsRegular():
			if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.WriteFile(to, b, 0o600); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is neither a folder nor a plain file", p)
		}
		return os.Chmod(to, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// sharedTree is the paths of a tree, each with its mode and the digest of its bytes.
func sharedTree(dir string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			out[rel] = info.Mode().String() + " " + hex.EncodeToString(sum[:])
		} else {
			out[rel] = info.Mode().String()
		}
		return nil
	})
	return out, err
}

// sharedDifference is the first path, in order, at which two trees differ, and how; "" when they are equal.
func sharedDifference(want, got map[string]string) string {
	var paths []string
	for p := range want {
		paths = append(paths, p)
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			paths = append(paths, p)
		}
	}
	slices.Sort(paths)
	for _, p := range paths {
		w, wok := want[p]
		g, gok := got[p]
		switch {
		case !gok:
			return p + ": is gone (was " + w + ")"
		case !wok:
			return p + ": is new (" + g + ")"
		case w != g:
			return p + ": was " + w + ", is " + g
		}
	}
	return ""
}

// sharedVerify compares every original with the digest taken when it was made.
func sharedVerify() error {
	var bad []string
	for _, kind := range sharedKeys {
		a := sharedMade[kind]
		now, err := sharedTree(a.dir)
		if err != nil {
			bad = append(bad, kind+": "+err.Error())
			continue
		}
		if d := sharedDifference(a.tree, now); d != "" {
			bad = append(bad, kind+": "+d)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("a test changed a shared adoption (the first path that differs): %s", strings.Join(bad, "; "))
	}
	return nil
}

// A copy of a shared adoption is the original in paths, modes and bytes, is a folder of its own, leaves the original as it was, and a check restore on a fresh
// copy passes.
func TestSharedAdoptionsAreGivenAsExactCopiesAndTheOriginalIsGuarded(t *testing.T) {
	a := rcAdopt(t, 0)
	b := rcAdopt(t, 0)
	orig := sharedMade["rc:0"]
	if orig == nil {
		t.Fatal("rcAdopt does not share")
	}
	for name, fx := range map[string]*rcFixture{"the first copy": a, "the second copy": b} {
		for what, pair := range map[string][2]string{"bundle": {orig.fx.bundle, fx.bundle}, "keys": {orig.fx.keys, fx.keys}} {
			want, err := sharedTree(pair[0])
			if err != nil {
				t.Fatal(err)
			}
			got, err := sharedTree(pair[1])
			if err != nil {
				t.Fatal(err)
			}
			if d := sharedDifference(want, got); d != "" {
				t.Errorf("%s, %s: %s", name, what, d)
			}
		}
		if got, err := os.ReadFile(fx.export); err != nil {
			t.Error(err)
		} else if want, _ := os.ReadFile(orig.fx.export); !bytes.Equal(got, want) {
			t.Errorf("%s: the export differs", name)
		}
		if info, err := os.Stat(fx.export); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: the export: %v %v", name, info, err)
		}
		if fx.fingerprint != orig.fx.fingerprint || !bytes.Equal(fx.secret, orig.fx.secret) || fx.plan != orig.fx.plan || fx.planDigest != orig.fx.planDigest {
			t.Errorf("%s: a field differs", name)
		}
	}
	if a.bundle == b.bundle || a.keys == b.keys || a.export == b.export || strings.HasPrefix(a.bundle, sharedRoot) || strings.HasPrefix(a.keys, sharedRoot) {
		t.Errorf("the copies share a folder with each other or with the original: %s %s", a.bundle, b.bundle)
	}
	// a write into a copy does not reach the original or the other copy
	if err := os.WriteFile(filepath.Join(a.bundle, "stray"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(b.bundle, "stray")); err == nil {
		t.Error("a write into a copy is in the other copy")
	}
	if err := sharedVerify(); err != nil {
		t.Error(err)
	}
	// the guard sees a change of the original, in a byte and in a mode, names the first path that differs, and sees it again when it is put back
	var victim string
	for p, v := range orig.tree {
		if strings.HasPrefix(v, "-rw") && strings.HasPrefix(p, "keys"+string(filepath.Separator)) && (victim == "" || p < victim) {
			victim = p
		}
	}
	if victim == "" {
		t.Fatal("no file in the key directory of the original")
	}
	path := filepath.Join(orig.dir, victim)
	was, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	restore := func() {
		if err := os.WriteFile(path, was, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	defer restore()
	for name, change := range map[string]func() error{
		"a byte": func() error {
			return os.WriteFile(path, append(bytes.Clone(was[:len(was)-1]), was[len(was)-1]^1), info.Mode().Perm())
		},
		"a mode": func() error { return os.Chmod(path, 0o640) },
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if err := sharedVerify(); err == nil || !strings.Contains(err.Error(), victim+": was ") {
			t.Errorf("%s: the guard says %v, want the path %s", name, err, victim)
		}
		restore()
		if err := sharedVerify(); err != nil {
			t.Errorf("%s: after it was put back: %v", name, err)
		}
	}
	// a check restore on a fresh copy passes
	c := rcAdopt(t, 0).copy(t)
	if r := c.run(adNewPass, rcAccept...); r.code != ExitOK {
		t.Errorf("check restore on a copy: (%d, %q)", int(r.code), r.stderr)
	}
}

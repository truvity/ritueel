//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// quOutside copies the key directory of the case to a folder of its own outside the folders that a run lists, so that a test can take
// the permissions from it, and gives them back at the end.
func quOutside(t *testing.T, c *quCase) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "copy")
	rcCopyTree(t, c.keys, dir)
	t.Cleanup(func() {
		_ = os.Chmod(dir, 0o700)
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			_ = os.Chmod(filepath.Join(dir, e.Name()), 0o600)
		}
	})
	return dir
}

// The key directory and the bundle folder that are given: a key directory that is not a folder, is missing, is the bundle or inside it,
// has no access, holds a file that cannot be read or holds none of the files is never a pass, and its words name no path; a bundle folder
// that cannot be opened is a stop with exit code 1 and never a pass.
func quKeyDirs(t *testing.T, fx *quFixtures) {
	type tc struct {
		name  string
		keys  func(t *testing.T, c *quCase) string
		code  ExitCode
		codes string
		words string
		res   [7]string
	}
	cases := []tc{
		{"a file", func(t *testing.T, c *quCase) string { return filepath.Join(c.keys, quKeyFile) }, ExitBackend, "[key-dir]", "the key directory is not a folder; nothing was read or written", [7]string{}},
		{"a folder that does not exist", func(t *testing.T, c *quCase) string { return filepath.Join(c.root, "no-such-folder") }, ExitBackend, "[key-dir]", "the key directory does not exist; nothing was read or written", [7]string{}},
		{"the bundle folder", func(t *testing.T, c *quCase) string { return c.bundle }, ExitBackend, "[key-dir]", "the bundle folder is the key directory or lies inside it, so the report of the check would be written into the copy; give the copy of the key directory outside the bundle, and the bundle outside the copy; nothing was read or written", [7]string{}},
		{"a folder inside the bundle", func(t *testing.T, c *quCase) string { return filepath.Join(c.bundle, "history") }, ExitBackend, "[key-dir]", "the key directory is the bundle folder or inside it; nothing was read or written", [7]string{}},
		{"a link to a folder inside the bundle", func(t *testing.T, c *quCase) string {
			l := filepath.Join(c.root, "link-into-bundle")
			quLink(t, filepath.Join(c.bundle, "history"), l)
			return l
		}, ExitBackend, "[key-dir]", "the key directory is the bundle folder or inside it; nothing was read or written", [7]string{}},
		{"a folder with no access", func(t *testing.T, c *quCase) string {
			d := quOutside(t, c)
			if err := os.Chmod(d, 0o000); err != nil {
				t.Fatal(err)
			}
			return d
		}, ExitBackend, "[key-dir]", "the key directory cannot be opened; nothing was read or written", [7]string{}},
		{"a folder that cannot be listed", func(t *testing.T, c *quCase) string {
			d := quOutside(t, c)
			if err := os.Chmod(d, 0o300); err != nil {
				t.Fatal(err)
			}
			return d
		}, ExitBackend, "[key-dir]", "the key directory cannot be opened; nothing was read or written", [7]string{}},
		{"a key file that cannot be read", func(t *testing.T, c *quCase) string {
			d := quOutside(t, c)
			if err := os.Chmod(filepath.Join(d, quKeyFile), 0o000); err != nil {
				t.Fatal(err)
			}
			return d
		}, ExitBackend, "[key-dir]", "the key directory cannot be read: permission was denied; nothing was written", [7]string{}},
		{"a revocation file that cannot be read", func(t *testing.T, c *quCase) string {
			d := quOutside(t, c)
			if err := os.Chmod(filepath.Join(d, quRevSupe), 0o000); err != nil {
				t.Fatal(err)
			}
			return d
		}, ExitBackend, "[key-dir]", "the key directory cannot be read: permission was denied; nothing was written", [7]string{}},
		{"an empty folder", func(t *testing.T, c *quCase) string {
			d := filepath.Join(c.root, "empty")
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
			return d
		}, ExitRefused, "[key-file revocation-file]", "", quRes(quPassed, quNotRun, quNotRun, quPassed, quFailed, quFailed, quPassed)},
		{"the folder that holds the bundle and the copy", func(t *testing.T, c *quCase) string { return c.root }, ExitBackend, "[key-dir]", "the bundle folder is the key directory or lies inside it, so the report of the check would be written into the copy; give the copy of the key directory outside the bundle, and the bundle outside the copy; nothing was read or written", [7]string{}},
		{"the folder that is the working folder of the process", func(t *testing.T, c *quCase) string {
			wd, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			return wd
		}, ExitRefused, "[key-file revocation-file]", "", quRes(quPassed, quNotRun, quNotRun, quPassed, quFailed, quFailed, quPassed)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := fx.main.clone(t)
			k.keys = c.keys(t, k)
			r := k.json(adNewPass)
			if r.res.code == ExitOK {
				t.Fatalf("a key directory that is not the copy passed")
			}
			r.want(t, c.code, c.res, c.codes)
			if c.words != "" && r.res.stderr != "ritueel: "+c.words+". "+quAdvice+"\n" {
				t.Errorf("the words: %q, want %q", r.res.stderr, c.words)
			}
			quWords(t, k, c.name, append(r.reasons[:], r.res.stderr)...)
		})
	}

	// What is not a fault: a link to the copy, a name with a slash at its end, and a way round through the parent are the same folder.
	t.Run("the same folder by another name passes", func(t *testing.T) {
		k := fx.main.clone(t)
		link := filepath.Join(k.root, "link")
		if err := os.Symlink(k.keys, link); err != nil {
			t.Fatal(err)
		}
		keys := k.keys
		for _, name := range []string{link, keys + "/", filepath.Join(keys, "..", filepath.Base(keys))} {
			k.keys = name
			if r := k.json(adNewPass); r.res.code != ExitOK || r.results != quAllOK {
				t.Errorf("%q: (%d) %v %q", name, int(r.res.code), r.results, r.res.stderr)
			}
		}
		k.keys = keys
	})

	// The bundle folder that is given.
	t.Run("a bundle folder that cannot be opened is a stop and never a pass", func(t *testing.T) {
		k := fx.main.clone(t)
		outside := filepath.Join(t.TempDir(), "bundle")
		rcCopyTree(t, k.bundle, outside)
		t.Cleanup(func() {
			_ = os.Chmod(filepath.Join(outside, "history"), 0o755)
			_ = os.Chmod(filepath.Join(outside, "roots"), 0o755)
		})
		blocked := func(name string) string {
			d := filepath.Join(t.TempDir(), "b")
			rcCopyTree(t, k.bundle, d)
			if err := os.Chmod(filepath.Join(d, name), 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(filepath.Join(d, name), 0o755) })
			return d
		}
		link := filepath.Join(k.root, "blink")
		if err := os.Symlink(k.bundle, link); err != nil {
			t.Fatal(err)
		}
		for name, dir := range map[string]string{
			"missing":                  filepath.Join(k.root, "missing"),
			"a file":                   filepath.Join(k.bundle, "ritueel.yaml"),
			"a link":                   link,
			"a history with no access": blocked("history"),
			"roots with no access":     blocked("roots"),
		} {
			res := k.doScan(nil, false, append([]string{"--dir", dir, "check", "restore", "--key-dir", k.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)...)
			// what is decided: a stop, exit code 1, with the advice; the words of the cause are those that every command with --dir gives
			if res.code != ExitFailure || res.stdout != "" || !strings.HasSuffix(res.stderr, ". "+quAdvice+"\n") {
				t.Errorf("%s: (%d) %q %q", name, int(res.code), res.stdout, res.stderr)
			}
			js := k.doScan(nil, false, append([]string{"--dir", dir, "--output", "json", "check", "restore", "--key-dir", k.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)...)
			if o := object(t, js.stdout); js.code != ExitFailure || o["advice"] != quAdvice || o["fingerprint"] != nil || o["last_record_sha256"] != nil || !strings.Contains(o["error"].(string), quAdvice) {
				t.Errorf("%s: %v", name, o)
			}
		}
	})
}

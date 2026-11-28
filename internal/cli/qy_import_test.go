//go:build linux || darwin

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The exported file and the folder it lies in: no output and no written file holds its name or its path, whatever
// the name and whatever the fault; and a file inside the bundle folder or the work tree of its repository is refused.

// qyOdd is a scenario of an export that is odd or cannot be read: it makes the path and says whether the plan is made.
type qyOdd struct {
	name string
	make func(t *testing.T, good []byte) (path string, ok bool)
}

// The tokens are letters only, so that an escape of the punctuation around them does not hide them.
const (
	qyNameToken = "qanamezz"
	qyDirToken  = "qadirzz"
)

func qyScenarios() []qyOdd {
	file := func(t *testing.T, dir, name string, data []byte) string {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	root := func(t *testing.T) string { return filepath.Join(t.TempDir(), qyDirToken) }
	return []qyOdd{
		{"a plain name", func(t *testing.T, g []byte) (string, bool) { return file(t, root(t), qyNameToken+".gpg", g), true }},
		{"a name that looks like an option", func(t *testing.T, g []byte) (string, bool) {
			return file(t, root(t), "-"+qyNameToken+"-flag.gpg", g), true
		}},
		{"a hidden name", func(t *testing.T, g []byte) (string, bool) { return file(t, root(t), "."+qyNameToken, g), true }},
		{"a space in the name", func(t *testing.T, g []byte) (string, bool) { return file(t, root(t), qyNameToken+" two.gpg", g), false }},
		{"a newline in the name", func(t *testing.T, g []byte) (string, bool) {
			return file(t, root(t), qyNameToken+"\nplan digest 00.gpg", g), false
		}},
		{"an escape sequence in the name", func(t *testing.T, g []byte) (string, bool) {
			return file(t, root(t), qyNameToken+"\x1b[31m.gpg", g), false
		}},
		{"a name that is not UTF-8", func(t *testing.T, g []byte) (string, bool) { return file(t, root(t), qyNameToken+"\xff.gpg", g), false }},
		{"a name of 255 bytes", func(t *testing.T, g []byte) (string, bool) {
			return file(t, root(t), qyNameToken+strings.Repeat("x", 255-len(qyNameToken)), g), true
		}},
		{"a folder with a space and a newline in its name", func(t *testing.T, g []byte) (string, bool) {
			return file(t, filepath.Join(t.TempDir(), qyDirToken+" two\nlines"), qyNameToken+".gpg", g), true
		}},
		{"a long path", func(t *testing.T, g []byte) (string, bool) {
			dir := t.TempDir()
			for i := 0; len(dir) < 3300; i++ {
				dir = filepath.Join(dir, qyDirToken+strings.Repeat("d", 100))
			}
			return file(t, dir, qyNameToken+".gpg", g), true
		}},
		{"a symbolic link to the file", func(t *testing.T, g []byte) (string, bool) {
			dir := root(t)
			target := file(t, dir, "target-"+qyNameToken, g)
			link := filepath.Join(dir, qyNameToken+"-link.gpg")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link, false
		}},
		{"a folder in place of the file", func(t *testing.T, g []byte) (string, bool) {
			p := filepath.Join(root(t), qyNameToken+".gpg")
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			return p, false
		}},
		{"a file that is not there", func(t *testing.T, g []byte) (string, bool) {
			dir := root(t)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(dir, qyNameToken+".gpg"), false
		}},
		{"a folder that is not there", func(t *testing.T, g []byte) (string, bool) {
			return filepath.Join(root(t), "none", qyNameToken+".gpg"), false
		}},
		{"a file that cannot be read", func(t *testing.T, g []byte) (string, bool) {
			p := file(t, root(t), qyNameToken+".gpg", g)
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			if f, err := os.Open(p); err == nil {
				_ = f.Close()
				t.Skip("the file can be read in spite of its mode: the tests run as a user that ignores it")
			}
			return p, false
		}},
		{"a folder that cannot be entered", func(t *testing.T, g []byte) (string, bool) {
			dir := root(t)
			p := file(t, dir, qyNameToken+".gpg", g)
			if err := os.Chmod(dir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			if _, err := os.Stat(p); err == nil {
				t.Skip("the folder can be entered in spite of its mode")
			}
			return p, false
		}},
		{"an empty file", func(t *testing.T, g []byte) (string, bool) { return file(t, root(t), qyNameToken+".gpg", nil), false }},
		{"a file of the wrong kind", func(t *testing.T, g []byte) (string, bool) {
			return file(t, root(t), qyNameToken+".gpg", []byte("not a key: "+qyNameToken)), false
		}},
	}
}

func TestTheNameAndThePathOfTheExportAreInNoOutputAndNoFileWhateverTheNameOrTheFault(t *testing.T) {
	k, _ := aiKey(t)
	for _, sc := range qyScenarios() {
		for _, output := range []string{"text", "json"} {
			t.Run(sc.name+"/"+output, func(t *testing.T) {
				dir := apBundle(t, map[string]string{"ritueel.yaml": aiSettings, "want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1)})
				path, ok := sc.make(t, k.File)
				before, entries := crqSnapshot(t, dir), entriesOf(t, dir)
				args := []string{"--import", path}
				if output == "json" {
					args = append(args, "--output", "json")
				}
				r := apPlanOnly(t, apClock, dir, args...)
				all := r.stdout + r.stderr
				written := qyWritten(t, dir, entries)
				for p, b := range written {
					all += "\n" + p + "\n" + string(b)
				}
				for _, bad := range []string{qyNameToken, qyDirToken, filepath.Dir(path)} {
					if strings.Contains(all, bad) {
						t.Errorf("a text holds %q: stdout %.300q stderr %.300q", bad, r.stdout, r.stderr)
					}
				}
				if ok != (r.code == ExitOK) && sc.name != "a file that cannot be read" {
					t.Errorf("(%d, %q, %q), planned %v", int(r.code), r.stdout, r.stderr, ok)
				}
				if r.code != ExitOK {
					crqSame(t, "the failed command", before, crqSnapshot(t, dir))
					if !printable([]byte(strings.ReplaceAll(r.stderr, "\n", ""))) {
						t.Errorf("the message is not printable ASCII: %+q", r.stderr)
					}
				}
			})
		}
	}
}

// A file inside the bundle folder, or inside the work tree of the repository that holds it, is refused with the
// reason import-in-bundle and exit code 3, links resolved, and nothing is written.
func TestAnExportInTheBundleOrItsRepositoryIsRefusedWithItsReasonAndNothingIsWritten(t *testing.T) {
	k, _ := aiKey(t)
	setup := func(t *testing.T, repo bool) (base, bundle string) {
		base = t.TempDir()
		if repo {
			if err := os.MkdirAll(filepath.Join(base, "repo", ".git"), 0o700); err != nil {
				t.Fatal(err)
			}
			bundle = filepath.Join(base, "repo", "bundle")
		} else {
			bundle = filepath.Join(base, "bundle")
		}
		if err := os.MkdirAll(bundle, 0o700); err != nil {
			t.Fatal(err)
		}
		for p, text := range map[string]string{"ritueel.yaml": aiSettings, "want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1)} {
			full := filepath.Join(bundle, filepath.FromSlash(p))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return base, bundle
	}
	put := func(t *testing.T, dir string) string {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "key.gpg")
		if err := os.WriteFile(p, k.File, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(t *testing.T, from, to string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(from), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, from); err != nil {
			t.Fatal(err)
		}
		return from
	}
	type tc struct {
		name string
		repo bool
		path func(t *testing.T, base, bundle string) string
		code ExitCode
	}
	cases := []tc{
		{"the file in the bundle folder", false, func(t *testing.T, base, bundle string) string { return put(t, bundle) }, ExitRefused},
		{"the file in a folder of the bundle", false, func(t *testing.T, base, bundle string) string { return put(t, filepath.Join(bundle, "want", "keys")) }, ExitRefused},
		{"the file in a folder that is a link into the bundle", false, func(t *testing.T, base, bundle string) string {
			put(t, filepath.Join(bundle, "inner"))
			return filepath.Join(link(t, filepath.Join(base, "elsewhere"), filepath.Join(bundle, "inner")), "key.gpg")
		}, ExitRefused},
		{"the file named through a path that goes up out of the bundle and back", false, func(t *testing.T, base, bundle string) string {
			put(t, filepath.Join(bundle, "inner"))
			return filepath.Join(bundle, "inner", "..", "inner", "key.gpg")
		}, ExitRefused},
		{"the file in the work tree of the repository", true, func(t *testing.T, base, bundle string) string {
			return put(t, filepath.Join(base, "repo", "elsewhere"))
		}, ExitRefused},
		{"the file at the root of the work tree", true, func(t *testing.T, base, bundle string) string { return put(t, filepath.Join(base, "repo")) }, ExitRefused},
		{"the file outside the bundle, with no repository", false, func(t *testing.T, base, bundle string) string { return put(t, filepath.Join(base, "outside")) }, ExitOK},
		{"the file outside the repository", true, func(t *testing.T, base, bundle string) string { return put(t, filepath.Join(base, "outside")) }, ExitOK},
		{"the file in a folder that is a link out of the bundle", false, func(t *testing.T, base, bundle string) string {
			put(t, filepath.Join(base, "real"))
			return filepath.Join(link(t, filepath.Join(bundle, "out"), filepath.Join(base, "real")), "key.gpg")
		}, ExitFailure},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base, bundle := setup(t, c.repo)
			path := c.path(t, base, bundle)
			before := crqSnapshot(t, base)
			r := apRun(t, apClock, "--dir", bundle, "apply", "--plan-only", "--import", path, "--output", "json")
			if c.name == "the file in a folder that is a link out of the bundle" {
				// The folder that holds the file is a link, which is not followed: a failure with fixed words.
				if r.code != ExitFailure || !strings.Contains(r.stderr, "the folder of the exported file is a symbolic link") || strings.Contains(r.stderr, base) {
					t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
				}
				crqSame(t, "the failed command", before, crqSnapshot(t, base))
				return
			}
			if c.code == ExitOK {
				if r.code != ExitOK {
					t.Fatalf("the neighbour: (%d, %q, %q)", int(r.code), r.stdout, r.stderr)
				}
				return
			}
			if r.code != ExitRefused {
				t.Fatalf("(%d, %q, %q), want exit code 3", int(r.code), r.stdout, r.stderr)
			}
			obj := apObject(t, r.stdout)
			reasons, _ := obj["reasons"].([]any)
			if obj["outcome"] != "refused" || len(reasons) != 1 || reasons[0] != "import-in-bundle" {
				t.Errorf("the object: %v", obj)
			}
			if !strings.Contains(r.stderr, "nothing was written") || strings.Contains(r.stderr+r.stdout, "key.gpg") || strings.Contains(r.stderr+r.stdout, base) {
				t.Errorf("the words: %q", r.stderr)
			}
			crqSame(t, "the refused command", before, crqSnapshot(t, base))
		})
	}
}

// The faults of the folder of the exported file are failures (exit code 1, no reason code) with their own words, and
// none holds the name or the path: a folder that is not there, a parent that is a file, a link to a folder, a link to
// nothing.
func TestTheFaultsOfTheFolderOfTheExportHaveTheirOwnWords(t *testing.T) {
	k, _ := aiKey(t)
	for name, tc := range map[string]struct {
		path  func(t *testing.T, base string) string
		words string
	}{
		"a folder that is not there": {func(t *testing.T, base string) string { return filepath.Join(base, qyDirToken, "none", "key.gpg") }, "the folder of the exported file does not exist"},
		"a parent that is a file": {func(t *testing.T, base string) string {
			f := filepath.Join(base, qyDirToken+"-file")
			if err := os.WriteFile(f, k.File, 0o600); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(f, "key.gpg")
		}, "the folder of the exported file is not a folder"},
		"a link to a folder": {func(t *testing.T, base string) string {
			real := filepath.Join(base, qyDirToken+"-real")
			if err := os.Mkdir(real, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(real, "key.gpg"), k.File, 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(base, qyDirToken+"-link")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "key.gpg")
		}, "the folder of the exported file is a symbolic link"},
		"a link to nothing": {func(t *testing.T, base string) string {
			link := filepath.Join(base, qyDirToken+"-nowhere")
			if err := os.Symlink(filepath.Join(base, "nothing-here"), link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "key.gpg")
		}, "the folder of the exported file"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := apBundle(t, map[string]string{"ritueel.yaml": aiSettings, "want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1)})
			path := tc.path(t, t.TempDir())
			before := crqSnapshot(t, dir)
			r := apPlanOnly(t, apClock, dir, "--import", path, "--output", "json")
			if r.code != ExitFailure || !strings.Contains(r.stderr, tc.words) {
				t.Fatalf("(%d, %q, %q), want exit code 1 and %q", int(r.code), r.stdout, r.stderr, tc.words)
			}
			obj := apObject(t, r.stdout)
			if obj["outcome"] != "failed" || obj["reasons"] != nil {
				t.Errorf("the object: %v", obj)
			}
			for _, bad := range []string{qyDirToken, "keydir", "key directory", filepath.Base(path)} {
				if strings.Contains(r.stdout+r.stderr, bad) {
					t.Errorf("the output holds %q: %q", bad, r.stderr)
				}
			}
			crqSame(t, "the command", before, crqSnapshot(t, dir))
		})
	}
}

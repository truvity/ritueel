//go:build linux

package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// quReadOnlyKeys takes the write permission from the copy of the key directory (files 0400, the folder 0500) and gives it back at the end
// of the test, so that the folder can be removed.
func quReadOnlyKeys(t *testing.T, c *quCase) {
	t.Helper()
	var dirs []string
	_ = filepath.WalkDir(c.keys, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return nil
		}
		if info.IsDir() {
			dirs = append(dirs, p)
		} else if info.Mode().IsRegular() {
			_ = os.Chmod(p, 0o400)
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i], 0o500); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range dirs {
			_ = os.Chmod(d, 0o700)
		}
	})
}

// A. What a run writes: exactly one file, the report, into the bundle, and nothing into the copy of the key directory, the parent, the
// temporary folder, the home or the working folder; every run of every group of this suite is listed before and after by the run
// itself. Here the copy cannot be written, and the outcome and the report are the bytes that a copy that can be written gives, for a
// pass and for each way not to pass.
func quNothingWritten(t *testing.T, fx *quFixtures) {
	type outcome struct {
		name string
		edit func(t *testing.T, c *quCase)
		pass string
		args []string
		// report says whether the run reaches a verdict about the copy, and so writes the report
		report bool
		// text says that the words are held as well as the object
		text bool
	}
	cases := []outcome{
		{"a whole copy", func(*testing.T, *quCase) {}, adNewPass, quAccept23, true, true},
		{"a wrong passphrase", func(*testing.T, *quCase) {}, rcWrong, quAccept23, false, true},
		{"a revocation file that is not there", func(t *testing.T, c *quCase) {
			if err := os.Remove(filepath.Join(c.keys, "A.revocation.compromised.pgp.age")); err != nil {
				t.Fatal(err)
			}
		}, adNewPass, quAccept23, true, false},
		{"a key file of another key", func(t *testing.T, c *quCase) {
			quWrite(t, filepath.Join(c.keys, "A.openpgp.key.age"), quRead(t, filepath.Join(fx.other.keys, "A.openpgp.key.age")))
		}, adNewPass, quAccept23, true, false},
		{"a bundle with a changed certificate", func(t *testing.T, c *quCase) {
			p, _ := quTrust(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}, adNewPass, quAccept23, true, true},
		{"a wrong digest", func(*testing.T, *quCase) {}, adNewPass, append(slices.Clone(quAccept23), "--expect-last", zeros64), true, false},
		{"a step that did not run and was not accepted", func(*testing.T, *quCase) {}, adNewPass, []string{"--accept-not-run", "3"}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := fx.main.clone(t)
			c.edit(t, w)
			ro := fx.main.clone(t)
			c.edit(t, ro)
			quReadOnlyKeys(t, ro)
			run := func(k *quCase, form string) result {
				args := []string{"--dir", k.bundle, "check", "restore", "--key-dir", k.keys, "--passphrase-fd", adPipe(t, c.pass)}
				if form == "json" {
					args = append([]string{"--output", "json"}, args...)
				}
				return k.do(nil, append(args, c.args...)...)
			}
			wr, rr := run(w, "json"), run(ro, "json")
			// the words are made from the same result as the object: the text is run on both for the copies whose steps do not open the key directory more
			// than once, and the others are held in the object
			var wt, rt result
			if c.text {
				wt, rt = run(w, "text"), run(ro, "text")
			}
			if rr.code != wr.code || rr.stdout != wr.stdout || rr.stderr != wr.stderr {
				t.Errorf("a copy that cannot be written gives another outcome:\n(%d) %q %q\nwritable (%d) %q %q", int(rr.code), rr.stdout, rr.stderr, int(wr.code), wr.stdout, wr.stderr)
			}
			if c.text && (rt.code != wt.code || rt.stdout != wt.stdout || rt.stderr != wt.stderr) {
				t.Errorf("the words of a copy that cannot be written differ:\n%q %q\nwritable %q %q", rt.stdout, rt.stderr, wt.stdout, wt.stderr)
			}
			// the bundle has the reports of the runs, and nothing else: one for each run that reached a verdict
			for _, k := range []*quCase{w, ro} {
				ents, _ := os.ReadDir(filepath.Join(k.bundle, "drills"))
				want := 0
				if c.report {
					want = 1
					if c.text {
						want = 2
					}
				}
				if len(ents) != want {
					t.Errorf("%d files in drills, want %d", len(ents), want)
				}
			}
		})
	}
}

const zeros64 = "0000000000000000000000000000000000000000000000000000000000000000"

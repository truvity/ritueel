//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const quBundleInCopy = "the bundle folder is the key directory or lies inside it, so the report of the check would be written into the copy; give the copy of the key directory outside the bundle, and the bundle outside the copy; nothing was read or written"

// quChdir changes the working folder of the process for a test, and puts it back.
func quChdir(t *testing.T, dir string) {
	t.Helper()
	t.Chdir(dir)
}

// quReportRefusal: a bundle folder that is the key directory or lies inside it is refused first, before the key directory is opened and before
// a passphrase is asked: exit code 4, key-dir, fixed words with the advice, nothing read or written. A copy beside the bundle, whatever its
// name, passes.
func quReportRefusal(t *testing.T, fx *quFixtures) {
	type tc struct {
		name string
		keys func(t *testing.T, c *quCase) (dir, cwd string)
	}
	refused := []tc{
		{"the bundle itself", func(t *testing.T, c *quCase) (string, string) { return c.bundle, "" }},
		{"the bundle with a slash at its end", func(t *testing.T, c *quCase) (string, string) { return c.bundle + "/", "" }},
		{"the bundle with a dot at its end", func(t *testing.T, c *quCase) (string, string) { return c.bundle + "/.", "" }},
		{"a way into the bundle and back out", func(t *testing.T, c *quCase) (string, string) { return c.bundle + "/history/..", "" }},
		{"the bundle through a link", func(t *testing.T, c *quCase) (string, string) {
			l := filepath.Join(c.root, "link-to-bundle")
			quLink(t, c.bundle, l)
			return l, ""
		}},
		{"the parent of the bundle", func(t *testing.T, c *quCase) (string, string) { return c.root, "" }},
		{"the parent of the bundle, as the bundle and two dots", func(t *testing.T, c *quCase) (string, string) { return c.bundle + "/..", "" }},
		{"the parent of the bundle through a link", func(t *testing.T, c *quCase) (string, string) {
			l := filepath.Join(c.tmp, "link-to-root")
			quLink(t, c.root, l)
			return l, ""
		}},
		{"an ancestor further up", func(t *testing.T, c *quCase) (string, string) { return filepath.Dir(c.root), "" }},
		{"the ancestor above the folders of the tests", func(t *testing.T, c *quCase) (string, string) { return filepath.Dir(filepath.Dir(c.root)), "" }},
		{"the bundle, as a path from the parent", func(t *testing.T, c *quCase) (string, string) { return "bundle", c.root }},
		{"the bundle, as a dot from inside it", func(t *testing.T, c *quCase) (string, string) { return ".", c.bundle }},
		{"the bundle, as two dots from a folder in it", func(t *testing.T, c *quCase) (string, string) { return "..", filepath.Join(c.bundle, "history") }},
		{"the parent, as two dots from the bundle", func(t *testing.T, c *quCase) (string, string) { return "..", c.bundle }},
		{"the bundle, as a path from a folder far away", func(t *testing.T, c *quCase) (string, string) {
			rel, err := filepath.Rel(c.tmp, c.bundle)
			if err != nil {
				t.Fatal(err)
			}
			return rel, c.tmp
		}},
	}
	for _, r := range refused {
		t.Run("refused: "+r.name, func(t *testing.T) {
			c := fx.main.clone(t)
			dir, cwd := r.keys(t, c)
			if cwd != "" {
				quChdir(t, cwd)
			}
			c.keys = dir
			for _, form := range []string{"text", "json"} {
				res, reads := c.refusalRun(form)
				if res.code != ExitBackend || reads != 0 {
					t.Fatalf("%s: (%d) reads %d: %q %q", form, int(res.code), reads, res.stdout, res.stderr)
				}
				if form == "text" {
					if res.stderr != "ritueel: "+quBundleInCopy+". "+quAdvice+"\n" || res.stdout != "" {
						t.Errorf("the words: %q %q", res.stdout, res.stderr)
					}
				} else {
					obj := object(t, res.stdout)
					if obj["advice"] != quAdvice || obj["reasons"] == nil || strings.Join(strOf(obj["reasons"]), ",") != "key-dir" || obj["report"] != nil || obj["steps"] != nil {
						t.Errorf("the object: %v", obj)
					}
				}
				if len(c.reports) != 0 {
					t.Errorf("a report was written: %v", c.reports)
				}
				if _, err := os.Stat(filepath.Join(c.bundle, "drills")); err == nil {
					t.Errorf("the folder drills was made")
				}
			}
		})
	}

	t.Run("refused: a terminal is not asked", func(t *testing.T) {
		c := fx.main.clone(t)
		c.keys = c.bundle
		term := &rcTerm{lines: [][]byte{[]byte(adNewPass)}}
		call := qtNewCall()
		call.Terminal = term
		res := c.doScan(call, false, "--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--accept-not-run", "2", "--accept-not-run", "3")
		if res.code != ExitBackend || term.asked != 0 || term.written != "" || len(c.reports) != 0 {
			t.Errorf("(%d) asked %d, written %q, reports %v: %q", int(res.code), term.asked, term.written, c.reports, res.stdout)
		}
	})

	passing := []tc{
		{"a copy beside the bundle", func(t *testing.T, c *quCase) (string, string) { return c.keys, "" }},
		{"a copy beside the bundle, as a path from the parent", func(t *testing.T, c *quCase) (string, string) { return "copy", c.root }},
		{"a copy beside the bundle with a name that begins like the bundle's", func(t *testing.T, c *quCase) (string, string) {
			d := filepath.Join(c.root, "bundle-copy")
			rcCopyTree(t, c.keys, d)
			return d, ""
		}},
		{"a copy whose name is the bundle's with something before it", func(t *testing.T, c *quCase) (string, string) {
			d := filepath.Join(c.root, "my-bundle")
			rcCopyTree(t, c.keys, d)
			return d, ""
		}},
		{"a copy in a folder of its own beside the bundle", func(t *testing.T, c *quCase) (string, string) {
			d := filepath.Join(c.root, "more", "copy")
			rcCopyTree(t, c.keys, d)
			return d, ""
		}},
		{"a copy elsewhere", func(t *testing.T, c *quCase) (string, string) {
			d := filepath.Join(t.TempDir(), "elsewhere")
			rcCopyTree(t, c.keys, d)
			return d, ""
		}},
		{"a copy through a link", func(t *testing.T, c *quCase) (string, string) {
			l := filepath.Join(c.root, "link-to-copy")
			quLink(t, c.keys, l)
			return l, ""
		}},
		{"a copy as two dots from a folder beside the bundle", func(t *testing.T, c *quCase) (string, string) {
			d := filepath.Join(c.root, "more")
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			return "../copy", d
		}},
	}
	for _, p := range passing {
		t.Run("passes: "+p.name, func(t *testing.T) {
			c := fx.main.clone(t)
			dir, cwd := p.keys(t, c)
			if cwd != "" {
				quChdir(t, cwd)
			}
			c.keys = dir
			res, reads := c.refusalRun("json")
			if res.code != ExitOK || reads == 0 || len(c.reports) != 1 {
				t.Errorf("(%d) reads %d reports %v: %q %q", int(res.code), reads, c.reports, res.stdout, res.stderr)
			}
		})
	}
}

func strOf(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, e := range list {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

// refusalRun runs the command with the passphrase on standard input, which counts its reads.
func (c *quCase) refusalRun(form string) (result, int32) {
	c.t.Helper()
	in := &qtCount{r: strings.NewReader(adNewPass + "\n")}
	call := qtNewCall()
	call.Stdin = in
	args := []string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "0"}
	if form == "json" {
		args = append([]string{"--output", "json"}, args...)
	}
	res := c.doScan(call, false, append(args, quAccept23...)...)
	return res, in.reads.Load()
}

//go:build linux

package cli

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// quT is the one instant that a case uses when a test needs two runs in the same second.
var quT = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

const quReportFile = "drills/20261120T100000Z-restore.json"

// quAtT runs the command with the clock at quT for every reading.
func (c *quCase) quAtT(form, pass string, extra ...string) result {
	c.t.Helper()
	call := qtNewCall()
	call.Now = quT
	args := []string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(c.t, pass)}
	if form == "json" {
		args = append([]string{"--output", "json"}, args...)
	}
	return c.do(call, append(args, extra...)...)
}

// quReportWhen is the table of the outcomes: a report is written exactly when the run reached a verdict about the copy.
func quReportWhen(t *testing.T, fx *quFixtures) {
	verdict := map[string]bool{
		"a pass": true, "a step that failed": true, "the key file that is another key": true, "a step that did not run and was not accepted": true,
		"a last digest that is wrong": true, "a history that fails": true, "a root file that does not verify": true,
	}
	for _, o := range quOutcomes(t, fx) {
		for _, form := range []string{"text", "json"} {
			t.Run(o.name+", "+form, func(t *testing.T) {
				res := o.run(t, form)
				fx.ran[o.name+", "+form] = res
				c := quLastCase
				if c == nil {
					t.Fatal("no run was made")
				}
				if got := len(c.reports); got != map[bool]int{true: 1, false: 0}[verdict[o.name]] {
					t.Errorf("%d reports for an outcome that reaches a verdict: %v (exit %d, %q %q)", got, verdict[o.name], int(res.code), res.stdout, res.stderr)
				}
				if verdict[o.name] && res.code != ExitOK && res.code != ExitRefused {
					t.Errorf("exit code %d with a report", int(res.code))
				}
				if !verdict[o.name] && (strings.Contains(res.stdout, "Report written") || strings.Contains(res.stdout, `"report"`)) {
					t.Errorf("the output speaks of a report: %q", res.stdout)
				}
				// no outcome writes the folder drills when it writes no report
				if !verdict[o.name] {
					if _, err := os.Stat(filepath.Join(c.bundle, "drills")); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("the folder drills exists: %v", err)
					}
				}
			})
		}
	}
}

// quReportExclusive: a second run in the same second does not replace the first report.
func quReportExclusive(t *testing.T, fx *quFixtures) {
	for _, tc := range []struct {
		name   string
		edit   func(t *testing.T, c *quCase)
		passed bool
	}{
		{"a copy that passed", func(*testing.T, *quCase) {}, true},
		{"a copy that did not pass", func(t *testing.T, c *quCase) { _ = os.Remove(filepath.Join(c.keys, quRevComp)) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fx.main.clone(t)
			tc.edit(t, c)
			first := c.quAtT("json", adNewPass, quAccept23...)
			if len(c.reports) != 1 || "drills/"+filepath.Base(c.reports[0]) != quReportFile {
				t.Fatalf("the first run: %v %q %q", c.reports, first.stdout, first.stderr)
			}
			orig := bytes.Clone(c.report)
			origInfo := quMap(filepath.Join(c.bundle, "drills"))
			forms := []string{"text", "json", "text"}
			if !tc.passed {
				forms = forms[:2]
			}
			for _, form := range forms {
				res := c.quAtT(form, adNewPass, quAccept23...)
				if len(c.reports) != 0 {
					t.Errorf("a second report was written: %v", c.reports)
				}
				cause := "a report of that name exists already"
				msg := "the copy passed the restore check, but no report was written: " + cause
				if !tc.passed {
					msg = "the copy did not pass the restore check, and no report was written: " + cause + ". " + quAdvice
				}
				if res.code != ExitFailure {
					t.Errorf("%s: exit %d: %q %q", form, int(res.code), res.stdout, res.stderr)
				}
				if form == "text" {
					if res.stderr != "ritueel: "+msg+"\n" {
						t.Errorf("standard error: %q, want %q", res.stderr, msg)
					}
					if tc.passed != strings.Contains(res.stdout, "The copy passed the restore check.") || strings.Contains(res.stdout, "Report written") {
						t.Errorf("the verdict in words: %q", res.stdout)
					}
				} else {
					obj := object(t, res.stdout)
					if obj["error"] != msg || obj["verdict"] != map[bool]string{true: "passed", false: "not-passed"}[tc.passed] || obj["report"] != nil {
						t.Errorf("the object: %v", obj)
					}
					if _, has := obj["advice"]; has == tc.passed {
						t.Errorf("the advice member is there: %v, for a copy that passed: %v", has, tc.passed)
					}
					if _, has := obj["steps"]; !has {
						t.Errorf("the verdict is not said in the object")
					}
				}
				// the advice follows the verdict: a copy that passed is not told to keep the original
				if has := strings.Contains(res.stdout+res.stderr, "Keep the original"); has == tc.passed {
					t.Errorf("the advice is there: %v, for a copy that passed: %v", has, tc.passed)
				}
			}
			now := quMap(filepath.Join(c.bundle, "drills"))
			if again, err := os.ReadFile(filepath.Join(c.bundle, quReportFile)); err != nil || !bytes.Equal(again, orig) {
				t.Errorf("the first report was changed: %v", err)
			}
			if a, r, ch := quDiff(origInfo, now); len(a)+len(r)+len(ch) != 0 {
				t.Errorf("the folder of the reports changed: %v %v %v", a, r, ch)
			}
		})
	}
}

// quReportNotWritable: a report that cannot be written is exit code 1 with the verdict still said, in fixed words, and the advice by the
// verdict; nothing is written where it must not be, and what is there is untouched.
func quReportNotWritable(t *testing.T, fx *quFixtures) {
	type setup struct {
		name  string
		edit  func(t *testing.T, c *quCase) (outside string)
		cause string
	}
	taken := func(make func(t *testing.T, p string)) func(t *testing.T, c *quCase) string {
		return func(t *testing.T, c *quCase) string {
			if err := os.Mkdir(filepath.Join(c.bundle, "drills"), 0o755); err != nil {
				t.Fatal(err)
			}
			make(t, filepath.Join(c.bundle, quReportFile))
			return ""
		}
	}
	generic, exists, ro := "the report could not be written", "a report of that name exists already", "the bundle folder cannot be written to"
	setups := []setup{
		{"drills is a file", func(t *testing.T, c *quCase) string {
			quWrite(t, filepath.Join(c.bundle, "drills"), []byte("not a folder"))
			return ""
		}, generic},
		{"drills is a link to a folder inside the bundle", func(t *testing.T, c *quCase) string {
			if err := os.Mkdir(filepath.Join(c.bundle, "elsewhere"), 0o755); err != nil {
				t.Fatal(err)
			}
			quLink(t, filepath.Join(c.bundle, "elsewhere"), filepath.Join(c.bundle, "drills"))
			return ""
		}, generic},
		{"drills is a link to a folder outside the bundle", func(t *testing.T, c *quCase) string {
			out := t.TempDir()
			quLink(t, out, filepath.Join(c.bundle, "drills"))
			return out
		}, generic},
		{"drills is a link into the copy", func(t *testing.T, c *quCase) string {
			quLink(t, c.keys, filepath.Join(c.bundle, "drills"))
			return ""
		}, generic},
		{"drills is a link that leads nowhere", func(t *testing.T, c *quCase) string {
			quLink(t, filepath.Join(c.root, "no-such-folder"), filepath.Join(c.bundle, "drills"))
			return ""
		}, generic},
		{"the name of the report is taken by a file", taken(func(t *testing.T, p string) { quWrite(t, p, []byte("taken")) }), exists},
		{"the name of the report is taken by a folder", taken(func(t *testing.T, p string) { quFolder(t, p) }), exists},
		{"the name of the report is taken by a link to a file", taken(func(t *testing.T, p string) {
			quWrite(t, p+".target", []byte("target"))
			quLink(t, p+".target", p)
		}), exists},
		{"the name of the report is taken by a link that leads nowhere", taken(func(t *testing.T, p string) { quLink(t, filepath.Join(filepath.Dir(p), "nothing"), p) }), exists},
		{"the bundle cannot be written", func(t *testing.T, c *quCase) string { quReadOnlyBundle(t, c); return "" }, ro},
		{"drills cannot be written", func(t *testing.T, c *quCase) string {
			d := filepath.Join(c.bundle, "drills")
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
			quWrite(t, filepath.Join(d, "20250101T000000Z-restore.json"), []byte("an older file"))
			if err := os.Chmod(d, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
			return ""
		}, ro},
	}
	// A copy that passed opens the key file and the two revocation files (a derivation of the passphrase each). What is proven here is the words and the
	// object of a report that cannot be written, which do not depend on how the verdict was reached, so: a copy that did not pass because its history fails
	// (no key directory is opened, and a report is still tried) is run for every setup in both forms; a copy that passed is run in both forms for one setup of
	// each kind (a folder drills that is not one, a name that is taken, a bundle that cannot be written); and a copy that did not pass because a step that
	// opens the key directory failed is run for one setup in both forms.
	type how int
	const (
		passes how = iota
		historyFails
		stepFails
	)
	kinds := map[int]bool{0: true, 5: true, 9: true}
	type try struct {
		s    setup
		how  how
		form string
	}
	var tries []try
	for i, s := range setups {
		if kinds[i] {
			tries = append(tries, try{s, passes, "text"}, try{s, passes, "json"})
		}
		tries = append(tries, try{s, historyFails, "text"}, try{s, historyFails, "json"})
	}
	tries = append(tries, try{setups[0], stepFails, "text"}, try{setups[0], stepFails, "json"})
	for _, tr := range tries {
		s, passed, form := tr.s, tr.how == passes, tr.form
		name := s.name + ", a copy that " + map[how]string{passes: "passed", historyFails: "did not pass, its history failing", stepFails: "did not pass, a step failing"}[tr.how] + ", " + form
		t.Run(name, func(t *testing.T) {
			c := fx.main.clone(t)
			switch tr.how {
			case historyFails:
				p, _ := quTrust(t, c.bundle)
				quWrite(t, p, quFlip(quRead(t, p), 300))
			case stepFails:
				_ = os.Remove(filepath.Join(c.keys, quRevComp))
			}
			outside := s.edit(t, c)
			var outsideBefore map[string]string
			if outside != "" {
				outsideBefore = quMap(outside)
			}
			res := c.quAtT(form, adNewPass, quAccept23...)
			if len(c.reports) != 0 {
				t.Errorf("a report was written: %v", c.reports)
			}
			if outside != "" {
				if a, r, ch := quDiff(outsideBefore, quMap(outside)); len(a)+len(r)+len(ch) != 0 {
					t.Errorf("the folder behind the link changed: %v %v %v", a, r, ch)
				}
			}
			msg := "the copy passed the restore check, but no report was written: " + s.cause
			if !passed {
				msg = "the copy did not pass the restore check, and no report was written: " + s.cause + ". " + quAdvice
			}
			if res.code != ExitFailure {
				t.Fatalf("exit %d: %q %q", int(res.code), res.stdout, res.stderr)
			}
			if form == "text" {
				if res.stderr != "ritueel: "+msg+"\n" || passed != strings.Contains(res.stdout, "The copy passed the restore check.") || !strings.Contains(res.stdout, "7. The trust files: ") {
					t.Errorf("the words: %q %q", res.stdout, res.stderr)
				}
			} else {
				obj := object(t, res.stdout)
				_, advice := obj["advice"]
				if obj["error"] != msg || obj["verdict"] != map[bool]string{true: "passed", false: "not-passed"}[passed] || advice == passed || (obj["fingerprint"] == nil) == (tr.how != historyFails) || obj["report"] != nil {
					t.Errorf("the object: %v", obj)
				}
			}
			if has := strings.Contains(res.stdout+res.stderr, "Keep the original"); has == passed {
				t.Errorf("the advice is there: %v, for a copy that passed: %v", has, passed)
			}
			// no word of the cause that the system gave
			for _, bad := range []string{"permission", "denied", "read-only", "not a directory", "fsx", "/", "no such file"} {
				if strings.Contains(res.stderr, bad) {
					t.Errorf("the words hold %q: %q", bad, res.stderr)
				}
			}
		})
	}
}

// quReadOnlyBundle takes the write permission from the bundle folder and everything in it.
func quReadOnlyBundle(t *testing.T, c *quCase) {
	t.Helper()
	save := c.keys
	c.keys = c.bundle
	quReadOnlyKeys(t, c)
	c.keys = save
}

// quReportSelf: a program that cannot describe itself gives the generic words of a report that was not written, with the verdict still said.
func quReportSelf(t *testing.T, fx *quFixtures) {
	planted := "/planted/path/of/the/program"
	selfs := map[string]func() (buildinfo.Program, error){
		"an error": func() (buildinfo.Program, error) {
			return buildinfo.Program{}, errors.New("the program is at " + planted)
		},
		"a panic": func() (buildinfo.Program, error) { panic("a panic about " + planted) },
		"a program that is not of the form": func() (buildinfo.Program, error) {
			return buildinfo.Program{Version: "v 1", OSArch: "linux", SHA256: "x"}, nil
		},
		"a permission error": func() (buildinfo.Program, error) { return buildinfo.Program{}, os.ErrPermission },
	}
	// A copy that passed opens three sealed files; what is held here is the words of a report that cannot be written because the program cannot say what
	// it is, which do not depend on how the verdict was reached. So: a copy that passed is run for every program in the text and for one in the object; a copy
	// whose history fails (no key directory is opened, and a report is still tried) for every program in both forms; and a copy that did not pass because
	// a step that opens the key directory failed, for one program in both forms.
	type try struct {
		name string
		self func() (buildinfo.Program, error)
		how  string // "passed", "history fails", "a step fails"
		form string
	}
	var tries []try
	for _, name := range slices.Sorted(maps.Keys(selfs)) {
		self := selfs[name]
		tries = append(tries, try{name, self, "passed", "text"}, try{name, self, "history fails", "text"}, try{name, self, "history fails", "json"})
	}
	tries = append(tries, try{"an error", selfs["an error"], "passed", "json"}, try{"an error", selfs["an error"], "a step fails", "text"}, try{"an error", selfs["an error"], "a step fails", "json"})
	for _, tr := range tries {
		passed, form := tr.how == "passed", tr.form
		t.Run(tr.name+", "+tr.how+", "+form, func(t *testing.T) {
			c := fx.main.clone(t)
			c.self = tr.self
			switch tr.how {
			case "history fails":
				p, _ := quTrust(t, c.bundle)
				quWrite(t, p, quFlip(quRead(t, p), 300))
			case "a step fails":
				_ = os.Remove(filepath.Join(c.keys, quRevComp))
			}
			res := c.quAtT(form, adNewPass, quAccept23...)
			if len(c.reports) != 0 || res.code != ExitFailure {
				t.Fatalf("exit %d, reports %v: %q %q", int(res.code), c.reports, res.stdout, res.stderr)
			}
			msg := "the copy passed the restore check, but no report was written: the report could not be written"
			if !passed {
				msg = "the copy did not pass the restore check, and no report was written: the report could not be written. " + quAdvice
			}
			if form == "text" && res.stderr != "ritueel: "+msg+"\n" {
				t.Errorf("standard error: %q, want %q", res.stderr, msg)
			}
			if form == "json" {
				obj := object(t, res.stdout)
				if _, advice := obj["advice"]; obj["error"] != msg || advice == passed {
					t.Errorf("the object: %v", obj)
				}
			}
			if strings.Contains(res.stdout+res.stderr, planted) || strings.Contains(res.stdout+res.stderr, "panic") {
				t.Errorf("the words show what the program said of itself")
			}
		})
	}
	t.Run("the program as it is: the member of the report is the one that the file of the program gives", func(t *testing.T) {
		c := fx.main.clone(t)
		c.self = buildinfo.Self
		res := c.quAtT("json", adNewPass, quAccept23...)
		if res.code != ExitOK || len(c.reports) != 1 {
			t.Fatalf("(%d) %q %q", int(res.code), res.stdout, res.stderr)
		}
		rep, err := files.ReadRestoreReport(c.report)
		if err != nil {
			t.Fatal(err)
		}
		want, err := buildinfo.Self()
		if err != nil || *rep.Ritueel != want {
			t.Errorf("the member %+v, the program %+v (%v)", rep.Ritueel, want, err)
		}
	})
	t.Run("a report of the old shape of the member ritueel is not a report", func(t *testing.T) {
		c := fx.main.clone(t)
		_ = c.quAtT("json", adNewPass, quAccept23...)
		old := bytes.Replace(c.report, []byte(`"sha256":"`+strings.Repeat("ab", 32)+`"`), []byte(`"commit":"abc"`), 1)
		if bytes.Equal(old, c.report) {
			t.Fatal("the member was not found")
		}
		if _, err := files.ReadRestoreReport(old); err == nil {
			t.Errorf("a member ritueel with a commit instead of a digest is accepted")
		}
		if _, err := files.ReadRestoreReport(c.report); err != nil {
			t.Errorf("the neighbour: %v", err)
		}
	})
}

// quReportClock: a clock that goes back, that jumps, that stands still, still gives a valid report whose name agrees with its start.
func quReportClock(t *testing.T, fx *quFixtures) {
	seq := map[string]func() func() time.Time{
		"a clock that stands still": func() func() time.Time { return func() time.Time { return quT } },
		"a clock in a zone far from UTC": func() func() time.Time {
			zone := time.FixedZone("far", 14*3600)
			return func() time.Time { return quT.In(zone) }
		},
		"a clock with fractions of a second": func() func() time.Time {
			return func() time.Time { return quT.Add(999999999 * time.Nanosecond) }
		},
		"a clock that goes back at every reading": func() func() time.Time {
			n := 0
			return func() time.Time { n++; return quT.Add(-time.Duration(n) * time.Hour) }
		},
		"a clock that goes forward by years at every reading": func() func() time.Time {
			n := 0
			return func() time.Time { n++; return quT.AddDate(n, 0, 0) }
		},
		"a clock that jumps ahead and comes back": func() func() time.Time {
			n := 0
			return func() time.Time {
				n++
				if n%2 == 0 {
					return quT.AddDate(30, 0, 0)
				}
				return quT.Add(time.Duration(n) * time.Millisecond)
			}
		},
		"a clock that is far ahead for a while and then comes back": func() func() time.Time {
			n := 0
			return func() time.Time {
				n++
				switch {
				case n <= 2:
					return quT
				case n <= 9:
					return quT.AddDate(30, 0, 0)
				}
				return quT.Add(time.Second)
			}
		},
		"a clock that goes forward a millisecond at every reading": func() func() time.Time {
			n := 0
			return func() time.Time { n++; return quT.Add(time.Duration(n) * time.Millisecond * 7) }
		},
		"a clock of a single second that counts nanoseconds": func() func() time.Time {
			n := 0
			return func() time.Time { n++; return quT.Add(time.Duration(n)) }
		},
	}
	for name, mk := range seq {
		for _, edit := range []struct {
			name string
			f    func(t *testing.T, c *quCase)
		}{
			{"passed", func(*testing.T, *quCase) {}},
			// every step ran, the steps 5 and 6 failed at once: the readings of the clock are those of a run that passed, and no derivation is paid
			{"the sealed files are not in the copy", quStripSealed},
			{"history fails", func(t *testing.T, c *quCase) {
				p, _ := quTrust(t, c.bundle)
				quWrite(t, p, quFlip(quRead(t, p), 300))
			}},
			{"step 7 fails", func(t *testing.T, c *quCase) { quRewriteMap(t, c.bundle, func(m map[string]any) { m["label"] = "B" }) }},
		} {
			// the copy that passed is run for the clocks that go back, that jump and that come back; the others run on the copy whose sealed files are not there
			passes := name == "a clock that goes back at every reading" || name == "a clock that jumps ahead and comes back" || name == "a clock that is far ahead for a while and then comes back"
			if edit.name == "passed" && !passes || edit.name == "the sealed files are not in the copy" && passes {
				continue
			}
			t.Run(name+", "+edit.name, func(t *testing.T) {
				c := fx.main.clone(t)
				edit.f(t, c)
				call := qtNewCall()
				call.NowFunc = mk()
				res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)...)
				if len(c.reports) != 1 {
					t.Fatalf("(%d) reports %v: %q %q", int(res.code), c.reports, res.stdout, res.stderr)
				}
				rep, err := files.ReadRestoreReport(c.report)
				if err != nil {
					t.Fatal(err)
				}
				start, _ := time.Parse(time.RFC3339, rep.StartedAt)
				end, _ := time.Parse(time.RFC3339, rep.FinishedAt)
				if end.Before(start) {
					t.Errorf("the report ends before it starts: %s %s", rep.StartedAt, rep.FinishedAt)
				}
				for _, st := range rep.Steps {
					at, _ := time.Parse(time.RFC3339, st.StartedAt)
					if at.Before(start) {
						t.Errorf("the step %d starts before the report: %s", st.N, st.StartedAt)
					}
					if st.Result == files.ReportNotRun && st.DurationMS != 0 {
						t.Errorf("the step %d did not run and has %d ms", st.N, st.DurationMS)
					}
					if st.DurationMS < 0 || st.DurationMS > files.MaxDurationMS {
						t.Errorf("the step %d has %d ms", st.N, st.DurationMS)
					}
				}
			})
		}
	}
}

// quJunkDrills puts reports of the check and everything that may lie in a folder of reports into the folder drills of the bundle.
func quJunkDrills(t *testing.T, bundle, target string) {
	t.Helper()
	d := filepath.Join(bundle, "drills")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"notes.txt":                             "a note",
		"x-restore.json":                        "not a report",
		"20261320T100000Z-restore.json":         "{}",
		"20261120T100000Z-restore.json.bak":     "a copy",
		".ritueel-tmp-abc-restore.json":         "left by a stop",
		"20250101T000000Z-restore.json":         "garbage with a valid name",
		"20250102T000000Z-restore.json":         `{"version":2}`,
		"20250103T000000Z-restore.json":         strings.Repeat("x", 64<<10),
		"\x1b[31mred-restore.json":              "a name with a control character",
		"20250104T000000Z-restore.json.restore": "",
		"20250105T000000Z-drill.json":           "another kind",
	} {
		quWrite(t, filepath.Join(d, name), []byte(content))
	}
	for i := 0; i < 100; i++ {
		quWrite(t, filepath.Join(d, "junk-"+strings.Repeat("a", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))+"-restore.json"), []byte("junk"))
	}
	quFolder(t, filepath.Join(d, "20250106T000000Z-restore.json"))
	quLink(t, target, filepath.Join(d, "20250107T000000Z-restore.json"))
	quLink(t, filepath.Join(bundle, "nowhere"), filepath.Join(d, "20250108T000000Z-restore.json"))
}

// quReportOthers: the other commands do not mind what is under drills: the same exit code, words and object with reports and junk there.
func quReportOthers(t *testing.T, fx *quFixtures) {
	same := func(t *testing.T, what string, args func(dir string) []string, a, b string) {
		t.Helper()
		for _, form := range []string{"text", "json"} {
			mk := func(dir string) []string {
				if form == "json" {
					return append([]string{"--output", "json"}, args(dir)...)
				}
				return args(dir)
			}
			ra, rb := qtDo(t, nil, mk(a)...), qtDo(t, nil, mk(b)...)
			norm := func(s, dir string) string { return strings.ReplaceAll(s, dir, "DIR") }
			if ra.code != rb.code || norm(ra.stdout, a) != norm(rb.stdout, b) || norm(ra.stderr, a) != norm(rb.stderr, b) {
				t.Errorf("%s (%s) is not the same with reports and junk:\n(%d) %q %q\n(%d) %q %q", what, form, int(ra.code), ra.stdout, ra.stderr, int(rb.code), rb.stdout, rb.stderr)
			}
		}
	}
	t.Run("check history, clean and refused", func(t *testing.T) {
		clean, junk := fx.main.clone(t), fx.main.clone(t)
		_ = junk.json(adNewPass)
		_ = junk.text(adNewPass)
		quJunkDrills(t, junk.bundle, junk.keys)
		args := func(dir string) []string { return []string{"--dir", dir, "check", "history"} }
		same(t, "check history", args, clean.bundle, junk.bundle)
		if r := qtDo(t, nil, args(junk.bundle)...); r.code != ExitOK {
			t.Errorf("check history: %d %q %q", int(r.code), r.stdout, r.stderr)
		}
		for _, k := range []*quCase{clean, junk} {
			p, _ := quTrust(t, k.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}
		same(t, "check history of a broken bundle", args, clean.bundle, junk.bundle)
		if r := qtDo(t, nil, args(junk.bundle)...); r.code != ExitRefused {
			t.Errorf("check history of a broken bundle: %d", int(r.code))
		}
	})
	t.Run("apply --plan-only", func(t *testing.T) {
		a, b := qtBundle(t, fx.main.fingerprint), qtBundle(t, fx.main.fingerprint)
		export := aiExport(t, "key.gpg", fx.main.file)
		quJunkDrills(t, b, export)
		args := func(dir string) []string { return []string{"--dir", dir, "apply", "--plan-only", "--import", export} }
		same(t, "apply --plan-only", args, a, b)
	})
	t.Run("check request, accepted and refused", func(t *testing.T) {
		m := crqManifestOf(t)
		for _, id := range []string{"x509-software-valid", "x509-version-2"} {
			c := m.byID(t, id)
			a, b := crqBundle(t, m, c), crqBundle(t, m, c)
			quJunkDrills(t, b, filepath.Join(b, "ritueel.yaml"))
			args := func(dir string) []string {
				return []string{"--dir", dir, "check", "request", c.stem(t), "--delegation", crqDelegation}
			}
			same(t, "check request "+id, args, a, b)
		}
	})
}

// quReportSameHandle: the report is written into the folder that the check read, and not into whatever stands at its path when the
// check is done. The path of the bundle is taken by another folder after the folder was opened, from the clock that the check reads.
func quReportSameHandle(t *testing.T, fx *quFixtures) {
	for _, tc := range []struct {
		name string
		edit func(t *testing.T, c *quCase)
		code ExitCode
	}{
		{"a copy that passed", func(*testing.T, *quCase) {}, ExitOK},
		{"a copy that did not pass", func(t *testing.T, c *quCase) { _ = os.Remove(filepath.Join(c.keys, quRevComp)) }, ExitRefused},
		{"a history that fails", func(t *testing.T, c *quCase) {
			p, _ := quTrust(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}, ExitRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fx.main.clone(t)
			tc.edit(t, c)
			moved := c.bundle + ".moved"
			keysBefore := quMap(c.keys)
			swapped := false
			call := qtNewCall()
			call.NowFunc = func() time.Time {
				if !swapped {
					swapped = true
					if err := os.Rename(c.bundle, moved); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(c.bundle, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				return quT
			}
			res := qtDo(t, call, "--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass), "--accept-not-run", "2", "--accept-not-run", "3")
			if !swapped || res.code != tc.code {
				t.Fatalf("swapped %v: (%d) %q %q", swapped, int(res.code), res.stdout, res.stderr)
			}
			if ents, _ := os.ReadDir(c.bundle); len(ents) != 0 {
				t.Errorf("something was written where the bundle was, and is not: %v", ents)
			}
			ents, err := os.ReadDir(filepath.Join(moved, "drills"))
			if err != nil || len(ents) != 1 || !strings.HasSuffix(ents[0].Name(), "-restore.json") {
				t.Errorf("the report is not in the folder that was read: %v %v", ents, err)
			}
			if a, r, ch := quDiff(keysBefore, quMap(c.keys)); len(a)+len(r)+len(ch) != 0 {
				t.Errorf("the copy changed: %v %v %v", a, r, ch)
			}
			if obj := object(t, res.stdout); obj["report"] != quReportFile {
				t.Errorf("the object: %v", obj)
			}
		})
	}
}

// quReportClockNote pins a thing that is allowed and odd: the clamp of a clock that goes back holds no time before the start and the
// end not before the start, and does not hold the time of a step to be before the end. A clock that is far ahead while the steps run and
// back at the end gives a valid report in which a step starts after the report finished. A reader of a report does not rely on the order
// of the times of the steps.
func quReportClockNote(t *testing.T, fx *quFixtures) {
	c := fx.main.clone(t)
	n := 0
	call := qtNewCall()
	call.NowFunc = func() time.Time {
		n++
		switch {
		case n <= 2:
			return quT
		case n <= 9:
			return quT.AddDate(30, 0, 0)
		}
		return quT.Add(time.Second)
	}
	res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)...)
	if len(c.reports) != 1 {
		t.Fatalf("(%d) %v", int(res.code), c.reports)
	}
	rep, err := files.ReadRestoreReport(c.report)
	if err != nil {
		t.Fatal(err)
	}
	end, _ := time.Parse(time.RFC3339, rep.FinishedAt)
	after := 0
	for _, st := range rep.Steps {
		if at, _ := time.Parse(time.RFC3339, st.StartedAt); at.After(end) {
			after++
		}
	}
	if after == 0 {
		t.Errorf("no step starts after the end any more: the note is out of date\n%s", c.report)
	}
}

// quReportDurations: a step that ran has the time that the clock gave it, whole milliseconds clamped to seven days; a step that did not
// run has 0; the two steps that are the two judgments of one read of the bundle share its time.
func quReportDurations(t *testing.T, fx *quFixtures) {
	for _, tc := range []struct {
		name string
		step time.Duration
		min  int64
		max  int64
	}{
		{"a second at every reading", time.Second, 1000, 60 * 1000},
		{"a day at every reading", 24 * time.Hour, 24 * 3600 * 1000, files.MaxDurationMS},
		{"a year at every reading", 366 * 24 * time.Hour, files.MaxDurationMS, files.MaxDurationMS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fx.main.clone(t)
			n := 0
			call := qtNewCall()
			call.NowFunc = func() time.Time { n++; return quT.Add(time.Duration(n) * tc.step) }
			res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}, quAccept23...)...)
			if len(c.reports) != 1 {
				t.Fatalf("(%d) %v", int(res.code), c.reports)
			}
			rep, err := files.ReadRestoreReport(c.report)
			if err != nil {
				t.Fatal(err)
			}
			for _, st := range rep.Steps {
				switch {
				case st.Result == files.ReportNotRun && st.DurationMS != 0:
					t.Errorf("the step %d did not run and has %d ms", st.N, st.DurationMS)
				case st.Result != files.ReportNotRun && (st.DurationMS < tc.min || st.DurationMS > tc.max):
					t.Errorf("the step %d ran and has %d ms, want %d to %d", st.N, st.DurationMS, tc.min, tc.max)
				}
			}
			if rep.Steps[0].DurationMS != rep.Steps[6].DurationMS || rep.Steps[0].StartedAt != rep.Steps[6].StartedAt {
				t.Errorf("the steps 1 and 7 are one read of the bundle: %+v %+v", rep.Steps[0], rep.Steps[6])
			}
		})
	}
}

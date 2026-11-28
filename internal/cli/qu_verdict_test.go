//go:build linux

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// jsonStdin is json with the passphrase on standard input (--passphrase-fd 0), which counts its reads, so that a test can tell whether
// the key directory was opened at all: a copy whose key file was opened asked for the passphrase, and one that was not did not.
func (c *quCase) jsonStdin(pass string, extra ...string) (quRun, int32) {
	c.t.Helper()
	in := &qtCount{r: strings.NewReader(pass + "\n")}
	call := qtNewCall()
	call.Stdin = in
	args := []string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "0"}
	r := c.decode(c.do(call, append(args, extra...)...))
	return r, in.reads.Load()
}

// quAcceptArgs is --accept-not-run for each number of the mask: the bit n-1 of mask says the step n.
func quAcceptArgs(mask int) []string {
	var args []string
	for n := 1; n <= 7; n++ {
		if mask&(1<<(n-1)) != 0 {
			args = append(args, "--accept-not-run", strconv.Itoa(n))
		}
	}
	return args
}

// quModel is the verdict by the page of the drill: a copy passes when every step passed, or did not run and was accepted, and a
// step that ran and failed is never accepted. It gives the accepted mark of each step that the object must show.
func quModel(results [7]string, mask int) (pass bool, accepted [7]bool) {
	pass = true
	for i, res := range results {
		switch {
		case res == quPassed:
		case res == quNotRun && mask&(1<<i) != 0:
			accepted[i] = true
		default:
			pass = false
		}
	}
	return pass, accepted
}

// quRow holds one run of the table to the model, and returns whether it passed. A pass without the passphrase having been asked is
// a pass without the key file having been opened, and is reported.
func quRow(t *testing.T, c *quCase, name string, r quRun, reads int32, mask int) bool {
	t.Helper()
	pass, accepted := quModel(r.results, mask)
	if r.accepted != accepted {
		t.Errorf("%s: accepted %v, want %v (results %v)", name, r.accepted, accepted, r.results)
	}
	if got := r.res.code == ExitOK; got != pass || (r.verdict == "passed") != pass {
		t.Errorf("%s: exit %d verdict %q, want a pass %v (results %v)", name, int(r.res.code), r.verdict, pass, r.results)
	}
	if pass && (reads == 0 || r.results[4] != quPassed || r.results[5] != quPassed) {
		t.Errorf("%s: PASSED without the key file having been opened: reads %d, results %v", name, reads, r.results)
	}
	if !pass && r.res.code != ExitRefused {
		t.Errorf("%s: exit %d for a copy that did not pass", name, int(r.res.code))
	}
	quRowReport(t, c, name, r, mask)
	return pass
}

// quRowReport holds the report of a row to the model of the verdict: every run of the table reaches a verdict, so each wrote one report,
// of the outcome that the results give, and each step of it has the result and the acceptance of the model.
func quRowReport(t *testing.T, c *quCase, name string, r quRun, mask int) {
	t.Helper()
	if len(c.reports) != 1 {
		t.Errorf("%s: %d reports were written", name, len(c.reports))
		return
	}
	rep, err := files.ReadRestoreReport(c.report)
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	pass, accepted := quModel(r.results, mask)
	want := files.ReportPassed
	for _, res := range r.results {
		if res == quFailed {
			want = files.ReportFailed
		}
	}
	if !pass && want == files.ReportPassed {
		want = files.ReportIncomplete
	}
	if rep.Outcome != want {
		t.Errorf("%s: the outcome %q, want %q (results %v)", name, rep.Outcome, want, r.results)
	}
	for i, st := range rep.Steps {
		if st.Result != r.results[i] || st.Accepted != accepted[i] {
			t.Errorf("%s: step %d of the report is %q accepted %v, the model says %q accepted %v", name, i+1, st.Result, st.Accepted, r.results[i], accepted[i])
		}
	}
}

// quDeadKeyDir makes the copy's key directory one that cannot be opened: a folder with no access, outside the folders that the run
// lists, so that a run that opened it would be a refusal key-dir.
func quDeadKeyDir(t *testing.T, c *quCase) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "closed")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	c.keys = dir
}

// C. The steps and the verdict, as a table: every subset of the steps 1 to 7 accepted, against a whole copy and against a copy that
// fails each single step. The history that fails stops steps 2 and 4 to 7 from running, and accepting them gives no pass, with a key
// directory that would be refused if it were opened and a passphrase that is never read. A step that ran and failed is never accepted.
func quVerdictTable(t *testing.T, fx *quFixtures) {
	// A whole copy: the steps 2 and 3 do not run (no --expect-last, and the signed commits are not built), and the others pass. Every run opens the key
	// file and the two revocation files (a derivation of the passphrase each), so the subsets that can differ in kind are run: the verdict is the same for
	// every subset that has the same effect on the steps, and the two tables below, on a copy whose history fails and on one whose files fail, run all 128
	// subsets against a copy that opens nothing. The subsets here are none, all, the steps 2 and 3 alone and with the last of the others,
	// each of the steps 2 and 3 alone, the last of the others alone, and all but the steps 2 and 3: accepting a step that ran is said and changes nothing, and a pass needs the steps 2 and 3 and nothing else.
	t.Run("a whole copy, the subsets that differ in kind", func(t *testing.T) {
		c := fx.main.clone(t)
		const both = 1<<1 | 1<<2
		// none, all, the steps 2 and 3 alone and all but them, each of them alone, the last step alone and the steps 2 and 3 with it
		// (the code treats each step alike: whether the step passed and whether its number was given)
		masks := []int{0, 127, both, 127 &^ both, 1 << 1, 1 << 2, 1 << 6, both | 1<<6}
		passes, want := 0, 0
		for _, mask := range masks {
			if mask&both == both {
				want++
			}
			r, reads := c.jsonStdin(adNewPass, quAcceptArgs(mask)...)
			if quRow(t, c, fmt.Sprintf("accepted %07b", mask), r, reads, mask) {
				passes++
			}
		}
		// a pass needs the steps 2 and 3 accepted and nothing else
		if passes != want || want != 3 {
			t.Errorf("%d passes of %d subsets, want %d (3)", passes, len(masks), want)
		}
	})

	// The history fails: nothing else is looked at. Every subset, with a key directory that cannot be opened and a passphrase that is
	// not read.
	history := func(t *testing.T, c *quCase) {
		p, _ := quTrust(t, c.bundle)
		quWrite(t, p, quFlip(quRead(t, p), 300))
	}
	files := func(t *testing.T, c *quCase) {
		quRewriteMap(t, c.bundle, func(m map[string]any) { m["label"] = "B" })
	}
	for name, edit := range map[string]func(t *testing.T, c *quCase){"the history fails": history, "the files of the bundle fail": files} {
		t.Run(name+", every subset, the key directory is not opened", func(t *testing.T) {
			c := fx.main.clone(t)
			edit(t, c)
			quDeadKeyDir(t, c)
			for mask := 0; mask < 128; mask++ {
				r, reads := c.jsonStdin(adNewPass, quAcceptArgs(mask)...)
				if quRow(t, c, fmt.Sprintf("accepted %07b", mask), r, reads, mask) {
					t.Errorf("accepted %07b: a copy whose bundle fails passed", mask)
				}
				if reads != 0 || r.res.code != ExitRefused {
					t.Errorf("accepted %07b: the key directory was opened: (%d) reads %d %q", mask, int(r.res.code), reads, r.res.stderr)
				}
			}
		})
	}

	// The same with a key directory that is whole: it could be opened, and the passphrase is still not asked.
	for name, edit := range map[string]func(t *testing.T, c *quCase){"the history fails": history, "the files of the bundle fail": files} {
		t.Run(name+", a whole key directory is not opened either", func(t *testing.T) {
			c := fx.main.clone(t)
			edit(t, c)
			for _, mask := range []int{0, 1<<1 | 1<<2, 127} {
				r, reads := c.jsonStdin(adNewPass, quAcceptArgs(mask)...)
				if quRow(t, c, fmt.Sprintf("accepted %07b", mask), r, reads, mask) || reads != 0 {
					t.Errorf("accepted %07b: reads %d, results %v", mask, reads, r.results)
				}
			}
		})
	}

	// A copy that fails one step that opens the key directory: two subsets, since the verdict depends only on the results and the subset, and the two
	// closed bundles have the table in full: the steps 2 and 3 alone (the failed step alone stands in the way of the pass), and every step, the failed one
	// included (accepting it is no pass and is not marked).
	failing := map[string]struct {
		edit  func(t *testing.T, c *quCase)
		extra []string
		step  int
	}{
		"the last digest is wrong": {func(*testing.T, *quCase) {}, []string{"--expect-last", zeros64}, 2},
		"an attempt is open": {func(t *testing.T, c *quCase) {
			b := quRead(t, filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "attempt.json"))
			if err := os.MkdirAll(filepath.Join(c.bundle, "history", "20261121T000000Z-apply"), 0o755); err != nil {
				t.Fatal(err)
			}
			quWrite(t, filepath.Join(c.bundle, "history", "20261121T000000Z-apply", "attempt.json"), b)
		}, nil, 4},
		"the key file is not in the copy": {func(t *testing.T, c *quCase) {
			if err := os.Remove(filepath.Join(c.keys, quKeyFile)); err != nil {
				t.Fatal(err)
			}
		}, nil, 5},
		"a revocation file is not in the copy": {func(t *testing.T, c *quCase) {
			if err := os.Remove(filepath.Join(c.keys, quRevComp)); err != nil {
				t.Fatal(err)
			}
		}, nil, 6},
	}
	for name, f := range failing {
		t.Run(name, func(t *testing.T) {
			c := fx.main.clone(t)
			f.edit(t, c)
			for _, mask := range []int{1<<1 | 1<<2, 127} {
				r, reads := c.jsonStdin(adNewPass, append(quAcceptArgs(mask), f.extra...)...)
				if r.results[f.step-1] != quFailed {
					t.Fatalf("accepted %07b: the step %d is %q, want failed", mask, f.step, r.results[f.step-1])
				}
				if quRow(t, c, fmt.Sprintf("accepted %07b", mask), r, reads, mask) {
					t.Errorf("accepted %07b: a failed step %d was accepted into a pass", mask, f.step)
				}
				if r.accepted[f.step-1] {
					t.Errorf("accepted %07b: the failed step %d is marked accepted", mask, f.step)
				}
			}
		})
	}

	// A step number that is not 1 to 7 is a usage error before anything is read or opened.
	t.Run("a step number that is not one, before anything is opened", func(t *testing.T) {
		c := fx.main.clone(t)
		quDeadKeyDir(t, c)
		for _, bad := range []string{"0", "8", "-1", "x", "", "1.0", " 2", "2 ", "02", "+2", "0x2", "٢", "99999999999999999999", "2e0", "2,3", "2,", ",2", "2,,3", "2, 3", "2,9"} {
			r, reads := c.jsonStdin(adNewPass, "--accept-not-run", bad)
			if r.res.code != ExitUsage || reads != 0 || !strings.Contains(r.res.stderr, "--accept-not-run needs a step number from 1 to 7") {
				t.Errorf("--accept-not-run %q: (%d) reads %d %q", bad, int(r.res.code), reads, r.res.stderr)
			}
		}
		// the form with an equal sign is the same flag, and is good: with the key directory that is closed it goes as far as to open it;
		// a number that stands alone is an argument, which the command does not take
		if r, _ := c.jsonStdin(adNewPass, "--accept-not-run=2", "--accept-not-run=3"); r.res.code != ExitBackend || r.codes != "[key-dir]" {
			t.Errorf("the equal sign: (%d) %s", int(r.res.code), r.codes)
		}
		if r, reads := c.jsonStdin(adNewPass, "--accept-not-run", "2", "3"); r.res.code != ExitUsage || reads != 0 {
			t.Errorf("a number that stands alone: (%d) reads %d", int(r.res.code), reads)
		}
		// one bad value among good ones
		r, reads := c.jsonStdin(adNewPass, "--accept-not-run", "2", "--accept-not-run", "9", "--accept-not-run", "3")
		if r.res.code != ExitUsage || reads != 0 {
			t.Errorf("a bad value among good ones: (%d) reads %d", int(r.res.code), reads)
		}
	})
	t.Run("a step number given twice is the same as once", func(t *testing.T) {
		c := fx.main.clone(t)
		r, reads := c.jsonStdin(adNewPass, "--accept-not-run", "2", "--accept-not-run", "2", "--accept-not-run", "3", "--accept-not-run", "3", "--accept-not-run", "3")
		if !quRow(t, c, "a repeat", r, reads, 1<<1|1<<2) {
			t.Errorf("(%d) %v", int(r.res.code), r.results)
		}
	})
}

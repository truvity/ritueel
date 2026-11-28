//go:build linux

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The flags of apply as a table: the plan (given or not) and each of --plan-only, --import, --key-dir, --confirm and
// --passphrase-fd given zero, one and two times, on a personal bundle and on an X.509 bundle. The expected result of each row
// is worked out here from the rules of the command, written again and not read from the source.

// qtCombo is one row.
type qtCombo struct {
	saved               bool
	po, imp, kd, cf, fd int // how many times each flag is given
	terminal            bool
}

func (c qtCombo) String() string {
	return fmt.Sprintf("saved=%v plan-only=%d import=%d key-dir=%d confirm=%d passphrase-fd=%d terminal=%v", c.saved, c.po, c.imp, c.kd, c.cf, c.fd, c.terminal)
}

// qtWant is what a row must give: the exit code and the words of a usage error. The rules, in the order of the page: a flag twice;
// --plan-only with a plan, --confirm or --passphrase-fd; a run with no key directory; then the kind of the bundle decides.
func qtWant(personal bool, c qtCombo) (code ExitCode, words string) {
	for _, f := range []struct {
		name string
		n    int
	}{{"confirm", c.cf}, {"import", c.imp}, {"key-dir", c.kd}, {"plan-only", c.po}, {"passphrase-fd", c.fd}} {
		if f.n > 1 {
			return ExitUsage, "--" + f.name + " is given once"
		}
	}
	switch {
	case c.po > 0 && c.saved:
		return ExitUsage, "--plan-only makes a plan; it does not take a saved plan"
	case c.po > 0 && c.cf > 0:
		return ExitUsage, "does not take --confirm"
	case c.po > 0 && c.fd > 0:
		return ExitUsage, "does not take --passphrase-fd"
	case c.po == 0 && c.kd == 0:
		return ExitUsage, "apply needs --key-dir DIR"
	}
	switch {
	case personal && c.po > 0:
		if c.imp == 0 {
			return ExitUsage, "apply --plan-only needs --import FILE"
		}
		return ExitOK, ""
	case personal:
		if c.imp == 0 {
			return ExitUsage, "apply needs --import FILE"
		}
		if c.fd == 0 && !c.terminal {
			return ExitUsage, "standard input is not a terminal"
		}
		// The export that the row names does not exist: the run is a failure that says so, with nothing written.
		return ExitFailure, "--import: the exported file does not exist"
	case c.po > 0:
		if c.imp > 0 {
			return ExitUsage, "--import is for a personal bundle"
		}
		return ExitOK, ""
	}
	switch {
	case c.imp > 0:
		return ExitUsage, "--import is for a personal bundle"
	case c.fd > 0:
		return ExitUsage, "--passphrase-fd is for an adoption"
	}
	// An X.509 run that is given a wrong digest, or no way to confirm, is not confirmed.
	return ExitNotConfirmed, "not confirmed"
}

func TestEveryCombinationOfTheFlagsOfApplyGivesTheExitCodeAndTheWordsOfItsRulesAndAUsageErrorReadsAndWritesNothing(t *testing.T) {
	rig := qtNewRig(t, true)
	missing := filepath.Join(rig.folder, "qt-missing.gpg")
	zeros := strings.Repeat("0", 64)
	for _, personal := range []bool{true, false} {
		kind := map[bool]string{true: "personal", false: "x509"}[personal]
		t.Run(kind, func(t *testing.T) {
			// Two templates: the bundle as it is made, and the same with a saved plan in it.
			clean, planned := t.TempDir(), t.TempDir()
			var planPath string
			if personal {
				qtCopy(t, rig.bundle, clean)
				qtCopy(t, rig.bundle, planned)
				planPath, _ = qtPlanOf(t, planned, rig.file)
			} else {
				for _, d := range []string{clean, planned} {
					for p, text := range apFiles() {
						full := filepath.Join(d, filepath.FromSlash(p))
						if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
							t.Fatal(err)
						}
					}
				}
				if r := apPlanOnly(t, apClock, planned); r.code != ExitOK {
					t.Fatalf("the plan of the X.509 bundle: (%d, %q)", int(r.code), r.stderr)
				}
				planPath = "history/" + apName + "/plan.json"
			}
			qtWarmUp(t)
			rows, usage := 0, 0
			for _, saved := range []bool{false, true} {
				for _, po := range []int{0, 1, 2} {
					for _, imp := range []int{0, 1, 2} {
						for _, kd := range []int{0, 1, 2} {
							for _, cf := range []int{0, 1, 2} {
								for _, fd := range []int{0, 1, 2} {
									for _, term := range []bool{false, true} {
										c := qtCombo{saved, po, imp, kd, cf, fd, term}
										if term && (!personal || po > 0) {
											continue // the terminal matters only to a run of an adoption
										}
										rows++
										if code := qtRow(t, personal, c, clean, planned, planPath, rig, missing, zeros); code == ExitUsage {
											usage++
										}
									}
								}
							}
						}
					}
				}
			}
			t.Logf("%s: %d rows, %d of them usage errors", kind, rows, usage)
		})
	}
}

// qtRow runs one row on a fresh copy of the template and judges it.
func qtRow(t *testing.T, personal bool, c qtCombo, clean, planned, planPath string, rig *qtRig, missing, zeros string) ExitCode {
	t.Helper()
	work := t.TempDir()
	bundle, keys := filepath.Join(work, "bundle"), filepath.Join(work, "keys")
	template := clean
	if c.saved {
		template = planned
	}
	if err := os.Mkdir(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	qtCopy(t, template, bundle)
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"--dir", bundle, "apply"}
	if c.saved {
		args = append(args, planPath)
	}
	rep := func(flag, value string, n int) {
		for i := 0; i < n; i++ {
			args = append(args, flag, value)
		}
	}
	if c.po > 0 {
		for i := 0; i < c.po; i++ {
			args = append(args, "--plan-only")
		}
	}
	file := missing
	if c.po > 0 {
		file = rig.file // a plan reads the export, and a plan that is made must be able to
	}
	rep("--import", file, c.imp)
	rep("--key-dir", keys, c.kd)
	rep("--confirm", zeros, c.cf)
	var pipe *qtFD
	if c.fd > 0 {
		pipe = qtPipeFD(t, false, qtLines(qtExportPass, qtNewPass))
		rep("--passphrase-fd", pipe.arg(), c.fd)
	}
	call := qtNewCall()
	in := &qtCount{r: strings.NewReader(rig.digest[:8] + "\n")}
	call.Stdin = in
	term := &qtFakeTerm{is: c.terminal}
	call.Terminal = term
	beforeBundle, beforeKeys, beforeFolder := crqSnapshot(t, bundle), crqSnapshot(t, keys), crqSnapshot(t, rig.folder)
	res := qtDo(t, call, args...)
	want, words := qtWant(personal, c)
	if res.code != want || !strings.Contains(res.stderr, words) {
		t.Fatalf("%v (personal %v): (%d, %q), want %d and %q", c, personal, int(res.code), res.stderr, int(want), words)
	}
	crqSame(t, c.String()+": the folder of the export", beforeFolder, crqSnapshot(t, rig.folder))
	if term.calls.Load() != 0 {
		t.Errorf("%v: the terminal was asked %d times", c, term.calls.Load())
	}
	afterBundle := crqSnapshot(t, bundle)
	switch want {
	case ExitOK:
		// A plan: the folder of the plan and nothing else.
		added := qtAddedFiles(beforeBundle, afterBundle)
		if len(added) != 8 || !strings.HasPrefix(added[0], "history") {
			t.Errorf("%v: the plan added %v", c, added)
		}
	default:
		crqSame(t, c.String()+": the bundle", beforeBundle, afterBundle)
	}
	crqSame(t, c.String()+": the key directory", beforeKeys, crqSnapshot(t, keys))
	if in.reads.Load() != 0 {
		t.Errorf("%v: standard input was read %d times", c, in.reads.Load())
	}
	if pipe != nil {
		switch {
		case want == ExitUsage && (!pipe.open() || pipe.consumed() != 0):
			t.Errorf("%v: a usage error touched the descriptor (open %v)", c, pipe.open())
		case want == ExitFailure && pipe.open():
			t.Errorf("%v: the descriptor was left open by a run that took it", c)
		}
	}
	return want
}

// A usage error is the same object in JSON, and the clock and the descriptor are not touched.
func TestAUsageErrorOfApplyInJSONIsOneObjectWithNoReasons(t *testing.T) {
	rig := qtNewRig(t, false)
	for name, extra := range map[string][]string{
		"a flag twice":                  {"--import", rig.file, "--import", rig.file, "--key-dir", rig.keys},
		"no key directory":              {"--import", rig.file},
		"plan-only and a descriptor":    {"--plan-only", "--import", rig.file, "--passphrase-fd", "3"},
		"no import":                     {"--key-dir", rig.keys, "--confirm", rig.digest},
		"no terminal and no descriptor": {"--import", rig.file, "--key-dir", rig.keys, "--confirm", rig.digest},
	} {
		before := rig.take(t)
		res := rig.run(t, nil, append([]string{"--dir", rig.bundle, "--output", "json", "apply"}, extra...)...)
		obj := qtObject(t, res)
		if res.code != ExitUsage || obj["outcome"] != "usage" || fmt.Sprint(obj["exit_code"]) != "2" {
			t.Errorf("%s: (%d, %v)", name, int(res.code), obj)
		}
		if _, has := obj["reasons"]; has {
			t.Errorf("%s: a usage error has reasons: %v", name, obj)
		}
		if msg, _ := obj["error"].(string); msg == "" {
			t.Errorf("%s: no error member: %v", name, obj)
		}
		rig.same(t, name, before)
	}
}

// The help of apply names the flags of an adoption, and the sentences it says about them are the rules that the table above holds.
func TestTheHelpOfApplyNamesTheFlagsOfAnAdoptionAndTheRulesTheyHave(t *testing.T) {
	res := qtDo(t, nil, "apply", "--help")
	if res.code != ExitOK {
		t.Fatalf("(%d, %q)", int(res.code), res.stderr)
	}
	flat := strings.Join(strings.Fields(res.stdout), " ")
	for _, s := range []string{
		"--import FILE", "--passphrase-fd N", "--confirm DIGEST", "--key-dir DIR", "--plan-only",
		"the person's own OpenPGP key", "asks for no passphrase", "its name and place are recorded nowhere",
		"two lines", "it is read once and cannot be asked again", "0 is standard input and needs --confirm",
		"without it the passphrases are typed at a terminal", "the first eight characters at a terminal",
	} {
		if !strings.Contains(flat, s) {
			t.Errorf("the help lacks %q:\n%s", s, res.stdout)
		}
	}
}

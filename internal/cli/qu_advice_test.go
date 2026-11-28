//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// quOutcome is one way for check restore to end, run once in words and once as an object, each time on its own copy.
type quOutcome struct {
	name string
	code ExitCode
	// run makes the case and runs the command, in the form of the output.
	run func(t *testing.T, form string) result
	// verified is true when the check read and verified the state of the bundle, so that the fingerprint and the digest of the newest
	// record are shown.
	verified bool
}

// quAdviceHolds fails when an outcome that is not passed and not a usage error lacks the advice in words and in the object, and when a
// pass or a usage error has it.
func quAdviceHolds(t *testing.T, fx *quFixtures, fp string, o quOutcome) {
	t.Helper()
	// the results are those of the run of the report tests when it has been made: the same outcome, in the same form, on a copy made the same way
	got := func(form string) result {
		if r, ok := fx.ran[o.name+", "+form]; ok {
			return r
		}
		return o.run(t, form)
	}
	text := got("text")
	js := got("json")
	if text.code != o.code || js.code != o.code {
		t.Fatalf("exit codes %d and %d, want %d\n%q %q\n%q %q", int(text.code), int(js.code), int(o.code), text.stdout, text.stderr, js.stdout, js.stderr)
	}
	obj := object(t, js.stdout)
	if obj["exit_code"] == nil || obj["exit_code"].(json.Number).String() != string(rune('0'+int(o.code))) {
		t.Errorf("exit_code %v", obj["exit_code"])
	}
	advice, has := obj["advice"]
	wantAdvice := o.code != ExitOK && o.code != ExitUsage
	switch {
	case wantAdvice:
		if !has || advice != quAdvice {
			t.Errorf("the object has no advice or another: %v", advice)
		}
		if !strings.Contains(text.stdout+text.stderr, quAdvice) {
			t.Errorf("the words have no advice:\n%q\n%q", text.stdout, text.stderr)
		}
		// on standard error, after the cause and a full stop, so that it is the last thing that a person reads of a failure that is a line
		if o.code != ExitRefused || !strings.Contains(text.stdout, "did not pass the restore check") {
			if !strings.HasSuffix(text.stderr, ". "+quAdvice+"\n") {
				t.Errorf("standard error does not end with the advice: %q", text.stderr)
			}
		}
		if o.code == ExitFailure && !strings.Contains(obj["error"].(string), quAdvice) {
			t.Errorf("the member error lacks the advice: %v", obj["error"])
		}
	default:
		if has || strings.Contains(js.stdout, "Keep the original") || strings.Contains(text.stdout+text.stderr, "Keep the original") {
			t.Errorf("a pass or a usage error has advice:\n%q\n%q\n%q", text.stdout, text.stderr, js.stdout)
		}
	}
	// what was not verified is not shown, in either form
	_, hasFP := obj["fingerprint"]
	_, last := obj["last_record_sha256"]
	if hasFP != o.verified || last != o.verified {
		t.Errorf("fingerprint present %v, digest present %v, want both %v", hasFP, last, o.verified)
	}
	// and the fingerprint of the key is on no line of an outcome whose state did not verify, and in no object of one
	if !o.verified && (strings.Contains(text.stdout+text.stderr, fp) || strings.Contains(js.stdout+js.stderr, fp)) {
		t.Errorf("the fingerprint of the key is shown for a state that did not verify:\n%q\n%q", text.stdout, js.stdout)
	}
}

// quRunText runs the command in the form, on the case, with the passphrase on a descriptor and the extra arguments.
func quRunForm(t *testing.T, c *quCase, form, pass string, extra ...string) result {
	t.Helper()
	args := []string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, pass)}
	if form == "json" {
		args = append([]string{"--output", "json"}, args...)
	}
	return c.doScan(nil, false, append(args, extra...)...)
}

// quCompanyCase makes the case of a bundle that is not personal.
func quCompanyCase(t *testing.T, fx *quFx) *quCase {
	t.Helper()
	dir, keys := arBundle(t)
	path, digest := arPlan(t, apClock, dir, "--key-dir", keys)
	if r := arRun(t, newTicker(apClock).now, strings.NewReader(""), false, "--dir", dir, "apply", path, "--key-dir", keys, "--confirm", digest); r.code != ExitOK {
		t.Fatalf("the first apply: %d %s", r.code, r.stderr)
	}
	return &quCase{t: t, fx: fx, root: filepath.Dir(dir), bundle: dir, keys: keys, tmp: t.TempDir()}
}

// The advice to keep the original key is in every outcome that is not passed and not a usage error, in words and in the object; a pass
// and a usage error have none; and the fingerprint and the digest of the newest record are shown only when the state of the bundle was
// verified.
// quOutcomes are the ways for check restore to end that the tests of the advice and of the report go through.
func quOutcomes(t *testing.T, fx *quFixtures) []quOutcome {
	t.Helper()
	main := fx.main
	opened := func(edit func(t *testing.T, c *quCase)) func(t *testing.T, form string) result {
		return func(t *testing.T, form string) result {
			c := main.clone(t)
			edit(t, c)
			return quRunForm(t, c, form, adNewPass, quAccept23...)
		}
	}
	none := func(*testing.T, *quCase) {}
	outcomes := []quOutcome{
		{"a pass", ExitOK, opened(none), true},
		{"a step that failed", ExitRefused, opened(func(t *testing.T, c *quCase) { _ = os.Remove(filepath.Join(c.keys, quRevComp)) }), true},
		{"the key file that is another key", ExitRefused, opened(func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quRead(t, filepath.Join(fx.other.keys, quKeyFile)))
		}), true},
		{"a step that did not run and was not accepted", ExitRefused, func(t *testing.T, form string) result { return quRunForm(t, main.clone(t), form, adNewPass) }, true},
		{"a last digest that is wrong", ExitRefused, func(t *testing.T, form string) result {
			return quRunForm(t, main.clone(t), form, adNewPass, append(quAccept23, "--expect-last", zeros64)...)
		}, true},
		{"a history that fails", ExitRefused, opened(func(t *testing.T, c *quCase) {
			p, _ := quTrust(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}), false},
		{"a root file that does not verify", ExitRefused, opened(func(t *testing.T, c *quCase) {
			quRewriteMap(t, c.bundle, func(m map[string]any) { m["label"] = "B" })
		}), false},
		{"a bundle that is not personal", ExitRefused, func(t *testing.T, form string) result {
			return quRunForm(t, quCompanyCase(t, main), form, adNewPass, quAccept23...)
		}, false},
		{"a bundle with no adoption", ExitRefused, opened(func(t *testing.T, c *quCase) {
			for _, d := range []string{"history", "trust", "roots"} {
				_ = os.RemoveAll(filepath.Join(c.bundle, d))
			}
		}), false},
		{"a wrong passphrase", ExitBackend, func(t *testing.T, form string) result {
			return quRunForm(t, main.clone(t), form, rcWrong, quAccept23...)
		}, false},
		{"a passphrase that the rules refuse", ExitBackend, func(t *testing.T, form string) result {
			return quRunForm(t, main.clone(t), form, "short", quAccept23...)
		}, false},
		{"a key directory that does not exist", ExitBackend, opened(func(t *testing.T, c *quCase) { c.keys = filepath.Join(c.root, "no-such-folder") }), false},
		{"a key directory inside the bundle", ExitBackend, opened(func(t *testing.T, c *quCase) { c.keys = filepath.Join(c.bundle, "history") }), false},
		{"a key file that cannot be read", ExitBackend, opened(func(t *testing.T, c *quCase) {
			c.keys = quOutside(t, c)
			if err := os.Chmod(filepath.Join(c.keys, quKeyFile), 0o000); err != nil {
				t.Fatal(err)
			}
		}), false},
		{"a passphrase that cannot be read from its descriptor", ExitFailure, func(t *testing.T, form string) result {
			return quRunForm(t, main.clone(t), form, adNewPass+"\r", quAccept23...)
		}, false},
		{"a bundle folder that cannot be opened", ExitFailure, func(t *testing.T, form string) result {
			c := main.clone(t)
			c.bundle = filepath.Join(c.root, "missing")
			return quRunForm(t, c, form, adNewPass, quAccept23...)
		}, false},
		// usage errors: nothing was attempted, so nothing is advised
		{"no --key-dir", ExitUsage, func(t *testing.T, form string) result {
			c := main.clone(t)
			args := []string{"--dir", c.bundle, "check", "restore", "--passphrase-fd", adPipe(t, adNewPass)}
			if form == "json" {
				args = append([]string{"--output", "json"}, args...)
			}
			return c.doScan(nil, false, args...)
		}, false},
		{"no bundle folder given and none here", ExitUsage, func(t *testing.T, form string) result {
			c := main.clone(t)
			args := []string{"check", "restore", "--key-dir", c.keys, "--passphrase-fd", adPipe(t, adNewPass)}
			if form == "json" {
				args = append([]string{"--output", "json"}, args...)
			}
			return c.doScan(nil, false, args...)
		}, false},
		{"a step number that is not one", ExitUsage, func(t *testing.T, form string) result {
			return quRunForm(t, main.clone(t), form, adNewPass, "--accept-not-run", "8")
		}, false},
		{"a digest that is not in its form", ExitUsage, func(t *testing.T, form string) result {
			return quRunForm(t, main.clone(t), form, adNewPass, "--expect-last", "ABC")
		}, false},
		{"no terminal and no descriptor", ExitUsage, func(t *testing.T, form string) result {
			c := main.clone(t)
			args := []string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}
			if form == "json" {
				args = append([]string{"--output", "json"}, args...)
			}
			return c.doScan(nil, false, args...)
		}, false},
		{"a descriptor that the flag refuses", ExitUsage, func(t *testing.T, form string) result {
			c := main.clone(t)
			args := []string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "1"}
			if form == "json" {
				args = append([]string{"--output", "json"}, args...)
			}
			return c.doScan(nil, false, args...)
		}, false},
	}
	return outcomes
}

func quAdviceGroup(t *testing.T, fx *quFixtures) {
	main := fx.main
	outcomes := quOutcomes(t, fx)
	for _, o := range outcomes {
		t.Run(o.name, func(t *testing.T) { quAdviceHolds(t, fx, main.fingerprint, o) })
	}

	// An entry that is interrupted at a terminal is an outcome of exit code 1 too: the advice is in the words and in the object.
	for _, form := range []string{"text", "json"} {
		t.Run("an interrupted entry, "+form, func(t *testing.T) {
			c := main.clone(t)
			p := qtNewPty(t)
			intr, stop := qtInterrupt(t)
			defer stop()
			call := qtNewCall()
			call.Stdin, call.StdinIsTerminal = p.slave, true
			finish := p.person(t, call.Stderr, qtStep{ask: quAsk, do: intr})
			args := append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}, quAccept23...)
			if form == "json" {
				args = append([]string{"--output", "json"}, args...)
			}
			res := c.do(call, args...)
			finish()
			p.drain(t)
			if res.code != ExitFailure || !strings.Contains(res.stdout+res.stderr, quAdvice) {
				t.Errorf("(%d) %q %q", int(res.code), res.stdout, res.stderr)
			}
			if form == "json" {
				obj := object(t, res.stdout)
				if obj["advice"] != quAdvice || obj["fingerprint"] != nil || obj["last_record_sha256"] != nil {
					t.Errorf("the object: %v", obj)
				}
			}
		})
	}

	// No other command gained the member or the sentence: the words and the object of a pass and of a refusal of check history, of
	// check request and of apply --plan-only.
	t.Run("no other command has advice", func(t *testing.T) {
		quNoAdviceElsewhere(t, fx)
	})
}

// quNoAdviceElsewhere runs the other commands that share the finish of the command line, to an end that passes and to one that is
// refused, in words and as an object.
func quNoAdviceElsewhere(t *testing.T, fx *quFixtures) {
	t.Helper()
	m := crqManifestOf(t)
	good := crqBundle(t, m, m.byID(t, "x509-software-valid"))
	goodStem := m.byID(t, "x509-software-valid").stem(t)
	bad := crqBundle(t, m, m.byID(t, "x509-version-2"))
	badStem := m.byID(t, "x509-version-2").stem(t)
	broken := fx.main.clone(t)
	p, _ := quTrust(t, broken.bundle)
	quWrite(t, p, quFlip(quRead(t, p), 300))
	export := aiExport(t, "key.gpg", fx.main.file)
	runs := map[string]struct {
		args func(t *testing.T) []string
		code ExitCode
	}{
		"check history, clean":   {func(*testing.T) []string { return []string{"--dir", fx.main.bundle, "check", "history"} }, ExitOK},
		"check history, refused": {func(*testing.T) []string { return []string{"--dir", broken.bundle, "check", "history"} }, ExitRefused},
		"check request, accepted": {func(*testing.T) []string {
			return []string{"--dir", good, "check", "request", goodStem, "--delegation", crqDelegation}
		}, ExitOK},
		"check request, refused": {func(*testing.T) []string {
			return []string{"--dir", bad, "check", "request", badStem, "--delegation", crqDelegation}
		}, ExitRefused},
		"apply --plan-only, planned": {func(t *testing.T) []string {
			return []string{"--dir", qtBundle(t, fx.main.fingerprint), "apply", "--plan-only", "--import", export}
		}, ExitOK},
		"apply --plan-only, refused": {func(t *testing.T) []string {
			dir := qtBundle(t, fx.main.fingerprint)
			inside := filepath.Join(dir, "inside.gpg")
			quWrite(t, inside, fx.main.file)
			return []string{"--dir", dir, "apply", "--plan-only", "--import", inside}
		}, ExitRefused},
		"check history, a folder that is not a bundle": {func(t *testing.T) []string {
			return []string{"--dir", filepath.Join(t.TempDir(), "missing"), "check", "history"}
		}, ExitFailure},
	}
	for name, r := range runs {
		for _, form := range []string{"text", "json"} {
			args := r.args(t)
			if form == "json" {
				args = append([]string{"--output", "json"}, args...)
			}
			res := qtDo(t, nil, args...)
			if res.code != r.code {
				t.Errorf("%s (%s): exit %d, want %d: %q %q", name, form, int(res.code), int(r.code), res.stdout, res.stderr)
				continue
			}
			if strings.Contains(res.stdout+res.stderr, "Keep the original") || strings.Contains(res.stdout, `"advice"`) {
				t.Errorf("%s (%s) has advice:\n%q\n%q", name, form, res.stdout, res.stderr)
			}
		}
	}
}

// quStep7Clean fails when the words of a step 7 that failed hold what comes from the bundle: the label, the fingerprint, a path or the
// name of a file with its extension.
func quStep7Clean(t testing.TB, fp, reason string) {
	t.Helper()
	label := regexp.MustCompile(`\bA\b`)
	if label.MatchString(reason) {
		t.Errorf("the words of the step 7 hold the label: %q", reason)
	}
	for _, bad := range []string{fp, fp[:8], "/", ".pgp", ".json", ".asc", ".age", "roots"} {
		if strings.Contains(reason, bad) {
			t.Errorf("the words of the step 7 hold %q: %q", bad, reason)
		}
	}
}

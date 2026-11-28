//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// --passphrase-fd N of an adoption: what is accepted, what is refused before anything is read, what each fault of the lines
// does, and that the descriptor is closed on every path that took it.

// qtDirect is the direct form of the rig with a descriptor and the whole digest.
func (r *qtRig) direct(extra ...string) []string {
	return append([]string{"--dir", r.bundle, "apply", "--import", r.file, "--key-dir", r.keys, "--confirm", r.digest}, extra...)
}

// A descriptor that the flag refuses is a usage error before the export is read: the export of the call does not exist, so a
// run that got further would be a failure, and the descriptor is left open with nothing read from it.
func TestADescriptorThatTheFlagRefusesIsAUsageErrorBeforeAnythingIsReadAndIsLeftAsItWas(t *testing.T) {
	rig := qtNewRig(t, true)
	missing := filepath.Join(rig.folder, "qt-missing.gpg")
	lines := qtLines(qtExportPass, qtNewPass)
	pty := qtNewPty(t)
	dir := t.TempDir()
	roPipe, woPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	dirFile, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	null, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	// The files are kept reachable until the end: a collected file closes its descriptor, and the number would name something else.
	defer func() {
		for _, f := range []*os.File{roPipe, woPipe, dirFile, null, pty.slave, pty.master} {
			_ = f.Close()
		}
	}()
	cases := []struct {
		name  string
		value string // the argument; the descriptor that it names is held open
		words string
		held  *qtFD
	}{
		{"a file that others can read", "", "gives access to group or others", qtFileFD(t, 0o644, lines)},
		{"a file that the group can read", "", "gives access to group or others", qtFileFD(t, 0o640, lines)},
		{"a file that the group can write", "", "gives access to group or others", qtFileFD(t, 0o620, lines)},
		{"a file that others can write", "", "gives access to group or others", qtFileFD(t, 0o602, lines)},
		{"a file that everyone can read", "", "gives access to group or others", qtFileFD(t, 0o666, lines)},
		{"standard output", "1", "cannot be 1 or 2", nil},
		{"standard error", "2", "cannot be 1 or 2", nil},
		{"a number that is not open", "999", "that descriptor is not open", nil},
		{"not a number: letters", "abc", "needs a descriptor number N", nil},
		{"not a number: empty", "", "needs a descriptor number N", nil},
		{"not a number: a sign", "-1", "needs a descriptor number N", nil},
		{"not a number: a plus", "+3", "needs a descriptor number N", nil},
		{"not a number: a leading zero", "03", "needs a descriptor number N", nil},
		{"not a number: hexadecimal", "0x3", "needs a descriptor number N", nil},
		{"not a number: a space", "3 ", "needs a descriptor number N", nil},
		{"not a number: wide digits", "１２", "needs a descriptor number N", nil},
		{"not a number: ten digits", "1234567890", "needs a descriptor number N", nil},
		{"the writing end of a pipe", strconvFD(woPipe), "open for writing only", nil},
		{"a terminal", strconvFD(pty.slave), "that descriptor is a terminal", nil},
		{"a folder", strconvFD(dirFile), "not a pipe or a file", nil},
		{"a character device", strconvFD(null), "not a pipe or a file", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			value := c.value
			if c.held != nil {
				value = c.held.arg()
			}
			if value == "999" {
				if _, open := qtStat(999); open {
					t.Skip("the descriptor 999 is open in this process")
				}
			}
			before := rig.take(t)
			call := qtNewCall()
			in := &qtCount{r: strings.NewReader(rig.digest[:8] + "\n")}
			call.Stdin = in
			res := rig.run(t, call, "--dir", rig.bundle, "apply", "--import", missing, "--key-dir", rig.keys, "--confirm", rig.digest, "--passphrase-fd", value)
			if res.code != ExitUsage || !strings.Contains(res.stderr, c.words) {
				t.Errorf("(%d, %q), want a usage error with %q", int(res.code), res.stderr, c.words)
			}
			if in.reads.Load() != 0 {
				t.Errorf("standard input was read")
			}
			rig.same(t, c.name, before)
			if c.held != nil && (!c.held.open() || c.held.consumed() != 0) {
				t.Errorf("the descriptor of a refusal was closed or read")
			}
		})
	}
}

func strconvFD(f *os.File) string { return strconv.Itoa(int(f.Fd())) }

// The descriptor 0 is the standard input of the call: it needs --confirm, a terminal is refused, and a file that others can read
// is refused. With a pipe as standard input it gives the lines, and it is not closed.
func TestTheDescriptorZeroIsStandardInputAndNeedsTheConfirmationFlag(t *testing.T) {
	rig := qtNewRig(t, true)
	before := rig.take(t)
	lines := qtLines("a wrong passphrase of the exported file for the test", qtNewPass)
	t.Run("without --confirm", func(t *testing.T) {
		call := qtNewCall()
		in := &qtCount{r: strings.NewReader(lines)}
		call.Stdin = in
		res := rig.run(t, call, "--dir", rig.bundle, "apply", "--import", rig.file, "--key-dir", rig.keys, "--passphrase-fd", "0")
		if res.code != ExitUsage || !strings.Contains(res.stderr, "give the confirmation with --confirm DIGEST") || in.reads.Load() != 0 {
			t.Errorf("(%d, %q), reads %d", int(res.code), res.stderr, in.reads.Load())
		}
		rig.same(t, "descriptor 0 without a confirmation", before)
	})
	t.Run("without --confirm and standard input a terminal", func(t *testing.T) {
		pty := qtNewPty(t)
		call := qtNewCall()
		call.Stdin, call.StdinIsTerminal = pty.slave, true
		res := rig.run(t, call, "--dir", rig.bundle, "apply", "--import", rig.file, "--key-dir", rig.keys, "--passphrase-fd", "0")
		if res.code != ExitUsage || !strings.Contains(res.stderr, "give the confirmation with --confirm DIGEST") {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
		rig.same(t, "descriptor 0 at a terminal", before)
	})
	t.Run("with --confirm and standard input a terminal", func(t *testing.T) {
		pty := qtNewPty(t)
		call := qtNewCall()
		call.Stdin, call.StdinIsTerminal = pty.slave, true
		res := rig.run(t, call, rig.direct("--passphrase-fd", "0")...)
		if res.code != ExitUsage || !strings.Contains(res.stderr, "that descriptor is a terminal") {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
		rig.same(t, "descriptor 0 at a terminal with a confirmation", before)
	})
	t.Run("with --confirm and a file that others can read", func(t *testing.T) {
		f := qtFileFD(t, 0o644, lines)
		file := os.NewFile(uintptr(f.n), "stdin")
		call := qtNewCall()
		call.Stdin = file
		res := rig.run(t, call, rig.direct("--passphrase-fd", "0")...)
		if res.code != ExitUsage || !strings.Contains(res.stderr, "gives access to group or others") {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
		rig.same(t, "descriptor 0 as a loose file", before)
		if !f.open() || f.consumed() != 0 {
			t.Error("the standard input was closed or read")
		}
		// A file that is collected closes its descriptor, and the number would be another test's: close it here, once the checks are done.
		_ = file.Close()
	})
	t.Run("with --confirm and a pipe", func(t *testing.T) {
		pipe := qtPipeFD(t, false, lines)
		file := os.NewFile(uintptr(pipe.n), "stdin")
		call := qtNewCall()
		call.Stdin = file
		res := rig.run(t, call, rig.direct("--passphrase-fd", "0")...)
		// The lines were read: the export does not open with the first of them.
		if res.code != ExitBackend || !strings.Contains(res.stderr, "that passphrase did not open the exported file") {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
		rig.same(t, "descriptor 0 as a pipe", before)
		if !pipe.open() {
			t.Error("the standard input was closed by the command")
		}
		if got := pipe.consumed(); got != len(lines) {
			t.Errorf("%d of %d bytes were read from standard input", got, len(lines))
		}
		_ = file.Close()
	})
	t.Run("with --confirm and no file for the input", func(t *testing.T) {
		call := qtNewCall()
		call.Stdin = &qtCount{r: strings.NewReader(lines)}
		res := rig.run(t, call, rig.direct("--passphrase-fd", "0")...)
		if res.code != ExitBackend || !strings.Contains(res.stderr, "that passphrase did not open the exported file") {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
		rig.same(t, "descriptor 0 as a reader", before)
	})
}

// What each fault of the lines does: the run stops before it writes anything, with the exit code of its kind, and the words say what is
// wrong without any part of a line.
func TestTheLinesOfTheDescriptorAreJudgedAndEachFaultStopsTheRunBeforeAnythingIsWritten(t *testing.T) {
	const brief = "qt-brief"
	cases := []struct {
		name      string
		protected bool
		lines     string
		code      ExitCode
		words     string
	}{
		{"the first line only", true, qtLines(qtExportPass), ExitFailure, "could not be read from its source"},
		{"three lines", true, qtLines(qtExportPass, qtNewPass, "a third line"), ExitFailure, "could not be read from its source"},
		{"no end of the last line", true, qtExportPass + "\n" + qtNewPass, ExitFailure, "could not be read from its source"},
		{"nothing at all", true, "", ExitFailure, "could not be read from its source"},
		{"an empty first line for a protected export", true, qtLines("", qtNewPass), ExitBackend, "that passphrase is not accepted"},
		{"a wrong passphrase of the export", true, qtLines("a wrong passphrase of the exported file for the test", qtNewPass), ExitBackend, "that passphrase did not open the exported file"},
		{"a first line that is not empty for an export that is not protected", false, qtLines(qtExportPass, qtNewPass), ExitFailure, "could not be read from its source"},
		{"a new passphrase that is too short", true, qtLines(qtExportPass, brief), ExitBackend, "the new passphrase is not accepted"},
		{"a new passphrase that is too short, export not protected", false, qtLines("", brief), ExitBackend, "the new passphrase is not accepted"},
		{"a new passphrase with a carriage return", true, qtLines(qtExportPass, qtNewPass+"\r"), ExitFailure, "could not be read from its source"},
		{"a new passphrase with a NUL byte", true, qtLines(qtExportPass, qtNewPass+"\x00"), ExitFailure, "could not be read from its source"},
		{"a first line with a byte order mark", true, qtLines("\xef\xbb\xbf"+qtExportPass, qtNewPass), ExitFailure, "could not be read from its source"},
		{"a new passphrase that is not UTF-8", true, qtLines(qtExportPass, "qt a new passphrase \xff\xfe of the test"), ExitBackend, "the new passphrase is not accepted"},
		{"a new passphrase with a control character", true, qtLines(qtExportPass, "qt a new passphrase \x07 of the test"), ExitBackend, "the new passphrase is not accepted"},
	}
	rigs := map[bool]*qtRig{true: qtNewRig(t, true), false: qtNewRig(t, false)}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rig := rigs[c.protected]
			before := rig.take(t)
			qtWarmUp(t)
			fds := qtOpenFDs(t)
			pipe := qtPipeFD(t, false, c.lines)
			withFD := qtOpenFDs(t)
			res := rig.run(t, nil, rig.direct("--passphrase-fd", pipe.arg())...)
			if res.code != c.code || !strings.Contains(res.stderr, c.words) || !strings.Contains(res.stderr, "nothing was written") {
				t.Errorf("(%d, %q), want %d with %q", int(res.code), res.stderr, int(c.code), c.words)
			}
			if strings.Contains(res.stderr, brief) || strings.Contains(res.stdout, brief) {
				t.Error("the words hold a part of a line")
			}
			rig.same(t, c.name, before)
			if pipe.open() {
				t.Error("the descriptor was not closed")
			}
			added, gone := qtLeaks(withFD, qtOpenFDs(t))
			if len(added) != 0 || len(gone) != 1 || !strings.HasPrefix(gone[0], pipe.arg()+" ") {
				t.Errorf("the descriptors changed: added %v, gone %v (before %d)", added, gone, len(fds))
			}
		})
	}
}

// With --output json the refusal carries its reason code.
func TestTheRefusalsOfThePassphrasesCarryTheirReasonInJSON(t *testing.T) {
	protected, plain := qtNewRig(t, true), qtNewRig(t, false)
	for _, c := range []struct {
		reason string
		rig    *qtRig
		lines  string
	}{
		{"wrong-passphrase", protected, qtLines("a wrong passphrase of the exported file for the test", qtNewPass)},
		{"passphrase-refused", plain, qtLines("", "qt-brief")},
		// the rule fault of the second line is found when the first is asked, and is still the fault of the new passphrase
		{"passphrase-refused", protected, qtLines(qtExportPass, "qt-brief")},
	} {
		reason := c.reason
		rig, lines := c.rig, c.lines
		args := append([]string{"--output", "json"}, rig.direct("--passphrase-fd", qtPipeFD(t, false, lines).arg())...)
		res := rig.run(t, nil, args...)
		obj := qtObject(t, res)
		rs, _ := obj["reasons"].([]any)
		if res.code != ExitBackend || obj["outcome"] != "refused" || len(rs) != 1 || rs[0] != reason {
			t.Errorf("%s: (%d, %v)", reason, int(res.code), obj)
		}
	}
}

// A pipe whose writer keeps it open after the two lines gives no end of input: the source waits its own surplus time of one second
// and then takes what it has. The lines are used: the export is not opened by the wrong first line, which says that the lines were
// read and judged. Nothing here waits on a clock of the test: the wait is the source's.
func TestAPipeThatStaysOpenAfterTheTwoLinesIsTakenAfterTheSurplusWaitOfTheSource(t *testing.T) {
	rig := qtNewRig(t, true)
	before := rig.take(t)
	pipe := qtPipeFD(t, true, qtLines("a wrong passphrase of the exported file for the test", qtNewPass))
	res := rig.run(t, nil, rig.direct("--passphrase-fd", pipe.arg())...)
	if res.code != ExitBackend || !strings.Contains(res.stderr, "that passphrase did not open the exported file") {
		t.Errorf("(%d, %q)", int(res.code), res.stderr)
	}
	rig.same(t, "a pipe that stays open", before)
	if pipe.open() {
		t.Error("the descriptor was not closed")
	}
}

// A pipe that gives the first line and then nothing, and is never closed, is given up when the source's own limit of thirty seconds
// is over, with the number of the line that is missing: the run stops with nothing written. This test waits that thirty seconds, so it runs
// only with RITUEEL_SLOW_TESTS=1: the limit itself is held by the tests of the source with their own clock, and half a minute in every run of
// the command's tests is too much. The case of one second (the pipe that stays open after both lines) runs always.
func TestAPipeThatNeverGivesTheSecondLineIsGivenUpAtTheLimitOfTheSource(t *testing.T) {
	if os.Getenv("RITUEEL_SLOW_TESTS") != "1" {
		t.Skip("this test waits the thirty seconds of the source: set RITUEEL_SLOW_TESTS=1 to run it")
	}
	rig := qtNewRig(t, true)
	before := rig.take(t)
	pipe := qtPipeFD(t, true, qtLines(qtExportPass))
	res := rig.run(t, nil, rig.direct("--passphrase-fd", pipe.arg())...)
	if res.code != ExitFailure || !strings.Contains(res.stderr, "could not be read from its source") || !strings.Contains(res.stderr, "nothing was written") {
		t.Errorf("(%d, %q)", int(res.code), res.stderr)
	}
	rig.same(t, "a pipe that never gives the second line", before)
	if pipe.open() {
		t.Error("the descriptor was not closed")
	}
}

// The descriptor is closed by every path that took it, and the run leaves no other descriptor open.
func TestTheDescriptorIsClosedOnEveryPathThatTookIt(t *testing.T) {
	rig := qtNewRig(t, true)
	qtWarmUp(t)
	good := qtLines(qtExportPass, qtNewPass)
	inBundle := filepath.Join(rig.bundle, "qt-export.gpg")
	usedKeys := apKeys(t)
	if err := os.WriteFile(filepath.Join(usedKeys, "A.openpgp.key.age"), []byte("a key file of an earlier run"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := []struct {
		name string
		args func(fd string) []string
		code ExitCode
	}{
		{"a wrong digest", func(fd string) []string {
			return []string{"--dir", rig.bundle, "apply", "--import", rig.file, "--key-dir", rig.keys, "--confirm", strings.Repeat("0", 64), "--passphrase-fd", fd}
		}, ExitNotConfirmed},
		{"an export that does not exist", func(fd string) []string {
			return []string{"--dir", rig.bundle, "apply", "--import", filepath.Join(rig.folder, "qt-missing.gpg"), "--key-dir", rig.keys, "--confirm", rig.digest, "--passphrase-fd", fd}
		}, ExitFailure},
		{"an export inside the bundle", func(fd string) []string {
			if err := os.WriteFile(inBundle, rig.key.File, 0o600); err != nil {
				t.Fatal(err)
			}
			return []string{"--dir", rig.bundle, "apply", "--import", inBundle, "--key-dir", rig.keys, "--confirm", rig.digest, "--passphrase-fd", fd}
		}, ExitRefused},
		{"a key directory that was used", func(fd string) []string {
			return []string{"--dir", rig.bundle, "apply", "--import", rig.file, "--key-dir", usedKeys, "--confirm", rig.digest, "--passphrase-fd", fd}
		}, ExitBackend},
	}
	for _, p := range paths {
		t.Run(p.name, func(t *testing.T) {
			before := qtOpenFDs(t)
			pipe := qtPipeFD(t, false, good)
			withFD := qtOpenFDs(t)
			res := qtDo(t, nil, p.args(pipe.arg())...)
			_ = os.Remove(inBundle)
			rig.scan(t, res)
			if res.code != p.code {
				t.Errorf("(%d, %q), want %d", int(res.code), res.stderr, int(p.code))
			}
			if pipe.open() {
				t.Error("the descriptor was not closed")
			}
			added, gone := qtLeaks(withFD, qtOpenFDs(t))
			if len(added) != 0 || len(gone) != 1 {
				t.Errorf("the descriptors changed: added %v, gone %v", added, gone)
			}
			_ = before
		})
	}
}

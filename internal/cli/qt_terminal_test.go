//go:build linux

package cli

import (
	"os"
	"os/signal"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The adoption at a terminal, with a pseudo-terminal: the confirmation that is typed, the passphrases that are typed with the echo off and
// asked again when they are wrong, an interrupt at each prompt, and that nothing typed is shown or kept.

const (
	qtAskConfirm = "press Enter:"
	qtAskExport  = "Passphrase of the exported key file"
	qtAskNew     = "A new passphrase for the key file"
	qtAskAgain   = "Again:"
)

// qtInterrupt is what a person does with Ctrl-C: the signal that the terminal would send to the program. The test holds the signal
// itself too, so that the program is never ended by it.
func qtInterrupt(t testing.TB) (do func(), stop func()) {
	own := make(chan os.Signal, 4)
	signal.Notify(own, unix.SIGINT)
	return func() {
		if err := unix.Kill(os.Getpid(), unix.SIGINT); err != nil {
			t.Error(err)
		}
	}, func() { signal.Stop(own) }
}

// What is typed at the confirmation: the first eight characters of the digest in either case are accepted and nothing else is. A run that
// is not confirmed writes nothing and asks for no passphrase; a confirmed one is stopped at its first hidden prompt with an interrupt, which
// shows that it got there.
func TestTheConfirmationTypedAtATerminalIsTheFirstEightCharactersOfTheDigestInAnyCase(t *testing.T) {
	rig := qtNewRig(t, true)
	d := rig.digest
	for name, c := range map[string]struct {
		typed     string
		confirmed bool
	}{
		"lower case":       {d[:8], true},
		"upper case":       {strings.ToUpper(d[:8]), true},
		"mixed case":       {strings.ToUpper(d[:4]) + d[4:8], true},
		"another digest":   {strings.Repeat("0", 8), false},
		"seven characters": {d[:7], false},
		"nine characters":  {d[:9], false},
		"the whole digest": {d, false},
		"not hexadecimal":  {"zzzzzzzz", false},
		"nothing":          {"", false},
		"spaces":           {" " + d[:8], false},
	} {
		t.Run(name, func(t *testing.T) {
			before := rig.take(t)
			intr, stop := qtInterrupt(t)
			defer stop()
			steps := []qtStep{{ask: qtAskConfirm, send: c.typed}}
			if c.confirmed {
				steps = append(steps, qtStep{ask: qtAskExport, do: intr})
			}
			res, p, done := rig.atTerminal(t, steps)
			if c.confirmed {
				if res.code != ExitFailure || !strings.Contains(res.stderr, "confirmed by typing the first 8 characters") || done != 2 {
					t.Errorf("(%d, %q) done %d", int(res.code), res.stderr, done)
				}
			} else {
				if res.code != ExitNotConfirmed || strings.Contains(res.stderr, qtAskExport) || !strings.Contains(res.stderr, "not confirmed") || done != 1 {
					t.Errorf("(%d, %q) done %d", int(res.code), res.stderr, done)
				}
			}
			rig.same(t, name, before)
			if !p.echo(t) {
				t.Error("the echo of the terminal is off")
			}
			if res.stdout != "" {
				t.Errorf("standard output: %q", res.stdout)
			}
		})
	}
}

// A person who ends the input at the confirmation (Ctrl-D) has not confirmed, and is not asked for a passphrase.
func TestAnEndOfInputAtTheConfirmationIsNotAConfirmation(t *testing.T) {
	rig := qtNewRig(t, true)
	before := rig.take(t)
	res, _, done := rig.atTerminal(t, []qtStep{{ask: qtAskConfirm, raw: "\x04"}})
	if res.code != ExitNotConfirmed || done != 1 || strings.Contains(res.stderr, qtAskExport) {
		t.Errorf("(%d, %q)", int(res.code), res.stderr)
	}
	rig.same(t, "an end of input", before)
}

// The passphrase of the export that is wrong is asked for again, three tries in all; the third wrong one is the refusal wrong-passphrase
// with nothing written. The new passphrase that is typed twice with two entries that differ, or that the rules refuse, is asked for again
// in the same way, and the last failure is passphrase-refused. Nothing that is typed is on the screen, in any output or in any file.
func TestThePassphrasesTypedAtATerminalAreTriedThreeTimesAndTheLastFailureIsARefusal(t *testing.T) {
	const wrong = "qt a wrong passphrase of the exported file"
	short := "qt-brief"
	cases := []struct {
		name      string
		protected bool
		steps     []qtStep
		code      ExitCode
		words     []string
		not       []string
	}{
		{"the export wrong three times", true, []qtStep{
			{ask: qtAskExport, send: wrong}, {ask: qtAskExport, send: wrong + " 2"}, {ask: qtAskExport, send: wrong + " 3"},
		}, ExitBackend, []string{"that passphrase did not open the exported file; 2 tries left", "that passphrase did not open the exported file; 1 try left", "that passphrase did not open the exported file, or the file is damaged; nothing was written"}, []string{qtAskNew}},
		{"the new passphrase entered twice differently three times", true, []qtStep{
			{ask: qtAskExport, send: qtExportPass},
			{ask: qtAskNew, send: qtNewPass + " one"}, {ask: qtAskAgain, send: qtNewPass + " two"},
			{ask: qtAskNew, send: qtNewPass + " one"}, {ask: qtAskAgain, send: qtNewPass + " two"},
			{ask: qtAskNew, send: qtNewPass + " one"}, {ask: qtAskAgain, send: qtNewPass + " two"},
		}, ExitBackend, []string{"the two entries of the new passphrase differ; 2 tries left", "the two entries of the new passphrase differ; 1 try left", "the two entries of the new passphrase differ, so the run stopped; nothing was written"}, nil},
		{"the new passphrase too short three times", false, []qtStep{
			{ask: qtAskNew, send: short}, {ask: qtAskNew, send: short}, {ask: qtAskNew, send: short},
		}, ExitBackend, []string{"the new passphrase is not accepted: ", "2 tries left", "1 try left", "so the run stopped; nothing was written"}, []string{qtAskAgain, qtAskExport}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rig := qtNewRig(t, c.protected)
			before := rig.take(t)
			steps := append([]qtStep{{ask: qtAskConfirm, send: rig.digest[:8]}}, c.steps...)
			res, p, done := rig.atTerminal(t, steps)
			if res.code != c.code || done != len(steps) {
				t.Errorf("(%d, %q) done %d of %d", int(res.code), res.stderr, done, len(steps))
			}
			for _, w := range c.words {
				if !strings.Contains(res.stderr, w) {
					t.Errorf("the words lack %q:\n%s", w, res.stderr[strings.LastIndex(res.stderr, "confirmed"):])
				}
			}
			for _, w := range c.not {
				if strings.Contains(res.stderr, w) {
					t.Errorf("the words hold %q", w)
				}
			}
			if strings.Contains(res.stderr, short) || strings.Contains(res.stderr, wrong) {
				t.Error("the words hold a part of what was typed")
			}
			rig.same(t, c.name, before)
			if !p.echo(t) {
				t.Error("the echo is off")
			}
		})
	}
}

// An interrupt at each hidden prompt ends the run at once: exit code 1, the echo of the terminal as it was, nothing written, and the entry
// is not a try (no "tries left", and the prompt is not asked again).
func TestAnInterruptAtAHiddenPromptEndsTheRunAtOnceAndIsNoTry(t *testing.T) {
	cases := []struct {
		name      string
		protected bool
		upTo      string // the prompt where the person interrupts
		steps     []qtStep
		lefts     int // the tries that were counted before the interrupt
	}{
		{"the passphrase of the export", true, qtAskExport, nil, 0},
		{"the new passphrase", true, qtAskNew, []qtStep{{ask: qtAskExport, send: qtExportPass}}, 0},
		{"the new passphrase, export not protected", false, qtAskNew, nil, 0},
		{"the repeat of the new passphrase", true, qtAskAgain, []qtStep{{ask: qtAskExport, send: qtExportPass}, {ask: qtAskNew, send: qtNewPass}}, 0},
		{"the repeat of the new passphrase after a try that failed", true, qtAskAgain, []qtStep{
			{ask: qtAskExport, send: "qt a wrong passphrase of the exported file"}, {ask: qtAskExport, send: qtExportPass}, {ask: qtAskNew, send: qtNewPass}}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rig := qtNewRig(t, c.protected)
			before := rig.take(t)
			intr, stop := qtInterrupt(t)
			defer stop()
			steps := append([]qtStep{{ask: qtAskConfirm, send: rig.digest[:8]}}, c.steps...)
			steps = append(steps, qtStep{ask: c.upTo, do: intr})
			res, p, done := rig.atTerminal(t, steps)
			if res.code != ExitFailure || done != len(steps) || !strings.Contains(res.stderr, "was interrupted, so the run stopped; nothing was written") {
				t.Errorf("(%d, %q) done %d of %d", int(res.code), res.stderr, done, len(steps))
			}
			if !p.echo(t) {
				t.Error("the echo of the terminal is off after an interrupt")
			}
			rig.same(t, c.name, before)
			if n := strings.Count(res.stderr, " left\n"); n != c.lefts {
				t.Errorf("%d tries were counted, want %d: an interrupt is no try", n, c.lefts)
			}
			// The question where the person interrupted was asked once, and not again.
			if n := strings.Count(res.stderr, c.upTo); n != 1 {
				t.Errorf("the prompt %q was asked %d times", c.upTo, n)
			}
		})
	}
}

// The terminal is put back as it was, in every flag, after a run that failed at a prompt and after one that was interrupted.
func TestTheSettingsOfTheTerminalAreAsTheyWereAfterTheRun(t *testing.T) {
	rig := qtNewRig(t, true)
	p := qtNewPty(t)
	rig.screens = append(rig.screens, p)
	before := p.settings(t)
	call := qtNewCall()
	call.Stdin, call.StdinIsTerminal = p.slave, true
	finish := p.person(t, call.Stderr,
		qtStep{ask: qtAskConfirm, send: rig.digest[:8]},
		qtStep{ask: qtAskExport, send: "qt a wrong passphrase of the exported file"},
		qtStep{ask: qtAskExport, send: "qt a wrong passphrase of the exported file 2"},
		qtStep{ask: qtAskExport, send: "qt a wrong passphrase of the exported file 3"})
	res := qtDo(t, call, "--dir", rig.bundle, "apply", "--import", rig.file, "--key-dir", rig.keys)
	finish()
	if res.code != ExitBackend {
		t.Errorf("(%d, %q)", int(res.code), res.stderr)
	}
	if after := p.settings(t); after != before {
		t.Errorf("the settings of the terminal changed:\nbefore %+v\nafter  %+v", before, after)
	}
}

// The confirmation can be typed while the passphrases come from a descriptor: the person at the terminal is asked for the confirmation and
// for nothing else, and the echo of the terminal is never switched off. The run is ended by a wrong passphrase of the export on the descriptor,
// which is found before anything is written.
func TestATypedConfirmationWithThePassphrasesOnADescriptorAsksNothingElseAtTheTerminal(t *testing.T) {
	rig := qtNewRig(t, true)
	before := rig.take(t)
	pipe := qtPipeFD(t, false, qtLines("qt a wrong passphrase of the exported file", qtNewPass))
	res, p, done := rig.atTerminal(t, []qtStep{{ask: qtAskConfirm, send: rig.digest[:8]}}, "--passphrase-fd", pipe.arg())
	if res.code != ExitBackend || done != 1 || !strings.Contains(res.stderr, "confirmed by typing the first 8 characters") || !strings.Contains(res.stderr, "that passphrase did not open the exported file") {
		t.Errorf("(%d, %q) done %d", int(res.code), res.stderr, done)
	}
	for _, ask := range []string{qtAskExport, qtAskNew, qtAskAgain} {
		if strings.Contains(res.stderr, ask) {
			t.Errorf("the terminal was asked %q", ask)
		}
	}
	if pipe.open() || !p.echo(t) {
		t.Error("the descriptor was not closed, or the echo is off")
	}
	rig.same(t, "a typed confirmation and a descriptor", before)
}

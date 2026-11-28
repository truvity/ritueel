//go:build linux

package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

const quAsk = "Passphrase of the key file"

// F. The passphrase: asked once, however many revocation files there are, from a terminal or from one line of a descriptor; a wrong
// one is the refusal wrong-passphrase and is not asked again; one that opens the key file and not a revocation file is a failed step 6;
// and with no terminal and no descriptor nothing is read.
func quPassphrase(t *testing.T, fx *quFixtures) {
	t.Run("a terminal is asked once for a key file and four revocation files, and nothing is asked again", func(t *testing.T) {
		c := fx.many.clone(t)
		if n := len(quNames(t, c.keys)); n != 5 {
			t.Fatalf("the key directory holds %d files, want the key file and four revocation files", n)
		}
		term := &rcTerm{lines: [][]byte{[]byte(adNewPass), []byte(adNewPass), []byte(adNewPass)}}
		call := qtNewCall()
		call.Terminal = term
		res := c.do(call, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys}, quAccept23...)...)
		r := c.decode(res)
		r.want(t, ExitOK, quAllOK, quNoCodes)
		if term.asked != 1 || strings.Count(term.written, quAsk) != 1 || strings.Contains(term.written, "Again") {
			t.Errorf("the terminal was asked %d times: %q", term.asked, term.written)
		}
	})
	t.Run("one line of a descriptor opens the key file and four revocation files", func(t *testing.T) {
		c := fx.many.clone(t)
		r, reads := c.jsonStdin(adNewPass, quAccept23...)
		r.want(t, ExitOK, quAllOK, quNoCodes)
		if reads == 0 {
			t.Error("the descriptor was not read")
		}
	})

	t.Run("what a descriptor may hold", func(t *testing.T) {
		long := strings.Repeat("x", 100000) + "\n"
		cases := []struct {
			name  string
			in    string
			code  ExitCode
			words string
		}{
			{"one line", adNewPass + "\n", ExitOK, ""},
			{"one line without its line feed", adNewPass, ExitFailure, "the passphrase could not be read from its source, so the check stopped; nothing was written"},
			{"an empty line", "\n", ExitBackend, "that passphrase is not accepted (the passphrase is shorter than 15 characters), so it cannot be the one of the key files; nothing was written"},
			{"nothing", "", ExitFailure, "the passphrase could not be read from its source, so the check stopped; nothing was written"},
			{"two lines", adNewPass + "\n" + adNewPass + "\n", ExitFailure, "the passphrase could not be read from its source, so the check stopped; nothing was written"},
			{"a wrong line and the right one", rcWrong + "\n" + adNewPass + "\n", ExitFailure, "the passphrase could not be read from its source, so the check stopped; nothing was written"},
			{"a carriage return and a line feed", adNewPass + "\r\n", ExitFailure, "the passphrase could not be read from its source, so the check stopped; nothing was written"},
			{"a space at the end", adNewPass + " \n", ExitBackend, "that passphrase did not open the key file, or the file is damaged; it is not asked again, and nothing was written"},
			{"a short one", "short\n", ExitBackend, "that passphrase is not accepted (the passphrase is shorter than 15 characters), so it cannot be the one of the key files; nothing was written"},
			{"a NUL byte", "a pass\x00phrase of enough length\n", ExitFailure, "the passphrase could not be read from its source, so the check stopped; nothing was written"},
			{"a line of 100000 bytes", long, ExitFailure, "the passphrase could not be read from its source, so the check stopped; nothing was written"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c := fx.main.clone(t)
				call := qtNewCall()
				call.Stdin = &qtCount{r: strings.NewReader(tc.in)}
				res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "0"}, quAccept23...)...)
				if res.code != tc.code {
					t.Fatalf("(%d) %q %q, want %d", int(res.code), res.stdout, res.stderr, int(tc.code))
				}
				if tc.code == ExitOK {
					return
				}
				if strings.TrimSpace(res.stderr) != "ritueel: "+tc.words+". "+quAdvice {
					t.Errorf("the words: %q, want %q", res.stderr, tc.words)
				}
				if strings.Contains(res.stdout, "The copy passed the restore check") {
					t.Errorf("a pass is on standard output: %q", res.stdout)
				}
				quWords(t, c, tc.name, res.stderr)
			})
		}
	})

	t.Run("what the flag refuses, before anything is read or opened", func(t *testing.T) {
		line := adNewPass + "\n"
		fds := []struct {
			name  string
			arg   func(t *testing.T) (string, *qtFD)
			words string
		}{
			{"a pipe", func(t *testing.T) (string, *qtFD) { f := qtPipeFD(t, false, line); return f.arg(), f }, ""},
			{"a private file", func(t *testing.T) (string, *qtFD) { f := qtFileFD(t, 0o600, line); return f.arg(), f }, ""},
			{"a file that others can read", func(t *testing.T) (string, *qtFD) { f := qtFileFD(t, 0o644, line); return f.arg(), f }, "gives access to group or others"},
			{"a file that the group can read", func(t *testing.T) (string, *qtFD) { f := qtFileFD(t, 0o640, line); return f.arg(), f }, "gives access to group or others"},
			{"standard output", func(*testing.T) (string, *qtFD) { return "1", nil }, "cannot be 1 or 2"},
			{"standard error", func(*testing.T) (string, *qtFD) { return "2", nil }, "cannot be 1 or 2"},
			{"a descriptor that is not open", func(*testing.T) (string, *qtFD) { return "999", nil }, "that descriptor is not open"},
			{"not a number", func(*testing.T) (string, *qtFD) { return "three", nil }, "needs a descriptor number N"},
			{"a sign", func(*testing.T) (string, *qtFD) { return "-1", nil }, "needs a descriptor number N"},
		}
		for _, tc := range fds {
			t.Run(tc.name, func(t *testing.T) {
				if tc.name == "a descriptor that is not open" {
					if _, open := qtStat(999); open {
						t.Skip("the descriptor 999 is open in this process")
					}
				}
				c := fx.main.clone(t)
				arg, held := tc.arg(t)
				res := c.do(nil, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", arg}, quAccept23...)...)
				if tc.words == "" {
					if res.code != ExitOK {
						t.Errorf("(%d) %q", int(res.code), res.stderr)
					}
					return
				}
				if res.code != ExitUsage || !strings.Contains(res.stderr, tc.words) {
					t.Errorf("(%d) %q, want a usage error with %q", int(res.code), res.stderr, tc.words)
				}
				if held != nil && (!held.open() || held.consumed() != 0) {
					t.Errorf("the descriptor of a refusal was read or closed")
				}
			})
		}
		t.Run("--passphrase-fd given twice and with no value", func(t *testing.T) {
			c := fx.main.clone(t)
			a, b := qtPipeFD(t, false, line), qtPipeFD(t, false, line)
			res := c.do(nil, "--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", a.arg(), "--passphrase-fd", b.arg())
			if res.code != ExitUsage || !strings.Contains(res.stderr, "--passphrase-fd is given once") || a.consumed() != 0 || b.consumed() != 0 {
				t.Errorf("(%d) %q", int(res.code), res.stderr)
			}
		})
	})

	t.Run("no terminal and no descriptor: a usage error and nothing is read, whatever stands on the input", func(t *testing.T) {
		c := fx.main.clone(t)
		quDeadKeyDir(t, c)
		for name, set := range map[string]func(*qtCall, *qtCount, *qtFakeTerm){
			"input that is not a terminal":       func(*qtCall, *qtCount, *qtFakeTerm) {},
			"a terminal that says it is not one": func(call *qtCall, _ *qtCount, term *qtFakeTerm) { call.Terminal = term },
		} {
			in := &qtCount{r: strings.NewReader(adNewPass + "\n")}
			term := &qtFakeTerm{}
			call := qtNewCall()
			call.Stdin = in
			set(call, in, term)
			res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}, quAccept23...)...)
			if res.code != ExitUsage || in.reads.Load() != 0 || term.calls.Load() != 0 || !strings.Contains(res.stderr, "standard input is not a terminal: run it at a terminal, or give the passphrase with --passphrase-fd N") {
				t.Errorf("%s: (%d) %q reads %d, terminal calls %d", name, int(res.code), res.stderr, in.reads.Load(), term.calls.Load())
			}
		}
		// descriptor 0 with a terminal on standard input is the terminal, which the flag refuses
		pty := qtNewPty(t)
		call := qtNewCall()
		call.Stdin, call.StdinIsTerminal = pty.slave, true
		res := c.do(call, append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys, "--passphrase-fd", "0"}, quAccept23...)...)
		if res.code != ExitUsage || !strings.Contains(res.stderr, "that descriptor is a terminal") {
			t.Errorf("descriptor 0 at a terminal: (%d) %q", int(res.code), res.stderr)
		}
	})

	t.Run("a wrong passphrase at a terminal is refused at once and not asked again", func(t *testing.T) {
		c := fx.main.clone(t)
		term := &rcTerm{lines: [][]byte{[]byte(rcWrong), []byte(adNewPass)}}
		call := qtNewCall()
		call.Terminal = term
		res := c.do(call, append([]string{"--dir", c.bundle, "--output", "json", "check", "restore", "--key-dir", c.keys}, quAccept23...)...)
		r := c.decode(res)
		if res.code != ExitBackend || r.codes != "[wrong-passphrase]" || term.asked != 1 || !strings.Contains(res.stderr, "that passphrase did not open the key file, or the file is damaged; it is not asked again, and nothing was written") {
			t.Errorf("(%d) %s asked %d %q", int(res.code), r.codes, term.asked, res.stderr)
		}
	})

	t.Run("both revocation files under another passphrase than the key file fail the step 6 and are not a wrong passphrase", func(t *testing.T) {
		c := fx.main.clone(t)
		for _, name := range []string{quRevComp, quRevSupe} {
			quPlace(t, c, name, quRead(t, filepath.Join(fx.same.keys, name)))
		}
		r := c.json(adNewPass)
		r.want(t, ExitRefused, quFail(6), "[revocation-file]")
		if want := "the revocation file for compromised did not open with the passphrase that opened another file of the copy; the revocation file for superseded did not open with the passphrase that opened another file of the copy"; r.reasons[5] != want {
			t.Errorf("the words are %q", r.reasons[5])
		}
	})

	t.Run("at a pseudo-terminal: typed once, nothing shown, and an interrupt ends it at once", func(t *testing.T) {
		args := func(c *quCase) []string {
			return append([]string{"--dir", c.bundle, "check", "restore", "--key-dir", c.keys}, quAccept23...)
		}
		t.Run("typed once", func(t *testing.T) {
			c := fx.many.clone(t)
			p := qtNewPty(t)
			call := qtNewCall()
			call.Stdin, call.StdinIsTerminal = p.slave, true
			finish := p.person(t, call.Stderr, qtStep{ask: quAsk, send: adNewPass})
			res := c.do(call, args(c)...)
			done := finish()
			p.drain(t)
			screen := p.screen.String()
			if res.code != ExitOK || done != 1 {
				t.Fatalf("(%d, %q) steps done %d", int(res.code), res.stderr, done)
			}
			if strings.Count(call.Stderr.String(), quAsk) != 1 || strings.Contains(screen, adNewPass) || strings.Contains(res.stdout, adNewPass) {
				t.Errorf("the prompt was shown %d times, or the passphrase is on the screen:\n%q", strings.Count(call.Stderr.String(), quAsk), screen)
			}
			if !p.echo(t) {
				t.Error("the echo of the terminal is off after the run")
			}
		})
		t.Run("a wrong one typed is refused and not asked again", func(t *testing.T) {
			c := fx.main.clone(t)
			p := qtNewPty(t)
			call := qtNewCall()
			call.Stdin, call.StdinIsTerminal = p.slave, true
			finish := p.person(t, call.Stderr, qtStep{ask: quAsk, send: rcWrong}, qtStep{ask: quAsk, send: adNewPass})
			res := c.do(call, args(c)...)
			done := finish()
			p.drain(t)
			if res.code != ExitBackend || done != 1 || strings.Count(call.Stderr.String(), quAsk) != 1 || strings.Contains(p.screen.String(), rcWrong) {
				t.Errorf("(%d, %q) steps done %d", int(res.code), res.stderr, done)
			}
			if !p.echo(t) {
				t.Error("the echo of the terminal is off after the run")
			}
		})
		t.Run("an interrupt", func(t *testing.T) {
			c := fx.main.clone(t)
			p := qtNewPty(t)
			intr, stop := qtInterrupt(t)
			defer stop()
			call := qtNewCall()
			call.Stdin, call.StdinIsTerminal = p.slave, true
			finish := p.person(t, call.Stderr, qtStep{ask: quAsk, do: intr})
			res := c.do(call, args(c)...)
			done := finish()
			p.drain(t)
			if res.code != ExitFailure || done != 1 || !strings.Contains(res.stderr, "the entry of the passphrase was interrupted, so the check stopped; nothing was read or written") {
				t.Errorf("(%d, %q) steps done %d", int(res.code), res.stderr, done)
			}
			if !p.echo(t) {
				t.Error("the echo of the terminal is off after an interrupt")
			}
			if res.stdout != "" {
				t.Errorf("standard output: %q", res.stdout)
			}
		})
	})
}

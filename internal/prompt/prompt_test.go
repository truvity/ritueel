package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/keystore/software"
)

// scripted is a Terminal that answers from a list and records what was written to the person, how
// often the echo was switched off and how often it was put back.
type scripted struct {
	terminal    bool
	entries     []string
	errs        []error // an error for the entry of the same index, when not nil
	reads       int
	wrote       strings.Builder
	writeErr    error
	hideErr     error
	hides       int
	restores    int
	restoreErr  error
	interrupted bool // what Interrupted says after Restore: a signal came after the last read
	panicAt     int  // when > 0: the read with this number (from 1) panics
}

func (s *scripted) IsTerminal() bool { return s.terminal }

func (s *scripted) Hide(context.Context) (Hidden, error) {
	if s.hideErr != nil {
		return nil, s.hideErr
	}
	s.hides++
	return s, nil
}

func (s *scripted) ReadLine() ([]byte, error) {
	i := s.reads
	s.reads++
	if s.panicAt == s.reads {
		panic("scripted panic")
	}
	if i < len(s.errs) && s.errs[i] != nil {
		return nil, s.errs[i]
	}
	if i >= len(s.entries) {
		return nil, fmt.Errorf("%w: %w", ErrRead, io.EOF)
	}
	return []byte(s.entries[i]), nil
}

func (s *scripted) Restore() error { s.restores++; return s.restoreErr }

func (s *scripted) Interrupted() bool { return s.interrupted }

func (s *scripted) Write(text string) error {
	if s.writeErr != nil {
		return s.writeErr
	}
	s.wrote.WriteString(text)
	return nil
}

const (
	passA = "correct horse battery" // 21 characters
	passB = "different value of it!"
)

func ask(t *testing.T, term *scripted, p software.Purpose) ([]byte, error) {
	t.Helper()
	src, err := NewSource(term)
	if err != nil {
		t.Fatal(err)
	}
	return src.Passphrase(context.Background(), p)
}

func TestNewPassphraseIsAskedTwiceAndMustMatch(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{passA, passA}}
	got, err := ask(t, term, software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose})
	if err != nil || string(got) != passA {
		t.Fatalf("%q, %v", got, err)
	}
	if term.reads != 2 {
		t.Fatalf("%d reads, want 2", term.reads)
	}
	out := term.wrote.String()
	for _, want := range []string{"A new passphrase for the key file A", "Again: ", "not that"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the person was shown %q, which lacks %q", out, want)
		}
	}
	if strings.Contains(out, passA) {
		t.Fatal("the passphrase was written to the person")
	}
}

func TestTwoDifferentEntriesAreRefusedWithNoInputInTheText(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{passA, passB}}
	got, err := ask(t, term, software.Purpose{Role: software.Choose})
	if !errors.Is(err, ErrMismatch) || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	for _, leak := range []string{passA, passB} {
		if strings.Contains(err.Error(), leak) || strings.Contains(term.wrote.String(), leak) {
			t.Fatal("an entry reached an error or the person")
		}
	}
}

func TestEntriesAreOneForOpeningAndForImporting(t *testing.T) {
	for _, tc := range []struct {
		role software.Role
		pass string
		want string
	}{
		{software.KeyFile, passA, "Passphrase of the key file B: "},
		{software.Import, "x", "Passphrase of the exported key file B: "},
	} {
		term := &scripted{terminal: true, entries: []string{tc.pass, tc.pass}}
		got, err := ask(t, term, software.Purpose{Label: "B", Role: tc.role})
		if err != nil || string(got) != tc.pass || term.reads != 1 {
			t.Fatalf("role %d: %q, %v, %d reads", tc.role, got, err, term.reads)
		}
		if !strings.HasPrefix(term.wrote.String(), tc.want) {
			t.Fatalf("role %d: asked %q, want it to start with %q", tc.role, term.wrote.String(), tc.want)
		}
	}
}

func TestEveryEntryIsJudgedByTheRulesOfTheRoleBeforeAnyMoreIsAsked(t *testing.T) {
	const secret = "zzqxw"
	cases := []struct {
		name  string
		role  software.Role
		entry string
		reads int
	}{
		{"a short new passphrase after the first entry", software.Choose, secret, 1},
		{"a short passphrase of a key file", software.KeyFile, secret, 1},
		{"an empty passphrase of an export", software.Import, "", 1},
		{"a control character", software.KeyFile, strings.Repeat("a", 20) + "\t", 1},
		{"a NUL byte of an export", software.Import, "ab\x00cd", 1},
		{"a line break in an entry", software.KeyFile, passA + "\n", 1},
		{"an export over 4096 bytes", software.Import, strings.Repeat("a", 4097), 1},
	}
	for _, tc := range cases {
		term := &scripted{terminal: true, entries: []string{tc.entry, tc.entry}}
		got, err := ask(t, term, software.Purpose{Role: tc.role})
		if !errors.Is(err, software.ErrPassphrase) || got != nil || term.reads != tc.reads {
			t.Fatalf("%s: %q, %v, %d reads", tc.name, got, err, term.reads)
		}
		if tc.entry != "" && (strings.Contains(err.Error(), tc.entry) || strings.Contains(term.wrote.String(), tc.entry)) {
			t.Fatalf("%s: the entry reached the text", tc.name)
		}
	}
	// A passphrase of an export may be short and need not be 15 characters.
	term := &scripted{terminal: true, entries: []string{"x"}}
	if got, err := ask(t, term, software.Purpose{Role: software.Import}); err != nil || string(got) != "x" {
		t.Fatalf("a one-character export passphrase: %q, %v", got, err)
	}
}

func TestNotATerminalIsRefusedWithNothingReadOrWritten(t *testing.T) {
	for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
		term := &scripted{terminal: false, entries: []string{passA, passA}}
		got, err := ask(t, term, software.Purpose{Role: role})
		if !errors.Is(err, ErrNotTerminal) || got != nil || term.reads != 0 || term.wrote.Len() != 0 {
			t.Fatalf("role %d: %q, %v, %d reads, wrote %q", role, got, err, term.reads, term.wrote.String())
		}
	}
}

func TestAReadErrorIsNamedAndCarriesNoInput(t *testing.T) {
	disk := errors.New("input/output error")
	cases := []struct {
		name string
		term *scripted
	}{
		{"the first read fails", &scripted{terminal: true, errs: []error{disk}}},
		{"the second read fails", &scripted{terminal: true, entries: []string{passA}, errs: []error{nil, disk}}},
	}
	for _, tc := range cases {
		got, err := ask(t, tc.term, software.Purpose{Role: software.Choose})
		if !errors.Is(err, ErrRead) || !errors.Is(err, disk) || got != nil {
			t.Fatalf("%s: %q, %v", tc.name, got, err)
		}
		if strings.Contains(err.Error(), passA) {
			t.Fatalf("%s: the entry is in the text", tc.name)
		}
	}
	end := &scripted{terminal: true}
	if _, err := ask(t, end, software.Purpose{Role: software.KeyFile}); !errors.Is(err, ErrRead) || !errors.Is(err, io.EOF) {
		t.Fatalf("end of input: %v", err)
	}
}

func TestAWriteFailureStopsBeforeAnyRead(t *testing.T) {
	deaf := &scripted{terminal: true, entries: []string{passA}, writeErr: errors.New("broken pipe")}
	if _, err := ask(t, deaf, software.Purpose{Role: software.KeyFile}); !errors.Is(err, ErrWrite) || deaf.reads != 0 {
		t.Fatalf("a question that cannot be written: %v, %d reads", err, deaf.reads)
	}
	deafNew := &scripted{terminal: true, entries: []string{passA}, writeErr: errors.New("broken pipe")}
	if _, err := ask(t, deafNew, software.Purpose{Role: software.Choose}); !errors.Is(err, ErrWrite) || deafNew.reads != 0 {
		t.Fatalf("a notice that cannot be written: %v, %d reads", err, deafNew.reads)
	}
	if deaf.restores != 1 || deafNew.restores != 1 {
		t.Fatalf("the terminal was put back %d and %d times, want once each", deaf.restores, deafNew.restores)
	}
}

// One Hide and one Restore wrap both entries of a new passphrase, and the terminal is put back on
// every path.
func TestTheEchoIsOffOnceForBothEntriesAndPutBackOnEveryPath(t *testing.T) {
	cases := []struct {
		name string
		role software.Role
		term *scripted
	}{
		{"two entries that match", software.Choose, &scripted{terminal: true, entries: []string{passA, passA}}},
		{"two entries that differ", software.Choose, &scripted{terminal: true, entries: []string{passA, passB}}},
		{"a refusal of the rule", software.Choose, &scripted{terminal: true, entries: []string{"zzqx"}}},
		{"a read error in the second entry", software.Choose, &scripted{terminal: true, entries: []string{passA}}},
		{"an interrupt", software.Choose, &scripted{terminal: true, errs: []error{ErrInterrupted}}},
		{"one entry", software.KeyFile, &scripted{terminal: true, entries: []string{passA}}},
		{"a panic of the read", software.Choose, &scripted{terminal: true, entries: []string{passA}, panicAt: 2}},
	}
	for _, tc := range cases {
		func() {
			defer func() { _ = recover() }()
			_, _ = ask(t, tc.term, software.Purpose{Role: tc.role})
		}()
		if tc.term.hides != 1 || tc.term.restores != 1 {
			t.Errorf("%s: %d hides and %d restores, want one of each", tc.name, tc.term.hides, tc.term.restores)
		}
	}
}

func TestAnInterruptEndsTheSourceForGood(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{passA}, errs: []error{ErrInterrupted}}
	src, _ := NewSource(term)
	for i := 0; i < 3; i++ {
		got, err := src.Passphrase(context.Background(), software.Purpose{Role: software.KeyFile})
		if !errors.Is(err, ErrInterrupted) || got != nil {
			t.Fatalf("ask %d: %q, %v", i, got, err)
		}
	}
	if term.hides != 1 || term.reads != 1 {
		t.Fatalf("%d hides, %d reads: a source that was interrupted touched the terminal again", term.hides, term.reads)
	}
}

func TestASignalAfterTheLastReadThrowsTheEntryAwayAndEndsTheSource(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{passA}, interrupted: true}
	src, _ := NewSource(term)
	got, err := src.Passphrase(context.Background(), software.Purpose{Role: software.KeyFile})
	if !errors.Is(err, ErrInterrupted) || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := src.Passphrase(context.Background(), software.Purpose{Role: software.KeyFile}); !errors.Is(err, ErrInterrupted) || term.hides != 1 {
		t.Fatalf("the source went on: %v, %d hides", err, term.hides)
	}
}

func TestATerminalThatCannotBeHiddenOrPutBackIsNamed(t *testing.T) {
	hide := &scripted{terminal: true, hideErr: ErrNotTerminal}
	if _, err := ask(t, hide, software.Purpose{}); !errors.Is(err, ErrNotTerminal) {
		t.Fatalf("%v", err)
	}
	back := &scripted{terminal: true, entries: []string{passA}, restoreErr: ErrRestore}
	got, err := ask(t, back, software.Purpose{})
	if !errors.Is(err, ErrRestore) || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestTheSourceDoesNotCountTries(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{passA, passB, passA, passA}}
	src, _ := NewSource(term)
	p := software.Purpose{Role: software.Choose}
	if _, err := src.Passphrase(context.Background(), p); !errors.Is(err, ErrMismatch) {
		t.Fatalf("%v", err)
	}
	if got, err := src.Passphrase(context.Background(), p); err != nil || string(got) != passA {
		t.Fatalf("after a mismatch: %q, %v", got, err)
	}
}

func TestAHostileLabelNeverReachesTheTerminal(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{passA}}
	if _, err := ask(t, term, software.Purpose{Label: "\x1b[2J", Role: software.KeyFile}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(term.wrote.String(), "\x1b") || !strings.HasPrefix(term.wrote.String(), "Passphrase of the key file: ") {
		t.Fatalf("the person was shown %q", term.wrote.String())
	}
}

func TestParametersOfTheSource(t *testing.T) {
	if _, err := NewSource(nil); !errors.Is(err, software.ErrParams) {
		t.Fatalf("a nil terminal: %v", err)
	}
	term := &scripted{terminal: true, entries: []string{passA}}
	if _, err := ask(t, term, software.Purpose{Role: software.Role(4)}); !errors.Is(err, software.ErrParams) || term.reads != 0 {
		t.Fatalf("an unknown role: %v", err)
	}
	src, _ := NewSource(term)
	if _, err := src.Passphrase(nil, software.Purpose{}); !errors.Is(err, software.ErrParams) { //nolint:staticcheck // a nil context is the case
		t.Fatalf("a nil context: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := src.Passphrase(ctx, software.Purpose{}); !errors.Is(err, context.Canceled) || term.reads != 0 {
		t.Fatalf("a cancelled context: %v", err)
	}
	var none *Source
	if _, err := none.Passphrase(context.Background(), software.Purpose{}); !errors.Is(err, software.ErrParams) {
		t.Fatalf("a nil source: %v", err)
	}
	if out := fmt.Sprintf("%v", src); out != "prompt.Source" {
		t.Fatalf("prints %q", out)
	}
}

// The source sits under a Session: a new passphrase is typed twice, once, for the key file and every
// revocation file of the ceremony.
func TestUnderASessionTheNewPassphraseIsTypedOnce(t *testing.T) {
	term := &scripted{terminal: true, entries: []string{passA, passA}}
	src, _ := NewSource(term)
	sess, err := software.NewSession(src, software.ZeroPassesThrough)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	for _, file := range []software.FileKind{software.FileOpenPGP, software.FileRevocation, software.FileRevocation} {
		p := software.Purpose{Label: "A", File: file, Role: software.Choose} // what the store asks for a write
		got, err := sess.Passphrase(context.Background(), p)
		if err != nil || string(got) != passA {
			t.Fatalf("%v: %q, %v", file, got, err)
		}
	}
	if term.reads != 2 {
		t.Fatalf("%d reads, want 2 (one typing, twice)", term.reads)
	}
}

// Point 7: an end of input at the prompt has its own plain words, no rule text, and the terminal is
// put back.
func TestEndOfInputAtThePromptIsNoEntryAndRestoresTheTerminal(t *testing.T) {
	term := &scripted{terminal: true, errs: []error{ErrNoEntry}}
	got, err := ask(t, term, software.Purpose{Role: software.KeyFile})
	if !errors.Is(err, ErrNoEntry) || errors.Is(err, software.ErrPassphrase) || errors.Is(err, ErrRead) || got != nil {
		t.Fatalf("%q, %v", got, err)
	}
	if strings.Contains(err.Error(), "rule") || term.restores != 1 {
		t.Fatalf("%v, %d restores", err, term.restores)
	}
}

// A restore failure ends the source: it is the error, and no other (a mismatch before it is named in
// the text only), so a loop over tries cannot ask again; every later call returns it with no read and
// no write.
func TestARestoreFailureEndsTheSourceAndIsNotATry(t *testing.T) {
	for name, term := range map[string]*scripted{
		"after a mismatch":   {terminal: true, entries: []string{passA, passB}, restoreErr: ErrRestore},
		"after an interrupt": {terminal: true, errs: []error{ErrInterrupted}, restoreErr: ErrRestore},
		"after a refusal":    {terminal: true, entries: []string{"zzqx"}, restoreErr: ErrRestore},
		"after a good entry": {terminal: true, entries: []string{passA}, restoreErr: ErrRestore},
	} {
		src, _ := NewSource(term)
		p := software.Purpose{Role: software.Choose}
		got, err := src.Passphrase(context.Background(), p)
		if !errors.Is(err, ErrRestore) || errors.Is(err, ErrMismatch) || errors.Is(err, software.ErrPassphrase) ||
			errors.Is(err, ErrInterrupted) || got != nil {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
		for _, leak := range []string{passA, passB, "zzqx"} {
			if strings.Contains(err.Error(), leak) {
				t.Fatalf("%s: the text holds an entry", name)
			}
		}
		reads, wrote, hides := term.reads, term.wrote.Len(), term.hides
		again, err2 := src.Passphrase(context.Background(), p)
		if !errors.Is(err2, ErrRestore) || again != nil || term.reads != reads || term.wrote.Len() != wrote || term.hides != hides {
			t.Fatalf("%s: a second call: %v, %d reads, %d hides", name, err2, term.reads, term.hides)
		}
	}
	// Both are still named in the text of the first error.
	term := &scripted{terminal: true, entries: []string{passA, passB}, restoreErr: ErrRestore}
	_, err := ask(t, term, software.Purpose{Role: software.Choose})
	if !strings.HasPrefix(err.Error(), ErrRestore.Error()) || !strings.Contains(err.Error(), ErrMismatch.Error()) {
		t.Fatalf("%v", err)
	}
}

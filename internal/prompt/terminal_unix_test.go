//go:build linux || darwin

package prompt

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func openPty(t *testing.T) (master, slave *os.File) { return openPtyOS(t) }

func settings(t *testing.T, f *os.File) unix.Termios {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGet)
	if err != nil {
		t.Fatal(err)
	}
	return *tio
}

func hide(t *testing.T, ctx context.Context, slave *os.File) *hidden {
	t.Helper()
	tm := NewTerminal(slave, new(bytes.Buffer))
	if !tm.IsTerminal() {
		t.Fatal("a pseudo-terminal is no terminal")
	}
	h, err := tm.Hide(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return h.(*hidden)
}

func TestRealTerminalReadsLinesWithTheEchoOffAndRestoresIt(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	if before.Lflag&unix.ECHO == 0 {
		t.Fatal("the echo of a new pseudo-terminal is off")
	}
	h := hide(t, context.Background(), slave)
	during := settings(t, slave)
	if during.Lflag&unix.ECHO != 0 || during.Lflag&unix.ICANON == 0 {
		t.Fatalf("while hidden the flags are %#x: want the echo off and canonical mode on", during.Lflag)
	}
	// Two lines typed at once, then read one at a time: the echo stays off between them.
	if _, err := master.WriteString("first typed line\nsecond typed line\n"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"first typed line", "second typed line"} {
		line, err := h.ReadLine()
		if err != nil || string(line) != want {
			t.Fatalf("%q, %v, want %q", line, err, want)
		}
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if err := h.Restore(); err != nil {
		t.Fatalf("a second Restore: %v", err)
	}
	if got := settings(t, slave); got != before {
		t.Fatalf("the settings were not put back: %+v, were %+v", got, before)
	}
	if h.Interrupted() {
		t.Fatal("nothing was interrupted")
	}
}

// The wake is scripted: it is the same call that a signal or the end of the context makes, made
// by the test, with nothing typed, so it does not race a read.
func TestRealTerminalWakeEndsTheWaitAndNobodyReadsAfterIt(t *testing.T) {
	master, slave := openPty(t)
	before := settings(t, slave)
	h := hide(t, context.Background(), slave)
	type out struct {
		line []byte
		err  error
	}
	ch := make(chan out, 1)
	go func() {
		line, err := h.ReadLine()
		ch <- out{line, err}
	}()
	h.wake()
	select {
	case r := <-ch:
		if !errors.Is(r.err, ErrInterrupted) || r.line != nil {
			t.Fatalf("%q, %v", r.line, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the wait did not end")
	}
	if line, err := h.ReadLine(); !errors.Is(err, ErrInterrupted) || line != nil {
		t.Fatalf("a read after the wake: %q, %v", line, err)
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if got := settings(t, slave); got != before || !h.Interrupted() {
		t.Fatal("the settings were not put back, or the interrupt was not counted")
	}
	// Nobody is left reading: the second reader gets the next line, all of it.
	h2 := hide(t, context.Background(), slave)
	if _, err := master.WriteString("next reader line\n"); err != nil {
		t.Fatal(err)
	}
	line, err := h2.ReadLine()
	if err != nil || string(line) != "next reader line" {
		t.Fatalf("the second reader got %q, %v", line, err)
	}
	if err := h2.Restore(); err != nil {
		t.Fatal(err)
	}
	if got := settings(t, slave); got != before {
		t.Fatal("the echo is not as it was after the second reader")
	}
}

func TestRealTerminalEndOfContextIsAnInterrupt(t *testing.T) {
	_, slave := openPty(t)
	before := settings(t, slave)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h := hide(t, ctx, slave)
	line, err := h.ReadLine()
	if !errors.Is(err, ErrInterrupted) || line != nil {
		t.Fatalf("%q, %v", line, err)
	}
	_ = h.Restore()
	if got := settings(t, slave); got != before {
		t.Fatal("the settings were not put back")
	}
}

func TestRealTerminalRefusesWhatIsNotALine(t *testing.T) {
	cases := []struct {
		name string
		got  []byte
		full bool
	}{
		{"the end of the input", nil, false},
		{"typing and then the end of the input", []byte("typed"), false},
		{"a line that fills the buffer", bytes.Repeat([]byte("a"), maxLine), true},
	}
	for _, tc := range cases {
		line, err := splitLine(tc.got, tc.full)
		want := ErrNoEntry
		if tc.full {
			want = ErrRead
		}
		if !errors.Is(err, want) || line != nil {
			t.Errorf("%s: %q, %v, want %v", tc.name, line, err, want)
		}
		if bytes.Contains([]byte(err.Error()), []byte("typed")) {
			t.Errorf("%s: the text holds the input", tc.name)
		}
	}
	if line, err := splitLine([]byte("ok\n"), false); err != nil || string(line) != "ok" {
		t.Fatalf("%q, %v", line, err)
	}
}

// The one test that sends a real signal to the test process. It cannot end the test binary: the test
// registers for the signal itself first and waits until the runtime has delivered it to that channel,
// and a signal with a registered channel never takes its default action (SIGTSTP's is to stop the
// process). Hide has installed the handler of the source before it returns, so the signal is sent
// after both are in place and nothing is waited for with a sleep. Nothing is typed, so the signal
// cannot race a read.
func TestRealTerminalCtrlZIsConsumedAndEndsTheRead(t *testing.T) {
	_, slave := openPty(t)
	before := settings(t, slave)
	own := make(chan os.Signal, 1)
	signal.Notify(own, unix.SIGTSTP)
	defer signal.Stop(own)
	h := hide(t, context.Background(), slave)
	if err := unix.Kill(os.Getpid(), unix.SIGTSTP); err != nil {
		t.Fatal(err)
	}
	<-own
	if _, err := h.ReadLine(); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("%v", err)
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if got := settings(t, slave); got != before || !h.Interrupted() {
		t.Fatal("the echo was not given back, or the signal was not counted")
	}
}

// Point 1: the settings are put back before the handlers are removed. The hook runs in the gap: at
// that moment the echo is already back, and a signal that arrives in the gap (a value in the
// channel of the handler) is counted, and the entry is discarded.
func TestRealTerminalPutsTheSettingsBackBeforeItStopsTheHandlers(t *testing.T) {
	_, slave := openPty(t)
	before := settings(t, slave)
	h := hide(t, context.Background(), slave)
	var inGap unix.Termios
	h.afterSettings = func() {
		inGap = settings(t, slave)
		h.sigs <- unix.SIGINT // what the runtime does with a signal while the handler is still installed
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if inGap != before {
		t.Fatal("in the gap the settings were not yet put back")
	}
	if !h.Interrupted() {
		t.Fatal("a signal in the gap was not counted")
	}
}

// Point 2: input typed before the prompt is discarded, and is not read as the entry.
func TestRealTerminalDiscardsInputTypedBeforeThePromptAndWhatIsLeftAtTheEnd(t *testing.T) {
	master, slave := openPty(t)
	if _, err := master.WriteString("typed ahead\n"); err != nil {
		t.Fatal(err)
	}
	waitReadable(t, slave) // the line has reached the terminal's input queue
	h := hide(t, context.Background(), slave)
	if _, err := master.WriteString("the entry\n"); err != nil {
		t.Fatal(err)
	}
	line, err := h.ReadLine()
	if err != nil || string(line) != "the entry" {
		t.Fatalf("%q, %v", line, err)
	}
	// Typed ahead for the next prompt, and not read: discarded by Restore.
	if _, err := master.WriteString("for the next prompt\n"); err != nil {
		t.Fatal(err)
	}
	waitReadable(t, slave)
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	fds := []unix.PollFd{{Fd: int32(slave.Fd()), Events: unix.POLLIN}}
	if n, _ := unix.Poll(fds, 0); n != 0 {
		t.Fatal("input that was typed and not read is still queued after Restore")
	}
}

// waitReadable waits, with a bound that only a broken system reaches, until the terminal has input.
func waitReadable(t *testing.T, f *os.File) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 10000); err != nil || n != 1 {
		t.Fatalf("the input did not arrive: %d, %v", n, err)
	}
}

// Point 3: only "readable" leads to a read.
func TestPollVerdictOnlyReadableLeadsToARead(t *testing.T) {
	cases := []struct {
		name     string
		revents  int16
		readable bool
		err      bool
	}{
		{"nothing", 0, false, false},
		{"readable", unix.POLLIN, true, false},
		{"readable and hung up: the last input", unix.POLLIN | unix.POLLHUP, true, false},
		{"hung up", unix.POLLHUP, false, true},
		{"an error", unix.POLLERR, false, true},
		{"an invalid descriptor", unix.POLLNVAL, false, true},
		{"an error with input", unix.POLLIN | unix.POLLERR, false, true},
	}
	for _, tc := range cases {
		readable, err := pollVerdict(tc.revents)
		if readable != tc.readable || (err != nil) != tc.err || (err != nil && !errors.Is(err, ErrRead)) {
			t.Errorf("%s: %v, %v", tc.name, readable, err)
		}
	}
}

// Point 4: one hidden prompt at a time: the lock is held from Hide to Restore.
func TestOneHiddenPromptAtATime(t *testing.T) {
	_, slave := openPty(t)
	before := settings(t, slave)
	h := hide(t, context.Background(), slave)
	if hideMu.TryLock() {
		hideMu.Unlock()
		t.Fatal("the lock is free while a prompt is hidden")
	}
	if err := h.Restore(); err != nil {
		t.Fatal(err)
	}
	if !hideMu.TryLock() {
		t.Fatal("the lock is still held after Restore")
	}
	hideMu.Unlock()
	h2 := hide(t, context.Background(), slave)
	if settings(t, slave).Lflag&unix.ECHO != 0 {
		t.Fatal("the second prompt is not quiet")
	}
	_ = h2.Restore()
	if settings(t, slave) != before {
		t.Fatal("the settings are not as they were")
	}
	// A Hide that fails does not keep the lock.
	null, _ := os.Open(os.DevNull)
	defer func() { _ = null.Close() }()
	if _, err := NewTerminal(null, nil).Hide(context.Background()); !errors.Is(err, ErrNotTerminal) {
		t.Fatalf("%v", err)
	}
	if !hideMu.TryLock() {
		t.Fatal("a refused Hide kept the lock")
	}
	hideMu.Unlock()
}

// Point 6: the wake pipe is close-on-exec and non-blocking.
func TestTheWakePipeIsCloseOnExecAndNonBlocking(t *testing.T) {
	r, w, err := newWakePipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(r); _ = unix.Close(w) }()
	for _, fd := range []int{r, w} {
		fdFlags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err != nil || fdFlags&unix.FD_CLOEXEC == 0 {
			t.Errorf("descriptor %d is not close-on-exec: %v", fd, err)
		}
		flFlags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil || flFlags&unix.O_NONBLOCK == 0 {
			t.Errorf("descriptor %d is not non-blocking: %v", fd, err)
		}
	}
}

func TestNoTerminalWithoutATerminalFile(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	for name, in := range map[string]*os.File{"/dev/null": null, "nil": nil} {
		tm := NewTerminal(in, new(bytes.Buffer))
		if tm.IsTerminal() {
			t.Fatalf("%s is no terminal", name)
		}
		if h, err := tm.Hide(context.Background()); !errors.Is(err, ErrNotTerminal) || h != nil {
			t.Fatalf("%s: %v, %v", name, h, err)
		}
	}
	if NewTerminal(bytes.NewReader(nil), nil).IsTerminal() {
		t.Fatal("a buffer is no terminal")
	}
	if err := NewTerminal(null, nil).Write("x"); err == nil {
		t.Fatal("a question with no stream to write it to was accepted")
	}
	if IsTerminalFD(-1) || IsTerminalFD(int(null.Fd())) {
		t.Fatal("a bad descriptor and /dev/null are no terminals")
	}
}

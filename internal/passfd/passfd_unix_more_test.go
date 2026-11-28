//go:build linux || darwin

package passfd

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/keystore/software"
)

// Happy paths and ownership on real descriptors that the test made itself. Names start with pfu. A
// descriptor handed to a source is a duplicate that the test owns alone.

func pfuIsOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

// pfuPipe returns a duplicate of the read end of a pipe that holds text, and the write end, which is
// closed when closeWriter is true.
func pfuPipe(t *testing.T, text string, closeWriter bool) (fd int, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(text); err != nil {
		t.Fatal(err)
	}
	fd, err = unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if closeWriter {
		_ = w.Close()
	} else {
		t.Cleanup(func() { _ = w.Close() })
	}
	return fd, w
}

func pfuFile(t *testing.T, text string) int {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "lines")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	return fd
}

func TestPfuARealPipeThatEndsAndARealFileGiveTheLines(t *testing.T) {
	for name, mk := range map[string]func(t *testing.T) int{
		"a pipe whose writer closed": func(t *testing.T) int { fd, _ := pfuPipe(t, pftLines, true); return fd },
		"a regular file":             func(t *testing.T) int { return pfuFile(t, pftLines) },
	} {
		fd := mk(t)
		in := FromDescriptor(fd, true)
		imp, cho, err := pftAdopt(in, Timing{})
		if err != nil || string(imp) != pfExport || string(cho) != pfNew {
			t.Errorf("%s: %q %q %v", name, imp, cho, err)
		}
		_ = in.Close()
		if pfuIsOpen(fd) {
			t.Errorf("%s: the descriptor is open after Close", name)
			_ = unix.Close(fd)
		}
	}
}

func TestPfuARealFileWithSurplusOrNothingIsRefusedAtOnce(t *testing.T) {
	for name, tc := range map[string]struct{ text, want string }{
		"surplus":        {pftLines + "x\n", "something follows line 2"},
		"an empty file":  {"", "line 1 is missing"},
		"one line only":  {pfExport + "\n", "line 2 is missing"},
		"no final break": {pfExport + "\n" + pfNew, "line 2 does not end with a line feed"},
	} {
		fd := pfuFile(t, tc.text)
		in := FromDescriptor(fd, true)
		// Huge waits: a regular file is always readable and the end of the file is an end of input, so
		// nothing waits.
		_, _, err := pftAdopt(in, Timing{LineWait: time.Hour, SurplusWait: time.Hour, Tick: time.Hour})
		if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		_ = in.Close()
	}
}

// Surplus that is already in the pipe arrives with the data: refused, writer closed or not.
func TestPfuSurplusAlreadyInARealPipeIsRefusedWhetherOrNotTheWriterCloses(t *testing.T) {
	for _, closeWriter := range []bool{true, false} {
		fd, _ := pfuPipe(t, pftLines+"more\n", closeWriter)
		in := FromDescriptor(fd, true)
		_, _, err := pftAdopt(in, Timing{SurplusWait: time.Millisecond})
		if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "something follows line 2") {
			t.Errorf("writer closed %v: %v", closeWriter, err)
		}
		_ = in.Close()
	}
}

// The descriptor is read with poll and read: its mode (blocking or not) is not changed, and a
// non-blocking pipe is read as well as a blocking one.
func TestPfuTheModeOfTheDescriptorIsNotChanged(t *testing.T) {
	fd, _ := pfuPipe(t, pftLines, true)
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	flags := func() int {
		f, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	before := flags()
	in := FromDescriptor(fd, true)
	if _, _, err := pftAdopt(in, Timing{}); err != nil {
		t.Fatal(err)
	}
	if after := flags(); after != before {
		t.Fatalf("the flags of the descriptor changed from %#x to %#x", before, after)
	}
	_ = in.Close()
}

// Who closes what: the source never does; Close of an input closes the descriptor once if it was
// handed as closeable, a second Close does nothing (it never closes a number that was reused), and an
// input that is not closeable never closes anything.
func TestPfuOwnershipOfTheDescriptor(t *testing.T) {
	fd := pfuFile(t, pftLines)
	in := FromDescriptor(fd, true)
	s := ForAdoption(in, true)
	if _, err := s.Passphrase(bg, software.Purpose{Role: software.Import}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if !pfuIsOpen(fd) {
		t.Fatal("the source closed the descriptor")
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if pfuIsOpen(fd) {
		t.Fatal("Close did not close a closeable descriptor")
	}
	other := pfuFile(t, "x\n") // the number of the first one is likely reused
	defer func() { _ = unix.Close(other) }()
	if err := in.Close(); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
	if !pfuIsOpen(other) {
		t.Fatal("a second Close closed a descriptor that is not its own")
	}

	keep := pfuFile(t, pftLines)
	defer func() { _ = unix.Close(keep) }()
	not := FromDescriptor(keep, false)
	for i := 0; i < 2; i++ {
		if err := not.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if !pfuIsOpen(keep) {
		t.Fatal("an input that is not closeable closed its descriptor")
	}
}

// An input is a Reader and an io.ReadCloser; its Read ignores the limit of time and gives what the
// descriptor has.
func TestPfuAnInputReadsThroughReadToo(t *testing.T) {
	fd := pfuFile(t, "abc")
	in := FromDescriptor(fd, true)
	defer func() { _ = in.Close() }()
	buf := make([]byte, 8)
	n, err := in.Read(buf)
	if err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("%q, %v", buf[:n], err)
	}
	if n, err := in.Read(buf); n != 0 || err == nil {
		t.Fatalf("at the end of the file: %d, %v", n, err)
	}
}

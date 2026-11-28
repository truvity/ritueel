//go:build linux || darwin

package passfd

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/keystore/software"
)

func TestARealPipeThatStaysOpenIsAcceptedAndNothingIsClosedBySomeoneElse(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }() // the writer keeps its end open for the whole test
	if _, err := w.WriteString(protocol); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	in := FromDescriptor(fd, true)
	// The surplus wait is short: the poll returns a timeout whatever the speed of the machine.
	s := ForAdoption(in, true).WithTiming(Timing{SurplusWait: time.Millisecond})
	imp, err := s.Passphrase(bg, software.Purpose{Role: software.Import})
	if err != nil || string(imp) != exportPass {
		t.Fatalf("%q, %v", imp, err)
	}
	if cho, err := s.Passphrase(bg, software.Purpose{Role: software.Choose}); err != nil || string(cho) != newPass {
		t.Fatalf("%q, %v", cho, err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if err := in.Close(); err != nil {
		t.Fatalf("a second Close: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("the descriptor is still open after Close: %v", err)
	}
}

func TestARegularFileNeverWaitsAndStandardInputIsNeverClosed(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "lines")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(protocol + "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	in := FromDescriptor(int(f.Fd()), false) // as the descriptor 0 is passed
	_, err = ForAdoption(in, true).WithTiming(Timing{LineWait: time.Hour, SurplusWait: time.Hour}).Passphrase(bg, software.Purpose{Role: software.Import})
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "something follows line 2") {
		t.Fatalf("%v", err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat(); err != nil {
		t.Fatalf("a closer that must do nothing closed the file: %v", err)
	}
}

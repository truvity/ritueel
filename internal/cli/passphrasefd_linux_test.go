//go:build linux

package cli

import (
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParsePassphraseFDRefusesATerminal(t *testing.T) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal here: %v", err)
	}
	defer func() { _ = m.Close() }()
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err != nil {
		t.Skipf("the pseudo-terminal cannot be unlocked: %v", err)
	}
	s, err := os.OpenFile("/dev/pts/"+itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no slave: %v", err)
	}
	defer func() { _ = s.Close() }()
	_, err = ParsePassphraseFD(1, fdOf(t, s), Env{})
	usage(t, err, "terminal")
	// The refused descriptor is still open.
	if _, err := s.Stat(); err != nil {
		t.Fatalf("the refused descriptor was closed: %v", err)
	}
	_, err = ParsePassphraseFD(1, "0", Env{Stdin: s})
	usage(t, err, "terminal")
}

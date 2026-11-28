//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package prompt

import "golang.org/x/sys/unix"

// The requests of the terminal's settings: read them and set them at once. The names differ between
// Linux and the BSD family.
const (
	ioctlGet = unix.TIOCGETA
	ioctlSet = unix.TIOCSETA
)

// bsdFREAD is the flag of TIOCFLUSH that selects the input queue (FREAD, the same value on every
// system of the family).
const bsdFREAD = 1

// flushInput throws away the input that was typed and not read, with the separate call for it, so
// that nothing waits for the output to drain.
func flushInput(fd int) error { return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, bsdFREAD) }

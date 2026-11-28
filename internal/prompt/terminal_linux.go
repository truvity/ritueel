//go:build linux

package prompt

import "golang.org/x/sys/unix"

// The requests of the terminal's settings: read them and set them at once. The names differ between
// Linux and the BSD family.
const (
	ioctlGet = unix.TCGETS
	ioctlSet = unix.TCSETS
)

// flushInput throws away the input that was typed and not read, with the separate call for it, so
// that nothing waits for the output to drain.
func flushInput(fd int) error { return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }

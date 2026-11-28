//go:build darwin

package prompt

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// newWakePipe makes the wake pipe where the system has no call that does it atomically: the lock
// that the standard library holds around its own fork and exec is held between making the pipe and
// marking it, so that no program started in between inherits it.
func newWakePipe() (r, w int, err error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		return -1, -1, err
	}
	for _, fd := range p {
		unix.CloseOnExec(fd)
		if err := unix.SetNonblock(fd, true); err != nil {
			_ = unix.Close(p[0])
			_ = unix.Close(p[1])
			return -1, -1, err
		}
	}
	return p[0], p[1], nil
}

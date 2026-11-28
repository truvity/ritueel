//go:build linux || dragonfly || freebsd || netbsd || openbsd

package prompt

import "golang.org/x/sys/unix"

// newWakePipe makes the wake pipe close-on-exec and non-blocking in one call, so that no program
// started in between can inherit it.
func newWakePipe() (r, w int, err error) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return -1, -1, err
	}
	return p[0], p[1], nil
}

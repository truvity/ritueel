//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package passfd

import (
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// descriptor is an [Input] over a file descriptor, read with poll and read. It makes no os.File, so
// no finalizer ever closes the descriptor, and it changes nothing of the descriptor's mode.
type descriptor struct {
	fd        int
	closeable bool
	once      sync.Once
	closeErr  error
}

// FromDescriptor makes an [Input] of the open descriptor fd. Its Close closes the descriptor when
// closeable is true, once; standard input (the descriptor 0) is passed with closeable false, and
// is never closed.
func FromDescriptor(fd int, closeable bool) Input {
	return &descriptor{fd: fd, closeable: closeable}
}

// ReadWithin waits at most max for the descriptor to be readable, with poll, and reads once. A
// regular file is always readable and so never waits.
func (d *descriptor) ReadWithin(p []byte, max time.Duration) (int, time.Duration, error) {
	start := time.Now()
	for {
		left := max - time.Since(start)
		if left < 0 {
			left = 0
		}
		ms := int((left + time.Millisecond - 1) / time.Millisecond)
		fds := []unix.PollFd{{Fd: int32(d.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, ms)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, time.Since(start), err
		}
		if n == 0 {
			return 0, time.Since(start), ErrTimeout
		}
		m, err := unix.Read(d.fd, p)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			if time.Since(start) >= max {
				return 0, time.Since(start), ErrTimeout
			}
			continue
		}
		if err != nil {
			return 0, time.Since(start), err
		}
		if m == 0 {
			return 0, time.Since(start), io.EOF
		}
		return m, time.Since(start), nil
	}
}

// Read reads without a limit of time. The source does not use it.
func (d *descriptor) Read(p []byte) (int, error) {
	for {
		n, err := unix.Read(d.fd, p)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	}
}

// Close closes the descriptor once, if it is the caller's to close; the later calls return what the
// first returned.
func (d *descriptor) Close() error {
	d.once.Do(func() {
		if d.closeable {
			d.closeErr = unix.Close(d.fd)
		}
	})
	return d.closeErr
}

//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package passfd

import (
	"errors"
	"time"
)

// FromDescriptor is not built for this system: a descriptor cannot be read with a limit of time
// here, and every read is refused.
func FromDescriptor(fd int, closeable bool) Input { return unsupported{} }

type unsupported struct{}

var errUnsupported = errors.New("passfd: a descriptor is not supported on this system")

func (unsupported) ReadWithin([]byte, time.Duration) (int, time.Duration, error) {
	return 0, 0, errUnsupported
}
func (unsupported) Read([]byte) (int, error) { return 0, errUnsupported }
func (unsupported) Close() error             { return nil }

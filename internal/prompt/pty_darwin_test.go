//go:build darwin

package prompt

import (
	"os"
	"testing"
)

// openPtyOS skips: the pseudo-terminal of macOS is not opened from here, and the tests that need a
// terminal run on Linux.
func openPtyOS(t *testing.T) (master, slave *os.File) {
	t.Helper()
	t.Skip("no pseudo-terminal is opened on this system")
	return nil, nil
}

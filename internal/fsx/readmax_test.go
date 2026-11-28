//go:build linux

package fsx_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// readChars is the number of bytes that this process has asked the kernel to read so far (rchar of /proc/self/io).
func readChars(t testing.TB) int64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/io")
	if err != nil {
		t.Skipf("no /proc/self/io: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "rchar: "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Skip("no rchar in /proc/self/io")
	return 0
}

// A file over the limit of the caller is refused from its size, and not one byte of it is read; a file at the limit is read whole.
func TestReadFileMaxRefusesALongFileBeforeReadingIt(t *testing.T) {
	dir := t.TempDir()
	long := filepath.Join(dir, "long")
	f, err := os.Create(long)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(6 << 20); err != nil { // a sparse file of 6 MiB, below the limit of the file layer
		t.Fatal(err)
	}
	_ = f.Close()
	exact := bytes.Repeat([]byte{7}, 4096)
	if err := os.WriteFile(filepath.Join(dir, "exact"), exact, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "over"), append(bytes.Clone(exact), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()

	before := readChars(t)
	_, err = fsx.ReadFileMax(fsys, "long", 64<<10)
	read := readChars(t) - before
	if !errors.Is(err, fsx.ErrTooLarge) {
		t.Fatalf("a file of 6 MiB with a limit of 64 KiB: %v", err)
	}
	// the process reads a few bytes of its own for the check itself; a file that was read would show 6 MiB
	if read > 64<<10 {
		t.Errorf("%d bytes were read for a file that is refused by its size", read)
	}
	if got, err := fsx.ReadFileMax(fsys, "exact", 4096); err != nil || !bytes.Equal(got, exact) {
		t.Errorf("a file of the limit: %v", err)
	}
	if _, err := fsx.ReadFileMax(fsys, "over", 4096); !errors.Is(err, fsx.ErrTooLarge) {
		t.Errorf("a file one byte over the limit: %v", err)
	}
	// a limit above the one of the file layer is the one of the file layer
	if _, err := fsx.ReadFileMax(fsys, "long", 1<<40); err != nil {
		t.Errorf("a file below MaxReadSize with a larger limit: %v", err)
	}
	if _, err := fsx.ReadFileMax(fsys, "no-such-file", 10); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
}

//go:build linux || darwin

package fsx_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// ReadFileOnce for a file that may hold a secret, held at the edges that the tests of its first version leave: the
// limit is judged from the status of the open file before anything is allocated (a sparse file of a terabyte costs
// nothing), the one allocation is the size of the file, and a file that changes while it is read is an error or
// the whole of what it was, never a part.

func qzAllocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func qzRoot(t *testing.T) (string, fsx.FS) {
	t.Helper()
	dir := t.TempDir()
	root, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return dir, root
}

func TestTheLimitIsJudgedBeforeAnythingIsAllocated(t *testing.T) {
	dir, root := qzRoot(t)
	for name, size := range map[string]int64{"one beyond": fsx.MaxReadSize + 1, "a terabyte": 1 << 40, "the largest size": 1<<62 - 1} {
		p := filepath.Join(dir, "sparse")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size); err != nil {
			_ = f.Close()
			t.Skipf("the file system makes no sparse file of %d bytes: %v", size, err)
		}
		_ = f.Close()
		t.Run(name, func(t *testing.T) {
			var data []byte
			var err error
			n := qzAllocated(func() { data, err = fsx.ReadFileOnce(root, "sparse") })
			if !errors.Is(err, fsx.ErrTooLarge) || data != nil {
				t.Errorf("%d bytes, %v", len(data), err)
			}
			if n > 1<<20 {
				t.Errorf("a file that is too large cost %d bytes of memory", n)
			}
		})
		_ = os.Remove(p)
	}
}

func TestOneAllocationOfTheSizeOfTheFileAndNoGrowingBuffer(t *testing.T) {
	dir, root := qzRoot(t)
	size := 4<<20 + 1 // not a power of two: a buffer that grows by doubling costs about twice
	if err := os.WriteFile(filepath.Join(dir, "big"), bytes.Repeat([]byte{0x5a}, size), 0o600); err != nil {
		t.Fatal(err)
	}
	var data []byte
	var err error
	n := qzAllocated(func() { data, err = fsx.ReadFileOnce(root, "big") })
	if err != nil || len(data) != size {
		t.Fatalf("%d bytes, %v", len(data), err)
	}
	if n > uint64(size)+256<<10 {
		t.Errorf("the read allocated %d bytes for a file of %d: more than one buffer", n, size)
	}
	if cap(data) != len(data) {
		t.Errorf("the buffer is %d bytes for %d", cap(data), len(data))
	}
}

// A file that changes before the read starts is read whole as it has become, and one that changes after the read returned
// does not change what was returned: the order is made certain here, with no race.
func TestAFileThatChangesBeforeOrAfterTheReadIsReadWholeAsItWas(t *testing.T) {
	dir, root := qzRoot(t)
	p := filepath.Join(dir, "f")
	orig := bytes.Repeat([]byte{0x11}, 4096)
	if err := os.WriteFile(p, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	// Before: four bytes more, then four bytes less than the original: the whole of the new file each time.
	grown := append(bytes.Clone(orig), 0x22, 0x22, 0x22, 0x22)
	if err := os.WriteFile(p, grown, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := fsx.ReadFileOnce(root, "f"); err != nil || !bytes.Equal(got, grown) {
		t.Errorf("a file that grew before the read: %d bytes, %v", len(got), err)
	}
	shrunk := orig[:len(orig)-4]
	if err := os.WriteFile(p, shrunk, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := fsx.ReadFileOnce(root, "f"); err != nil || !bytes.Equal(got, shrunk) {
		t.Errorf("a file that shrank before the read: %d bytes, %v", len(got), err)
	}
	// After: what was returned is its own buffer and stays what it was.
	got, err := fsx.ReadFileOnce(root, "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, grown, 0o600); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, shrunk) {
		t.Error("a change after the read changed what the read returned")
	}
}

// A file that is cut, or written to, while it is read. Which side wins is not asserted: the answer is an error with no
// bytes, or the whole of a state that the file was in. A file that only grows has the original as a prefix of every
// state, so the answer is the original and a tail of what was written; a file that is cut and made as long again has the
// first half of the original in every state, so the answer is of the length that was measured or of half of it. A part
// of a length in between, or a byte that nobody wrote, is never the answer.
func TestAFileThatChangesWhileItIsReadIsAnErrorOrTheWholeOfAStateItWasIn(t *testing.T) {
	dir, root := qzRoot(t)
	const size = 6 << 20
	orig := bytes.Repeat([]byte{0x11}, size)
	p := filepath.Join(dir, "moving")
	for round := 0; round < 8; round++ {
		if err := os.WriteFile(p, orig, 0o600); err != nil {
			t.Fatal(err)
		}
		grows := round%2 == 1
		var wg sync.WaitGroup
		stop := make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			f, err := os.OpenFile(p, os.O_RDWR, 0)
			if err != nil {
				return
			}
			defer func() { _ = f.Close() }()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if grows {
					_, _ = f.WriteAt([]byte{0x22}, int64(size)+int64(i%4))
				} else {
					_ = f.Truncate(int64(size / 2))
					_ = f.Truncate(size)
				}
			}
		}()
		data, err := fsx.ReadFileOnce(root, "moving")
		close(stop)
		wg.Wait()
		if err != nil {
			if data != nil || !errors.Is(err, fsx.ErrChanged) && !errors.Is(err, fsx.ErrTooLarge) {
				t.Errorf("round %d: %d bytes with the error %v", round, len(data), err)
			}
			continue
		}
		if grows {
			// The original, then at most four bytes that are what was written or the gap before it.
			if len(data) < size || len(data) > size+4 || !bytes.Equal(data[:size], orig) {
				t.Errorf("round %d: %d bytes that are not the original and a tail", round, len(data))
				continue
			}
			for _, c := range data[size:] {
				if c != 0x22 && c != 0 {
					t.Errorf("round %d: a byte that nobody wrote in the tail: %#x", round, c)
				}
			}
			continue
		}
		if len(data) != size && len(data) != size/2 || !bytes.Equal(data[:size/2], orig[:size/2]) {
			t.Errorf("round %d: %d bytes that are not a whole state of the file", round, len(data))
			continue
		}
		for _, c := range data[size/2:] {
			if c != 0x11 && c != 0 {
				t.Errorf("round %d: a byte that nobody wrote: %#x", round, c)
			}
		}
	}
}

// The edges of the limit: a file of the limit is read whole, and one byte beyond is refused.
func TestAFileAtTheLimitIsReadWholeAndOneByteBeyondIsRefused(t *testing.T) {
	dir, root := qzRoot(t)
	for name, tc := range map[string]struct {
		size int
		err  error
	}{"at the limit": {fsx.MaxReadSize, nil}, "one beyond": {fsx.MaxReadSize + 1, fsx.ErrTooLarge}, "one less": {fsx.MaxReadSize - 1, nil}, "empty": {0, nil}, "one byte": {1, nil}} {
		if err := os.WriteFile(filepath.Join(dir, "f"), make([]byte, tc.size), 0o600); err != nil {
			t.Fatal(err)
		}
		data, err := fsx.ReadFileOnce(root, "f")
		if tc.err == nil && (err != nil || len(data) != tc.size) || tc.err != nil && (!errors.Is(err, tc.err) || data != nil) {
			t.Errorf("%s: %d bytes, %v", name, len(data), err)
		}
	}
}

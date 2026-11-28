//go:build linux || darwin

package cli

import (
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func fdOf(t *testing.T, f *os.File) string {
	t.Helper()
	return strconv.Itoa(int(f.Fd()))
}

func usage(t *testing.T, err error, want string) {
	t.Helper()
	var u UsageError
	if !errors.As(err, &u) || !strings.Contains(u.Msg, want) {
		t.Fatalf("%v, want a usage error with %q", err, want)
	}
}

func TestParsePassphraseFDRefusals(t *testing.T) {
	for _, v := range []string{"", "-1", "+3", " 3", "3 ", "03", "00", "1", "2", "0x3", "3.0", "٣", "1000000000", "99999999999999999999", "abc"} {
		_, err := ParsePassphraseFD(1, v, Env{})
		if err == nil {
			t.Fatalf("%q was accepted", v)
		}
		var u UsageError
		if !errors.As(err, &u) {
			t.Fatalf("%q: %v is no usage error", v, err)
		}
		if strings.Contains(u.Msg, "٣") {
			t.Fatalf("the value is echoed: %v", u.Msg)
		}
	}
	_, err := ParsePassphraseFD(2, "3", Env{})
	usage(t, err, "is given once")
	_, err = ParsePassphraseFD(1, "1", Env{})
	usage(t, err, "cannot be 1 or 2")
	_, err = ParsePassphraseFD(1, "2", Env{})
	usage(t, err, "cannot be 1 or 2")
}

func TestParsePassphraseFDNeedsAnOpenPipeOrFile(t *testing.T) {
	_, err := ParsePassphraseFD(1, "987654", Env{})
	usage(t, err, "not open")
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	_, err = ParsePassphraseFD(1, fdOf(t, dir), Env{})
	usage(t, err, "not a pipe or a file")
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	_, err = ParsePassphraseFD(1, fdOf(t, null), Env{})
	usage(t, err, "not a pipe or a file")
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pair[0]); _ = unix.Close(pair[1]) }()
	_, err = ParsePassphraseFD(1, strconv.Itoa(pair[0]), Env{})
	usage(t, err, "not a pipe or a file")
}

func TestParsePassphraseFDRefusesTheWritingEndOfAPipeAndAWriteOnlyFile(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	_, err = ParsePassphraseFD(1, fdOf(t, w), Env{})
	usage(t, err, "writing only")
	f, err := os.OpenFile(t.TempDir()+"/out", os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	_, err = ParsePassphraseFD(1, fdOf(t, f), Env{})
	usage(t, err, "writing only")
}

// The descriptor is read through the Input, closed by the caller and by nothing else: a Close
// closes it once, and no finalizer does.
func TestParsePassphraseFDGivesAnInputThatTheCallerCloses(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	fd, err := unix.Dup(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	in, err := ParsePassphraseFD(1, strconv.Itoa(fd), Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("line\n"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, err := in.Read(buf)
	if err != nil || string(buf[:n]) != "line\n" {
		t.Fatalf("%q, %v", buf[:n], err)
	}
	runtime.GC() // nothing may close the descriptor from a finalizer
	runtime.GC()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		t.Fatalf("the descriptor was closed before Close: %v", err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
		t.Fatalf("the descriptor is open after Close: %v", err)
	}
}

func TestParsePassphraseFDZeroIsTheStandardInputOfTheEnvAndIsNeverClosed(t *testing.T) {
	in, err := ParsePassphraseFD(1, "0", Env{Stdin: strings.NewReader("x\n")})
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if n, _ := in.Read(buf); string(buf[:n]) != "x\n" {
		t.Fatalf("%q", buf[:n])
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = ParsePassphraseFD(1, "0", Env{Stdin: strings.NewReader(""), StdinIsTerminal: true})
	usage(t, err, "terminal")
	// An input that is a file: the same rules as any descriptor, and Close leaves it open.
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	got, err := ParsePassphraseFD(1, "0", Env{Stdin: f})
	if err != nil {
		t.Fatalf("a regular file: %v", err)
	}
	if err := got.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat(); err != nil {
		t.Fatalf("Close of the descriptor 0 closed the file: %v", err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	_, err = ParsePassphraseFD(1, "0", Env{Stdin: null})
	usage(t, err, "not a pipe or a file")
}

// Point 8: a regular file with access for group or others is refused, with the mode that is asked
// for in the words; a pipe has no such rule.
func TestParsePassphraseFDRefusesAFileOthersCanRead(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "pass")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666, 0o610} {
		if err := f.Chmod(mode); err != nil {
			t.Fatal(err)
		}
		_, err := ParsePassphraseFD(1, fdOf(t, f), Env{})
		usage(t, err, "0600 or tighter")
		_, err = ParsePassphraseFD(1, "0", Env{Stdin: f})
		usage(t, err, "0600 or tighter")
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		if err := f.Chmod(mode); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Dup(int(f.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		in, err := ParsePassphraseFD(1, strconv.Itoa(fd), Env{})
		if err != nil {
			t.Fatalf("mode %o: %v", mode, err)
		}
		_ = in.Close()
	}
}

// Point 9: the file of a standard input that is not the process's own stays reachable inside the
// input, and Close leaves the file open.
func TestParsePassphraseFDKeepsTheStandardInputFileReachable(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("x\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	in, err := ParsePassphraseFD(1, "0", Env{Stdin: f})
	if err != nil {
		t.Fatal(err)
	}
	fi, ok := in.(fileInput)
	if !ok || fi.f != f {
		t.Fatalf("the input does not hold the file: %T", in)
	}
	f = nil
	runtime.GC()
	runtime.GC()
	buf := make([]byte, 4)
	if n, err := in.Read(buf); err != nil || string(buf[:n]) != "x\n" {
		t.Fatalf("%q, %v", buf[:n], err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := fi.f.Stat(); err != nil {
		t.Fatalf("Close closed the file of the descriptor 0: %v", err)
	}
	_ = fi.f.Close()
}

//go:build linux || darwin

package cli

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/passfd"
)

// More tests of the value of --passphrase-fd. Names start with pfd. Every descriptor that a test
// opens, it closes; the descriptors that it hands to the function are its own duplicates, so that
// the file that the function returns and the test never close the same number twice.

func pfdParse(count int, value string, env Env) (passfd.Input, error) {
	return ParsePassphraseFD(count, value, env)
}

// pfdDup duplicates a file's descriptor and returns the number. The test owns the duplicate and
// closes it unless the function took it over.
func pfdDup(t *testing.T, f *os.File) int {
	t.Helper()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func pfdIsOpen(fd int) bool {
	var st syscall.Stat_t
	return syscall.Fstat(fd, &st) == nil
}

func TestPfdTheFlagGivenMoreThanOnceIsRefusedWhateverTheValue(t *testing.T) {
	for _, count := range []int{2, 3, 100} {
		for _, v := range []string{"3", "", "abc", "0", "1"} {
			_, err := pfdParse(count, v, Env{})
			usage(t, err, "is given once")
		}
	}
}

func TestPfdMalformedValuesAreUsageErrorsThatDoNotEchoTheValue(t *testing.T) {
	bad := []string{
		"", " ", "-1", "-0", "+0", "+3", " 3", "3 ", "\t3", "3\n", "\n3", "3\x00", "03", "00", "01", "007",
		"0x3", "0X3", "0b1", "1e1", "3.0", "3,0", "3_0", "abc", "three", "٣", "３", // a full-width digit
		"1000000000", "4294967296", "9223372036854775808", "99999999999999999999",
		strings.Repeat("9", 100), "correct-horse-battery-staple", "hunter2hunter2",
	}
	for _, v := range bad {
		r, err := pfdParse(1, v, Env{})
		var u UsageError
		if err == nil || r != nil || !errors.As(err, &u) {
			t.Errorf("%q: %v, %v", v, r, err)
			continue
		}
		if len(v) > 3 && strings.Contains(u.Msg, v) {
			t.Errorf("%q: the message echoes the value: %s", v, u.Msg)
		}
		if !strings.Contains(u.Msg, "passphrase-fd") {
			t.Errorf("%q: the message does not name the flag: %s", v, u.Msg)
		}
	}
}

func TestPfdOneAndTwoAreRefusedEvenWhenOpen(t *testing.T) {
	for _, v := range []string{"1", "2"} {
		r, err := pfdParse(1, v, Env{Stdin: strings.NewReader("")})
		usage(t, err, "cannot be 1 or 2")
		if r != nil {
			t.Errorf("%s: a reader came with the refusal", v)
		}
	}
}

func TestPfdADescriptorThatIsNotOpenIsRefusedAndNothingIsClosed(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "closed")
	if err != nil {
		t.Fatal(err)
	}
	fd := int(f.Fd())
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if pfdIsOpen(fd) {
		t.Skip("the number was reused by another descriptor")
	}
	r, err := pfdParse(1, itoa(fd), Env{})
	usage(t, err, "not open")
	if r != nil {
		t.Fatal("a reader came with the refusal")
	}
}

// Every refusal leaves the descriptor as it was: open, and still the test's own.
func TestPfdEveryKindThatIsNotAPipeOrAFileIsRefusedAndStaysOpen(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	zero, err := os.Open("/dev/zero")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	wf, err := os.OpenFile(t.TempDir()+"/out", os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		fd   int
		want string
	}{
		{"a folder", pfdDup(t, dir), "not a pipe or a file"},
		{"a character device", pfdDup(t, null), "not a pipe or a file"},
		{"/dev/zero, which never ends", pfdDup(t, zero), "not a pipe or a file"},
		{"a socket", pair[0], "not a pipe or a file"},
		{"the writing end of a pipe", pfdDup(t, pw), "writing only"},
		{"a file that is open for writing only", pfdDup(t, wf), "writing only"},
	}
	for _, f := range []*os.File{dir, null, zero, pr, pw, wf} {
		_ = f.Close()
	}
	defer func() { _ = unix.Close(pair[1]) }()
	for _, tc := range cases {
		in, err := pfdParse(1, itoa(tc.fd), Env{})
		usage(t, err, tc.want)
		if in != nil {
			t.Errorf("%s: an input came with the refusal", tc.name)
		}
		if !pfdIsOpen(tc.fd) {
			t.Errorf("%s: the refusal closed the descriptor", tc.name)
		}
		_ = syscall.Close(tc.fd)
	}
}

// A file that is open for reading and writing is not write-only: accepted.
func TestPfdAFileOpenForReadingAndWritingIsAccepted(t *testing.T) {
	f, err := os.OpenFile(t.TempDir()+"/both", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("a line\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	fd := pfdDup(t, f)
	_ = f.Close()
	in, err := pfdParse(1, itoa(fd), Env{})
	if err != nil {
		_ = syscall.Close(fd)
		t.Fatal(err)
	}
	_ = in.Close()
}

// What the function returns for a pipe and a regular file: an Input over the SAME descriptor that the
// caller closes with Close. Closing it closes exactly that descriptor, once; a neighbour is untouched
// and a second Close closes nothing; nothing closes it before.
func TestPfdAPipeAndARegularFileAreAcceptedAndCloseClosesExactlyThatDescriptor(t *testing.T) {
	mk := map[string]func(t *testing.T) *os.File{
		"a pipe": func(t *testing.T) *os.File {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.WriteString("line of a pipe that is long enough\n"); err != nil {
				t.Fatal(err)
			}
			_ = w.Close()
			return r
		},
		"a regular file": func(t *testing.T) *os.File {
			p := t.TempDir() + "/lines"
			if err := os.WriteFile(p, []byte("line of a file that is long enough\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			return f
		},
	}
	for name, build := range mk {
		t.Run(name, func(t *testing.T) {
			f := build(t)
			fd := pfdDup(t, f)
			neighbour := pfdDup(t, f)
			_ = f.Close()
			defer func() { _ = syscall.Close(neighbour) }()
			in, err := pfdParse(1, itoa(fd), Env{})
			if err != nil {
				_ = syscall.Close(fd)
				t.Fatal(err)
			}
			// It reads through the source, with the standard waits, and the line is whole.
			got, err := passfd.ForOpening(in).WithTiming(passfd.Timing{SurplusWait: time.Millisecond}).
				Passphrase(context.Background(), software.Purpose{Role: software.KeyFile})
			if err != nil || !strings.HasPrefix(string(got), "line of a ") {
				t.Fatalf("%q, %v", got, err)
			}
			if !pfdIsOpen(fd) {
				t.Fatal("the descriptor was closed before Close")
			}
			if err := in.Close(); err != nil {
				t.Fatal(err)
			}
			if pfdIsOpen(fd) && fd != neighbour {
				_ = syscall.Close(fd)
				t.Fatal("Close did not close the descriptor")
			}
			if !pfdIsOpen(neighbour) {
				t.Fatal("Close closed a descriptor that is not the one named")
			}
			other := pfdDup(t, mustDevNull(t)) // the number of the closed one is likely reused
			defer func() { _ = syscall.Close(other) }()
			if err := in.Close(); err != nil {
				t.Fatalf("a second Close: %v", err)
			}
			if !pfdIsOpen(other) {
				t.Fatal("a second Close closed a descriptor that is not its own")
			}
		})
	}
}

func mustDevNull(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// The descriptor 0 is the standard input of the Env, judged by the same rules when it is a file, and
// its closer closes nothing: the test's own pipe stays open.
func TestPfdZeroIsJudgedLikeAnyDescriptorAndItsCloserClosesNothing(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	in, err := pfdParse(1, "0", Env{Stdin: r})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := in.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.Stat(); err != nil {
		t.Fatalf("the closer of the descriptor 0 closed the file: %v", err)
	}
	if _, err := w.WriteString("still works\n"); err != nil {
		t.Fatalf("the pipe was closed: %v", err)
	}
	// For a file the system decides, not the flag of the Env.
	if _, err := pfdParse(1, "0", Env{Stdin: r, StdinIsTerminal: true}); err != nil {
		t.Fatalf("a pipe that the Env calls a terminal: %v", err)
	}
	// The kinds that are refused for any number are refused for the standard input.
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	sock := os.NewFile(uintptr(pair[0]), "socket")
	defer func() { _ = sock.Close(); _ = unix.Close(pair[1]) }()
	for name, f := range map[string]*os.File{"a folder": dir, "a socket": sock, "a device": mustDevNull(t), "the writing end": w} {
		in, err := pfdParse(1, "0", Env{Stdin: f})
		usage(t, err, "passphrase-fd 0")
		if in != nil {
			t.Errorf("%s: an input came with the refusal", name)
		}
		if _, err := f.Stat(); err != nil {
			t.Errorf("%s: the refusal closed the file", name)
		}
	}
	// A reader that is no file: judged by the flag of the Env; nothing is closed.
	in2, err := pfdParse(1, "0", Env{Stdin: strings.NewReader("x\n")})
	if err != nil || in2 == nil || in2.Close() != nil {
		t.Fatalf("%v", err)
	}
	if in3, err := pfdParse(1, "0", Env{}); err != nil || in3 == nil {
		t.Fatalf("no standard input at all: %v", err)
	}
	_, err = pfdParse(1, "0", Env{Stdin: strings.NewReader(""), StdinIsTerminal: true})
	usage(t, err, "terminal")
}

// The mode of the standard input of the Env that is a file (non-blocking, as Go makes a pipe) is kept.
func TestPfdTheStandardInputFileKeepsItsMode(t *testing.T) {
	var p [2]int
	// Pipe2 does not exist on every system that this file builds for: the same pipe, made with calls that do
	if err := unix.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	for _, fd := range p {
		unix.CloseOnExec(fd)
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
	}
	r := os.NewFile(uintptr(p[0]), "pipe-r") // a non-blocking descriptor: Go keeps it so
	defer func() { _ = r.Close(); _ = unix.Close(p[1]) }()
	flags := func() int {
		f, err := unix.FcntlInt(uintptr(p[0]), unix.F_GETFL, 0)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if flags()&unix.O_NONBLOCK == 0 {
		t.Fatal("the test descriptor is not non-blocking")
	}
	in, err := pfdParse(1, "0", Env{Stdin: r})
	if err != nil {
		t.Fatal(err)
	}
	_ = in.Close()
	if flags()&unix.O_NONBLOCK == 0 {
		t.Fatal("the mode of the standard input was changed from non-blocking to blocking")
	}
}

// A regular file is accepted only when its mode gives no access to group and others: the passphrase
// sits at rest in it. A refusal names the mode that is wanted and leaves the descriptor open.
func TestPfdARegularFileMustBeClosedToGroupAndOthers(t *testing.T) {
	for _, tc := range []struct {
		mode os.FileMode
		ok   bool
	}{
		{0o600, true}, {0o400, true}, {0o700, true}, {0o500, true},
		{0o640, false}, {0o604, false}, {0o660, false}, {0o606, false}, {0o644, false}, {0o666, false}, {0o610, false}, {0o601, false}, {0o707, false},
	} {
		p := t.TempDir() + "/lines"
		if err := os.WriteFile(p, []byte("a passphrase long enough\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, tc.mode); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		fd := pfdDup(t, f)
		_ = f.Close()
		in, err := pfdParse(1, itoa(fd), Env{})
		if tc.ok {
			if err != nil {
				t.Errorf("%#o: refused: %v", tc.mode, err)
				_ = syscall.Close(fd)
				continue
			}
			_ = in.Close()
			continue
		}
		usage(t, err, "0600 or tighter")
		if in != nil || !pfdIsOpen(fd) {
			t.Errorf("%#o: an input came with the refusal, or the descriptor was closed", tc.mode)
		}
		_ = syscall.Close(fd)
	}
}

// The same rule for a regular file that is the standard input of the Env; a pipe has no such rule.
func TestPfdAStandardInputFileMustBeClosedToGroupAndOthersButAPipeNeedsNoMode(t *testing.T) {
	p := t.TempDir() + "/stdin"
	if err := os.WriteFile(p, []byte("a passphrase long enough\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	in, err := pfdParse(1, "0", Env{Stdin: f})
	usage(t, err, "0600 or tighter")
	if in != nil {
		t.Fatal("an input came with the refusal")
	}
	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if in, err := pfdParse(1, "0", Env{Stdin: f}); err != nil || in == nil {
		t.Fatalf("after chmod: %v", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	if _, err := pfdParse(1, "0", Env{Stdin: r}); err != nil {
		t.Fatalf("a pipe: %v", err)
	}
}

// The *os.File of a standard input that is a file stays reachable until Close: a file that was
// collected would close its descriptor from its finalizer in the middle of a read. Nothing in this
// test closes the descriptor: when the file is collected at last, its finalizer does.
func TestPfdTheStandardInputFileStaysReachableAndItsCloserClosesNothing(t *testing.T) {
	var fd int
	in := func() passfd.Input {
		p := t.TempDir() + "/stdin"
		if err := os.WriteFile(p, []byte("a passphrase long enough\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		fd = pfdDup(t, f)
		_ = f.Close()
		own := os.NewFile(uintptr(fd), "standard input") // the only reference is the one that the input keeps
		in, err := pfdParse(1, "0", Env{Stdin: own})
		if err != nil {
			t.Fatal(err)
		}
		return in
	}()
	for i := 0; i < 20; i++ {
		runtime.GC()
		time.Sleep(5 * time.Millisecond) // the finalizers of a collected file have their chance to run
		if !pfdIsOpen(fd) {
			t.Fatal("the file of the standard input was collected and closed its descriptor while the input is open")
		}
	}
	got, err := passfd.ForOpening(in).WithTiming(passfd.Timing{SurplusWait: time.Millisecond}).
		Passphrase(context.Background(), software.Purpose{Role: software.KeyFile})
	if err != nil || string(got) != "a passphrase long enough" {
		t.Fatalf("%q, %v", got, err)
	}
	if err := in.Close(); err != nil || !pfdIsOpen(fd) {
		t.Fatalf("Close: %v, open %v", err, pfdIsOpen(fd))
	}
	runtime.KeepAlive(in)
}

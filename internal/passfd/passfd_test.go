package passfd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
)

func forAdoption(r io.Reader, protected bool) *Source { return ForAdoption(FromReader(r), protected) }

func forOpening(r io.Reader) *Source { return ForOpening(FromReader(r)) }

const (
	exportPass = "pass of the export" // any length from 1 byte
	newPass    = "a new passphrase of the files"
)

var bg = context.Background()

func adopt(t *testing.T, input string, protected bool) (imp, cho []byte, err error) {
	t.Helper()
	s := forAdoption(strings.NewReader(input), protected)
	if protected {
		imp, err = s.Passphrase(bg, software.Purpose{Role: software.Import})
		if err != nil {
			return nil, nil, err
		}
	}
	cho, err = s.Passphrase(bg, software.Purpose{Role: software.Choose})
	return imp, cho, err
}

func TestAdoptionGivesTwoLinesInTheFixedOrder(t *testing.T) {
	imp, cho, err := adopt(t, exportPass+"\n"+newPass+"\n", true)
	if err != nil || string(imp) != exportPass || string(cho) != newPass {
		t.Fatalf("%q %q %v", imp, cho, err)
	}
	// The asks may come in the other order: the role fixes the line, not the order of the asks.
	s := forAdoption(strings.NewReader(exportPass+"\n"+newPass+"\n"), true)
	cho, err = s.Passphrase(bg, software.Purpose{Role: software.Choose})
	if err != nil || string(cho) != newPass {
		t.Fatalf("Choose first: %q %v", cho, err)
	}
}

func TestAdoptionOfAnExportThatIsNotProtectedHasAnEmptyFirstLine(t *testing.T) {
	_, cho, err := adopt(t, "\n"+newPass+"\n", false)
	if err != nil || string(cho) != newPass {
		t.Fatalf("%q %v", cho, err)
	}
	_, _, err = adopt(t, exportPass+"\n"+newPass+"\n", false)
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "line 1 must be empty") {
		t.Fatalf("a passphrase for an export that has none: %v", err)
	}
	// Only the new passphrase, without the empty line: the script shifted a line.
	_, _, err = adopt(t, newPass+"\n", false)
	if !errors.Is(err, ErrProtocol) || strings.Contains(err.Error(), newPass) {
		t.Fatalf("one line instead of two: %v", err)
	}
}

func TestOpeningGivesOneLineForTheKeyFiles(t *testing.T) {
	s := forOpening(strings.NewReader(newPass + "\n"))
	got, err := s.Passphrase(bg, software.Purpose{Label: "A", Role: software.KeyFile})
	if err != nil || string(got) != newPass {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := s.Passphrase(bg, software.Purpose{Label: "A", Role: software.KeyFile}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("a second ask of the same line: %v", err)
	}
	if _, err := forOpening(strings.NewReader(newPass+"\n")).Passphrase(bg, software.Purpose{Role: software.Choose}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("a role that has no line: %v", err)
	}
}

func TestEveryRefusalNamesTheLineAndNeverShowsIt(t *testing.T) {
	long := strings.Repeat("a", software.MaxPassphraseBytes+1)
	longImport := strings.Repeat("a", openpgp.MaxForeignPassphraseBytes+1)
	cases := []struct {
		name      string
		protected bool
		input     string
		want      string // a word of the text
	}{
		{"nothing at all", true, "", "line 1 is missing"},
		{"the second line is missing", true, exportPass + "\n", "line 2 is missing"},
		{"the second line has no line feed", true, exportPass + "\n" + newPass, "line 2 does not end with a line feed"},
		{"the first line has no line feed", true, exportPass, "line 1 does not end with a line feed"},
		{"something follows the lines", true, exportPass + "\n" + newPass + "\n" + "x\n", "something follows line 2"},
		{"an empty line follows the lines", true, exportPass + "\n" + newPass + "\n\n", "something follows line 2"},
		{"a new passphrase over its limit", true, exportPass + "\n" + long + "\n", "line 2 is longer than 1024 bytes"},
		{"a new passphrase over its limit without a line feed", true, exportPass + "\n" + long, "line 2 is longer than 1024 bytes"},
		{"an export over its limit", true, longImport + "\n" + newPass + "\n", "line 1 is longer than 4096 bytes"},
		{"a carriage return in the first line", true, exportPass + "\r\n" + newPass + "\n", "line 1 holds a carriage return"},
		{"a carriage return in the second line", true, exportPass + "\n" + newPass + "\r\n", "line 2 holds a carriage return"},
		{"a NUL in the first line", true, "ab\x00cd\n" + newPass + "\n", "line 1 holds a NUL byte"},
		{"a NUL in the second line", true, exportPass + "\n" + newPass + "\x00\n", "line 2 holds a NUL byte"},
		{"an empty export passphrase for a protected export", true, "\n" + newPass + "\n", "line 1"},
		{"a new passphrase that is too short", true, exportPass + "\n" + "tooshort\n", "line 2"},
		{"a control character in the new passphrase", true, exportPass + "\n" + newPass + "\t\n", "line 2"},
		{"a NUL in an empty first line's neighbour", false, "\x00\n" + newPass + "\n", "line 1 holds a NUL byte"},
	}
	for _, tc := range cases {
		_, _, err := adopt(t, tc.input, tc.protected)
		if err == nil || !errors.Is(err, software.ErrPassphrase) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a text with %q", tc.name, err, tc.want)
			continue
		}
		for _, secret := range []string{exportPass, newPass, "tooshort"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the text shows a line: %v", tc.name, err)
			}
		}
	}
}

func TestOpeningRefusals(t *testing.T) {
	cases := map[string]string{
		"":                        "line 1 is missing",
		newPass:                   "line 1 does not end with a line feed",
		newPass + "\n" + "more\n": "something follows line 1",
		"short\n":                 "line 1",
		newPass + "\r\n":          "line 1 holds a carriage return",
	}
	for input, want := range cases {
		_, err := forOpening(strings.NewReader(input)).Passphrase(bg, software.Purpose{Role: software.KeyFile})
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), newPass) {
			t.Errorf("%q: %v, want %q", input, err, want)
		}
	}
}

func TestTheEdgesOfTheLimits(t *testing.T) {
	maxNew := strings.Repeat("a", software.MaxPassphraseBytes)
	maxImp := strings.Repeat("b", openpgp.MaxForeignPassphraseBytes)
	imp, cho, err := adopt(t, maxImp+"\n"+maxNew+"\n", true)
	if err != nil || string(imp) != maxImp || string(cho) != maxNew {
		t.Fatalf("lines at their limits: %v", err)
	}
}

func TestTheDescriptorIsReadOnceAndAFailureIsKept(t *testing.T) {
	var reads int
	data := strings.NewReader(exportPass + "\n" + newPass + "\n")
	r := readerFunc(func(p []byte) (int, error) {
		reads++
		return data.Read(p)
	})
	s := forAdoption(r, true)
	for _, role := range []software.Role{software.Import, software.Choose} {
		if _, err := s.Passphrase(bg, software.Purpose{Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	first := reads
	if _, err := s.Passphrase(bg, software.Purpose{Role: software.Import}); !errors.Is(err, ErrProtocol) {
		t.Fatal("a line was given twice")
	}
	if reads != first {
		t.Fatalf("the descriptor was read again: %d reads, then %d", first, reads)
	}
	bad := forAdoption(strings.NewReader("only one line\n"), true)
	_, e1 := bad.Passphrase(bg, software.Purpose{Role: software.Import})
	_, e2 := bad.Passphrase(bg, software.Purpose{Role: software.Choose})
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() {
		t.Fatalf("a refusal is not kept: %v / %v", e1, e2)
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestAReadsThatFailsOrGivesNothingIsRefusedWithoutTheError(t *testing.T) {
	boom := errors.New("bad descriptor")
	for name, r := range map[string]io.Reader{
		"an error":  iotest.ErrReader(boom),
		"a failure": io.MultiReader(strings.NewReader(exportPass+"\n"), iotest.ErrReader(boom)),
	} {
		_, err := forAdoption(r, true).Passphrase(bg, software.Purpose{Role: software.Import})
		if !errors.Is(err, software.ErrPassphrase) || !errors.Is(err, boom) || strings.Contains(err.Error(), exportPass) {
			t.Errorf("%s: %v", name, err)
		}
	}
	nothing := readerFunc(func([]byte) (int, error) { return 0, nil })
	if _, err := forOpening(nothing).Passphrase(bg, software.Purpose{Role: software.KeyFile}); !errors.Is(err, software.ErrPassphrase) {
		t.Errorf("a reader that gives nothing: %v", err)
	}
	if _, err := ForOpening(nil).Passphrase(bg, software.Purpose{Role: software.KeyFile}); !errors.Is(err, software.ErrPassphrase) {
		t.Errorf("no reader: %v", err)
	}
}

func TestOnlyTheBoundIsRead(t *testing.T) {
	var total int
	endless := readerFunc(func(p []byte) (int, error) {
		for i := range p {
			p[i] = 'x'
		}
		total += len(p)
		return len(p), nil
	})
	_, err := forAdoption(endless, true).Passphrase(bg, software.Purpose{Role: software.Import})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("an endless descriptor: %v", err)
	}
	if want := openpgp.MaxForeignPassphraseBytes + 1 + software.MaxPassphraseBytes + 1 + 1; total > want {
		t.Fatalf("%d bytes were read, the bound is %d", total, want)
	}
}

func TestTheBufferIsClearedWhenTheLastLineIsGivenAndOnRefusal(t *testing.T) {
	s := forAdoption(strings.NewReader(exportPass+"\n"+newPass+"\n"), true)
	imp, _ := s.Passphrase(bg, software.Purpose{Role: software.Import})
	buf := s.buf
	if !bytes.Contains(buf, []byte(newPass)) {
		t.Fatal("the lines are not in the buffer before the last is given")
	}
	cho, _ := s.Passphrase(bg, software.Purpose{Role: software.Choose})
	if s.buf != nil || bytes.Count(buf[:cap(buf)], []byte{0}) != cap(buf) {
		t.Fatal("the buffer was not cleared after the last line")
	}
	// What was handed out is a copy: clearing it does not touch anything of the source.
	clear(imp)
	clear(cho)

	bad := forAdoption(strings.NewReader(exportPass+"\n"+newPass+"\r\n"), true)
	_, _ = bad.Passphrase(bg, software.Purpose{Role: software.Import})
	if bad.buf != nil {
		t.Fatal("a refused descriptor kept its buffer")
	}

	closed := forOpening(strings.NewReader(newPass + "\n"))
	_, _ = closed.Passphrase(bg, software.Purpose{Role: software.Import}) // loads, then refuses the role
	buf = closed.buf
	_ = closed.Close()
	_ = closed.Close()
	if closed.buf != nil || bytes.Count(buf[:cap(buf)], []byte{0}) != cap(buf) {
		t.Fatal("Close did not clear the buffer")
	}
	if _, err := closed.Passphrase(bg, software.Purpose{Role: software.KeyFile}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("an ask after Close: %v", err)
	}
}

func TestPrintingASourceShowsNoLine(t *testing.T) {
	s := forAdoption(strings.NewReader(exportPass+"\n"+newPass+"\n"), true)
	_, _ = s.Passphrase(bg, software.Purpose{Role: software.Import})
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		if out := fmt.Sprintf(verb, s); out != "passfd.Source" {
			t.Fatalf("%s prints %q", verb, out)
		}
	}
}

func TestNilContextAndNilSource(t *testing.T) {
	if _, err := forOpening(strings.NewReader(newPass+"\n")).Passphrase(nil, software.Purpose{}); !errors.Is(err, software.ErrParams) { //nolint:staticcheck // a nil context is the case
		t.Fatalf("%v", err)
	}
	var none *Source
	if _, err := none.Passphrase(bg, software.Purpose{}); err == nil {
		t.Fatal("a nil source answered")
	}
	if err := none.Close(); err != nil {
		t.Fatal(err)
	}
}

// Under a session the source is asked once for each role, and the files of the ceremony share the
// answer.
func TestUnderASessionTheAdoptionReadsTwoLinesForAllFiles(t *testing.T) {
	src := forAdoption(strings.NewReader(exportPass+"\n"+newPass+"\n"), true)
	sess, err := software.NewSession(src, software.ZeroPassesThrough)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	asks := []software.Purpose{
		{Label: "A", File: software.FileOpenPGP, Role: software.Import},
		{Label: "A", File: software.FileOpenPGP, Role: software.Choose},
		{Label: "A", File: software.FileRevocation, Role: software.Choose}, // what the store asks for a write
		{Label: "A", File: software.FileRevocation, Role: software.Choose},
	}
	want := []string{exportPass, newPass, newPass, newPass}
	for i, p := range asks {
		got, err := sess.Passphrase(bg, p)
		if err != nil || string(got) != want[i] {
			t.Fatalf("ask %d: %q, %v", i, got, err)
		}
	}
}

// A line that the rules of a passphrase refuse says which line and which passphrase it holds.
func TestARuleFaultOfALineSaysWhichPassphraseItHolds(t *testing.T) {
	s := ForAdoption(FromReader(strings.NewReader("an export passphrase\nshort\n")), true)
	_, err := s.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Import})
	var le *LineError
	if !errors.As(err, &le) || le.N != 2 || le.Role != software.Choose {
		t.Fatalf("err = %v", err)
	}
	if w, ok := software.RuleWords(err); !ok || !strings.Contains(w, "shorter than 15 characters") || !strings.HasPrefix(err.Error(), "line 2: ") {
		t.Errorf("the words: %q %v (%v)", w, ok, err)
	}
	if errors.Is(err, ErrProtocol) {
		t.Error("a rule fault is not a fault of the protocol")
	}
}

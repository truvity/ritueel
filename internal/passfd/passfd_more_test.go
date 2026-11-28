package passfd

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
)

// More tests of the descriptor source. Every name starts with pf. The constructors are used through
// pfOpening and pfAdoption, so that a change of how a source is made is one edit.

func pfOpening(r io.Reader) *Source { return ForOpening(FromReader(r)) }

func pfAdoption(r io.Reader, protected bool) *Source { return ForAdoption(FromReader(r), protected) }

func pfForms(s string) []string {
	raw := []byte(s)
	return []string{
		s, hex.EncodeToString(raw), strings.ToUpper(hex.EncodeToString(raw)),
		base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw),
	}
}

// pfNoLeak checks that no form of a secret is in the error.
func pfNoLeak(t *testing.T, what string, err error, secrets ...string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", err)} {
		for _, s := range secrets {
			for _, f := range pfForms(s) {
				if f != "" && strings.Contains(text, f) {
					t.Errorf("%s: a form of a line (%d bytes) is in the error", what, len(s))
				}
			}
		}
	}
}

const (
	pfExport = "zq-export-pass-0001" // the first line of a protected export
	pfNew    = "zq-new-passphrase-0002"
)

// pfAdoptAll asks the two roles of an adoption in the order of the protocol and returns the first
// error. For an export that is not protected only the new passphrase is asked.
func pfAdoptAll(s *Source, protected bool) (imp, cho []byte, err error) {
	if protected {
		if imp, err = s.Passphrase(bg, software.Purpose{Role: software.Import}); err != nil {
			return nil, nil, err
		}
	}
	cho, err = s.Passphrase(bg, software.Purpose{Role: software.Choose})
	return imp, cho, err
}

func TestPfAdoptionRefusalsNameTheLineByNumberAndNeverShowIt(t *testing.T) {
	over := func(n int) string { return strings.Repeat("a", n) }
	bom := "\xef\xbb\xbf"
	cases := []struct {
		name      string
		protected bool
		input     string
		want      string
	}{
		{"nothing", true, "", "line 1 is missing"},
		{"nothing, export not protected", false, "", "line 1 is missing"},
		{"line 2 missing", true, pfExport + "\n", "line 2 is missing"},
		{"line 2 missing, export not protected", false, "\n", "line 2 is missing"},
		{"line 1 without a line feed", true, pfExport, "line 1 does not end with a line feed"},
		{"line 2 without a line feed", true, pfExport + "\n" + pfNew, "line 2 does not end with a line feed"},
		{"line 2 without a line feed, export not protected", false, "\n" + pfNew, "line 2 does not end with a line feed"},
		{"line 1 over its limit by one byte", true, over(openpgp.MaxForeignPassphraseBytes+1) + "\n" + pfNew + "\n", "line 1 is longer than 4096 bytes"},
		{"line 1 over its limit by one byte, no line feed", true, over(openpgp.MaxForeignPassphraseBytes + 1), "line 1 is longer than 4096 bytes"},
		{"line 2 over its limit by one byte", true, pfExport + "\n" + over(software.MaxPassphraseBytes+1) + "\n", "line 2 is longer than 1024 bytes"},
		{"line 2 over its limit by one byte, no line feed", true, pfExport + "\n" + over(software.MaxPassphraseBytes+1), "line 2 is longer than 1024 bytes"},
		{"line 2 over its limit by one byte, export not protected", false, "\n" + over(software.MaxPassphraseBytes+1) + "\n", "line 2 is longer than 1024 bytes"},
		{"a carriage return in line 1", true, pfExport + "\r\n" + pfNew + "\n", "line 1 holds a carriage return"},
		{"a carriage return in the middle of line 1", true, "zq-export\r-pass-0001\n" + pfNew + "\n", "line 1 holds a carriage return"},
		{"a carriage return in line 2", true, pfExport + "\n" + pfNew + "\r\n", "line 2 holds a carriage return"},
		{"a carriage return in an empty first line", false, "\r\n" + pfNew + "\n", "line 1 holds a carriage return"},
		{"a NUL in line 1", true, "zq-export\x00pass\n" + pfNew + "\n", "line 1 holds a NUL byte"},
		{"a NUL in line 2", true, pfExport + "\n" + pfNew[:8] + "\x00" + pfNew[8:] + "\n", "line 2 holds a NUL byte"},
		{"a NUL alone in line 1", false, "\x00\n" + pfNew + "\n", "line 1 holds a NUL byte"},
		{"a byte order mark before the new passphrase", true, pfExport + "\n" + bom + pfNew + "\n", "line 2 starts with a UTF-8 byte order mark"},
		{"a byte order mark before the empty line of an export that is not protected", false, bom + "\n" + pfNew + "\n", "line 1 starts with a UTF-8 byte order mark"},
		{"a byte order mark alone as the new passphrase", true, pfExport + "\n" + bom + "\n", "line 2 starts with a UTF-8 byte order mark"},
		{"a byte order mark before the passphrase of a protected export", true, bom + pfExport + "\n" + pfNew + "\n", "line 1 starts with a UTF-8 byte order mark"},
		{"a byte order mark alone as the first line of a protected export", true, bom + "\n" + pfNew + "\n", "line 1 starts with a UTF-8 byte order mark"},
		{"one byte follows", true, pfExport + "\n" + pfNew + "\nx", "something follows line 2"},
		{"one empty line follows", true, pfExport + "\n" + pfNew + "\n\n", "something follows line 2"},
		{"a line feed and a carriage return follow", true, pfExport + "\n" + pfNew + "\n\r\n", "something follows line 2"},
		{"one byte follows, export not protected", false, "\n" + pfNew + "\nx", "something follows line 2"},
		{"a first line for an export that is not protected", false, pfExport + "\n" + pfNew + "\n", "line 1 must be empty"},
		{"a space as the first line for an export that is not protected", false, " \n" + pfNew + "\n", "line 1 must be empty"},
		{"an empty new passphrase", true, pfExport + "\n\n", "line 2"},
		{"an empty new passphrase, export not protected", false, "\n\n", "line 2"},
		{"an empty passphrase for a protected export", true, "\n" + pfNew + "\n", "line 1"},
		{"a new passphrase of 14 characters", true, pfExport + "\n" + over(14) + "\n", "line 2"},
		{"a new passphrase with a tab", true, pfExport + "\n" + pfNew + "\t\n", "line 2"},
		{"a new passphrase with invalid UTF-8", true, pfExport + "\n" + pfNew + "\xff\n", "line 2"},
		{"the lines in the wrong order", true, pfNew + "\n" + "short\n", "line 2"},
	}
	for _, tc := range cases {
		s := pfAdoption(strings.NewReader(tc.input), tc.protected)
		_, _, err := pfAdoptAll(s, tc.protected)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !errors.Is(err, software.ErrPassphrase) {
			t.Errorf("%s: %v does not wrap ErrPassphrase", tc.name, err)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a text with %q", tc.name, err, tc.want)
		}
		pfNoLeak(t, tc.name, err, pfExport, pfNew, "zq-export", "zq-export-pass")
		// The refusal is the same for the other role and for every later ask: nothing is read again.
		_, err2 := s.Passphrase(bg, software.Purpose{Role: software.Choose})
		if err2 == nil || (err.Error() != err2.Error() && !strings.Contains(err2.Error(), "given already")) {
			t.Errorf("%s: the second ask got %v, the first %v", tc.name, err2, err)
		}
	}
}

func TestPfOpeningRefusalsNameTheLineByNumberAndNeverShowIt(t *testing.T) {
	bom := "\xef\xbb\xbf"
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"nothing", "", "line 1 is missing"},
		{"no line feed", pfNew, "line 1 does not end with a line feed"},
		{"over the limit by one byte", strings.Repeat("a", 1025) + "\n", "line 1 is longer than 1024 bytes"},
		{"over the limit by one byte, no line feed", strings.Repeat("a", 1025), "line 1 is longer than 1024 bytes"},
		{"a carriage return", pfNew + "\r\n", "line 1 holds a carriage return"},
		{"a NUL", pfNew + "\x00\n", "line 1 holds a NUL byte"},
		{"a byte order mark", bom + pfNew + "\n", "line 1 starts with a UTF-8 byte order mark"},
		{"a byte order mark alone", bom + "\n", "line 1 starts with a UTF-8 byte order mark"},
		{"one byte follows", pfNew + "\nx", "something follows line 1"},
		{"an empty line follows", pfNew + "\n\n", "something follows line 1"},
		{"empty", "\n", "line 1"},
		{"14 characters", strings.Repeat("a", 14) + "\n", "line 1"},
		{"a tab", pfNew + "\t\n", "line 1"},
	}
	for _, tc := range cases {
		_, err := pfOpening(strings.NewReader(tc.input)).Passphrase(bg, software.Purpose{Role: software.KeyFile})
		if err == nil || !errors.Is(err, software.ErrPassphrase) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a text with %q", tc.name, err, tc.want)
			continue
		}
		pfNoLeak(t, tc.name, err, pfNew)
	}
}

func TestPfTheEdgesThatPass(t *testing.T) {
	// An export that is not protected: an empty first line.
	s := pfAdoption(strings.NewReader("\n"+pfNew+"\n"), false)
	if _, cho, err := pfAdoptAll(s, false); err != nil || string(cho) != pfNew {
		t.Fatalf("%q, %v", cho, err)
	}
	// Exactly 15 characters, and 15 wide characters (30 bytes), for a new passphrase and a key file.
	for _, p := range []string{strings.Repeat("a", 15), strings.Repeat("é", 15), strings.Repeat(" ", 15), strings.Repeat("a", 1024)} {
		_, cho, err := pfAdoptAll(pfAdoption(strings.NewReader(pfExport+"\n"+p+"\n"), true), true)
		if err != nil || string(cho) != p {
			t.Errorf("a new passphrase of %d bytes: %v", len(p), err)
		}
		got, err := pfOpening(strings.NewReader(p+"\n")).Passphrase(bg, software.Purpose{Role: software.KeyFile})
		if err != nil || string(got) != p {
			t.Errorf("a key file passphrase of %d bytes: %v", len(p), err)
		}
	}
	// An export passphrase may be one byte, may be any bytes, and may be 4096 of them.
	for _, p := range []string{"x", "a\tb", "a\xffb", strings.Repeat("b", 14), strings.Repeat("b", 4096)} {
		imp, _, err := pfAdoptAll(pfAdoption(strings.NewReader(p+"\n"+pfNew+"\n"), true), true)
		if err != nil || string(imp) != p {
			t.Errorf("an export passphrase of %d bytes: %v", len(p), err)
		}
	}
}

// A byte order mark is refused by name at the start of ANY line, the passphrase of an export
// included (the export rule takes any bytes, so it is a rule of its own). One in the middle is not a
// byte order mark: the export passphrase takes it, a new passphrase refuses it as a format character.
func TestPfAByteOrderMarkAtTheStartOfAnyLineIsRefusedByName(t *testing.T) {
	bom := "\xef\xbb\xbf"
	for name, tc := range map[string]struct{ input, want string }{
		"line 1 of a protected export": {bom + pfExport + "\n" + pfNew + "\n", "line 1 starts with a UTF-8 byte order mark"},
		"line 2":                       {pfExport + "\n" + bom + pfNew + "\n", "line 2 starts with a UTF-8 byte order mark"},
	} {
		_, _, err := pfAdoptAll(pfAdoption(strings.NewReader(tc.input), true), true)
		if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		pfNoLeak(t, name, err, pfExport, pfNew)
	}
	mid := pfExport[:4] + bom + pfExport[4:]
	if imp, _, err := pfAdoptAll(pfAdoption(strings.NewReader(mid+"\n"+pfNew+"\n"), true), true); err != nil || string(imp) != mid {
		t.Errorf("a byte order mark in the middle of an export passphrase: %q, %v", imp, err)
	}
	_, _, err := pfAdoptAll(pfAdoption(strings.NewReader(pfExport+"\n"+pfNew[:4]+bom+pfNew[4:]+"\n"), true), true)
	if !errors.Is(err, software.ErrPassphrase) || strings.Contains(err.Error(), "starts with") {
		t.Errorf("a byte order mark in the middle of a new passphrase: %v", err)
	}
}

func TestPfRolesAreKeptApart(t *testing.T) {
	adopt := func() *Source { return pfAdoption(strings.NewReader(pfExport+"\n"+pfNew+"\n"), true) }
	// An ask for a role that has no line.
	for _, role := range []software.Role{software.KeyFile, software.Role(9)} {
		_, err := adopt().Passphrase(bg, software.Purpose{Role: role})
		if !errors.Is(err, ErrProtocol) || !errors.Is(err, software.ErrPassphrase) {
			t.Errorf("adoption, role %d: %v", role, err)
		}
	}
	for _, role := range []software.Role{software.Import, software.Choose, software.Role(9)} {
		_, err := pfOpening(strings.NewReader(pfNew+"\n")).Passphrase(bg, software.Purpose{Role: role})
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("opening, role %d: %v", role, err)
		}
	}
	// The role gets its own line, whatever order the asks come in, whatever label and file.
	s := adopt()
	cho, err := s.Passphrase(bg, software.Purpose{Label: "Z", File: FileKindForTest, Role: software.Choose})
	if err != nil || string(cho) != pfNew {
		t.Fatalf("%q, %v", cho, err)
	}
	imp, err := s.Passphrase(bg, software.Purpose{Label: "A", Role: software.Import})
	if err != nil || string(imp) != pfExport {
		t.Fatalf("%q, %v", imp, err)
	}
	// The same role twice.
	for _, role := range []software.Role{software.Import, software.Choose} {
		_, err := s.Passphrase(bg, software.Purpose{Role: role})
		if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "given already") {
			t.Errorf("role %d twice: %v", role, err)
		}
		pfNoLeak(t, "twice", err, pfExport, pfNew)
	}
	// An export that is not protected has its empty first line given at load: asking for it is a
	// second ask of that line.
	u := pfAdoption(strings.NewReader("\n"+pfNew+"\n"), false)
	if _, err := u.Passphrase(bg, software.Purpose{Role: software.Import}); !errors.Is(err, ErrProtocol) ||
		!strings.Contains(err.Error(), "not protected") || strings.Contains(err.Error(), "given already") {
		t.Errorf("an ask for the passphrase of an export that is not protected: %v", err)
	}
	// It is its own refusal and it does not use up the line: the new passphrase is still given.
	if got, err := u.Passphrase(bg, software.Purpose{Role: software.Choose}); err != nil || string(got) != pfNew {
		t.Errorf("the new passphrase after that ask: %q, %v", got, err)
	}
}

// FileKindForTest is any file kind: the source does not use it.
const FileKindForTest = software.FileRevocation

func TestPfAnAskAfterCloseIsRefusedForEveryRole(t *testing.T) {
	for _, mk := range []func() *Source{
		func() *Source { return pfAdoption(strings.NewReader(pfExport+"\n"+pfNew+"\n"), true) },
		func() *Source { return pfOpening(strings.NewReader(pfNew + "\n")) },
	} {
		s := mk()
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		for _, role := range []software.Role{software.KeyFile, software.Import, software.Choose} {
			if _, err := s.Passphrase(bg, software.Purpose{Role: role}); !errors.Is(err, ErrProtocol) {
				t.Errorf("an ask of role %d after Close: %v", role, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Errorf("a second Close: %v", err)
		}
	}
	// Close after a first ask: the line that was not given is gone.
	s := pfAdoption(strings.NewReader(pfExport+"\n"+pfNew+"\n"), true)
	if _, err := s.Passphrase(bg, software.Purpose{Role: software.Import}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := s.Passphrase(bg, software.Purpose{Role: software.Choose}); !errors.Is(err, ErrProtocol) {
		t.Errorf("the second line after Close: %v", err)
	}
}

func TestPfAReaderThatFailsOrGivesInPiecesIsReadTheSame(t *testing.T) {
	input := pfExport + "\n" + pfNew + "\n"
	readers := map[string]io.Reader{
		"one byte at a time":      iotest.OneByteReader(strings.NewReader(input)),
		"half of what is wanted":  iotest.HalfReader(strings.NewReader(input)),
		"data with the end":       iotest.DataErrReader(strings.NewReader(input)),
		"one byte with the end":   iotest.DataErrReader(iotest.OneByteReader(strings.NewReader(input))),
		"pieces split at the end": io.MultiReader(strings.NewReader(input[:len(pfExport)]), strings.NewReader(input[len(pfExport):])),
	}
	for name, r := range readers {
		imp, cho, err := pfAdoptAll(pfAdoption(r, true), true)
		if err != nil || string(imp) != pfExport || string(cho) != pfNew {
			t.Errorf("%s: %q %q %v", name, imp, cho, err)
		}
	}
}

func TestPfAReaderThatFailsMidWayIsRefusedWithTheCauseAndNoLine(t *testing.T) {
	boom := errors.New("descriptor went away")
	input := pfExport + "\n" + pfNew + "\n"
	for _, cut := range []int{0, 1, len(pfExport), len(pfExport) + 1, len(pfExport) + 5} {
		r := io.MultiReader(strings.NewReader(input[:cut]), iotest.ErrReader(boom))
		s := pfAdoption(r, true)
		_, err := s.Passphrase(bg, software.Purpose{Role: software.Import})
		if !errors.Is(err, software.ErrPassphrase) || !errors.Is(err, boom) {
			t.Errorf("cut at %d: %v", cut, err)
		}
		pfNoLeak(t, "failing reader", err, pfExport, pfNew)
		if _, err2 := s.Passphrase(bg, software.Purpose{Role: software.Choose}); err2 == nil {
			t.Errorf("cut at %d: the second ask passed after a failed read", cut)
		}
	}
}

// How much is read: a refusal comes after a bound and never reads an input whole.
func TestPfAHugeInputIsRefusedAfterTheBound(t *testing.T) {
	bound := map[string]int{
		"opening":  software.MaxPassphraseBytes + 1 + 1,
		"adoption": openpgp.MaxForeignPassphraseBytes + 1 + software.MaxPassphraseBytes + 1 + 1,
	}
	type counted struct{ n int }
	mk := func(fill func(p []byte, off int), c *counted) io.Reader {
		return readerFunc(func(p []byte) (int, error) {
			fill(p, c.n)
			c.n += len(p)
			if c.n > 1<<30 {
				return 0, io.EOF
			}
			return len(p), nil
		})
	}
	fillers := map[string]func(p []byte, off int){
		"the same byte":                 func(p []byte, _ int) { copy(p, strings.Repeat("x", len(p))) },
		"a valid line and a long tail":  func(p []byte, off int) { fillText(p, off, pfNew+"\n") },
		"line feeds":                    func(p []byte, _ int) { copy(p, strings.Repeat("\n", len(p))) },
		"valid lines and a long tail":   func(p []byte, off int) { fillText(p, off, pfExport+"\n"+pfNew+"\n") },
		"a long first line of a script": func(p []byte, off int) { fillText(p, off, strings.Repeat("a", 5000)+"\n") },
	}
	for fname, f := range fillers {
		var c counted
		_, err := pfOpening(mk(f, &c)).Passphrase(bg, software.Purpose{Role: software.KeyFile})
		if err == nil {
			t.Errorf("opening, %s: accepted", fname)
		} else {
			pfNoLeak(t, fname, err, pfNew)
		}
		if c.n > bound["opening"] {
			t.Errorf("opening, %s: %d bytes were read, the old bound is %d", fname, c.n, bound["opening"])
		}
		var c2 counted
		_, err = pfAdoption(mk(f, &c2), true).Passphrase(bg, software.Purpose{Role: software.Import})
		if c2.n > bound["adoption"] {
			t.Errorf("adoption, %s: %d bytes were read, the old bound is %d", fname, c2.n, bound["adoption"])
		}
		if err == nil {
			t.Errorf("adoption, %s: accepted", fname)
		}
	}
}

func fillText(p []byte, off int, text string) {
	for i := range p {
		p[i] = text[(off+i)%len(text)]
	}
}

// What was read is cleared. A reader keeps the slices that it was given to read into (they are the
// source's own buffer), so a test can look at them after the call.
type pfKeeper struct {
	r     io.Reader
	slabs [][]byte
}

func (k *pfKeeper) Read(p []byte) (int, error) {
	k.slabs = append(k.slabs, p[:cap(p)])
	return k.r.Read(p)
}

func (k *pfKeeper) allZero() bool {
	for _, b := range k.slabs {
		for _, c := range b {
			if c != 0 {
				return false
			}
		}
	}
	return true
}

func (k *pfKeeper) holds(text string) bool {
	for _, b := range k.slabs {
		if strings.Contains(string(b), text) {
			return true
		}
	}
	return false
}

func TestPfWhatWasReadIsClearedOnEveryPath(t *testing.T) {
	good := pfExport + "\n" + pfNew + "\n"
	type step func(s *Source)
	ask := func(role software.Role) step {
		return func(s *Source) { _, _ = s.Passphrase(bg, software.Purpose{Role: role}) }
	}
	cases := []struct {
		name       string
		input      string
		protected  bool
		steps      []step
		holdsAfter string // what the buffer still holds after the steps, when the source is not done
		clearAfter bool
	}{
		{"a refused descriptor", pfExport + "\n" + pfNew + "\r\n", true, []step{ask(software.Import)}, "", true},
		{"a refusal of a rule of line 2", pfExport + "\nshort\n", true, []step{ask(software.Import)}, "", true},
		{"surplus", good + "x", true, []step{ask(software.Choose)}, "", true},
		{"every line given", good, true, []step{ask(software.Import), ask(software.Choose)}, "", true},
		{"every line given, export not protected", "\n" + pfNew + "\n", false, []step{ask(software.Choose)}, "", true},
		{"Close after a load", good, true, []step{ask(software.Import), func(s *Source) { _ = s.Close() }}, "", true},
		{"a wrong role, then Close", good, true, []step{ask(software.KeyFile), func(s *Source) { _ = s.Close() }}, "", true},
		{"one line given, one waiting", good, true, []step{ask(software.Import)}, pfNew, false},
	}
	for _, tc := range cases {
		k := &pfKeeper{r: strings.NewReader(tc.input)}
		s := pfAdoption(k, tc.protected)
		for _, st := range tc.steps {
			st(s)
		}
		if len(k.slabs) == 0 {
			t.Errorf("%s: the reader was not asked", tc.name)
			continue
		}
		if tc.clearAfter && !k.allZero() {
			t.Errorf("%s: the buffer still holds what was read", tc.name)
		}
		if !tc.clearAfter && !k.holds(tc.holdsAfter) {
			t.Errorf("%s: the waiting line is not in the buffer (the test would prove nothing)", tc.name)
		}
		if !tc.clearAfter {
			_ = s.Close()
			if !k.allZero() {
				t.Errorf("%s: Close left what was read", tc.name)
			}
		}
	}
}

func TestPfWhatWasHandedOutIsACopyThatSurvivesTheClearing(t *testing.T) {
	k := &pfKeeper{r: strings.NewReader(pfExport + "\n" + pfNew + "\n")}
	s := pfAdoption(k, true)
	imp, _ := s.Passphrase(bg, software.Purpose{Role: software.Import})
	cho, _ := s.Passphrase(bg, software.Purpose{Role: software.Choose}) // the buffer is cleared here
	if string(imp) != pfExport || string(cho) != pfNew {
		t.Fatalf("a slice that was handed out was cleared with the buffer: %q %q", imp, cho)
	}
	for _, b := range k.slabs {
		if len(b) > 0 && &b[0] == &imp[0] {
			t.Fatal("the answer is the buffer itself")
		}
	}
}

func TestPfCallsFromManyGoroutinesGiveEachLineOnce(t *testing.T) {
	s := pfAdoption(strings.NewReader(pfExport+"\n"+pfNew+"\n"), true)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := map[software.Role]int{}
	for i := 0; i < 24; i++ {
		role := []software.Role{software.Import, software.Choose, software.KeyFile}[i%3]
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := s.Passphrase(bg, software.Purpose{Role: role})
			if err == nil {
				mu.Lock()
				ok[role]++
				mu.Unlock()
				want := map[software.Role]string{software.Import: pfExport, software.Choose: pfNew}[role]
				if string(got) != want {
					t.Errorf("role %d got %q", role, got)
				}
			} else if !errors.Is(err, ErrProtocol) {
				t.Errorf("%v", err)
			}
		}()
	}
	wg.Add(1)
	go func() { defer wg.Done(); _ = s.Close() }()
	wg.Wait()
	if ok[software.Import] > 1 || ok[software.Choose] > 1 || ok[software.KeyFile] != 0 {
		t.Fatalf("a line was given more than once: %v", ok)
	}
}

func TestPfAContextThatEndedBeforeReadsNothing(t *testing.T) {
	var reads int
	r := readerFunc(func(p []byte) (int, error) { reads++; return 0, io.EOF })
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if _, err := pfOpening(r).Passphrase(ctx, software.Purpose{Role: software.KeyFile}); !errors.Is(err, context.Canceled) || reads != 0 {
		t.Fatalf("%v, %d reads", err, reads)
	}
}

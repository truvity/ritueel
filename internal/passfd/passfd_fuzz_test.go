package passfd

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/keystore/software"
)

// pfEligible says whether a line can be looked for in a refusal. The fixed texts of the refusals are
// made of lower-case letters, digits, spaces and a little punctuation, so a line made only of those
// could be found in one by chance; the check looks only at a line that holds some other byte.
func pfEligible(line []byte) bool {
	if len(line) < 6 {
		return false
	}
	for _, c := range line {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && !strings.ContainsRune(" :,().-", rune(c)) {
			return true
		}
	}
	return false
}

// FuzzSourceInput gives the parser of the descriptor source any bytes, for each of the three
// protocols. It must never panic; an input is accepted exactly when it is the lines of the protocol
// (each with one line feed, nothing after the last, each line within the rules of its role), and
// then the answers are exactly those lines; a refusal holds no line of the input.
func FuzzSourceInput(f *testing.F) {
	seeds := []string{
		"", "\n", "\n\n", pfNew + "\n", pfNew + "\n\n", pfNew + "\r\n", pfNew, pfExport + "\n" + pfNew + "\n",
		"\n" + pfNew + "\n", pfExport + "\n" + pfNew + "\nx", "\xef\xbb\xbf" + pfNew + "\n", pfNew + "\x00\n",
		strings.Repeat("a", 1024) + "\n", strings.Repeat("a", 1025) + "\n", strings.Repeat("b", 4096) + "\n" + pfNew + "\n",
		strings.Repeat("b", 4097) + "\n" + pfNew + "\n", "x\n" + strings.Repeat("a", 15) + "\n", "x\n" + strings.Repeat("é", 15) + "\n",
		"a\xffb\n" + pfNew + "\n", pfExport + "\r\n" + pfNew + "\r\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s), uint8(0))
		f.Add([]byte(s), uint8(1))
		f.Add([]byte(s), uint8(2))
	}
	f.Fuzz(func(t *testing.T, input []byte, kind uint8) {
		type outcome struct {
			answers map[software.Role][]byte
			err     error
		}
		var want [][]byte // the lines that a correct input holds
		var roles []software.Role
		var run func() outcome
		switch kind % 3 {
		case 0: // opening
			roles = []software.Role{software.KeyFile}
			run = func() outcome {
				s := pfOpening(bytes.NewReader(input))
				got, err := s.Passphrase(bg, software.Purpose{Role: software.KeyFile})
				return outcome{map[software.Role][]byte{software.KeyFile: got}, err}
			}
		case 1: // adoption of a protected export
			roles = []software.Role{software.Import, software.Choose}
			run = func() outcome {
				s := pfAdoption(bytes.NewReader(input), true)
				imp, err := s.Passphrase(bg, software.Purpose{Role: software.Import})
				if err != nil {
					return outcome{err: err}
				}
				cho, err := s.Passphrase(bg, software.Purpose{Role: software.Choose})
				return outcome{map[software.Role][]byte{software.Import: imp, software.Choose: cho}, err}
			}
		default: // adoption of an export that is not protected
			roles = []software.Role{software.Import, software.Choose}
			run = func() outcome {
				s := pfAdoption(bytes.NewReader(input), false)
				cho, err := s.Passphrase(bg, software.Purpose{Role: software.Choose})
				return outcome{map[software.Role][]byte{software.Choose: cho}, err}
			}
		}
		lines := bytes.SplitAfter(input, []byte("\n"))
		// SplitAfter leaves a last empty piece when the input ends with a line feed.
		if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
			lines = lines[:n-1]
		}
		valid := len(lines) == len(roles)
		if valid {
			for i, l := range lines {
				if !bytes.HasSuffix(l, []byte("\n")) {
					valid = false
					break
				}
				l = l[:len(l)-1]
				if bytes.ContainsAny(l, "\r\x00") || bytes.HasPrefix(l, []byte("\xef\xbb\xbf")) {
					valid = false
					break
				}
				switch {
				case kind%3 == 2 && i == 0:
					valid = valid && len(l) == 0
				default:
					valid = valid && software.CheckPassphraseFor(roles[i], l) == nil
				}
				want = append(want, l)
			}
		}
		got := run()
		if valid {
			if got.err != nil {
				t.Fatalf("a correct input was refused: %v", got.err)
			}
			switch kind % 3 {
			case 0:
				if !bytes.Equal(got.answers[software.KeyFile], want[0]) {
					t.Fatal("the answer is not the line")
				}
			case 1:
				if !bytes.Equal(got.answers[software.Import], want[0]) || !bytes.Equal(got.answers[software.Choose], want[1]) {
					t.Fatal("the answers are not the lines")
				}
			default:
				if !bytes.Equal(got.answers[software.Choose], want[1]) {
					t.Fatal("the answer is not the line")
				}
			}
			return
		}
		if got.err == nil {
			t.Fatalf("an input that is not the lines of the protocol was accepted (%d bytes)", len(input))
		}
		if !errors.Is(got.err, software.ErrPassphrase) {
			t.Fatalf("a refusal that is not a passphrase refusal: %v", got.err)
		}
		for _, l := range bytes.Split(input, []byte("\n")) {
			if pfEligible(l) && strings.Contains(got.err.Error(), string(l)) {
				t.Fatalf("the refusal holds a line of the input: %v", got.err)
			}
		}
		if len(input) >= 6 && pfEligible(input) && strings.Contains(got.err.Error(), string(input)) {
			t.Fatal("the refusal holds the input")
		}
	})
}

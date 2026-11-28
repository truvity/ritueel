package passfd

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/keystore/software"
)

// step is one answer of the scripted reader.
type step struct {
	data string
	err  error
	took time.Duration // what the reader says that the call took
}

// script is a Reader that answers from a list and records the longest wait that each call was
// given. It reads no clock, so no test that uses it depends on real time. When the list is
// exhausted it answers with a timeout.
type script struct {
	steps []step
	asked []time.Duration
}

func (s *script) ReadWithin(p []byte, max time.Duration) (int, time.Duration, error) {
	s.asked = append(s.asked, max)
	if len(s.steps) == 0 {
		return 0, max, ErrTimeout
	}
	st := s.steps[0]
	s.steps = s.steps[1:]
	n := copy(p, st.data)
	if n < len(st.data) {
		s.steps = append([]step{{data: st.data[n:]}}, s.steps...)
	}
	if errors.Is(st.err, ErrTimeout) {
		return 0, max, ErrTimeout
	}
	return n, st.took, st.err
}

var protocol = exportPass + "\n" + newPass + "\n"

func asAdoption(t *testing.T, r Reader, tm Timing) error {
	t.Helper()
	s := ForAdoption(r, true).WithTiming(tm)
	if _, err := s.Passphrase(bg, software.Purpose{Role: software.Import}); err != nil {
		return err
	}
	_, err := s.Passphrase(bg, software.Purpose{Role: software.Choose})
	return err
}

func TestAWriterThatKeepsItsPipeOpenIsAcceptedAfterTheSurplusWait(t *testing.T) {
	r := &script{steps: []step{{data: protocol}}} // then timeouts for ever
	tm := Timing{LineWait: 10 * time.Second, SurplusWait: 3 * time.Millisecond, Tick: time.Second}
	if err := asAdoption(t, r, tm); err != nil {
		t.Fatal(err)
	}
	if last := r.asked[len(r.asked)-1]; len(r.asked) != 2 || last != 3*time.Millisecond {
		t.Fatalf("the waits were %v: want the data, then one wait of the surplus time", r.asked)
	}
}

func TestSurplusThatArrivesInTheSurplusWaitIsRefused(t *testing.T) {
	r := &script{steps: []step{{data: protocol}, {data: "more\n"}}}
	err := asAdoption(t, r, Timing{})
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "something follows line 2") || strings.Contains(err.Error(), "more") {
		t.Fatalf("%v", err)
	}
}

func TestTheEndOfTheInputAfterTheLinesIsAcceptedAtOnce(t *testing.T) {
	r := &script{steps: []step{{data: protocol}, {err: io.EOF}}}
	if err := asAdoption(t, r, Timing{}); err != nil {
		t.Fatal(err)
	}
	if len(r.asked) != 2 {
		t.Fatalf("%v", r.asked)
	}
	// Surplus in the same read as the lines is refused with no more waiting.
	r = &script{steps: []step{{data: protocol + "x"}}}
	if err := asAdoption(t, r, Timing{}); !errors.Is(err, ErrProtocol) || len(r.asked) != 1 {
		t.Fatalf("%v, %v", err, r.asked)
	}
}

func TestALineThatNeverArrivesIsRefusedWithItsNumber(t *testing.T) {
	r := &script{steps: []step{{data: exportPass + "\n"}}} // the second line never comes
	tm := Timing{LineWait: 5 * time.Second, Tick: 2 * time.Second}
	err := asAdoption(t, r, tm)
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "line 2 did not arrive in time") || strings.Contains(err.Error(), exportPass) {
		t.Fatalf("%v", err)
	}
	// 2 s, 2 s, 1 s of waiting: the overall limit is 5 s and a wait is never longer than the rest.
	want := []time.Duration{time.Second * 2, time.Second * 2, time.Second * 2, time.Second}
	if len(r.asked) != len(want) {
		t.Fatalf("the waits were %v", r.asked)
	}
	for i, d := range want[1:] {
		if r.asked[i+1] != d {
			t.Fatalf("the waits were %v, want %v after the first read", r.asked, want)
		}
	}
}

func TestALineInPiecesIsPutTogether(t *testing.T) {
	var steps []step
	for _, b := range []byte(protocol) {
		steps = append(steps, step{data: string(b)})
	}
	if err := asAdoption(t, &script{steps: steps}, Timing{}); err != nil {
		t.Fatal(err)
	}
}

func TestTheTimeThatDataTakesCountsAgainstTheLimit(t *testing.T) {
	// A writer that trickles: every byte takes a second, and the limit is five.
	var steps []step
	for _, b := range []byte(protocol) {
		steps = append(steps, step{data: string(b), took: time.Second})
	}
	err := asAdoption(t, &script{steps: steps}, Timing{LineWait: 5 * time.Second})
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "did not arrive in time") {
		t.Fatalf("%v", err)
	}
}

func TestACancelledContextEndsTheWait(t *testing.T) {
	ctx, cancel := context.WithCancel(bg)
	cancel()
	r := &script{}
	_, err := ForOpening(r).Passphrase(ctx, software.Purpose{Role: software.KeyFile})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestAReaderThatFailsMidwayIsRefusedWithoutTheBytes(t *testing.T) {
	boom := errors.New("descriptor failed")
	r := &script{steps: []step{{data: exportPass + "\n"}, {err: boom}}}
	err := asAdoption(t, r, Timing{})
	if !errors.Is(err, software.ErrPassphrase) || !errors.Is(err, boom) || strings.Contains(err.Error(), exportPass) {
		t.Fatalf("%v", err)
	}
}

// Point 10 (a): a byte order mark at the start of any line, of either protocol, is refused by name.
func TestAByteOrderMarkAtTheStartOfAnyLineIsRefusedByName(t *testing.T) {
	bom := "\xEF\xBB\xBF"
	for name, c := range map[string]struct{ input, want string }{
		"the line of the export":  {bom + exportPass + "\n" + newPass + "\n", "line 1 starts with a UTF-8 byte order mark"},
		"the new passphrase":      {exportPass + "\n" + bom + newPass + "\n", "line 2 starts with a UTF-8 byte order mark"},
		"an empty line of export": {bom + "\n" + newPass + "\n", "line 1 starts with a UTF-8 byte order mark"},
	} {
		err := asAdoption(t, FromReader(strings.NewReader(c.input)), Timing{})
		if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), exportPass) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := ForOpening(FromReader(strings.NewReader(bom+newPass+"\n"))).Passphrase(bg, software.Purpose{Role: software.KeyFile})
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "byte order mark") {
		t.Fatalf("an opening ceremony: %v", err)
	}
}

// Point 10 (b) and (d).
func TestTheDefaultSurplusWaitIsOneSecondAndAnUnprotectedExportGivesNoLine(t *testing.T) {
	if DefaultSurplusWait != time.Second {
		t.Fatalf("%v", DefaultSurplusWait)
	}
	r := &script{steps: []step{{data: "\n" + newPass + "\n"}}}
	s := ForAdoption(r, false)
	if _, err := s.Passphrase(bg, software.Purpose{Role: software.Import}); !errors.Is(err, ErrProtocol) ||
		!strings.Contains(err.Error(), "not protected") {
		t.Fatalf("an ask for the export that has none: %v", err)
	}
	if got, err := s.Passphrase(bg, software.Purpose{Role: software.Choose}); err != nil || string(got) != newPass {
		t.Fatalf("%q, %v", got, err)
	}
	if last := r.asked[len(r.asked)-1]; last != time.Second {
		t.Fatalf("the surplus wait was %v", last)
	}
}

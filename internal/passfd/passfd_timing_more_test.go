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

// Tests of the waits of the descriptor source with a scripted Reader: no clock is read and nothing
// waits. Every name starts with pft.

// pftStep is one answer of the scripted reader: data and what the call "took", or an error. A
// timeout step takes the whole wait that it was given.
type pftStep struct {
	data string
	took time.Duration
	err  error
	hook func() // runs inside the call, before it answers
}

type pftScript struct {
	steps []pftStep
	asked []time.Duration
}

func (s *pftScript) ReadWithin(p []byte, max time.Duration) (int, time.Duration, error) {
	s.asked = append(s.asked, max)
	if len(s.steps) == 0 {
		return 0, max, ErrTimeout // the writer is silent and keeps its end open
	}
	st := s.steps[0]
	s.steps = s.steps[1:]
	if st.hook != nil {
		st.hook()
	}
	if errors.Is(st.err, ErrTimeout) {
		return 0, max, ErrTimeout
	}
	n := copy(p, st.data)
	if n < len(st.data) {
		s.steps = append([]pftStep{{data: st.data[n:], took: st.took, err: st.err}}, s.steps...)
		return n, st.took, nil
	}
	return n, st.took, st.err
}

const (
	pftS = time.Second
	pftM = time.Millisecond
)

// pftLines is the input of a protected adoption: the export passphrase and the new passphrase.
var pftLines = pfExport + "\n" + pfNew + "\n"

func pftAdopt(r Reader, tm Timing) (imp, cho []byte, err error) {
	s := ForAdoption(r, true).WithTiming(tm)
	if imp, err = s.Passphrase(bg, software.Purpose{Role: software.Import}); err != nil {
		return nil, nil, err
	}
	cho, err = s.Passphrase(bg, software.Purpose{Role: software.Choose})
	return imp, cho, err
}

func TestPftTheDefaultsAreTheDocumentedOnes(t *testing.T) {
	if DefaultLineWait != 30*time.Second || DefaultSurplusWait != time.Second || DefaultTick != time.Second {
		t.Fatalf("the defaults are %v, %v and %v", DefaultLineWait, DefaultSurplusWait, DefaultTick)
	}
	for name, tm := range map[string]Timing{"the zero Timing": {}, "negative fields": {LineWait: -1, SurplusWait: -1, Tick: -1}} {
		r := &pftScript{steps: []pftStep{{data: pftLines}}}
		if _, _, err := pftAdopt(r, tm); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(r.asked) != 2 || r.asked[0] != DefaultTick || r.asked[1] != DefaultSurplusWait {
			t.Errorf("%s: the waits asked were %v, want the tick then the surplus wait", name, r.asked)
		}
	}
	// A source made without WithTiming has the defaults too.
	r := &pftScript{steps: []pftStep{{data: pftLines}}}
	s := ForAdoption(r, true)
	if _, err := s.Passphrase(bg, software.Purpose{Role: software.Import}); err != nil || r.asked[0] != DefaultTick {
		t.Fatalf("%v, %v", err, r.asked)
	}
	// One field set leaves the others at their defaults.
	r = &pftScript{steps: []pftStep{{data: pftLines}}}
	if _, _, err := pftAdopt(r, Timing{SurplusWait: 7 * pftM}); err != nil || r.asked[0] != DefaultTick || r.asked[1] != 7*pftM {
		t.Fatalf("%v, %v", err, r.asked)
	}
}

// A writer that keeps its end open after the last line: accepted after exactly one surplus wait.
func TestPftAWriterThatNeverClosesAfterTheLastLineIsAcceptedAfterOneSurplusWait(t *testing.T) {
	for name, steps := range map[string][]pftStep{
		"all at once":        {{data: pftLines}},
		"in two pieces":      {{data: pftLines[:7]}, {data: pftLines[7:]}},
		"a line at a time":   {{data: pfExport + "\n"}, {data: pfNew + "\n"}},
		"one byte at a time": pftBytes(pftLines, 0),
	} {
		r := &pftScript{steps: steps}
		imp, cho, err := pftAdopt(r, Timing{LineWait: 10 * pftS, SurplusWait: 3 * pftM, Tick: pftS})
		if err != nil || string(imp) != pfExport || string(cho) != pfNew {
			t.Errorf("%s: %q %q %v", name, imp, cho, err)
			continue
		}
		var surplus int
		for _, a := range r.asked {
			if a == 3*pftM {
				surplus++
			}
		}
		if surplus != 1 || r.asked[len(r.asked)-1] != 3*pftM {
			t.Errorf("%s: the waits were %v: want exactly one surplus wait, the last call", name, r.asked)
		}
		if len(r.steps) != 0 {
			t.Errorf("%s: the script was not read to its end", name)
		}
	}
}

func pftBytes(text string, took time.Duration) []pftStep {
	var out []pftStep
	for i := 0; i < len(text); i++ {
		out = append(out, pftStep{data: text[i : i+1], took: took})
	}
	return out
}

func TestPftSurplusIsRefusedWhenItArrivesInTheWaitOrWithTheData(t *testing.T) {
	for name, tc := range map[string]struct {
		steps []pftStep
		calls int
	}{
		"one byte in the wait":            {[]pftStep{{data: pftLines}, {data: "x"}}, 2},
		"an empty line in the wait":       {[]pftStep{{data: pftLines}, {data: "\n"}}, 2},
		"a line in the wait":              {[]pftStep{{data: pftLines}, {data: pfNew + "\n"}}, 2},
		"a carriage return in the wait":   {[]pftStep{{data: pftLines}, {data: "\r\n"}}, 2},
		"a NUL in the wait":               {[]pftStep{{data: pftLines}, {data: "\x00"}}, 2},
		"with the data, no wait at all":   {[]pftStep{{data: pftLines + "x"}}, 1},
		"with the data, a line feed":      {[]pftStep{{data: pftLines + "\n"}}, 1},
		"with the data, then the end":     {[]pftStep{{data: pftLines + "x"}, {err: io.EOF}}, 1},
		"after a first piece of the line": {[]pftStep{{data: pfExport + "\n"}, {data: pfNew + "\nx"}}, 2},
	} {
		r := &pftScript{steps: tc.steps}
		_, _, err := pftAdopt(r, Timing{})
		if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "something follows line 2") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		pfNoLeak(t, name, err, pfExport, pfNew)
		if len(r.asked) != tc.calls {
			t.Errorf("%s: %d reads, want %d", name, len(r.asked), tc.calls)
		}
	}
}

func TestPftTheEndOfTheInputOrSilenceAfterTheLastLineIsAcceptedAndAFailureIsNot(t *testing.T) {
	boom := errors.New("descriptor went away")
	for name, steps := range map[string][]pftStep{
		"the end of the input": {{data: pftLines}, {err: io.EOF}},
		"silence":              {{data: pftLines}, {err: ErrTimeout}},
		"data with the end":    {{data: pftLines, err: io.EOF}},
	} {
		if _, _, err := pftAdopt(&pftScript{steps: steps}, Timing{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A failing read in the surplus wait is a refusal, with the cause and no line.
	_, _, err := pftAdopt(&pftScript{steps: []pftStep{{data: pftLines}, {err: boom}}}, Timing{})
	if !errors.Is(err, software.ErrPassphrase) || !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
	pfNoLeak(t, "surplus failure", err, pfExport, pfNew)
}

// A line that does not arrive: refused with its number after exactly the line wait, in slices of the
// tick and of what is left.
func TestPftAMissingLineIsRefusedAfterTheLineWaitNamingTheLine(t *testing.T) {
	tm := Timing{LineWait: 10 * pftS, Tick: 3 * pftS, SurplusWait: pftM}
	cases := []struct {
		name  string
		steps []pftStep
		want  string
		asked []time.Duration
	}{
		{"nothing at all", nil, "line 1 did not arrive in time", []time.Duration{3 * pftS, 3 * pftS, 3 * pftS, pftS}},
		{"the first line only", []pftStep{{data: pfExport + "\n"}}, "line 2 did not arrive in time", []time.Duration{3 * pftS, 3 * pftS, 3 * pftS, 3 * pftS, pftS}},
		{"half of the second line", []pftStep{{data: pfExport + "\n" + pfNew[:5]}}, "line 2 did not arrive in time", []time.Duration{3 * pftS, 3 * pftS, 3 * pftS, 3 * pftS, pftS}},
	}
	for _, tc := range cases {
		r := &pftScript{steps: tc.steps}
		_, _, err := pftAdopt(r, tm)
		if !errors.Is(err, ErrProtocol) || !errors.Is(err, software.ErrPassphrase) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		pfNoLeak(t, tc.name, err, pfExport, pfNew, pfNew[:5])
		if len(r.asked) != len(tc.asked) {
			t.Errorf("%s: the waits were %v, want %v", tc.name, r.asked, tc.asked)
			continue
		}
		for i := range tc.asked {
			if r.asked[i] != tc.asked[i] {
				t.Errorf("%s: the waits were %v, want %v", tc.name, r.asked, tc.asked)
				break
			}
		}
	}
	// The same for the opening protocol, and the refusal is kept for every later ask.
	s := ForOpening(&pftScript{}).WithTiming(tm)
	_, err := s.Passphrase(bg, software.Purpose{Role: software.KeyFile})
	if err == nil || !strings.Contains(err.Error(), "line 1 did not arrive in time") {
		t.Fatalf("%v", err)
	}
	if _, err2 := s.Passphrase(bg, software.Purpose{Role: software.KeyFile}); err2 == nil || err2.Error() != err.Error() {
		t.Fatalf("the refusal is not kept: %v", err2)
	}
}

// The time that data takes counts against the one line wait, for all the lines together.
func TestPftTheLineWaitIsOneTotalForAllTheLinesAndTricklingFastEnoughIsAccepted(t *testing.T) {
	tm := Timing{LineWait: 30 * pftS, Tick: pftS, SurplusWait: pftM}
	// Fast enough: a millisecond a byte.
	imp, cho, err := pftAdopt(&pftScript{steps: pftBytes(pftLines, pftM)}, tm)
	if err != nil || string(imp) != pfExport || string(cho) != pfNew {
		t.Fatalf("%q %q %v", imp, cho, err)
	}
	// A second a byte: the first line (19 bytes and its line feed) arrives in time and the second does
	// not: the total is spent in the middle of the second line.
	_, _, err = pftAdopt(&pftScript{steps: pftBytes(pftLines, pftS)}, tm)
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "line 2 did not arrive in time") {
		t.Fatalf("%v", err)
	}
	pfNoLeak(t, "trickle", err, pfExport, pfNew)
}

func TestPftTheEndOfTheInputInTheMiddleOfAnythingIsNamedByLine(t *testing.T) {
	for name, tc := range map[string]struct {
		steps []pftStep
		want  string
	}{
		"before anything":              {[]pftStep{{err: io.EOF}}, "line 1 is missing"},
		"in the middle of line 1":      {[]pftStep{{data: pfExport[:5]}, {err: io.EOF}}, "line 1 does not end with a line feed"},
		"after line 1":                 {[]pftStep{{data: pfExport + "\n"}, {err: io.EOF}}, "line 2 is missing"},
		"in the middle of line 2":      {[]pftStep{{data: pfExport + "\n" + pfNew[:5]}, {err: io.EOF}}, "line 2 does not end with a line feed"},
		"data with the end, line 1":    {[]pftStep{{data: pfExport[:5], err: io.EOF}}, "line 1 does not end with a line feed"},
		"data with the end, no line 2": {[]pftStep{{data: pfExport + "\n", err: io.EOF}}, "line 2 is missing"},
	} {
		_, _, err := pftAdopt(&pftScript{steps: tc.steps}, Timing{})
		if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
			continue
		}
		pfNoLeak(t, name, err, pfExport, pfNew, pfExport[:5], pfNew[:5])
	}
}

func TestPftAReaderThatGivesNothingIsGivenUpAfterOneHundredEmptyReads(t *testing.T) {
	empty := func(n int) []pftStep {
		out := make([]pftStep, n)
		for i := range out {
			out[i] = pftStep{} // no data, no error
		}
		return out
	}
	// 99 empty reads and then the data: accepted. 100 in a row: refused.
	if _, _, err := pftAdopt(&pftScript{steps: append(empty(99), pftStep{data: pftLines})}, Timing{}); err != nil {
		t.Fatalf("99 empty reads: %v", err)
	}
	_, _, err := pftAdopt(&pftScript{steps: append(empty(100), pftStep{data: pftLines})}, Timing{})
	if !errors.Is(err, software.ErrPassphrase) || !strings.Contains(err.Error(), "gives nothing") {
		t.Fatalf("100 empty reads: %v", err)
	}
	// An empty read between two good ones resets the count.
	steps := append(empty(60), pftStep{data: pfExport + "\n"})
	steps = append(steps, empty(60)...)
	steps = append(steps, pftStep{data: pfNew + "\n"})
	if _, _, err := pftAdopt(&pftScript{steps: steps}, Timing{}); err != nil {
		t.Fatalf("empty reads that are not in a row: %v", err)
	}
}

func TestPftAReaderThatFailsMidwayIsRefusedWithTheCauseAndNoLine(t *testing.T) {
	boom := errors.New("descriptor went away")
	for _, cut := range []int{0, 1, len(pfExport), len(pfExport) + 1, len(pfExport) + 5} {
		r := &pftScript{steps: []pftStep{{data: pftLines[:cut]}, {err: boom}}}
		if cut == 0 {
			r.steps = r.steps[1:]
		}
		_, _, err := pftAdopt(r, Timing{})
		if !errors.Is(err, software.ErrPassphrase) || !errors.Is(err, boom) {
			t.Errorf("cut at %d: %v", cut, err)
			continue
		}
		pfNoLeak(t, "failing reader", err, pfExport, pfNew)
	}
}

// A context that ends between two reads ends the wait with its error; the failure is kept, so a
// later ask with a live context gets it again and the descriptor is not read any more.
func TestPftAContextThatEndsBetweenReadsEndsTheWaitAndTheFailureIsKept(t *testing.T) {
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	r := &pftScript{steps: []pftStep{{data: pfExport + "\n", hook: cancel}, {data: pfNew + "\n"}}}
	s := ForAdoption(r, true)
	_, err := s.Passphrase(ctx, software.Purpose{Role: software.Import})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	calls := len(r.asked)
	for _, role := range []software.Role{software.Import, software.Choose} {
		if _, err := s.Passphrase(bg, software.Purpose{Role: role}); !errors.Is(err, context.Canceled) {
			t.Errorf("a later ask of role %d with a live context: %v", role, err)
		}
	}
	if len(r.asked) != calls {
		t.Fatal("the descriptor was read again after a failure")
	}
	// The context that ended before the first ask reads nothing.
	r2 := &pftScript{steps: []pftStep{{data: pftLines}}}
	cctx, ccancel := context.WithCancel(bg)
	ccancel()
	if _, err := ForAdoption(r2, true).Passphrase(cctx, software.Purpose{Role: software.Import}); !errors.Is(err, context.Canceled) || len(r2.asked) != 0 {
		t.Fatalf("%v, %d reads", err, len(r2.asked))
	}
}

// The bound: a read that fills the buffer is not followed by a surplus wait.
func TestPftAFullBufferIsRefusedWithNoSurplusWait(t *testing.T) {
	big := strings.Repeat("x", 100000)
	r := &pftScript{steps: []pftStep{{data: big}}}
	_, err := ForOpening(r).WithTiming(Timing{SurplusWait: 7 * pftM}).Passphrase(bg, software.Purpose{Role: software.KeyFile})
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("%v", err)
	}
	for _, a := range r.asked {
		if a == 7*pftM {
			t.Fatalf("a surplus wait after a full buffer: %v", r.asked)
		}
	}
}

// FromReader cannot wait with a limit. After the last line the source asks the reader once more, for
// surplus, with no limit: it blocks as long as the reader blocks, the context is not looked at while it
// does, and the end of the input or bytes then decide. The test holds that with a reader that is
// released by the test, not by a clock.
func TestPftFromReaderBlocksInTheSurplusReadAndAnswersWhenItIsReleased(t *testing.T) {
	for name, tc := range map[string]struct {
		after   func() (int, error) // what the second read returns when released
		wantErr string
	}{
		"the end of the input": {func() (int, error) { return 0, io.EOF }, ""},
		"surplus":              {func() (int, error) { return 1, nil }, "something follows line 1"},
	} {
		asked := make(chan struct{})
		release := make(chan struct{})
		var reads int
		r := readerFunc(func(p []byte) (int, error) {
			reads++
			if reads == 1 {
				return copy(p, pfNew+"\n"), nil
			}
			close(asked)
			<-release
			n, err := tc.after()
			if n > 0 {
				p[0] = 'x'
			}
			return n, err
		})
		type res struct {
			pass []byte
			err  error
		}
		out := make(chan res, 1)
		ctx, cancel := context.WithCancel(bg)
		go func() {
			pass, err := ForOpening(FromReader(r)).Passphrase(ctx, software.Purpose{Role: software.KeyFile})
			out <- res{pass, err}
		}()
		select {
		case <-asked:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: the source did not ask for surplus", name)
		}
		cancel() // the context ends while the read blocks: the source cannot see it
		select {
		case <-out:
			t.Fatalf("%s: the source answered while the read was blocked", name)
		default:
		}
		close(release)
		select {
		case o := <-out:
			if tc.wantErr == "" {
				// The context ended while the source was blocked, and nothing looks at it afterwards:
				// the answer is the line, accepted.
				if o.err != nil || string(o.pass) != pfNew {
					t.Errorf("%s: %q, %v", name, o.pass, o.err)
				}
			} else if o.err == nil || !strings.Contains(o.err.Error(), tc.wantErr) {
				t.Errorf("%s: %q, %v", name, o.pass, o.err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: the source did not answer after the release", name)
		}
	}
}

func TestPftFromReaderOfNothingIsAnEmptyInput(t *testing.T) {
	_, err := ForOpening(FromReader(nil)).Passphrase(bg, software.Purpose{Role: software.KeyFile})
	if !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), "line 1 is missing") {
		t.Fatalf("%v", err)
	}
	in := ReaderInput(strings.NewReader(pfNew + "\n"))
	got, err := ForOpening(in).Passphrase(bg, software.Purpose{Role: software.KeyFile})
	if err != nil || string(got) != pfNew {
		t.Fatalf("%q, %v", got, err)
	}
	if err := in.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReaderInput(nil).Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("%v", err)
	}
}

package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/prompt"
)

// A and D: a context that ends, a console that breaks, and a seam that panics, each at every step that it can be reached.

// qsTicks counts what the seams of a run do, and ends the context or breaks a seam at the nth time of one kind.
type qsTicks struct {
	mu     sync.Mutex
	counts map[string]int
	kind   string
	at     int
	hit    func()
}

func (k *qsTicks) tick(kind string) {
	k.mu.Lock()
	k.counts[kind]++
	fire := k.kind == kind && k.counts[kind] == k.at
	k.mu.Unlock()
	if fire && k.hit != nil {
		k.hit()
	}
}

func (k *qsTicks) total(kind string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.counts[kind]
}

// qsSample is the times to cut at, out of total: the first six, every fourth after them, and the last three, so that every
// step of a long run is reached without a hundred runs of it.
func qsSample(total int) []int {
	var out []int
	for n := 1; n <= total; n++ {
		if n <= 6 || n%4 == 0 || n > total-3 {
			out = append(out, n)
		}
	}
	return out
}

// qsKinds are the seams that are counted: the folders that the run opens, the clock, the standard input, the asks of the
// source, the lines of the console, the opening of the store, and (a direct apply) the changing calls of the bundle.
var qsKinds = []string{"open", "now", "read", "ask", "line", "store", "write"}

type qsTickReader struct {
	in   io.Reader
	tick func()
}

func (r *qsTickReader) Read(p []byte) (int, error) { r.tick(); return r.in.Read(p) }

type qsTickWriter struct {
	out  io.Writer
	tick func() error
}

func (w *qsTickWriter) Write(p []byte) (int, error) {
	if err := w.tick(); err != nil {
		return 0, err
	}
	return w.out.Write(p)
}

// wire counts the seams of the rig in k, a context that k ends at its time, and the retries that make every step reachable.
func (q *qsRig) wire(k *qsTicks) {
	ctx, cancel := context.WithCancel(context.Background())
	q.ctx, q.cancel = ctx, cancel
	q.t.Cleanup(cancel)
	k.hit = cancel
	q.bundle.r.openHook = func(string) { k.tick("open") }
	q.bundle.r.hook = func(int, string) { k.tick("write") }
	q.src.onAsk = func() { k.tick("ask") }
	q.src.imports = []arAns{{pass: "wrong one number one"}, {pass: mgExportPass}}
	if !q.protect {
		q.src.imports = nil
	}
	q.src.chooses = []arAns{{err: prompt.ErrMismatch}, {pass: mgNewPass}}
	q.edit = func(in *ceremony.RunIn) {
		now := in.Env.Now
		in.Env.Now = func() (t time.Time) { k.tick("now"); return now() }
		in.Env.In = &qsTickReader{in: in.Env.In, tick: func() { k.tick("read") }}
		in.Env.Out = ceremony.NewConsole(&qsTickWriter{out: q.console, tick: func() error { k.tick("line"); return nil }}, &bytes.Buffer{})
		open := in.OpenAdoptStore
		in.OpenAdoptStore = func(a, b string, s software.PassphraseSource) (ceremony.AdoptRunStore, error) {
			k.tick("store")
			return open(a, b, s)
		}
	}
}

// A context that ends at any step of the run, from the first folder it opens to the plan folder of a direct apply, is an
// error with nothing written but the plan folder, or the run goes on to the end because the context ended after its last
// look: nothing else.
func TestQsAContextThatEndsAtEachStepEndsTheRunWithNothingWrittenAndEverythingLetGo(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, protect := range []bool{true, false} {
			t.Run(fmt.Sprintf("saved %v protected %v", saved, protect), func(t *testing.T) {
				count := qsNew(t, saved, protect)
				ks := &qsTicks{counts: map[string]int{}}
				count.wire(ks)
				r := count.run()
				if r.err != nil || r.pan != nil {
					t.Fatalf("the counting run: %v %v", r.err, r.pan)
				}
				r.got.Release()
				totals := map[string]int{}
				for _, kind := range qsKinds {
					totals[kind] = ks.total(kind)
				}
				if totals["open"] == 0 || totals["now"] == 0 || totals["read"] == 0 || totals["line"] == 0 || totals["store"] != 1 {
					t.Fatalf("the seams were not reached: %v", totals)
				}
				ended := 0
				for _, kind := range qsKinds {
					for _, n := range qsSample(totals[kind]) {
						q := qsNew(t, saved, protect)
						k := &qsTicks{counts: map[string]int{}, kind: kind, at: n}
						q.wire(k)
						q.snap()
						r := q.run()
						what := fmt.Sprintf("a context that ends at %s %d of %d", kind, n, totals[kind])
						if r.pan != nil {
							t.Fatalf("%s: a panic came through: %v", what, r.pan)
						}
						if r.err == nil {
							// the context ended after the last look at it: the run is whole, and the caller lets it go
							if r.got == nil {
								t.Fatalf("%s: neither a value nor an error", what)
							}
							r.got.Release()
							continue
						}
						ended++
						if saved || kind != "write" {
							if saved {
								q.nothingWritten(what)
							} else {
								q.folderOnly(what)
							}
						} else {
							q.folderOnly(what)
						}
						q.released(r, what)
						if code, _ := qsCode(r.err); code != 1 {
							t.Errorf("%s: exit code %d (%v), want 1", what, code, r.err)
						}
						if !pfPrintable(r.err.Error()) || strings.Contains(r.err.Error(), "\n") {
							t.Errorf("%s: the text is not one printable line: %q", what, r.err)
						}
					}
				}
				t.Logf("seams %v, runs that ended with an error: %d", totals, ended)
				if ended < len(qsSample(totals["open"])) {
					t.Errorf("only %d of the cuts ended the run: %v", ended, totals)
				}
			})
		}
	}
}

// A console that breaks at any line of a run, the lines of a retry among them, is found before anything is written, and
// everything is let go.
func TestQsAConsoleThatBreaksAtAnyLineIsFoundBeforeAnythingIsWritten(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, panics := range []bool{false, true} {
			t.Run(fmt.Sprintf("saved %v panics %v", saved, panics), func(t *testing.T) {
				// run makes the run with a console that breaks at line n (never, for 0) and tells the lines printed
				// before the first ask and in all
				run := func(n int) (q *qsRig, r *qsRun, beforeAsks, lines int) {
					q = qsNew(t, saved, true)
					q.src.imports = []arAns{{pass: "wrong one number one"}, {pass: mgExportPass}}
					q.src.chooses = []arAns{{err: prompt.ErrMismatch}, {pass: mgNewPass}}
					count := 0
					q.src.onAsk = func() {
						if beforeAsks == 0 {
							beforeAsks = count
						}
					}
					w := &qsTickWriter{out: q.console, tick: func() error {
						count++
						if count == n {
							if panics {
								panic("test: the console fails")
							}
							return errors.New("test: the console fails")
						}
						return nil
					}}
					q.edit = func(in *ceremony.RunIn) { in.Env.Out = ceremony.NewConsole(w, &bytes.Buffer{}) }
					q.snap()
					r = q.run()
					return q, r, beforeAsks, count
				}
				q0, r0, beforeAsks, lines := run(0)
				if r0.err != nil {
					t.Fatal(r0.err)
				}
				r0.got.Release()
				_ = q0
				if beforeAsks < 5 || lines < beforeAsks+2 {
					t.Fatalf("the console was written to %d times, %d before the first ask", lines, beforeAsks)
				}
				for n := 1; n <= lines; n++ {
					q, r, _, _ := run(n)
					what := fmt.Sprintf("a console that breaks at line %d of %d", n, lines)
					if r.pan != nil {
						t.Fatalf("%s: a panic came through: %v", what, r.pan)
					}
					if r.err == nil {
						t.Fatalf("%s: the run went on", what)
					}
					if code, _ := qsCode(r.err); code != 1 || errors.Is(r.err, ceremony.ErrNotConfirmed) {
						t.Errorf("%s: exit code %d (%v), want 1 and not a refusal of the confirmation", what, code, r.err)
					}
					// a console that broke before the person was asked is found before the person is asked
					if n <= beforeAsks && strings.Contains(q.ev.all(), "ask-") {
						t.Errorf("%s: the person was asked for passphrases that the run could not go on with: %s", what, q.ev.all())
					}
					q.nothingWritten(what)
					q.released(r, what)
					if !strings.Contains(r.err.Error(), "nothing was written") {
						t.Errorf("%s: the text does not say that nothing was written: %v", what, r.err)
					}
				}
			})
		}
	}
}

// A panic of a seam that the run does not guard comes through, and by then the run has let go what it held; a seam that the run
// guards (the opening of the store, its answer about its source, the clock, the description of the program and the
// console) is an error, with the same release.
func TestQsAPanicOfEachSeamLetsEverythingGoAndWritesNothing(t *testing.T) {
	type seam struct {
		name  string
		only  string
		setup func(q *qsRig)
		// through says that the panic is the caller's to see; otherwise the run turns it into an error
		through bool
	}
	seams := []seam{
		{"the source at the exported file", "protected", func(q *qsRig) {
			q.src.onAsk = func() { panic("test: the source fails") }
		}, true},
		{"the source at the new passphrase after a good exported file", "protected", func(q *qsRig) {
			q.src.onAsk = func() {
				if len(q.src.imports) == 0 {
					panic("test: the source fails")
				}
			}
		}, true},
		{"the source at a retry", "protected", func(q *qsRig) {
			q.src.imports = []arAns{{pass: "wrong one number one"}, {pass: mgExportPass}}
			n := 0
			q.src.onAsk = func() {
				if n++; n == 2 {
					panic("test: the source fails")
				}
			}
		}, true},
		{"the standard input", "", func(q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				in.Env.In = &qsTickReader{in: in.Env.In, tick: func() { panic("test: the input fails") }}
			}
		}, true},
		{"the opening of the store", "", func(q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				in.OpenAdoptStore = func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
					panic("test: the store fails to open")
				}
			}
		}, false},
		{"the clock", "", func(q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				n := 0
				now := in.Env.Now
				in.Env.Now = func() (t time.Time) {
					if n++; n == 4 {
						panic("test: the clock fails")
					}
					return now()
				}
			}
		}, false},
		{"the description of the program", "saved", func(q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				in.Env.Self = func() (p buildinfo.Program, err error) { panic("test: the program fails") }
			}
		}, false},
		{"the console", "", func(q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				in.Env.Out = ceremony.NewConsole(&qsTickWriter{out: q.console, tick: func() error { panic("test: the console fails") }}, &bytes.Buffer{})
			}
		}, false},
	}
	for _, s := range seams {
		for _, saved := range []bool{true, false} {
			for _, protect := range []bool{true, false} {
				if s.only == "protected" && !protect || s.only == "saved" && !saved {
					continue
				}
				t.Run(fmt.Sprintf("%s/saved %v/protected %v", s.name, saved, protect), func(t *testing.T) {
					q := qsNew(t, saved, protect)
					s.setup(q)
					q.snap()
					r := q.run()
					switch {
					case s.through && r.pan == nil:
						t.Fatalf("the panic did not come through: %v", r.err)
					case !s.through && (r.pan != nil || r.err == nil):
						t.Fatalf("the panic was not turned into an error: %v %v", r.pan, r.err)
					}
					if r.held == nil {
						t.Fatal("the run holds nothing to look into")
					}
					q.nothingWritten(s.name)
					q.released(r, s.name)
					if q.store.closed > 1 {
						t.Errorf("the store was closed %d times", q.store.closed)
					}
				})
			}
		}
	}
}

// A panic at each folder that the run opens (the places where it reads the bundle, the first and the last judgement
// of its state among them) comes through, and what the run holds by then is let go.
func TestQsAPanicAtEachFolderThatTheRunOpensLetsEverythingGo(t *testing.T) {
	for _, saved := range []bool{true, false} {
		t.Run(fmt.Sprintf("saved %v", saved), func(t *testing.T) {
			count := qsNew(t, saved, true)
			ks := &qsTicks{counts: map[string]int{}}
			count.wire(ks)
			r := count.run()
			if r.err != nil {
				t.Fatal(r.err)
			}
			r.got.Release()
			total := ks.total("open")
			if total < 6 {
				t.Fatalf("the run opened %d folders only", total)
			}
			through := 0
			for _, n := range qsSample(total) {
				q := qsNew(t, saved, true)
				k := &qsTicks{counts: map[string]int{}, kind: "open", at: n}
				q.wire(k)
				k.hit = func() { panic("test: the file system fails") }
				q.snap()
				r := q.run()
				what := fmt.Sprintf("a panic at folder %d of %d", n, total)
				if r.pan == nil {
					if r.err == nil {
						t.Fatalf("%s: the run went on", what)
					}
					continue
				}
				through++
				if r.held == nil {
					t.Fatalf("%s: the run holds nothing to look into", what)
				}
				if saved {
					q.nothingWritten(what)
				} else {
					q.folderOnly(what)
				}
				q.released(r, what)
			}
			if through == 0 {
				t.Error("no panic came through: the test reached no seam that is not guarded")
			}
		})
	}
}

// Release is for the caller that does not go on: once, twice, and from two goroutines at once (run with the race detector), the
// store is closed once, the verified plan is wiped and the session is closed. A value that holds nothing is released
// too.
func TestQsReleaseIsIdempotentAndSafeFromTwoGoroutines(t *testing.T) {
	q := qsNew(t, true, true)
	r := q.run()
	if r.err != nil {
		t.Fatal(r.err)
	}
	p := r.got
	if q.store.closed != 0 {
		t.Fatal("the store was closed by the run that went on")
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.Release()
			_ = p.Plan()
		}()
	}
	wg.Wait()
	p.Release()
	p.Release()
	if q.store.closed != 1 || !arWiped(p) || !qsClosed(p.Session) {
		t.Errorf("store closed %d, wiped %v, session closed %v", q.store.closed, arWiped(p), qsClosed(p.Session))
	}
	var nilPrep *ceremony.PreparedAdoption
	nilPrep.Release()
	if nilPrep.Plan() != nil {
		t.Error("a nil value gives a plan")
	}
	empty := &ceremony.PreparedAdoption{}
	empty.Release()
	empty.Release()
	if empty.Plan() != nil {
		t.Error("a value that holds nothing gives a plan")
	}
}

// What the run returns an error with has been let go by the run itself, so that the caller that releases it again changes
// nothing, also from two goroutines.
func TestQsReleaseAfterAFailureChangesNothingMore(t *testing.T) {
	q := qsNew(t, false, true)
	q.src.imports = []arAns{{pass: "wrong one number one"}, {pass: "wrong one number two"}, {pass: "wrong one number three"}}
	r := q.run()
	if r.err == nil || r.held == nil {
		t.Fatalf("%v", r.err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.held.Release() }()
	}
	wg.Wait()
	q.released(r, "a failure released again")
}

// A store whose Close panics: the verified plan is wiped, the session is closed and cleared whatever the store does, and the
// panic is passed on afterwards.
func TestQsAStoreThatPanicsInCloseStillClosesTheSession(t *testing.T) {
	for _, saved := range []bool{true, false} {
		q := qsNew(t, saved, false)
		q.store2.panicClose = true
		q.src.chooses = []arAns{{err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}}
		q.snap()
		r := q.run()
		if r.pan == nil {
			t.Fatalf("saved %v: the panic of the store did not come through: %v", saved, r.err)
		}
		if r.held == nil || r.held.Session == nil || r.held.Verified == nil {
			t.Fatal("nothing was held")
		}
		if !qsClosed(r.held.Session) || !arWiped(r.held) {
			t.Errorf("saved %v: the session closed %v, the verified plan wiped %v", saved, qsClosed(r.held.Session), arWiped(r.held))
		}
		if q.store.closed != 1 {
			t.Errorf("saved %v: the store was closed %d times", saved, q.store.closed)
		}
		// a second release does nothing, and does not panic again
		r.held.Release()
		if q.store.closed != 1 {
			t.Errorf("saved %v: the second release closed the store again", saved)
		}
	}
}

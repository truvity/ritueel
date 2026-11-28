package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
)

// G: the first apply of a test root is what it was before the run of an adoption was added to the same file.

// The run that is dispatched takes the plan of an adoption to the run of an adoption and never to the first apply of a test
// root: the key store of a test root is not opened, and the person is asked for the passphrases of the adoption.
func TestQsTheDispatchedRunTakesAnAdoptionPlanToTheRunOfAnAdoption(t *testing.T) {
	for _, saved := range []bool{true, false} {
		q := qsNew(t, saved, true)
		in := q.in()
		in.OpenStore = func(string, string) (ceremony.RootStore, error) {
			t.Error("the store of a test root was opened for an adoption")
			return nil, errors.New("test: not for an adoption")
		}
		_, err := ceremony.Run(context.Background(), in)
		// the store of the setup refuses to write, so the run stops at the key file: the point is that it got there
		var st *ceremony.StoppedError
		if !errors.As(err, &st) || st.Step != ceremony.StepAdoptKeyFile {
			t.Errorf("saved %v: err = %v", saved, err)
		}
		if q.ev.all() != qsDefault || errors.Is(err, ceremony.ErrNotBuilt) {
			t.Errorf("saved %v: what happened %q, err %v", saved, q.ev.all(), err)
		}
	}
}

// The run of an adoption refuses a plan of another kind at its first step (beginAs with adopt true), in words that a person
// reads, before anything is read, shown, asked or opened.
func TestQsTheRunOfAnAdoptionRefusesTheFirstApplyPlanBeforeAnything(t *testing.T) {
	for _, saved := range []bool{true, false} {
		q := qsNew(t, saved, true)
		plan := pfPlan(t, pfFiles())
		q.edit = func(in *ceremony.RunIn) { in.Plan = plan }
		q.snap()
		r := q.run()
		if r.err == nil || r.pan != nil {
			t.Fatalf("saved %v: %v %v", saved, r.err, r.pan)
		}
		if want := "the plan is not the plan of an adoption; nothing was written"; r.err.Error() != want {
			t.Errorf("saved %v: the text is %q, want %q", saved, r.err, want)
		}
		if code, reasons := qsCode(r.err); code != 1 || len(reasons) != 0 {
			t.Errorf("saved %v: exit code %d, reasons %v", saved, code, reasons)
		}
		if q.ev.all() != "" || q.console.Len() != 0 || q.opened != 0 {
			t.Errorf("saved %v: something was shown, asked or opened", saved)
		}
		q.nothingWritten("a plan of another kind")
		q.released(r, "a plan of another kind")
	}
}

// qsLineHook is a standard error that calls a function when a line that holds a word is written to it.
type qsLineHook struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	word string
	hit  func()
	done bool
}

func (w *qsLineHook) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.buf.Write(p)
	fire := !w.done && strings.Contains(string(p), w.word)
	if fire {
		w.done = true
	}
	w.mu.Unlock()
	if fire {
		w.hit()
	}
	return len(p), nil
}

// The first apply of a test root takes the time of its confirmation after the confirmation (and records it as the time of
// the confirmation): a person who takes an hour between the plan and the line, and a clock that moves an hour when the
// confirmation is printed, give a time that is not before that, a typed line in any case or with a carriage return
// and a flag alike, and the whole run still ends well.
func TestQsTheFirstApplyRecordsTheTimeOfTheConfirmationAfterTheConfirmation(t *testing.T) {
	for name, c := range map[string]struct {
		typed func(p *ceremony.PlanOut) string
		flag  bool
		by    string
	}{
		"typed in lower case":          {func(p *ceremony.PlanOut) string { return p.Prefix + "\n" }, false, "typed"},
		"typed in upper case":          {func(p *ceremony.PlanOut) string { return strings.ToUpper(p.Prefix) + "\n" }, false, "typed"},
		"typed with a carriage return": {func(p *ceremony.PlanOut) string { return p.Prefix + "\r\n" }, false, "typed"},
		"the flag":                     {nil, true, "flag"},
	} {
		t.Run(name, func(t *testing.T) {
			r := rtNew(t)
			p, f := r.plan()
			confirm := ceremony.Confirm{}
			if c.flag {
				confirm = rtFlag(p)
			} else {
				r.typed(c.typed(p))
			}
			base := pfClock.Add(time.Minute)
			var mu sync.Mutex
			jumped := false
			calls := 0
			in := r.in(p, f, confirm)
			in.Env.Now = func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				calls++
				at := base.Add(time.Duration(calls) * time.Second)
				if jumped {
					at = at.Add(time.Hour)
				}
				return at
			}
			hook := &qsLineHook{word: "confirmed", hit: func() { mu.Lock(); jumped = true; mu.Unlock() }}
			in.Env.Out = ceremony.NewConsole(hook, r.stdout)
			done, err := ceremony.Run(context.Background(), in)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			rec, _ := r.record(p.Name)
			if rec.Confirmation == nil || rec.Confirmation.By != c.by {
				t.Fatalf("confirmation = %+v, want by %s", rec.Confirmation, c.by)
			}
			confirmed, err := time.Parse(time.RFC3339, rec.Confirmation.At)
			if err != nil {
				t.Fatal(err)
			}
			if confirmed.Before(base.Add(time.Hour)) {
				t.Errorf("the time of the confirmation, %s, is before the confirmation was printed", rec.Confirmation.At)
			}
			started, _ := time.Parse(time.RFC3339, rec.StartedAt)
			if confirmed.After(started) {
				t.Errorf("confirmed %s, started %s", rec.Confirmation.At, rec.StartedAt)
			}
			if done == nil || len(done.Roots) == 0 {
				t.Errorf("done = %+v", done)
			}
		})
	}
}

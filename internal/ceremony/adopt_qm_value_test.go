package ceremony_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
)

// The value that the verification returns and the make step takes: a nil one, a zero one, one that was wiped, one that
// was used, one that a refused call used, and two calls at once.

// qmMakeIn is the input of a make step for the value, with the store, the trace and the label that are good.
func qmMakeIn(f *qmFix, v *ceremony.VerifiedAdoption, st ceremony.AdoptStore) ceremony.AdoptMakeIn {
	return ceremony.AdoptMakeIn{Env: qmAfter(f), Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: qmNewTrace()}
}

// qmWantSpent fails unless the make step refuses the value as one that was used or wiped, and asks the store nothing.
func qmWantSpent(t *testing.T, f *qmFix, v *ceremony.VerifiedAdoption, st *qmStore) {
	t.Helper()
	before := st.count("")
	_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, st))
	var mk *ceremony.MakeError
	if !errors.As(err, &mk) || mk.Step != "input" || !strings.Contains(err.Error(), "used or wiped") && !strings.Contains(err.Error(), "made already") && !strings.Contains(err.Error(), "no verified plan") {
		t.Errorf("the value is not refused as spent: %v", err)
	}
	if st.count("") != before {
		t.Errorf("the store was asked by a call that was refused: %v", st.calls)
	}
}

func TestQmAVerifiedValueIsMadeOnceAndAnythingElseIsRefusedWithNothingWritten(t *testing.T) {
	f := qmDefault(t)
	var nilCtx context.Context
	type tryCase struct {
		name string
		run  func(t *testing.T, w *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error)
		want string // a word of the refusal
	}
	cases := []tryCase{
		{"a nil value", func(*testing.T, *qmWorld, *qmStore) (*ceremony.VerifiedAdoption, error) {
			_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, nil, nil))
			return nil, err
		}, "no verified plan"},
		{"a zero value", func(_ *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := &ceremony.VerifiedAdoption{}
			_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, st))
			return v, err
		}, "no verified plan"},
		{"a value that was wiped", func(t *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			v.Wipe()
			v.Wipe() // twice is safe
			_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, st))
			return v, err
		}, "used or wiped"},
		{"a value for another label", func(t *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			in := qmMakeIn(f, v, st)
			in.Label = "B"
			_, err := ceremony.MakeAdoption(context.Background(), in)
			return v, err
		}, "label"},
		{"no store", func(t *testing.T, _ *qmWorld, _ *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, nil))
			return v, err
		}, "no key store"},
		{"a store that is a nil pointer", func(t *testing.T, _ *qmWorld, _ *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			var none *qmStore
			_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, none))
			return v, err
		}, "no key store"},
		{"no trace", func(t *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			in := qmMakeIn(f, v, st)
			in.Trace = nil
			_, err := ceremony.MakeAdoption(context.Background(), in)
			return v, err
		}, "journals"},
		{"no context", func(t *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			_, err := ceremony.MakeAdoption(nilCtx, qmMakeIn(f, v, st))
			return v, err
		}, "no context"},
		{"a context that has ended", func(t *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_, err := ceremony.MakeAdoption(ctx, qmMakeIn(f, v, st))
			return v, err
		}, "canceled"},
		{"a clock that is behind the plan", func(t *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			in := qmMakeIn(f, v, st)
			in.Env = qmClock(f.plan.Time.Add(-time.Second))
			_, err := ceremony.MakeAdoption(context.Background(), in)
			return v, err
		}, "before the ceremony time"},
		{"no clock", func(t *testing.T, _ *qmWorld, st *qmStore) (*ceremony.VerifiedAdoption, error) {
			v := f.mustVerify(t)
			in := qmMakeIn(f, v, st)
			in.Env = ceremony.Env{}
			_, err := ceremony.MakeAdoption(context.Background(), in)
			return v, err
		}, "clock"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := qmMakeWorld(t, f)
			st := qmNewStore(t, w, f)
			before := qmSnap(t, w.parent)
			v, err := c.run(t, w, st)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(c.want)) {
				t.Fatalf("the call is not refused with %q: %v", c.want, err)
			}
			var stopped *ceremony.StoppedError
			if errors.As(err, &stopped) {
				t.Errorf("a refusal before the first step is a stop: %v", err)
			}
			if n := st.count(""); n != 0 {
				t.Errorf("the store was asked %d times: %v", n, st.calls)
			}
			qmSame(t, c.name, before, qmSnap(t, w.parent))
			// a call that is refused spends the value that it was given
			if v != nil {
				qmWantSpent(t, f, v, st)
			}
		})
	}
}

// A value that was made is spent, and a value that a stop used is spent: neither can be tried again.
func TestQmAValueThatWasMadeOrStoppedIsSpent(t *testing.T) {
	f := qmDefault(t)
	r := qmDo(t, f, t.Context(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	qmWantSpent(t, f, r.v, r.st)
	r = qmDo(t, f, t.Context(), func(st *qmStore, _ *qmTrace) { st.failSave = qmErr("refused") })
	qmStopped(t, r.err, ceremony.StepAdoptKeyFile)
	qmWantSpent(t, f, r.v, r.st)
}

// The verified value is one value for one call. Two calls with it, the second while the first is inside the store,
// must not both reach the store: the key would be kept twice, the signatures made twice and the journal written twice.
// The call that is not spent at the start is spent only when it ends (the wipe is deferred).
func TestQmASecondCallWhileTheFirstIsInTheStoreIsRefused(t *testing.T) {
	f := qmDefault(t)
	v := f.mustVerify(t)
	w := qmMakeWorld(t, f)
	first, second := qmNewStore(t, w, f), qmNewStore(t, w, f)
	entered, release := make(chan struct{}), make(chan struct{})
	first.failSave = qmErr("the first call ends")
	first.onSave = func() { close(entered); <-release }
	second.failSave = qmErr("the second call reached the store")
	done := make(chan error, 1)
	go func() {
		_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, first))
		done <- err
	}()
	<-entered
	_, err := ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, second))
	close(release)
	if first := <-done; first == nil {
		t.Error("the first call, whose store refuses, did not end with an error")
	}
	if n := second.count("save"); n != 0 {
		t.Errorf("the second call reached the store (%d): %v", n, err)
	}
}

// The same with two goroutines that start together, for the race detector (run with -race and CGO_ENABLED=1).
func TestQmTwoCallsAtOnceAreOneCallAndNoRace(t *testing.T) {
	f := qmDefault(t)
	v := f.mustVerify(t)
	w := qmMakeWorld(t, f)
	stores := []*qmStore{qmNewStore(t, w, f), qmNewStore(t, w, f)}
	for _, st := range stores {
		st.failSave = qmErr("the call ends at the store")
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, st := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _ = ceremony.MakeAdoption(context.Background(), qmMakeIn(f, v, st))
		}()
	}
	close(start)
	wg.Wait()
	if n := stores[0].count("save") + stores[1].count("save"); n > 1 {
		t.Errorf("both calls reached the store: %d keepings", n)
	}
}

// The values of the verification are one value for each call, and Plan, Wipe and a nil value are safe.
func TestQmTheVerifiedValueHasSafeAccessors(t *testing.T) {
	var none *ceremony.VerifiedAdoption
	none.Wipe()
	if none.Plan() != nil {
		t.Error("a nil value has a plan")
	}
	zero := &ceremony.VerifiedAdoption{}
	zero.Wipe()
	if zero.Plan() != nil {
		t.Error("a zero value has a plan")
	}
	f := qmDefault(t)
	v := f.mustVerify(t)
	if p := v.Plan(); p == f.plan || !reflect.DeepEqual(p, f.plan) {
		t.Error("the plan of the value is not an equal copy of the plan that was verified")
	}
	v.Wipe()
	v.Wipe()
	if p := v.Plan(); p == nil || p.SHA256 != f.plan.SHA256 {
		t.Error("the plan is gone with the wipe")
	}
}

// The plan that was read is not the plan that was verified: a PlanOut whose JSON and digest are another document than its
// fields is verified, and the digest that a caller then records is not the one of the plan that the fields say.
func TestQmThePlanOfAVerifiedValueIsTheDocumentThatWasConfirmed(t *testing.T) {
	f := qmDefault(t)
	forged := *f.plan
	forged.JSON = append([]byte(nil), f.plan.JSON...)
	forged.JSON[len(forged.JSON)/2] ^= 1
	forged.SHA256 = qmDigest(forged.JSON)
	forged.Prefix = forged.SHA256[:8]
	v, err := qmVA(f, &forged, f.export, f.copies(), qmAfter(f))
	if err == nil {
		v.Wipe()
		t.Error("a plan whose JSON is not the document of its fields was verified")
	}
}

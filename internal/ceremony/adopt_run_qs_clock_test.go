package ceremony_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
)

// E, F and G: the clock between the confirmation and the end, the plan that is in use, and the first apply of a test root.

// qsClockText is the time as the run keeps it.
func qsClockText(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// qsWhen is the moment of the run at which the test moves the clock: at the first ask, after the confirmation, or after the
// last ask, just before the last judgement.
type qsWhen string

const (
	qsAtFirstAsk qsWhen = "at the first ask"
	qsAfterAsks  qsWhen = "after the last ask"
)

// qsMove moves the clock of the rig to now at the moment.
func qsMove(q *qsRig, when qsWhen, now time.Time) {
	switch when {
	case qsAtFirstAsk:
		moved := false
		q.src.onAsk = func() {
			if !moved {
				moved = true
				q.now = now
			}
		}
	case qsAfterAsks:
		q.src.afterChoose = func() { q.now = now }
	}
}

// The clock moved while the passphrases are typed, at each bound of the age of the plan, of its time and of the end of the
// key, to the second: what the verification refuses for the same clock is refused before anything is written, with its
// reason, its text and its exit code, in both forms, and what it lets pass passes.
func TestQsTheClockMovedAtThePromptsIsHeldToTheBoundsOfThePlanToTheSecond(t *testing.T) {
	end := time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC)
	type bound struct {
		name   string
		until  string
		at     time.Time
		reason string // "" lets the run pass
	}
	age := ceremony.MaxAdoptionPlanAge
	bounds := []bound{
		{"the plan is exactly as old as it may be", aoUntil, qsAt(age), ""},
		{"the plan is a millisecond older, which the clock does not count", aoUntil, qsAt(age + time.Millisecond), ""},
		{"the plan is a second older than it may be", aoUntil, qsAt(age + time.Second), ceremony.ReasonPlanTooOld},
		{"the plan is a minute older than it may be", aoUntil, qsAt(age + time.Minute), ceremony.ReasonPlanTooOld},
		{"the clock is at the time of the plan", aoUntil, qsAt(0), ""},
		{"the clock is a millisecond behind the plan", aoUntil, qsAt(-time.Millisecond), ceremony.ReasonClockBehind},
		{"the clock is a second behind the plan", aoUntil, qsAt(-time.Second), ceremony.ReasonClockBehind},
		{"the clock is a day behind the plan", aoUntil, qsAt(-24 * time.Hour), ceremony.ReasonClockBehind},
		{"the clock is a second before the end of the key", "2026-11-27", end.Add(-time.Second), ""},
		{"the clock is at the end of the key", "2026-11-27", end, ceremony.ReasonExpiryPassed},
		{"the clock is after the end of the key", "2026-11-27", end.Add(time.Second), ceremony.ReasonExpiryPassed},
		{"the clock is a year after the end of the key", "2026-11-27", end.AddDate(1, 0, 0), ceremony.ReasonPlanTooOld},
	}
	for _, b := range bounds {
		for _, when := range []qsWhen{qsAtFirstAsk, qsAfterAsks} {
			for _, saved := range []bool{true, false} {
				for _, protect := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/%s/saved %v/protected %v", b.name, when, saved, protect), func(t *testing.T) {
						q := qsNewUntil(t, saved, protect, b.until)
						qsMove(q, when, b.at)
						// what the verification says of the same clock
						_, verr := ceremony.VerifyAdoptionPlan(q.f.plan, q.f.export, q.f.copies(), q.f.plan.LeavesOut, ceremony.Env{Now: func() time.Time { return b.at }})
						q.snap()
						r := q.run()
						if b.reason == "" {
							if r.err != nil || verr != nil {
								t.Fatalf("the run: %v; the verification: %v", r.err, verr)
							}
							// the time of the confirmation is the time of the confirmation, not that of the end
							if want := qsClockText(aoClock.Add(10 * time.Minute)); r.got.ConfirmedAt != want {
								t.Errorf("ConfirmedAt = %s, want %s", r.got.ConfirmedAt, want)
							}
							r.got.Release()
							return
						}
						if r.err == nil {
							t.Fatal("the run was not refused")
						}
						qsRefused(b.reason).check(t, b.name, r.err)
						// the verification gives the same refusal for the same clock, with the same words
						if verr == nil || r.err.Error() != verr.Error() {
							t.Errorf("the words differ from those of the verification:\n  %q\n  %q", r.err, verr)
						}
						q.nothingWritten(b.name)
						q.released(r, b.name)
						if got := q.ev.all(); !strings.HasPrefix(got, "confirm-read,") {
							t.Errorf("what happened: %s", got)
						}
					})
				}
			}
		}
	}
}

// The clock at the start of the run is held to the same bounds, to the second, before anything is asked.
func TestQsTheClockAtTheStartIsHeldToTheBoundsAndNothingIsAsked(t *testing.T) {
	for name, c := range map[string]struct {
		at     time.Time
		reason string
	}{
		"exactly the age":      {qsAt(ceremony.MaxAdoptionPlanAge), ""},
		"a second more":        {qsAt(ceremony.MaxAdoptionPlanAge + time.Second), ceremony.ReasonPlanTooOld},
		"the time of the plan": {qsAt(0), ""},
		"a second behind":      {qsAt(-time.Second), ceremony.ReasonClockBehind},
	} {
		for _, saved := range []bool{true, false} {
			q := qsNew(t, saved, true)
			q.now = c.at
			r := q.run()
			if c.reason == "" {
				if r.err != nil {
					t.Errorf("%s (saved %v): %v", name, saved, r.err)
					continue
				}
				r.got.Release()
				continue
			}
			qsRefused(c.reason).check(t, name, r.err)
			if q.ev.all() != "" || q.console.Len() != 0 {
				t.Errorf("%s (saved %v): something was shown or asked: %q", name, saved, q.ev.all())
			}
		}
	}
}

// The time that is kept for the confirmation is the time of the confirmation: a clock that moves while the passphrases are
// typed, a minute at each ask, does not move it, in both forms, for a typed and for a flag confirmation, for a protected
// and for an unprotected export. A clock that moves while the person types the line is read after the line.
func TestQsTheTimeOfTheConfirmationIsTheTimeAtTheConfirmation(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, protect := range []bool{true, false} {
			for _, flag := range []bool{true, false} {
				t.Run(fmt.Sprintf("saved %v protected %v flag %v", saved, protect, flag), func(t *testing.T) {
					q := qsNew(t, saved, protect)
					q.flag = flag
					q.src.onAsk = func() { q.now = q.now.Add(time.Minute) }
					at := q.now
					r := q.run()
					if r.err != nil {
						t.Fatal(r.err)
					}
					defer r.got.Release()
					if want := qsClockText(at); r.got.ConfirmedAt != want {
						t.Errorf("ConfirmedAt = %s, want %s (the clock at the end shows %s)", r.got.ConfirmedAt, want, qsClockText(q.now))
					}
					wantText := q.f.plan.Prefix
					if flag {
						wantText = q.f.plan.SHA256
					}
					if r.got.Confirmed != wantText {
						t.Errorf("Confirmed = %q, want %q", r.got.Confirmed, wantText)
					}
				})
			}
		}
	}
}

// qsMovingReader is the input of a person who takes an hour to type the line.
type qsMovingReader struct {
	in   *strings.Reader
	move func()
}

func (r *qsMovingReader) Read(p []byte) (int, error) { r.move(); return r.in.Read(p) }

func TestQsTheTimeOfAConfirmationThatTookAnHourToTypeIsTheTimeAfterTheLine(t *testing.T) {
	for _, saved := range []bool{true, false} {
		q := qsNew(t, saved, true)
		start := q.now
		q.edit = func(in *ceremony.RunIn) {
			in.Env.In = &qsMovingReader{in: strings.NewReader(q.typed), move: func() { q.now = start.Add(time.Hour) }}
		}
		r := q.run()
		if r.err != nil {
			t.Fatal(r.err)
		}
		if want := qsClockText(start.Add(time.Hour)); r.got.ConfirmedAt != want {
			t.Errorf("saved %v: ConfirmedAt = %s, want %s", saved, r.got.ConfirmedAt, want)
		}
		r.got.Release()
	}
}

// qsPurposes is a source that tells the purposes that it was asked for.
type qsPurposes struct {
	inner software.PassphraseSource
	mu    sync.Mutex
	seen  []software.Purpose
}

func (s *qsPurposes) Passphrase(ctx context.Context, p software.Purpose) ([]byte, error) {
	s.mu.Lock()
	s.seen = append(s.seen, p)
	s.mu.Unlock()
	return s.inner.Passphrase(ctx, p)
}

// qsScramble changes every value that it can reach in v: the strings, the numbers, the booleans, the bytes, the members of the
// slices and of the maps, behind every pointer.
func qsScramble(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			qsScramble(v.Elem())
		}
	case reflect.Interface:
		if !v.IsNil() && v.CanSet() {
			c := reflect.New(v.Elem().Type()).Elem()
			c.Set(v.Elem())
			qsScramble(c)
			v.Set(c)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).CanSet() {
				qsScramble(v.Field(i))
			}
		}
	case reflect.String:
		if v.CanSet() {
			v.SetString(v.String() + "X")
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if v.CanSet() {
			v.SetInt(v.Int() + 1)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if v.CanSet() {
			v.SetUint(v.Uint() ^ 1)
		}
	case reflect.Bool:
		if v.CanSet() {
			v.SetBool(!v.Bool())
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			qsScramble(v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			c := reflect.New(v.Type().Elem()).Elem()
			c.Set(v.MapIndex(k))
			qsScramble(c)
			v.SetMapIndex(k, c)
		}
	}
}

// The plan that is in use is the verified plan: a plan value that the caller changes after the call started, at the first ask, in
// every member that it can reach, changes nothing of what is shown, what is confirmed, what is asked for and what the
// returned value holds.
func TestQsAPlanThatTheCallerChangesAfterTheCallStartedChangesNothing(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, protect := range []bool{true, false} {
			t.Run(fmt.Sprintf("saved %v protected %v", saved, protect), func(t *testing.T) {
				q := qsNew(t, saved, protect)
				ref, err := ceremony.ReadPlanOut(bytes.Clone(q.f.plan.JSON))
				if err != nil {
					t.Fatal(err)
				}
				digest, prefix := q.f.plan.SHA256, q.f.plan.Prefix
				folder := qsPlanFolder(q.arSetup)
				ps := &qsPurposes{inner: q.src}
				q.edit = func(in *ceremony.RunIn) { in.Passphrases = ps }
				changed := false
				q.src.onAsk = func() {
					if !changed {
						changed = true
						qsScramble(reflect.ValueOf(q.f.plan))
					}
				}
				r := q.run()
				if !changed {
					t.Fatal("the plan was not changed: the test reaches no moment after the call started")
				}
				if r.err != nil {
					t.Fatalf("the run: %v", r.err)
				}
				defer r.got.Release()
				if got := r.got.Plan(); !reflect.DeepEqual(got, ref) {
					t.Errorf("the plan in use is not the plan that was verified")
				}
				if got := r.got.Verified.Plan(); !reflect.DeepEqual(got, ref) {
					t.Errorf("the verified plan is not the plan that was verified")
				}
				if r.got.Confirmed != prefix {
					t.Errorf("Confirmed = %q, want the typed %q", r.got.Confirmed, prefix)
				}
				out := q.console.String()
				if !strings.Contains(out, digest) {
					t.Errorf("the digest of the plan was not shown: %s", out)
				}
				if strings.Contains(out, q.f.plan.SHA256) && q.f.plan.SHA256 != digest {
					t.Errorf("the digest that the caller made was shown")
				}
				for _, p := range ps.seen {
					if p.Label != "A" {
						t.Errorf("a passphrase was asked for the label %q", p.Label)
					}
				}
				if !saved {
					// the plan folder holds the plan that was verified
					b, err := os.ReadFile(filepath.Join(folder, "plan.json"))
					if err != nil || !bytes.Equal(b, ref.JSON) {
						t.Errorf("the plan folder holds another plan than the verified one: %v", err)
					}
				}
			})
		}
	}
}

// Plan gives a new copy on every call, whatever of it a caller changes: each member that can be reached, and the bytes.
func TestQsEveryCallOfPlanGivesAFreshCopy(t *testing.T) {
	q := qsNew(t, true, true)
	r := q.run()
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.got.Release()
	ref, err := ceremony.ReadPlanOut(bytes.Clone(q.f.plan.JSON))
	if err != nil {
		t.Fatal(err)
	}
	a, b := r.got.Plan(), r.got.Plan()
	if a == b {
		t.Fatal("two calls gave the same value")
	}
	qsScramble(reflect.ValueOf(a))
	if reflect.DeepEqual(a, ref) {
		t.Fatal("the scramble changed nothing")
	}
	if !reflect.DeepEqual(b, ref) {
		t.Error("a change of one copy reached another")
	}
	if c := r.got.Plan(); !reflect.DeepEqual(c, ref) {
		t.Error("a change of a copy reached the value that the run holds")
	}
	if got := r.got.Verified.Plan(); !reflect.DeepEqual(got, ref) {
		t.Error("a change of a copy reached the verified plan")
	}
}

// The confirmed text that is kept is the one that was typed, in the form in which it was typed, and the whole digest of the
// flag; the line ending is not part of it.
func TestQsTheConfirmedTextIsTheTypedLineAsTypedAndTheWholeFlag(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for name, f := range map[string]func(prefix string) string{
			"in lower case":          func(p string) string { return strings.ToLower(p) + "\n" },
			"in upper case":          func(p string) string { return strings.ToUpper(p) + "\n" },
			"with a carriage return": func(p string) string { return p + "\r\n" },
			"in mixed case":          func(p string) string { return strings.ToUpper(p[:4]) + strings.ToLower(p[4:]) + "\n" },
		} {
			q := qsNew(t, saved, true)
			line := f(q.f.plan.Prefix)
			q.typed = line
			r := q.run()
			if r.err != nil {
				t.Fatalf("%s (saved %v): %v", name, saved, r.err)
			}
			if want := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"); r.got.Confirmed != want {
				t.Errorf("%s (saved %v): Confirmed = %q, want %q", name, saved, r.got.Confirmed, want)
			}
			r.got.Release()
		}
		q := qsNew(t, saved, true)
		q.flag = true
		r := q.run()
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.got.Confirmed != q.f.plan.SHA256 || len(r.got.Confirmed) != 64 {
			t.Errorf("flag (saved %v): Confirmed = %q", saved, r.got.Confirmed)
		}
		if strings.Contains(q.console.String(), "type the first") {
			t.Errorf("a flag confirmation asked for a line")
		}
		r.got.Release()
	}
}

// A direct apply holds its own copies of the wanted files that the plan was verified with: bytes that the caller changes while
// the passphrases are typed do not reach the plan folder, and the run goes on with the verified ones.
func TestQsTheCopiesThatTheCallerChangesWhileThePassphrasesAreTypedNeverReachThePlanFolder(t *testing.T) {
	q := qsNew(t, false, true)
	folder := qsPlanFolder(q.arSetup)
	orig := map[string][]byte{}
	for _, w := range q.f.copies() {
		orig[w.Path] = w.Data
	}
	q.edit = func(in *ceremony.RunIn) {
		flipped := false
		q.src.onAsk = func() {
			if flipped {
				return
			}
			flipped = true
			for _, w := range in.Wanted {
				w.Data[0] ^= 1
			}
		}
	}
	q.snap()
	r := q.run()
	if r.err != nil {
		t.Fatalf("the run: %v", r.err)
	}
	defer r.got.Release()
	for path, want := range orig {
		b, err := os.ReadFile(filepath.Join(folder, "wanted", filepath.FromSlash(path)))
		if err != nil || !bytes.Equal(b, want) {
			t.Errorf("the plan folder holds %s as the caller changed it: %v", path, err)
		}
	}
}

// The end of the key is held at the start of the run too, to the second. A saved plan has its clock bounds judged before the live
// wanted files, so the end of the key is expiry-passed (exit 3) at every moment; a direct apply has no plan yet when the wanted
// files are read, and keeps the refusal of the wanted file (a plain failure, exit 1), with nothing written in both.
func TestQsTheEndOfTheKeyIsHeldAtTheStartOfTheRunToTheSecond(t *testing.T) {
	for name, at := range map[string]time.Time{
		"the end":       time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC),
		"a second more": time.Date(2026, 11, 27, 0, 0, 1, 0, time.UTC),
	} {
		for _, saved := range []bool{true, false} {
			q := qsNewUntil(t, saved, true, "2026-11-27")
			q.now = at
			q.snap()
			r := q.run()
			if r.err == nil {
				t.Fatalf("%s (saved %v): the run was not refused", name, saved)
			}
			if saved {
				qsRefused(ceremony.ReasonExpiryPassed).check(t, name, r.err)
			} else if code, reasons := qsCode(r.err); code != 1 || len(reasons) != 0 || !strings.Contains(r.err.Error(), "a wanted file is refused") {
				t.Errorf("%s (direct): exit code %d, reasons %v (%v)", name, code, reasons, r.err)
			}
			q.nothingWritten(name)
			q.released(r, name)
			if q.ev.all() != "" {
				t.Errorf("%s (saved %v): something was asked: %s", name, saved, q.ev.all())
			}
		}
	}
	for _, saved := range []bool{true, false} {
		q := qsNewUntil(t, saved, true, "2026-11-27")
		q.now = time.Date(2026, 11, 26, 23, 59, 59, 0, time.UTC)
		r := q.run()
		if r.err != nil {
			t.Errorf("a second before the end (saved %v): %v", saved, r.err)
			continue
		}
		r.got.Release()
	}
}

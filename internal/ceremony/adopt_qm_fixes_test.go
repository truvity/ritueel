package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
)

// The rules that a mistake, a confirmation, a store without one passphrase, a second caller and a clock that fails meet:
// which fault spends the verified value and which does not, the tries of the passphrase of the export, the digest that
// a person confirmed, and the words of the stops that were written again.

// qmWantUsable fails unless the value is made after what went before: the make step runs through with a store that
// keeps files, and every run invariant holds.
func qmWantUsable(t *testing.T, f *qmFix, v *ceremony.VerifiedAdoption) {
	t.Helper()
	r := qmDoValue(t, f, v, t.Context(), qmAfter(f), nil)
	if r.err != nil {
		t.Fatalf("the value is not usable: %v", r.err)
	}
	qmCheckRun(t, r)
}

// A wrong passphrase of the export that the store finds before it writes is a retry and not a stop, with the key
// directory as it was, the value not spent and a second call that goes through; a wrong passphrase that the store's own
// read-back finds after the write is a stop, and the value is spent; and so is every other error.
func TestQmOnlyAWrongPassphraseOfTheExportFoundBeforeAnyWriteIsARetry(t *testing.T) {
	f := qmDefault(t)
	wrapped := fmt.Errorf("the secret of the export: %w", openpgp.ErrWrongPassphrase)
	// before any write: a retry
	v := f.mustVerify(t)
	w := qmMakeWorld(t, f)
	st, tr := qmNewStore(t, w, f), qmNewTrace()
	st.failSave = wrapped
	before := qmSnap(t, w.parent)
	in := ceremony.AdoptMakeIn{Env: qmAfter(f), Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: tr}
	_, err := ceremony.MakeAdoption(context.Background(), in)
	var ep *ceremony.ExportPassphraseError
	var stop *ceremony.StoppedError
	if !errors.Is(err, ceremony.ErrExportPassphrase) || !errors.As(err, &ep) || errors.As(err, &stop) || !errors.Is(err, openpgp.ErrWrongPassphrase) {
		t.Fatalf("err = %v, want an ExportPassphraseError that is no stop", err)
	}
	if !strings.Contains(err.Error(), "nothing was written") || !pfPrintable(err.Error()) {
		t.Errorf("the text: %v", err)
	}
	qmSame(t, "a retry", before, qmSnap(t, w.parent))
	if tr.sigs.count() != 0 || st.count("open") != 0 {
		t.Error("the step went on after a wrong passphrase of the export")
	}
	// the same value, the same store: a second call goes through once the store stops refusing
	st.failSave = nil
	if made, err := ceremony.MakeAdoption(context.Background(), in); err != nil || made == nil {
		t.Fatalf("the second call: %v", err)
	}
	qmWantSpent(t, f, v, st)

	// after the write: the sentinel of the store is a stop, and spends the value
	for name, set := range map[string]func(st *qmStore){
		"the read-back of the store after the write": func(st *qmStore) {
			st.failSave, st.saveLeaves = fmt.Errorf("the key file read back: %w", software.ErrWrongPassphrase), true
		},
		"the sentinel of the store with nothing written": func(st *qmStore) { st.failSave = fmt.Errorf("the key file: %w", software.ErrWrongPassphrase) },
		"another error": func(st *qmStore) { st.failSave = qmDiskFull() },
	} {
		t.Run(name, func(t *testing.T) {
			r := qmDo(t, f, t.Context(), func(st *qmStore, _ *qmTrace) { set(st) })
			qmStopped(t, r.err, ceremony.StepAdoptKeyFile)
			if errors.Is(r.err, ceremony.ErrExportPassphrase) {
				t.Error("a stop that matches ErrExportPassphrase")
			}
			qmCheckRun(t, r) // the value is spent, and the text is true to what stands
		})
	}
}

// CheckExportPassphrase: for a protected export it asks for the passphrase of the export (role Import) once and opens
// and wipes at once; for an unprotected one it asks nothing; it refuses a digest that is not confirmed before it asks;
// it refuses a value that a make is running or has made; it leaves the value usable after every answer.
func TestQmCheckExportPassphrase(t *testing.T) {
	t.Run("a protected export with the right passphrase", func(t *testing.T) {
		f := qmDefault(t)
		v := f.mustVerify(t)
		src := &qmSource{}
		protected, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256)
		if !protected || err != nil {
			t.Fatalf("%v %v", protected, err)
		}
		if got := src.roles(); len(got) != 1 || got[0] != software.Import || src.asks[0].Label != "A" || src.asks[0].File != software.FileOpenPGP {
			t.Errorf("the asks: %+v", src.asks)
		}
		for _, b := range src.gave {
			if !allZero(b) {
				t.Error("the passphrase that was given was not cleared")
			}
		}
		qmWantUsable(t, f, v)
	})
	t.Run("a protected export with a wrong passphrase", func(t *testing.T) {
		f := qmDefault(t)
		v := f.mustVerify(t)
		src := &qmSource{wrong: map[software.Role]string{software.Import: "not the passphrase of the export"}}
		protected, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256)
		var ep *ceremony.ExportPassphraseError
		if !protected || !errors.Is(err, ceremony.ErrExportPassphrase) || !errors.As(err, &ep) || strings.Contains(err.Error(), "not the passphrase") {
			t.Fatalf("%v %v", protected, err)
		}
		qmWantUsable(t, f, v)
	})
	t.Run("a protected export and a source that gives nothing or a passphrase that is refused", func(t *testing.T) {
		f := qmDefault(t)
		v := f.mustVerify(t)
		src := &qmFailSource{err: errors.New("test: the person gave nothing")}
		protected, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256)
		if !protected || err == nil || errors.Is(err, ceremony.ErrExportPassphrase) {
			t.Fatalf("a source that fails: %v %v", protected, err)
		}
		qmWantUsable(t, f, v)
	})
	t.Run("an export that is not protected", func(t *testing.T) {
		f := qmBuild(t, qmCases()[2])
		v := f.mustVerify(t)
		src := &qmSource{}
		protected, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256)
		if protected || err != nil || len(src.asks) != 0 {
			t.Errorf("%v %v, asked %v", protected, err, src.roles())
		}
	})
	t.Run("a digest that is not confirmed asks nothing", func(t *testing.T) {
		f := qmDefault(t)
		v := f.mustVerify(t)
		src := &qmSource{}
		for _, c := range []string{"", f.plan.SHA256[:7], f.plan.SHA256[:9], strings.Repeat("0", 64), strings.Repeat("0", 8), "zzzzzzzz"} {
			if _, err := v.CheckExportPassphrase(context.Background(), src, c); !errors.Is(err, ceremony.ErrNotConfirmed) {
				t.Errorf("%q: %v", c, err)
			}
		}
		if len(src.asks) != 0 {
			t.Errorf("the source was asked %v", src.roles())
		}
		qmWantUsable(t, f, v)
	})
	t.Run("while a make runs", func(t *testing.T) {
		f := qmDefault(t)
		v := f.mustVerify(t)
		src := &qmSource{}
		var during error
		var protected bool
		r := qmDoValue(t, f, v, t.Context(), qmAfter(f), func(st *qmStore, _ *qmTrace) {
			st.onSave = func() { protected, during = v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256) }
		})
		if r.err != nil {
			t.Fatalf("the make: %v", r.err)
		}
		if during == nil || !strings.Contains(during.Error(), "being made") || protected || len(src.asks) != 0 {
			t.Errorf("a check while a make runs: %v %v, asked %v", protected, during, src.roles())
		}
		qmCheckRun(t, r)
	})
	t.Run("after a make", func(t *testing.T) {
		f := qmDefault(t)
		r := qmDo(t, f, t.Context(), nil)
		if r.err != nil {
			t.Fatal(r.err)
		}
		src := &qmSource{}
		if protected, err := r.v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256); err == nil || protected || len(src.asks) != 0 {
			t.Errorf("a check after a make: %v %v, asked %v", protected, err, src.roles())
		}
	})
	t.Run("a context that ends", func(t *testing.T) {
		f := qmDefault(t)
		v := f.mustVerify(t)
		src := &qmSource{}
		sess, err := software.NewSession(src, software.ZeroIsChosen)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sess.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := v.CheckExportPassphrase(ctx, sess, f.plan.SHA256); !errors.Is(err, context.Canceled) || errors.Is(err, ceremony.ErrExportPassphrase) {
			t.Errorf("a context that has ended: %v", err)
		}
		if len(src.asks) != 0 {
			t.Errorf("the source was asked %v", src.roles())
		}
		qmWantUsable(t, f, v)
	})
	t.Run("what is not a value, a context or a source", func(t *testing.T) {
		f := qmDefault(t)
		var none *ceremony.VerifiedAdoption
		var nilCtx context.Context
		var nilSrc software.PassphraseSource
		v := f.mustVerify(t)
		if _, err := none.CheckExportPassphrase(context.Background(), &qmSource{}, "x"); err == nil {
			t.Error("a nil value")
		}
		if _, err := (&ceremony.VerifiedAdoption{}).CheckExportPassphrase(context.Background(), &qmSource{}, "x"); err == nil {
			t.Error("a zero value")
		}
		if _, err := v.CheckExportPassphrase(nilCtx, &qmSource{}, f.plan.SHA256); err == nil {
			t.Error("no context")
		}
		if _, err := v.CheckExportPassphrase(context.Background(), nilSrc, f.plan.SHA256); err == nil {
			t.Error("no source")
		}
		v.Wipe()
		src := &qmSource{}
		if _, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256); err == nil || !strings.Contains(err.Error(), "wiped") || len(src.asks) != 0 {
			t.Errorf("a wiped value: %v", err)
		}
	})
}

// qmFailSource is a source that gives nothing.
type qmFailSource struct{ err error }

func (s *qmFailSource) Passphrase(context.Context, software.Purpose) ([]byte, error) {
	return nil, s.err
}

// qmTryConfirmed makes the step with a confirmation, against a store that refuses the key file, so that an accepted
// confirmation shows as a stop at the key file and a refused one as a refusal at the input.
func qmTryConfirmed(t *testing.T, f *qmFix, confirmed string, set func(st *qmStore)) (r *qmRun, err error) {
	t.Helper()
	w := qmMakeWorld(t, f)
	v := f.mustVerify(t)
	st, tr := qmNewStore(t, w, f), qmNewTrace()
	st.failSave = qmErr("the key file is refused")
	if set != nil {
		set(st)
	}
	r = &qmRun{f: f, w: w, v: v, st: st, tr: tr, before: qmSnap(t, w.parent), exp: qmDigest(f.export)}
	r.made, r.err = ceremony.MakeAdoption(t.Context(), ceremony.AdoptMakeIn{Env: qmAfter(f), Store: st, Plan: v, Confirmed: confirmed, Label: "A", Trace: tr})
	return r, r.err
}

// The digest that the person confirmed, in every form: the whole digest, the first eight characters in either case are
// the confirmation, and nothing else is (an empty one, seven characters, nine, the whole digest in capitals, another
// digest, a digest with a digit changed, a space before it). A confirmation that is refused is refused at the input,
// before anything is written, and the call spends the value.
func TestQmConfirmedInEveryForm(t *testing.T) {
	f := qmDefault(t)
	d := f.plan.SHA256
	flip := func(s string) string {
		b := []byte(s)
		if b[len(b)-1] == '0' {
			b[len(b)-1] = '1'
		} else {
			b[len(b)-1] = '0'
		}
		return string(b)
	}
	accepted := map[string]string{
		"the whole digest": d, "the first eight characters": d[:8], "the first eight characters in capitals": strings.ToUpper(d[:8]),
	}
	refused := map[string]string{
		"nothing": "", "seven characters": d[:7], "nine characters": d[:9], "the whole digest in capitals": strings.ToUpper(d),
		"another digest": strings.Repeat("0", 64), "the digest with the last digit changed": flip(d), "eight characters that are not the first": flip(d[:8]),
		"a space before the first eight": " " + d[:8], "the first eight and a line feed": d[:8] + "\n", "sixty-three characters": d[:63],
		"the digest and a digit": d + "0",
	}
	for name, c := range accepted {
		t.Run("accepted/"+name, func(t *testing.T) {
			r, err := qmTryConfirmed(t, f, c, nil)
			qmStopped(t, err, ceremony.StepAdoptKeyFile)
			if r.st.count("save") != 1 {
				t.Errorf("the store was not asked: %v", r.st.calls)
			}
		})
	}
	for name, c := range refused {
		t.Run("refused/"+name, func(t *testing.T) {
			r, err := qmTryConfirmed(t, f, c, nil)
			if !errors.Is(err, ceremony.ErrNotConfirmed) {
				t.Fatalf("err = %v, want ErrNotConfirmed", err)
			}
			var stop *ceremony.StoppedError
			if errors.As(err, &stop) || !strings.Contains(err.Error(), "nothing was written") || !pfPrintable(err.Error()) {
				t.Errorf("the refusal: %v", err)
			}
			if n := r.st.count(""); n != 0 || r.tr.sigs.count() != 0 {
				t.Errorf("the store was asked %v", r.st.calls)
			}
			qmSame(t, name, r.before, qmSnap(t, r.w.parent))
			qmWantSpent(t, f, r.v, r.st)
		})
	}
}

// A store that says no to one new passphrase is refused at the input, with nothing written and the value spent.
func TestQmAStoreThatSaysNoToOneNewPassphraseIsRefusedAtTheInput(t *testing.T) {
	f := qmDefault(t)
	r, err := qmTryConfirmed(t, f, f.plan.SHA256, func(st *qmStore) { st.notOne = true })
	var mk *ceremony.MakeError
	if !errors.As(err, &mk) || mk.Step != "input" || !strings.Contains(err.Error(), "one new passphrase") || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("err = %v", err)
	}
	if n := r.st.count(""); n != 0 {
		t.Errorf("the store was asked %v", r.st.calls)
	}
	qmSame(t, "the refusal", r.before, qmSnap(t, r.w.parent))
	qmWantSpent(t, f, r.v, r.st)
}

// A key file that already stands in the key directory is not ritueel's: the stop says so, and that ritueel did not write
// or change it; the file is as it was. The same for a revocation file, which stops the step after the revocations
// before it.
func TestQmAFileThatAlreadyStoodThereIsNamedAndLeftAlone(t *testing.T) {
	f := qmDefault(t)
	r := qmDo(t, f, t.Context(), func(st *qmStore, _ *qmTrace) {
		if err := os.WriteFile(filepath.Join(st.keys, "A.openpgp.key.age"), []byte("a file of another run"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	qmStopped(t, r.err, ceremony.StepAdoptKeyFile, "a file named A.openpgp.key.age already stands in the key directory, and ritueel did not write or change it", "none of the signatures of the plan was made")
	if !errors.Is(r.err, software.ErrKeyExists) {
		t.Errorf("the cause: %v", r.err)
	}
	if b, err := os.ReadFile(filepath.Join(r.w.keys, "A.openpgp.key.age")); err != nil || string(b) != "a file of another run" {
		t.Errorf("the file that stood there: %q %v", b, err)
	}
	qmCheckRun(t, r)

	g := qmDefault(t)
	second := g.plan.Adoption.Reasons[1]
	r = qmDo(t, g, t.Context(), func(st *qmStore, _ *qmTrace) {
		if err := os.WriteFile(filepath.Join(st.keys, "A.revocation."+second+".pgp.age"), []byte("a file of another run"), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	qmStopped(t, r.err, ceremony.StepAdoptRevoke,
		"ritueel wrote and read back the revocation files A.revocation."+g.plan.Adoption.Reasons[0]+".pgp.age",
		"a file named A.revocation."+second+".pgp.age already stands in the key directory, and ritueel did not write or change it")
	if strings.Contains(r.err.Error(), "ritueel may have written the revocation file") {
		t.Errorf("the stop says that ritueel may have written the file that stood there: %v", r.err)
	}
	if b, err := os.ReadFile(filepath.Join(r.w.keys, "A.revocation."+second+".pgp.age")); err != nil || string(b) != "a file of another run" {
		t.Errorf("the revocation file that stood there: %q %v", b, err)
	}
	qmCheckRun(t, r)
}

// The clock is asked again right before the first signature, after the key file was written: a clock that fails, and a
// clock that no longer fits the plan, are stops at the signatures with their own words (the key file stands and no
// signature of the plan was made), and the refusal of the clock keeps its reason.
func TestQmTheClockRightBeforeTheFirstSignatureHasItsOwnWords(t *testing.T) {
	f := qmDefault(t)
	for name, c := range map[string]struct {
		clock func(reads int) (time.Time, bool)
		code  string
		words string
	}{
		"a clock that fails": {func(n int) (time.Time, bool) { return f.plan.Time.Add(time.Minute), n == 2 }, "", "the clock could not be read"},
		"a clock past the age": {func(n int) (time.Time, bool) {
			if n == 2 {
				return f.plan.Time.Add(ceremony.MaxAdoptionPlanAge + time.Second), false
			}
			return f.plan.Time.Add(time.Minute), false
		}, ceremony.ReasonPlanTooOld, "the clock no longer fits the plan, which was found after the key file was written and before any signature of the plan was made"},
		"a clock behind the plan": {func(n int) (time.Time, bool) {
			if n == 2 {
				return f.plan.Time.Add(-time.Second), false
			}
			return f.plan.Time.Add(time.Minute), false
		}, ceremony.ReasonClockBehind, "the clock no longer fits the plan"},
	} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			env := ceremony.Env{Now: func() time.Time {
				reads++
				at, fail := c.clock(reads)
				if fail {
					panic("test: the clock")
				}
				return at
			}}
			r := qmDoEnv(t, f, t.Context(), env, nil)
			qmStopped(t, r.err, ceremony.StepAdoptSign, c.words, "none of the signatures of the plan was made", "the key directory holds A.openpgp.key.age, written, read back and opened again")
			if c.code != "" {
				var ref *ceremony.RefusedError
				if !errors.As(r.err, &ref) || len(ref.Reasons) != 1 || ref.Reasons[0] != c.code {
					t.Errorf("the cause: %v", r.err)
				}
				if strings.Contains(r.err.Error(), "nothing was written") {
					t.Errorf("the words of a refusal before anything is written are in a stop after a write: %v", r.err)
				}
			}
			if lines := qmCheckRun(t, r); lines != 0 {
				t.Errorf("%d lines", lines)
			}
		})
	}
}

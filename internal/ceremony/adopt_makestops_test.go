package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// A stop at each step of the make step, with a store that fails there: what the text of the stop says stands in the
// key directory and in the journal is what the store and the journal hold, and the keys are closed and wiped.

type mgStopRun struct {
	f    *mgFix
	v    *ceremony.VerifiedAdoption
	fake *mgFake
	tr   *mgTrace
	ctx  context.Context
	err  error
}

func mgRunWith(t *testing.T, setup func(s *mgFake, tr *mgTrace)) *mgStopRun {
	t.Helper()
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	fake, ctx := mgFakeFor(t)
	tr := newMgTrace()
	setup(fake, tr)
	_, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: tr})
	r := &mgStopRun{f: f, v: v, fake: fake, tr: tr, ctx: ctx, err: err}
	// whatever the step, the key that was opened is closed and the plan is spent
	if fake.opened != nil && fake.opened.Public() != nil {
		t.Error("the key that the store opened was not closed after the stop")
	}
	_, again := ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
	if again == nil {
		t.Error("a plan that stopped was made again")
	}
	return r
}

func TestAdoptionStopAtTheKeyFileSaysThatNoSignatureWasMade(t *testing.T) {
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.failSave = errors.New("test: the key file was refused") })
	mgStopped(t, r.err, ceremony.StepAdoptKeyFile,
		"stopped at adopt-key-file;", "may hold A.openpgp.key.age", "ritueel wrote no revocation file", "none of the signatures of the plan was made")
	if r.tr.sigs.count() != 0 || r.tr.births.count() != 0 || len(r.fake.revs) != 0 {
		t.Error("something was written before the key file")
	}
}

func TestAdoptionStopAtOpeningTheKeyFileSaysThatNoSignatureWasMade(t *testing.T) {
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.failOpen = errors.New("test: the key file does not open") })
	mgStopped(t, r.err, ceremony.StepAdoptOpenKey,
		"stopped at adopt-open-key;", "A.openpgp.key.age, written and read back, and opening it again did not succeed", "none of the signatures of the plan was made")
	if !r.fake.saved || r.tr.sigs.count() != 0 || len(r.fake.revs) != 0 || errors.Unwrap(r.err) == nil {
		t.Error("the state is not what the stop says")
	}
}

func TestAdoptionStopBeforeTheFirstSignatureIsNotTheSameAsOneAfter(t *testing.T) {
	// the context ends when the key file has opened: nothing was signed
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.cancelOnOpen = true })
	mgStopped(t, r.err, ceremony.StepAdoptSign, "the run was cancelled", "opened again", "none of the signatures of the plan was made")
	if !errors.Is(r.err, context.Canceled) || r.tr.sigs.count() != 0 {
		t.Errorf("the cause or the journal: %v, %d lines", r.err, r.tr.sigs.count())
	}
	// the journal refuses the third line: signatures exist, two have a line
	r = mgRunWith(t, func(_ *mgFake, tr *mgTrace) { tr.sigs.failAt = 3 })
	total := len(r.f.plan.AdoptSignatures)
	mgStopped(t, r.err, ceremony.StepAdoptSign,
		"the line of the signature 3 was not written",
		fmt.Sprintf("signatures of the real key exist, though none was published: the %d additions of the plan", total-2), fmt.Sprintf("and 2 of the %d signatures of the plan have a line", total))
	if r.tr.sigs.count() != 2 || len(r.fake.revs) != 0 {
		t.Errorf("journal %d lines, %d revocations stored", r.tr.sigs.count(), len(r.fake.revs))
	}
}

func TestAdoptionStopAtARevocationFileNamesWhatStands(t *testing.T) {
	// the store refuses the second revocation: the first stands, the second may
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.failRevSave = "superseded" })
	total := len(r.f.plan.AdoptSignatures)
	mgStopped(t, r.err, ceremony.StepAdoptRevoke,
		"the revocation 5 (reason superseded) was not stored",
		"ritueel wrote and read back the revocation files A.revocation.compromised.pgp.age",
		"ritueel may have written the revocation file A.revocation.superseded.pgp.age",
		fmt.Sprintf("and %d of the %d signatures of the plan have a line", total-1, total))
	if strings.Contains(r.err.Error(), "revocation files A.revocation.compromised.pgp.age, A.revocation.superseded") {
		t.Error("the stop says that the file that was refused stands")
	}
	if len(r.fake.revs) != 1 || r.tr.sigs.count() != total-1 {
		t.Errorf("%d revocations stored, %d lines, want 1 and %d", len(r.fake.revs), r.tr.sigs.count(), total-1)
	}
	// a stored revocation that does not read back as it was made
	r = mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.failRevRead = "compromised" })
	mgStopped(t, r.err, ceremony.StepAdoptRevoke, "is not the packet that was made", "ritueel wrote the revocation file A.revocation.compromised.pgp.age, and its read-back or its check did not succeed")
	if r.tr.sigs.count() != len(r.f.plan.AdoptSignatures)-2 {
		t.Errorf("a line was written for a revocation that did not read back: %d", r.tr.sigs.count())
	}
}

func TestAdoptionStopAtTheCertificateSaysThatEverythingElseStands(t *testing.T) {
	// the context ends when the last line is written, which is after the last revocation file and before the merge
	total := len(mgFixture(t, exporttest.P384, true).plan.AdoptSignatures)
	r := mgRunWith(t, func(s *mgFake, tr *mgTrace) {
		tr.sigs.after = func(n int) {
			if n == total {
				s.cancel()
			}
		}
	})
	mgStopped(t, r.err, ceremony.StepAdoptCertificate,
		"the run was cancelled",
		"ritueel wrote and read back the revocation files A.revocation.compromised.pgp.age, A.revocation.superseded.pgp.age",
		fmt.Sprintf("and %d of the %d signatures of the plan have a line", total, total))
	if len(r.fake.revs) != 2 || r.tr.sigs.count() != total {
		t.Errorf("%d revocations stored, %d lines", len(r.fake.revs), r.tr.sigs.count())
	}
}

func TestAdoptionStoreThatPanicsIsAStopAndAWrongLabelIsNoStop(t *testing.T) {
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.panicOnSave = true })
	mgStopped(t, r.err, ceremony.StepAdoptKeyFile, "the key store failed in an unexpected way (it panicked)", "none of the signatures of the plan was made")
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	fake, ctx := mgFakeFor(t)
	_, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "B", Trace: newMgTrace()})
	var mk *ceremony.MakeError
	if !errors.As(err, &mk) || mk.Step != "input" || fake.saved {
		t.Errorf("a label that is not the plan's: %v", err)
	}
	// a call spends the plan whatever it refuses, and the clock is held to the plan again at the make step, since a
	// person confirms between the two
	v = f.verify(t)
	late := ceremony.Env{Now: mgEnvAt(f.plan.Time.Add(ceremony.MaxAdoptionPlanAge + time.Second))}
	_, err = ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: late, Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
	aoWantRefusal(t, err, ceremony.ReasonPlanTooOld)
	if fake.saved {
		t.Error("a key was kept for a plan that is too old")
	}
}

func TestOnlyAVerifiedAdoptionPlanIsMade(t *testing.T) {
	bundle, keys := mgDirs(t)
	st := mgSessionStore(t, bundle, keys, &mgSource{})
	for name, v := range map[string]*ceremony.VerifiedAdoption{"nil": nil, "zero": {}} {
		_, err := ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: mgEnv(), Store: st, Plan: v, Confirmed: "x", Label: "A", Trace: newMgTrace()})
		var mk *ceremony.MakeError
		if !errors.As(err, &mk) || mk.Step != "input" {
			t.Errorf("%s: %v, want a refusal at the input", name, err)
		}
	}
	if got := mgFiles(t, keys); len(got) != 0 {
		t.Errorf("the key directory holds %v after plans that were not verified", got)
	}
}

// G5: a line whose write failed may stand, so the count is said with what is known. G6: the cause is shown in fixed words and never as the text
// of a wrapper or of a path error.
func TestAdoptionStopCountsTheLastLineAsKnownAndShowsTheCauseInFixedWords(t *testing.T) {
	r := mgRunWith(t, func(_ *mgFake, tr *mgTrace) { tr.sigs.failAt = 3 })
	if !strings.Contains(r.err.Error(), "the journal of signatures holds 2 lines, or one more when the last write was cut") ||
		!strings.Contains(r.err.Error(), "have a line in the journal of signatures, or one more when the last write was cut") {
		t.Errorf("the count: %v", r.err)
	}
	r = mgRunWith(t, func(s *mgFake, _ *mgTrace) {
		s.failSave = fmt.Errorf("fsx: write: %w", &fs.PathError{Op: "open", Path: "/secret/keys/A.openpgp.key.age", Err: syscall.ENOSPC})
	})
	msg := r.err.Error()
	if !strings.Contains(msg, "stopped at adopt-key-file: the operating system says that there is no space left;") {
		t.Errorf("the cause: %s", msg)
	}
	for _, bad := range []string{"fsx:", "/secret", "open /", "no space left on device"} {
		if strings.Contains(msg, bad) {
			t.Errorf("the stop shows %q: %s", bad, msg)
		}
	}
	if !errors.Is(r.err, syscall.ENOSPC) {
		t.Error("the cause is lost")
	}
}

// A revocation file that the store wrote is counted before it is read back: when the read-back fails, one file stands, and the stop says that it
// was written and that its read-back did not succeed.
func TestAdoptionStopWhenTheReadBackOfARevocationFailsCountsTheFileThatStands(t *testing.T) {
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.failRevRead = "compromised" })
	msg := r.err.Error()
	for _, w := range []string{
		"stopped at adopt-revoke",
		"ritueel wrote the revocation file A.revocation.compromised.pgp.age, and its read-back or its check did not succeed",
		"the key revocations that stand in the key directory are those named above (1 of 2)",
	} {
		if !strings.Contains(msg, w) {
			t.Errorf("the stop lacks %q: %s", w, msg)
		}
	}
	if strings.Contains(msg, "ritueel wrote no revocation file") || strings.Contains(msg, "read back the revocation files A.revocation.compromised") {
		t.Errorf("the stop says that no file or a read-back file stands: %s", msg)
	}
}

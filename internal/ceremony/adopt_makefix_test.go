package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The rules of the make step that a mistake, a hand-built value or a second caller meets: a typing mistake costs
// nothing, the plan is its bytes, the confirmation is the digest of those bytes, the passphrase is one, and the stops
// say what is true.

// mgImportSource gives a wrong passphrase of the exported file until it is told to give the right one.
type mgImportSource struct {
	mgSource
	right bool
}

func (s *mgImportSource) Passphrase(ctx context.Context, p software.Purpose) ([]byte, error) {
	if p.Role == software.Import && !s.right {
		s.mu.Lock()
		if s.asked == nil {
			s.asked = map[software.Role]int{}
		}
		s.asked[p.Role]++
		s.mu.Unlock()
		return []byte("a wrong passphrase of the export"), nil
	}
	return s.mgSource.Passphrase(ctx, p)
}

func TestAdoptionWrongExportPassphraseCostsNothing(t *testing.T) {
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	bundle, keys := mgDirs(t)
	src := &mgImportSource{}
	sess, err := software.NewSession(src, software.ZeroIsChosen)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	st := mgStore(t, bundle, keys, sess)
	// before an attempt: the passphrase is tried, found wrong, and nothing is spent
	protected, err := v.CheckExportPassphrase(context.Background(), sess, f.plan.SHA256)
	if !protected || !errors.Is(err, ceremony.ErrExportPassphrase) {
		t.Fatalf("CheckExportPassphrase: %v %v", protected, err)
	}
	var ep *ceremony.ExportPassphraseError
	if !errors.As(err, &ep) || strings.Contains(err.Error(), "wrong passphrase of the export") {
		t.Errorf("the error: %v", err)
	}
	// and the make step finds it too, and writes nothing, not even a temporary file
	in := ceremony.AdoptMakeIn{Env: mgEnv(), Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()}
	_, err = ceremony.MakeAdoption(context.Background(), in)
	var stop *ceremony.StoppedError
	if !errors.Is(err, ceremony.ErrExportPassphrase) || errors.As(err, &stop) {
		t.Fatalf("MakeAdoption with a wrong passphrase: %v, want ErrExportPassphrase and no stop", err)
	}
	if got := mgFiles(t, keys); len(got) != 0 {
		t.Fatalf("the key directory holds %v after a wrong passphrase", got)
	}
	if in.Trace.(*mgTrace).sigs.count() != 0 {
		t.Error("a journal line was written")
	}
	// the person types it again: the session forgets the wrong one, the same value is made
	if err := sess.Forget(software.Import); err != nil {
		t.Fatal(err)
	}
	src.right = true
	if protected, err := v.CheckExportPassphrase(context.Background(), sess, f.plan.SHA256); !protected || err != nil {
		t.Fatalf("the right passphrase: %v %v", protected, err)
	}
	if _, err := ceremony.MakeAdoption(context.Background(), in); err != nil {
		t.Fatalf("MakeAdoption after the retry: %v", err)
	}
	if got := mgFiles(t, keys); len(got) != 3 {
		t.Errorf("the key directory holds %v", got)
	}
}

func TestAdoptionExportThatIsNotProtectedAsksNothing(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	v := f.verify(t)
	src := &mgSource{}
	if protected, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256); protected || err != nil || len(src.asked) != 0 {
		t.Errorf("an export that is not protected: %v %v, asked %v", protected, err, src.asked)
	}
}

func TestAdoptionPlanIsItsBytes(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	now := aoClock.Add(time.Minute)
	// a value that was built by hand: the plan with its root left out
	hand := *f.plan
	plan := *f.plan.Plan
	plan.Root = nil
	hand.Plan = &plan
	if _, err := mgVerify(f, &hand, f.export, f.copies(), now); err == nil {
		t.Error("a plan built by hand was verified")
	}
	// a value that was changed after it was read: its bytes are not what it says
	changed := *f.plan
	ad := *f.plan.Adoption
	ad.Label = "B"
	changed.Adoption = &ad
	if _, err := mgVerify(f, &changed, f.export, f.copies(), now); err == nil {
		t.Error("a plan that was changed after it was read was verified")
	}
	// a value with bytes that are not the digest that it carries
	other := *f.plan
	other.SHA256 = strings.Repeat("0", 64)
	if _, err := mgVerify(f, &other, f.export, f.copies(), now); err == nil {
		t.Error("a plan with another digest than its bytes was verified")
	}
	// what is verified is a copy of its own: a change of the caller's value afterwards reaches nothing
	v := f.verify(t)
	f.plan.Adoption.Label = "Z"
	defer func() { f.plan.Adoption.Label = "A" }()
	if v.Plan().Adoption.Label != "A" {
		t.Error("the verified plan shares the callers value")
	}
}

func TestAdoptionLeavesOutIsHeldToTheBundleAndTheRootFile(t *testing.T) {
	// the root file switches the encryption on: the plan leaves the encryption subkey out
	k := exporttest.Make(t, aoSpec())
	files := aoFiles(k.Fingerprint)
	files["want/roots/openpgp.yaml"] = strings.Replace(files["want/roots/openpgp.yaml"], "encryption: false", "encryption: true", 1)
	f := &mgFix{key: k, files: files, export: k.File, plan: aoPlan(t, files, k.File)}
	if len(f.plan.LeavesOut) != 1 || f.plan.LeavesOut[0].Object != "openpgp/encryption" {
		t.Fatalf("leaves out: %+v", f.plan.LeavesOut)
	}
	now := aoClock.Add(time.Minute)
	v, err := mgVerify(f, f.plan, f.export, f.copies(), now)
	if err != nil {
		t.Fatalf("the plan as it was made: %v", err)
	}
	v.Wipe()
	// the bundle has a delegation now that the plan did not leave out
	_, err = ceremony.VerifyAdoptionPlan(f.plan, f.export, f.copies(), append([]ceremony.LeftOut{{Object: "delegations/laptop", Reason: "x"}}, f.plan.LeavesOut...), ceremony.Env{Now: func() time.Time { return now }})
	aoWantRefusal(t, err, ceremony.ReasonPlanDiffers, "leaves_out")
	// a request that the bundle does not have any more
	_, err = ceremony.VerifyAdoptionPlan(f.plan, f.export, f.copies(), nil, ceremony.Env{Now: func() time.Time { return now }})
	aoWantRefusal(t, err, ceremony.ReasonPlanDiffers, "leaves_out")
	// a plan whose leaves_out was emptied by hand does not say what the root file says
	edited := mgEdited(t, f.plan, func(doc map[string]any) { delete(doc, "leaves_out") })
	_, err = ceremony.VerifyAdoptionPlan(edited, f.export, f.copies(), nil, ceremony.Env{Now: func() time.Time { return now }})
	aoWantRefusal(t, err, ceremony.ReasonPlanDiffers, "encryption of the root")
}

func TestAdoptionConfirmationIsTheDigestOfTheVerifiedPlan(t *testing.T) {
	for name, confirmed := range map[string]string{"empty": "", "another digest": strings.Repeat("0", 64), "the first eight of another": "00000000", "seven": "abcdefg", "the digest and more": strings.Repeat("a", 65)} {
		f := mgFixture(t, exporttest.P384, true)
		v := f.verify(t)
		fake, ctx := mgFakeFor(t)
		_, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: confirmed, Label: "A", Trace: newMgTrace()})
		if !errors.Is(err, ceremony.ErrNotConfirmed) || fake.saved {
			t.Errorf("%s: %v (saved %v)", name, err, fake.saved)
		}
	}
	// the whole digest, and the first eight in either case, are the confirmation
	f := mgFixture(t, exporttest.P384, true)
	for _, confirmed := range []string{strings.ToUpper(f.plan.SHA256[:8])} {
		v := f.verify(t)
		fake, ctx := mgFakeFor(t)
		if _, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: confirmed, Label: "A", Trace: newMgTrace()}); err != nil || !fake.saved {
			t.Errorf("%s: %v", confirmed, err)
		}
	}
}

func TestAdoptionPassphraseHasToBeOneForEveryFile(t *testing.T) {
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	fake, ctx := mgFakeFor(t)
	fake.notOne = true
	_, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
	var mk *ceremony.MakeError
	if !errors.As(err, &mk) || mk.Step != "input" || fake.saved || !strings.Contains(err.Error(), "one new passphrase") {
		t.Errorf("a store without a session of one passphrase: %v", err)
	}
	// the real store, with a bare source, says it as well, and nothing is written
	f = mgFixture(t, exporttest.P384, true)
	v = f.verify(t)
	bundle, keys := mgDirs(t)
	_, err = ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: mgEnv(), Store: mgStore(t, bundle, keys, &mgSource{}), Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
	if !errors.As(err, &mk) || mk.Step != "input" || len(mgFiles(t, keys)) != 0 {
		t.Errorf("a store with a bare source: %v", err)
	}
}

func TestAdoptionStopForAFileThatStoodThereSaysSo(t *testing.T) {
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) {
		s.failSave = fmt.Errorf("%w: the file A.openpgp.key.age stands there", software.ErrKeyExists)
	})
	mgStopped(t, r.err, ceremony.StepAdoptKeyFile,
		"a file named A.openpgp.key.age already stands in the key directory, and ritueel did not write or change it",
		"none of the signatures of the plan was made", "the journal of signatures holds 0 lines")
	if strings.Contains(r.err.Error(), "which holds the key") || strings.Contains(r.err.Error(), "start again") || strings.Contains(r.err.Error(), "fresh key directory") {
		t.Errorf("the stop says what is not true or what is the callers: %v", r.err)
	}
}

func TestAdoptionStopCountsTheJournalAndSaysWhatWasNotWritten(t *testing.T) {
	r := mgRunWith(t, func(_ *mgFake, tr *mgTrace) { tr.sigs.failAt = 3 })
	mgStopped(t, r.err, ceremony.StepAdoptSign, "the journal of signatures holds 2 lines", "no certificate, no root file and no record was written by this step")
	if strings.Contains(r.err.Error(), "nothing of this step was written") || strings.Contains(r.err.Error(), "invalid") {
		t.Errorf("the stop: %v", r.err)
	}
}

func TestAdoptionClockIsAskedAgainBeforeTheFirstSignature(t *testing.T) {
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	fake, ctx := mgFakeFor(t)
	var mu sync.Mutex
	calls := 0
	env := ceremony.Env{Now: func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return aoClock.Add(10 * time.Minute)
		}
		return aoClock.Add(ceremony.MaxAdoptionPlanAge + time.Hour)
	}}
	tr := newMgTrace()
	_, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: env, Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: tr})
	mgStopped(t, err, ceremony.StepAdoptSign, "none of the signatures of the plan was made",
		"which was found after the key file was written and before any signature of the plan was made", "the key directory holds A.openpgp.key.age")
	if strings.Contains(err.Error(), "; nothing was written") {
		t.Errorf("the stop of the second clock check says that nothing was written: %v", err)
	}
	aoWantRefusalCause(t, err, ceremony.ReasonPlanTooOld)
	if tr.sigs.count() != 0 {
		t.Error("a signature was journalled after the clock ran out")
	}
}

func aoWantRefusalCause(t testing.TB, err error, code string) {
	t.Helper()
	var refused *ceremony.RefusedError
	if !errors.As(err, &refused) || refused.Reasons[0] != code {
		t.Errorf("the cause of %v is not the refusal %s", err, code)
	}
}

func TestAdoptionTwoCallsAtOnceMakeOnce(t *testing.T) {
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	fake, ctx := mgFakeFor(t)
	fake.enter, fake.release = make(chan struct{}), make(chan struct{})
	in := ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()}
	done := make(chan error, 1)
	go func() { _, err := ceremony.MakeAdoption(ctx, in); done <- err }()
	<-fake.enter // the first call is inside the store
	in2 := in
	in2.Trace = newMgTrace()
	_, err := ceremony.MakeAdoption(ctx, in2)
	var mk *ceremony.MakeError
	if !errors.As(err, &mk) || mk.Step != "input" {
		t.Errorf("the second call: %v", err)
	}
	if v.Plan() == nil || in2.Trace.(*mgTrace).sigs.count() != 0 {
		t.Error("the second call touched something")
	}
	close(fake.release)
	if err := <-done; err != nil {
		t.Fatalf("the first call: %v", err)
	}
}

func TestAdoptionWrongPassphraseAfterTheWriteIsAStopAndSpendsThePlan(t *testing.T) {
	// the store's own read-back says "wrong passphrase" after it wrote the file: that is no typing mistake of the export
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	fake, ctx := mgFakeFor(t)
	fake.failSave = fmt.Errorf("the file was written and failed its check: %w", software.ErrWrongPassphrase)
	tr := newMgTrace()
	in := ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: tr}
	_, err := ceremony.MakeAdoption(ctx, in)
	mgStopped(t, err, ceremony.StepAdoptKeyFile, "the key directory may hold A.openpgp.key.age")
	if errors.Is(err, ceremony.ErrExportPassphrase) {
		t.Error("a wrong passphrase after the write was taken for a typing mistake")
	}
	fake.failSave = nil
	if _, err := ceremony.MakeAdoption(ctx, in); err == nil {
		t.Error("the plan was made again after a stop")
	}
	// the typing mistake's text says that the file may be damaged
	var ep *ceremony.ExportPassphraseError
	if e := (&ceremony.ExportPassphraseError{}); !errors.As(error(e), &ep) || !strings.Contains(e.Error(), "or the exported file is damaged") {
		t.Errorf("the text of the retry error: %v", e)
	}
}

func TestAdoptionPlanOfTheVerifiedValueIsACopyEveryTime(t *testing.T) {
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	p := v.Plan()
	p.Adoption.Label, p.Adoption.ValidUntil, p.SHA256, p.Time = "Z", "2020-01-01T00:00:00Z", strings.Repeat("0", 64), time.Unix(0, 0)
	p.AdoptSignatures[0].N, p.AdoptSignatures[0].Kind = 99, "x"
	if q := v.Plan(); q.Adoption.Label != "A" || q.SHA256 != f.plan.SHA256 || q.AdoptSignatures[0].N != 1 {
		t.Fatal("a change of the copy reached the value")
	}
	fake, ctx := mgFakeFor(t)
	if _, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()}); err != nil {
		t.Fatalf("the make step read what a caller changed: %v", err)
	}
}

func TestAdoptionStopTextsAfterSigningCountAdditionsAndNameRevocations(t *testing.T) {
	r := mgRunWith(t, func(s *mgFake, _ *mgTrace) { s.failRevSave = "superseded" })
	total := len(r.f.plan.AdoptSignatures)
	mgStopped(t, r.err, ceremony.StepAdoptRevoke,
		fmt.Sprintf("the %d additions of the plan", total-2), "(1 of 2)", "revocation files A.revocation.compromised.pgp.age")
	if strings.Contains(r.err.Error(), "all 5 signatures") {
		t.Errorf("the stop says that all signatures live in this process: %v", r.err)
	}
	r = mgRunWith(t, func(s *mgFake, _ *mgTrace) {
		s.failSave = fmt.Errorf("%w: the file stands there", software.ErrKeyExists)
	})
	mgStopped(t, r.err, ceremony.StepAdoptKeyFile, "a temporary file of the writer may stand beside it")
}

func TestAdoptionExportPassphraseIsTriedOnlyForTheConfirmedPlanAndAFreeValue(t *testing.T) {
	f := mgFixture(t, exporttest.P384, true)
	v := f.verify(t)
	src := &mgSource{}
	if _, err := v.CheckExportPassphrase(context.Background(), src, strings.Repeat("0", 64)); !errors.Is(err, ceremony.ErrNotConfirmed) || len(src.asked) != 0 {
		t.Errorf("not confirmed: %v, asked %v", err, src.asked)
	}
	// while a make step runs, the value is refused and nothing is asked
	fake, ctx := mgFakeFor(t)
	fake.enter, fake.release = make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
		done <- err
	}()
	<-fake.enter
	if _, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256); err == nil || len(src.asked) != 0 {
		t.Errorf("while a make runs: %v, asked %v", err, src.asked)
	}
	close(fake.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// after it was made
	if _, err := v.CheckExportPassphrase(context.Background(), src, f.plan.SHA256); err == nil || len(src.asked) != 0 {
		t.Errorf("after the make: %v, asked %v", err, src.asked)
	}
}

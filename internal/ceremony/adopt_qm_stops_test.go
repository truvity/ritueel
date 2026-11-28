package ceremony_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/keystore/software"
)

// The stops of the make step of an adoption, one run for each point at which the store, the journal, the clock or the
// context fails, and what every run leaves: the listing of the places before and after, the files that the text of
// the stop says stand, the lines of the journal, the order, and that the value was spent.

var (
	qmHoldsKeyFile    = regexp.MustCompile(`the key directory holds ([A-Z]\.openpgp\.key\.age)`)
	qmMayHoldKeyFile  = regexp.MustCompile(`the key directory may hold ([A-Z]\.openpgp\.key\.age)`)
	qmHoldsRevs       = regexp.MustCompile(`ritueel wrote and read back the revocation files ([^;]+)`)
	qmMayStand        = regexp.MustCompile(`ritueel may have written the revocation file ([^\s;,]+)`)
	qmUnread          = regexp.MustCompile(`ritueel wrote the revocation file ([^\s;,]+), and its read-back or its check did not succeed`)
	qmCause           = regexp.MustCompile(`stopped at adopt-[a-z-]+: \S`)
	qmAlreadyStood    = regexp.MustCompile(`a file named (\S+) already stands in the key directory, and ritueel did not write or change it`)
	qmLinesOf         = regexp.MustCompile(`(\d+) of the (\d+) signatures of the plan have a line`)
	qmJournalHolds    = regexp.MustCompile(`the journal of signatures holds (\d+) lines`)
	qmRevsStand       = regexp.MustCompile(`those named above \((\d+) of (\d+)\)`)
	qmAdditionsMade   = regexp.MustCompile(`the (\d+) additions of the plan`)
	qmRevFileName     = regexp.MustCompile(`^A\.revocation\.[a-z-]+\.pgp\.age$`)
	qmKeyFileName     = "A.openpgp.key.age"
	qmRevocationNames = func(names []string) []string {
		var out []string
		for _, n := range names {
			if qmRevFileName.MatchString(n) {
				out = append(out, n)
			}
		}
		return out
	}
)

// qmCheckRun holds one run of the make step to everything that must be true after any run, success or stop. It
// returns the number of lines that the journal holds.
func qmCheckRun(t *testing.T, r *qmRun) int {
	t.Helper()
	// nothing but the key directory changed, and nothing there was deleted or replaced
	after := qmSnap(t, r.w.parent)
	for path, was := range r.before {
		if now, ok := after[path]; !ok || now != was {
			t.Errorf("%s was deleted or changed by the run", path)
		}
	}
	for path := range after {
		if _, ok := r.before[path]; !ok && !strings.HasPrefix(path, "keys"+string(filepath.Separator)) {
			t.Errorf("the run wrote %s outside the key directory", path)
		}
	}
	if qmDigest(r.f.export) != r.exp {
		t.Error("the exported bytes changed")
	}
	if b, err := os.ReadFile(r.w.exportPath); err != nil || qmDigest(b) != r.exp {
		t.Errorf("the exported file changed: %v", err)
	}
	if got := qmNames(t, r.w.bundle); len(got) != 0 {
		t.Errorf("the bundle holds %v", got)
	}
	// the key that the store opened is closed whatever happened
	for _, k := range r.st.opened {
		if k.Public() != nil {
			t.Error("a key that the store opened was not closed")
		}
	}
	// nothing was retried
	if r.st.count("save") > 1+len(r.f.plan.Adoption.Reasons) || r.st.count("open") > 1 || r.st.count("save-revocation") > len(r.f.plan.Adoption.Reasons) || r.st.count("read-revocation") > len(r.f.plan.Adoption.Reasons) {
		t.Errorf("the store was asked more than once for something: %v", r.st.calls)
	}
	if n := r.st.count("save") - r.st.count("save-revocation"); n > 1 {
		t.Errorf("the key was kept %d times", n)
	}
	for _, reason := range r.f.plan.Adoption.Reasons {
		if r.st.count("save-revocation-"+reason) > 1 || r.st.count("read-revocation-"+reason) > 1 {
			t.Errorf("the revocation %s was stored or read twice", reason)
		}
	}
	// the plan is spent whatever the run came to
	_, again := ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: qmAfter(r.f), Store: r.st, Plan: r.v, Confirmed: r.f.plan.SHA256, Label: "A", Trace: qmNewTrace()})
	var mk *ceremony.MakeError
	if !errors.As(again, &mk) || mk.Step != "input" || !strings.Contains(again.Error(), "made already") {
		t.Errorf("the value was not spent: %v", again)
	}
	// the journal holds exactly the signatures that were made, in order
	lines := r.tr.sigs.lines
	for i, raw := range lines {
		l, err := files.ReadSignatureLine(raw)
		s := r.f.plan.AdoptSignatures[i]
		if err != nil || l.N != s.N || l.Kind != s.Kind || l.Key != r.f.key.Fingerprint {
			t.Errorf("journal line %d: %v %+v", i+1, err, l)
		}
	}
	if r.tr.births.count() != 0 {
		t.Error("a birth line was written")
	}
	keyDir := qmNames(t, r.w.keys)
	if r.err == nil {
		qmCheckSuccess(t, r, keyDir, len(lines))
		return len(lines)
	}
	if r.made != nil {
		t.Error("a certificate came with an error")
	}
	qmCheckStopText(t, r, keyDir, len(lines))
	return len(lines)
}

// qmCheckSuccess holds a run that made the certificate: the key file and every revocation file stand, and one line
// stands for each signature of the plan.
func qmCheckSuccess(t *testing.T, r *qmRun, keyDir []string, lines int) {
	t.Helper()
	want := []string{qmKeyFileName}
	for _, reason := range r.f.plan.Adoption.Reasons {
		want = append(want, "A.revocation."+reason+".pgp.age")
	}
	slices.Sort(want)
	if !slices.Equal(keyDir, want) {
		t.Errorf("the key directory holds %v, want %v", keyDir, want)
	}
	if r.made == nil || lines != len(r.f.plan.AdoptSignatures) || len(r.made.Signatures) != lines || len(r.made.Revocations) != len(r.f.plan.Adoption.Reasons) {
		t.Fatalf("the success is not whole: %d lines", lines)
	}
	for _, rev := range r.made.Revocations {
		if r.st.real == nil {
			break // the files of the real store are encrypted: their packets are read back by the store
		}
		b, err := os.ReadFile(filepath.Join(r.w.keys, "A.revocation."+rev.Reason+".pgp.age"))
		if err != nil || qmDigest(b) != rev.SHA256 {
			t.Errorf("the revocation file %s is not the packet that the result lists: %v", rev.Reason, err)
		}
	}
}

// qmCheckStopText holds the text of a stop to what stands: the key directory, the lines of the journal, and the
// fixed sentences.
func qmCheckStopText(t *testing.T, r *qmRun, keyDir []string, lines int) {
	t.Helper()
	var st *ceremony.StoppedError
	if !errors.As(r.err, &st) {
		return // a refusal before the first step writes nothing: checked by the listing
	}
	text := r.err.Error()
	for _, w := range qmFixedWords {
		if !strings.Contains(text, w) {
			t.Errorf("the stop lacks %q: %v", w, r.err)
		}
	}
	if strings.Contains(text, "qm-secret-place") {
		t.Errorf("the stop shows a path: %v", r.err)
	}
	for _, w := range qmUnsaidWords {
		if strings.Contains(text, w) {
			t.Errorf("the stop says %q, which is the caller's to say: %v", w, r.err)
		}
	}
	if !pfPrintable(text) {
		t.Errorf("the stop is not printable: %v", r.err)
	}
	// the key directory: what the text says ritueel wrote, what may stand, and what stood there already
	var allowed, required, already []string
	for _, m := range qmAlreadyStood.FindAllStringSubmatch(text, -1) {
		already = append(already, m[1])
	}
	switch {
	case strings.Contains(text, "ritueel wrote nothing to the key directory"):
	case qmHoldsKeyFile.MatchString(text):
		required = append(required, qmKeyFileName)
	case qmMayHoldKeyFile.MatchString(text):
		allowed = append(allowed, qmKeyFileName)
	case slices.Contains(already, qmKeyFileName):
	default:
		t.Errorf("the stop does not say what stands in the key directory: %v", r.err)
	}
	if m := qmHoldsRevs.FindStringSubmatch(text); m != nil {
		for _, n := range strings.Split(m[1], ", ") {
			required = append(required, strings.TrimSpace(n))
		}
	}
	var unread []string
	if m := qmUnread.FindStringSubmatch(text); m != nil {
		required = append(required, m[1])
		unread = append(unread, m[1])
	}
	if !qmCause.MatchString(text) {
		t.Errorf("the stop names no cause, and every fault of the table has one: %v", r.err)
	}
	if m := qmMayStand.FindStringSubmatch(text); m != nil {
		allowed = append(allowed, m[1])
	}
	noRev := strings.Contains(text, "ritueel wrote no revocation file")
	if noRev && slices.ContainsFunc(required, qmRevFileName.MatchString) {
		t.Errorf("the stop says that no revocation file was written and lists %v: %v", required, r.err)
	}
	for _, n := range required {
		if !slices.Contains(keyDir, n) {
			t.Errorf("the stop says that %s stands in the key directory and the directory holds %v: %v", n, keyDir, r.err)
		}
	}
	for _, n := range keyDir {
		if !slices.Contains(required, n) && !slices.Contains(allowed, n) && !slices.Contains(already, n) {
			t.Errorf("%s stands in the key directory and the stop does not say so: %v", n, r.err)
		}
	}
	if noRev {
		for _, n := range qmRevocationNames(keyDir) {
			if !slices.Contains(already, n) {
				t.Errorf("the stop says that no revocation file was written and %s stands: %v", n, r.err)
			}
		}
	}
	// the signatures and the journal
	total := len(r.f.plan.AdoptSignatures)
	if m := qmJournalHolds.FindStringSubmatch(text); m == nil || m[1] != strconv.Itoa(lines) {
		t.Errorf("the stop does not say that the journal holds %d lines: %v", lines, r.err)
	}
	// the words of a cut line are said only for a journal that failed to write a line
	if cut := strings.Contains(text, "or one more when the last write was cut"); cut != strings.Contains(r.err.Error(), "was not written") {
		t.Errorf("the words of a cut line (%v) do not fit the fault: %v", cut, r.err)
	}
	revs := len(r.f.plan.Adoption.Reasons)
	if m := qmLinesOf.FindStringSubmatch(text); m != nil {
		n, _ := strconv.Atoi(m[1])
		of, _ := strconv.Atoi(m[2])
		if n != lines || of != total {
			t.Errorf("the stop says %d of %d signatures have a line and %d of %d do: %v", n, of, lines, total, r.err)
		}
		if a := qmAdditionsMade.FindStringSubmatch(text); a == nil || a[1] != strconv.Itoa(total-revs) {
			t.Errorf("the stop does not say that the %d additions were made: %v", total-revs, r.err)
		}
		if k := qmRevsStand.FindStringSubmatch(text); k == nil || k[1] != strconv.Itoa(len(qmHoldsRevCount(text))+len(unread)) || k[2] != strconv.Itoa(revs) {
			t.Errorf("the stop does not say how many of the %d key revocations stand: %v", revs, r.err)
		}
		if !strings.Contains(text, "signatures of the real key exist, though none was published") {
			t.Errorf("the stop counts lines and does not say that signatures exist: %v", r.err)
		}
	} else {
		switch {
		case strings.Contains(text, "none of the signatures of the plan was made"), strings.Contains(text, "may have been made with the real key and were not kept"):
			if lines != 0 {
				t.Errorf("the stop says that no line stands and the journal holds %d: %v", lines, r.err)
			}
		default:
			t.Errorf("the stop does not say how many signatures were made: %v", r.err)
		}
	}
	// the order: a revocation file stands only when the key file does, and no certificate came
	if len(qmRevocationNames(keyDir)) > 0 && !slices.Contains(keyDir, qmKeyFileName) {
		t.Error("a revocation file stands and the key file does not")
	}
}

// qmHoldsRevCount lists the revocation files that a stop says that ritueel wrote and read back.
func qmHoldsRevCount(text string) []string {
	if m := qmHoldsRevs.FindStringSubmatch(text); m != nil {
		return strings.Split(m[1], ", ")
	}
	return nil
}

func TestQmEveryFailureOfTheStoreIsAStopThatSaysWhatStands(t *testing.T) {
	f := qmDefault(t)
	nAdds := len(f.plan.AdoptSignatures) - len(f.plan.Adoption.Reasons)
	total := len(f.plan.AdoptSignatures)
	// the revocations are the last of the plan, in the order of the reasons: compromised, superseded
	first, second := f.plan.Adoption.Reasons[0], f.plan.Adoption.Reasons[1]
	cases := []struct {
		name  string
		set   func(st *qmStore, tr *qmTrace)
		step  string
		words []string
		lines int
	}{
		{"the key file is refused and nothing is written", func(st *qmStore, _ *qmTrace) { st.failSave = qmDiskFull() }, ceremony.StepAdoptKeyFile,
			[]string{"may hold A.openpgp.key.age", "ritueel wrote no revocation file", "none of the signatures of the plan was made"}, 0},
		{"the key file is written and the store then fails", func(st *qmStore, _ *qmTrace) { st.failSave, st.saveLeaves = qmDiskFull(), true }, ceremony.StepAdoptKeyFile,
			[]string{"may hold A.openpgp.key.age", "none of the signatures of the plan was made"}, 0},
		{"the key file opens no more", func(st *qmStore, _ *qmTrace) {
			st.failOpen = fmt.Errorf("the key file: %w", software.ErrWrongPassphrase)
		}, ceremony.StepAdoptOpenKey,
			[]string{"holds A.openpgp.key.age, written and read back, and opening it again did not succeed", "ritueel wrote no revocation file", "none of the signatures of the plan was made"}, 0},
		{"the store panics when it opens the key", func(st *qmStore, _ *qmTrace) { st.panicOpen = true }, ceremony.StepAdoptOpenKey,
			[]string{"the key store failed in an unexpected way (it panicked)", "none of the signatures of the plan was made"}, 0},
		{"the journal refuses the first line", func(_ *qmStore, tr *qmTrace) { tr.sigs.failAt = 1 }, ceremony.StepAdoptSign,
			[]string{"the line of the signature 1 was not written", "0 of the"}, 0},
		{"the journal refuses the second line", func(_ *qmStore, tr *qmTrace) { tr.sigs.failAt = 2 }, ceremony.StepAdoptSign,
			[]string{"the line of the signature 2 was not written", "1 of the"}, 1},
		{"the journal refuses the last line of the signatures", func(_ *qmStore, tr *qmTrace) { tr.sigs.failAt = nAdds }, ceremony.StepAdoptSign,
			[]string{fmt.Sprintf("the line of the signature %d was not written", nAdds), "ritueel wrote no revocation file"}, nAdds - 1},
		{"the journal refuses the line of the first revocation", func(_ *qmStore, tr *qmTrace) { tr.sigs.failAt = nAdds + 1 }, ceremony.StepAdoptRevoke,
			[]string{"ritueel wrote and read back the revocation files A.revocation." + first + ".pgp.age"}, nAdds},
		{"the journal refuses the line of the last revocation", func(_ *qmStore, tr *qmTrace) { tr.sigs.failAt = total }, ceremony.StepAdoptRevoke,
			[]string{"ritueel wrote and read back the revocation files A.revocation." + first + ".pgp.age, A.revocation." + second + ".pgp.age"}, total - 1},
		{"the first revocation is refused by the store", func(st *qmStore, _ *qmTrace) { st.failRevSave = first }, ceremony.StepAdoptRevoke,
			[]string{"ritueel may have written the revocation file A.revocation." + first + ".pgp.age"}, nAdds},
		{"the first revocation is written and the store then fails", func(st *qmStore, _ *qmTrace) { st.failRevSave, st.revLeaves = first, true }, ceremony.StepAdoptRevoke,
			[]string{"ritueel may have written the revocation file A.revocation." + first + ".pgp.age"}, nAdds},
		{"the second revocation is refused by the store", func(st *qmStore, _ *qmTrace) { st.failRevSave = second }, ceremony.StepAdoptRevoke,
			[]string{"ritueel wrote and read back the revocation files A.revocation." + first + ".pgp.age", "ritueel may have written the revocation file A.revocation." + second + ".pgp.age"}, nAdds + 1},
		{"the first revocation cannot be read back", func(st *qmStore, _ *qmTrace) { st.failRevRead = first }, ceremony.StepAdoptRevoke,
			[]string{"cannot be read back", "ritueel wrote the revocation file A.revocation." + first + ".pgp.age, and its read-back or its check did not succeed"}, nAdds},
		{"the first revocation reads back as another packet", func(st *qmStore, _ *qmTrace) { st.tamperRead = first }, ceremony.StepAdoptRevoke,
			[]string{"is not the packet that was made", "ritueel wrote the revocation file A.revocation." + first + ".pgp.age, and its read-back or its check did not succeed"}, nAdds},
		{"the second revocation reads back as another packet", func(st *qmStore, _ *qmTrace) { st.tamperRead = second }, ceremony.StepAdoptRevoke,
			[]string{"is not the packet that was made", "ritueel wrote and read back the revocation files A.revocation." + first + ".pgp.age", "ritueel wrote the revocation file A.revocation." + second + ".pgp.age, and its read-back or its check did not succeed"}, nAdds + 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := qmDo(t, f, t.Context(), c.set)
			qmStopped(t, r.err, c.step, c.words...)
			if lines := qmCheckRun(t, r); lines != c.lines {
				t.Errorf("the journal holds %d lines, want %d", lines, c.lines)
			}
		})
	}
}

// The store gives the step the key of another person, whose file stands in the key directory: the key that was opened is
// not the key of the plan, so no signature is made with it, and the step stops at the open.
func TestQmAnotherKeyThanThePlansIsAStopAtTheOpenStep(t *testing.T) {
	f := qmDefault(t)
	other := qmBuild(t, qmCases()[2])
	r := qmDo(t, f, t.Context(), func(st *qmStore, _ *qmTrace) { st.openOther = other })
	qmStopped(t, r.err, ceremony.StepAdoptOpenKey, "is not the key of the plan", "written, read back and opened again", "none of the signatures of the plan was made")
	if lines := qmCheckRun(t, r); lines != 0 {
		t.Errorf("%d lines for a key that is not the plan's", lines)
	}
}

// A key that the store closes before the step uses it is a key that cannot sign: the step stops, wherever it first finds
// out, with the text true to what stands, and no signature has a line.
func TestQmAKeyThatIsClosedBeforeItSignsIsAStop(t *testing.T) {
	f := qmDefault(t)
	r := qmDo(t, f, t.Context(), func(st *qmStore, _ *qmTrace) {
		st.onOpened = func() {
			st.mu.Lock()
			k := st.opened[len(st.opened)-1]
			st.mu.Unlock()
			_ = k.Close()
		}
	})
	var stopped *ceremony.StoppedError
	if !errors.As(r.err, &stopped) || (stopped.Step != ceremony.StepAdoptOpenKey && stopped.Step != ceremony.StepAdoptSign) {
		t.Fatalf("err = %v, want a stop at the open or at the signatures", r.err)
	}
	qmStopped(t, r.err, stopped.Step)
	if lines := qmCheckRun(t, r); lines != 0 {
		t.Errorf("%d lines for signatures of a key that was closed", lines)
	}
}

func TestQmAStoreThatPanicsWhenItKeepsTheKeyIsAStopAtTheKeyFile(t *testing.T) {
	f := qmDefault(t)
	r := qmDo(t, f, t.Context(), func(st *qmStore, _ *qmTrace) { st.panicSave = true })
	qmStopped(t, r.err, ceremony.StepAdoptKeyFile, "the key store failed in an unexpected way (it panicked)", "none of the signatures of the plan was made")
	qmCheckRun(t, r)
}

// The plan that the verified value gives is a copy on every call: a caller that changes it (the digest of a signature,
// the subject or the kind of one, a reason, the primary mark, the subkeys, a count) changes nothing that the make step
// reads, so the step makes what was verified, and the value gives the plan that it was made from again.
func TestQmAChangeOfThePlanThatTheValueGaveDoesNotReachTheMakeStep(t *testing.T) {
	f := qmDefault(t)
	v := f.mustVerify(t)
	p := v.Plan()
	p.AdoptSignatures[0].TBSSHA256 = strings.Repeat("ab", 32)
	p.AdoptSignatures[1].Subject = "A/user-id-1"
	p.AdoptSignatures[0].Kind = "user-id-revocation"
	p.AdoptSignatures[len(p.AdoptSignatures)-1].Reason = "retired"
	p.Adoption.UserIDs[slices.IndexFunc(p.Adoption.UserIDs, func(u ceremony.AdoptUserID) bool { return u.Primary })].Primary = false
	p.Adoption.Subkeys[0].Fingerprint = strings.Repeat("ab", 20)
	p.Adoption.Counts.UserIDsRevoked++
	p.Adoption.Label = "B"
	p.SHA256 = strings.Repeat("0", 64)
	again := v.Plan()
	if again == p || !reflect.DeepEqual(again, f.plan) {
		t.Error("the value does not give the plan that it was made from after a caller changed a copy")
	}
	again.Adoption.Reasons[0] = "no-reason"
	if v.Plan().Adoption.Reasons[0] != "compromised" {
		t.Error("two copies share a list")
	}
	r := qmDoValue(t, f, v, t.Context(), qmAfter(f), nil)
	if r.err != nil {
		t.Fatalf("MakeAdoption: %v", r.err)
	}
	qmCheckRun(t, r)
	for i, s := range f.plan.AdoptSignatures {
		if r.made.Signatures[i].Kind != s.Kind || r.made.Signatures[i].Subject != s.Subject {
			t.Errorf("signature %d is not the plan's", i+1)
		}
	}
}

// qmAdoptSteps is the order of the steps.
var qmAdoptSteps = []string{ceremony.StepAdoptKeyFile, ceremony.StepAdoptOpenKey, ceremony.StepAdoptSign, ceremony.StepAdoptRevoke, ceremony.StepAdoptCertificate}

// The context ends between any two actions of the step: after n questions to it, for every n until the run is
// whole. The steps come in order, and each stop is true to what stands.
func TestQmAContextThatEndsBetweenAnyTwoActionsLeavesWhatTheStopSays(t *testing.T) {
	f := qmDefault(t)
	lastStep, stops := -1, 0
	for n := 0; ; n++ {
		if n > 60 {
			t.Fatal("the run does not end")
		}
		ctx := qmCtxAfter(n)
		r := qmDo(t, f, ctx, nil)
		lines := qmCheckRun(t, r)
		if r.err == nil {
			if ctx.asked.Load() == 0 {
				t.Error("the context was never asked")
			}
			t.Logf("the run is whole after %d questions to the context; %d stops before it", n, stops)
			break
		}
		stops++
		if !errors.Is(r.err, context.Canceled) {
			t.Fatalf("n=%d: the cause is not the context: %v", n, r.err)
		}
		var stopped *ceremony.StoppedError
		if !errors.As(r.err, &stopped) {
			// a context that is done before the first step is the context's own error, before any step
			if n > 1 {
				t.Errorf("n=%d: not a stop: %v", n, r.err)
			}
			continue
		}
		step := slices.Index(qmAdoptSteps, stopped.Step)
		if step < lastStep {
			t.Errorf("n=%d: the stop at %s comes after one at %s", n, qmAdoptSteps[step], qmAdoptSteps[lastStep])
		}
		lastStep = step
		if step < 2 && lines != 0 {
			t.Errorf("n=%d: %d lines before the first signature", n, lines)
		}
		if r.made != nil {
			t.Errorf("n=%d: a certificate with a stop", n)
		}
	}
	if lastStep != len(qmAdoptSteps)-1 {
		t.Errorf("the last stop was at %s: the context never ended inside the last step", qmAdoptSteps[lastStep])
	}
}

// The clock that fails in the middle of the lines of the journal is a stop at the signatures with the lines that
// were written.
func TestQmAClockThatFailsInTheMiddleOfTheSignaturesIsAStop(t *testing.T) {
	f := qmDefault(t)
	var mu sync.Mutex
	reads := 0
	env := ceremony.Env{Now: func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		reads++
		if reads == 5 { // the input, the check before the first signature, the lines 1 and 2, and the failure at the third
			panic("test: the clock")
		}
		return f.plan.Time.Add(10 * time.Minute)
	}}
	r := qmDoEnv(t, f, t.Context(), env, nil)
	qmStopped(t, r.err, ceremony.StepAdoptSign, "the clock could not be read", "2 of the")
	if lines := qmCheckRun(t, r); lines != 2 {
		t.Errorf("%d lines", lines)
	}
}

// Every case of the plan is made through the whole of the step with a store that keeps files, and the key directory
// holds exactly the key file and one file for each reason.
func TestQmMakeThroughEveryCaseLeavesTheKeyFileAndTheRevocations(t *testing.T) {
	for _, c := range qmCases() {
		t.Run(c.name, func(t *testing.T) {
			f := qmBuild(t, c)
			r := qmDo(t, f, t.Context(), nil)
			if r.err != nil {
				t.Fatalf("MakeAdoption: %v", r.err)
			}
			qmCheckRun(t, r)
			if got := r.made.Checked; !slices.Equal(got, []string{ceremony.CheckedAdoptedKeyFile, ceremony.CheckedAdoptionSignatures, ceremony.CheckedAdoptionRevocations, ceremony.CheckedAdoptedCertificate}) {
				t.Errorf("checked: %v", got)
			}
			if !slices.Equal(r.st.calls[:2], []string{"save", "open"}) {
				t.Errorf("the order of the store: %v", r.st.calls)
			}
			// the revocation files are written before the certificate is returned, in the order of the reasons
			order := append([]string(nil), r.st.calls[2:]...)
			var want []string
			for _, reason := range f.plan.Adoption.Reasons {
				want = append(want, "save-revocation-"+reason, "read-revocation-"+reason)
			}
			if !slices.Equal(order, want) {
				t.Errorf("the calls after the key was opened: %v, want %v", order, want)
			}
		})
	}
}

// qmDiskFull is an operating-system fault with a path in it: the stop says the fault in fixed words and never the path.
func qmDiskFull() error {
	return &fs.PathError{Op: "write", Path: "/qm-secret-place/A.openpgp.key.age.tmp", Err: syscall.ENOSPC}
}

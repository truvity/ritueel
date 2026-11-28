package ceremony_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The whole run of an adoption through Run, after the attempt: what it writes, and each stop.

const mgName = "20261126T120000Z-apply"

// crFiles is the files (not the folders) that a run added.
func crFiles(added []string, after map[string]string) []string {
	var out []string
	for _, p := range added {
		if after[p] != "dir" {
			out = append(out, p)
		}
	}
	return out
}

func TestTheWholeRunOfAnAdoptionWritesExactlyTheFilesOfTheCeremonyAndTheCheckIsClean(t *testing.T) {
	for _, saved := range []bool{true, false} {
		s := crNew(t, true)
		if saved {
			s.writePlanFolder()
		}
		before := crTree(t, s)
		done, err := s.run(saved)
		if err != nil {
			t.Fatalf("saved %v: %v", saved, err)
		}
		after := crTree(t, s)
		name := s.f.plan.Name
		hist := "ca/history/" + name + "/"
		want := []string{hist + "attempt.json", hist + "births.jsonl", hist + "record.json", hist + "signatures.jsonl", hist + "transcript.txt", "ca/roots/A/root.json"}
		if !saved {
			want = append(want, hist+"plan.json", hist+"wanted/ritueel.yaml", hist+"wanted/want/openpgp.yaml", hist+"wanted/want/roots/openpgp.yaml")
		}
		got := crFiles(crAdded(t, before, after), after)
		var rest []string
		for _, p := range got {
			if strings.HasPrefix(p, "ca/trust/1-") {
				rest = append(rest, p[strings.LastIndex(p, "/")+1:])
				continue
			}
			if !slices.Contains(want, p) {
				t.Errorf("saved %v: a file that is not of the ceremony: %s", saved, p)
			}
		}
		for _, p := range want {
			if !slices.Contains(got, p) {
				t.Errorf("saved %v: the file %s was not written", saved, p)
			}
		}
		fp := s.f.key.Fingerprint
		slices.Sort(rest)
		if !slices.Equal(rest, []string{fp + ".asc", fp + ".pgp"}) {
			t.Errorf("saved %v: the trust set holds %v", saved, rest)
		}
		if rep := s.bundle.check(); !rep.Clean() || rep.Records != 1 {
			t.Errorf("saved %v: the history check: %v", saved, rep.Findings)
		}
		if done.Records != 1 || done.TrustSequence != 1 || !strings.HasPrefix(done.TrustSet, "trust/1-") || len(done.Roots) != 1 ||
			done.Roots[0] != (ceremony.RootInfo{Label: "A", Store: "software", NotAfter: "2029-11-26T00:00:00Z", OpenPGPFingerprint: fp}) {
			t.Errorf("saved %v: Done %+v", saved, done)
		}
		if len(done.Artifacts) != 3 {
			t.Errorf("saved %v: the artifacts: %v", saved, done.Artifacts)
		}
		// nothing was written outside the bundle, the store is closed and the secret is let go
		if crSame(before, after, "keys", "export") != "" {
			t.Errorf("saved %v: %s", saved, crSame(before, after, "keys", "export"))
		}
		if s.fake.closed != 1 {
			t.Errorf("saved %v: the store was closed %d times", saved, s.fake.closed)
		}
		// no passphrase is anywhere in the bundle
		for _, secret := range []string{mgNewPass, mgExportPass} {
			_ = filepath.WalkDir(filepath.Join(s.root, "ca"), func(p string, d os.DirEntry, _ error) error {
				if d != nil && d.Type().IsRegular() {
					if b, _ := os.ReadFile(p); strings.Contains(string(b), secret) {
						t.Errorf("a passphrase is in %s", p)
					}
				}
				return nil
			})
		}
	}
}

// crSame is "" when nothing under the named folders of the root changed.
func crSame(before, after map[string]string, folders ...string) string {
	for _, f := range folders {
		for k, v := range after {
			if (k == f || strings.HasPrefix(k, f+"/")) && before[k] != v {
				return "changed or added: " + k
			}
		}
		for k := range before {
			if (k == f || strings.HasPrefix(k, f+"/")) && after[k] == "" {
				return "gone: " + k
			}
		}
	}
	return ""
}

// crEvents are the changing calls that a whole run makes on the bundle, in order, from a run on a setup of its own.
func crEvents(t *testing.T, saved bool) []string {
	t.Helper()
	s := crNew(t, true)
	if saved {
		s.writePlanFolder()
	}
	if _, err := s.run(saved); err != nil {
		t.Fatal(err)
	}
	return s.bundle.r.since(s.mark)
}

// crAt is the place (from 1) of the nth event that holds part.
func crAt(t *testing.T, events []string, part string, nth int) int {
	t.Helper()
	for i, e := range events {
		if strings.Contains(e, part) {
			if nth--; nth == 0 {
				return i + 1
			}
		}
	}
	t.Fatalf("no event with %q", part)
	return 0
}

// crStopCase is one stop: how to bring it about, the step, and what stands on the disk afterwards.
type crStopCase struct {
	step  string
	setup func(t *testing.T, s *crSetup)
	// disk says which of these stand: attempt, journals-lines, transcript, root.json, set, tmp-set, record.
	disk map[string]bool
	// words must be in the text; absent must not be.
	words []string
}

func TestEveryStopOfTheRunOfAnAdoptionIsAStopWithTrueWords(t *testing.T) {
	ev := crEvents(t, true)
	total := len(mgFixture(t, exporttest.P384, true).plan.AdoptSignatures)
	cases := map[string]crStopCase{
		"the attempt cannot be written": {ceremony.StepAttempt, func(t *testing.T, s *crSetup) { s.failAt(crAt(t, ev, "attempt.json", 1) - 1) },
			map[string]bool{"attempt": false}, []string{"no attempt, journal line, root.json, trust set or record was written", "ritueel wrote nothing to the key directory", "no attempt was opened, so nothing needs closing"}},
		"the key file is refused": {ceremony.StepAdoptKeyFile, func(t *testing.T, s *crSetup) { s.fake.failSave = errors.New("test: the key file was refused") },
			map[string]bool{"attempt": true}, []string{"the key directory may hold A.openpgp.key.age", "none of the signatures of the plan was made"}},
		"the key file does not open": {ceremony.StepAdoptOpenKey, func(t *testing.T, s *crSetup) { s.fake.failOpen = errors.New("test: it does not open") },
			map[string]bool{"attempt": true}, []string{"opening it again did not succeed"}},
		"the context ends before the signatures": {ceremony.StepAdoptSign, func(t *testing.T, s *crSetup) { s.fake.cancelOnOpen = true },
			map[string]bool{"attempt": true}, []string{"none of the signatures of the plan was made", "the run was cancelled"}},
		"a revocation is refused": {ceremony.StepAdoptRevoke, func(t *testing.T, s *crSetup) { s.fake.failRevSave = "superseded" },
			map[string]bool{"attempt": true, "lines": true}, []string{"ritueel wrote and read back the revocation files A.revocation.compromised.pgp.age"}},
		"the context ends before the certificate": {ceremony.StepAdoptCertificate, func(t *testing.T, s *crSetup) {
			armed, n := false, 0
			s.src.afterChoose = func() { armed = true }
			s.clockHook = func(int) *time.Time {
				if !armed {
					return nil
				}
				if _, err := os.Stat(filepath.Join(s.bundleDir(), "history", s.f.plan.Name, "attempt.json")); err != nil {
					return nil
				}
				if n++; n == 2+total {
					s.cancel()
				}
				return nil
			}
		}, map[string]bool{"attempt": true, "lines": true}, []string{"the key revocation"}},
		"the journals are damaged": {ceremony.StepJournals, func(t *testing.T, s *crSetup) {
			s.bundle = openBundle(t, s.bundleDir(), 0)
			s.bundle.r.corruptAt = 2
		}, map[string]bool{"attempt": true, "lines": true}, []string{"the journal of signatures holds the ", "was not written to the bundle and is gone with this run"}},
		"the transcript cannot be written": {ceremony.StepTranscript, func(t *testing.T, s *crSetup) { s.failAt(crAt(t, ev, "transcript.txt", 1) - 1) },
			map[string]bool{"attempt": true, "lines": true}, []string{"transcript.txt may or may not stand", "no root.json, trust set or record was written", "was not written to the bundle and is gone with this run"}},
		"root.json cannot be written": {ceremony.StepArtifacts, func(t *testing.T, s *crSetup) { s.failAt(crAt(t, ev, "roots/A/(tmp)", 1)) },
			map[string]bool{"attempt": true, "lines": true, "transcript": true}, []string{"root.json was not written", "the trust set was not written", "was not written to the bundle and is gone with this run", "the folders roots/, roots/A/ and trust/ may stand, some of them empty"}},
		"the set is half written": {ceremony.StepArtifacts, func(t *testing.T, s *crSetup) { s.failAt(crAt(t, ev, ".pgp", 2)) },
			map[string]bool{"attempt": true, "lines": true, "transcript": true, "root.json": true, "tmp-set": true},
			[]string{"root.json stands", "no trust set stands, and a temporary folder of the writer may stand in trust/", "is in no trust set; a copy of it may stand in the temporary folder of the writer in trust/, which is not a trust set and which nothing reads"}},
		"the set stands though the writer fails": {ceremony.StepArtifacts, func(t *testing.T, s *crSetup) { s.failAt(crAt(t, ev, "sync-dir trust", 2)) },
			map[string]bool{"attempt": true, "lines": true, "transcript": true, "root.json": true, "set": true}, []string{"root.json stands", "the trust set stands"}},
		"the record cannot be written": {ceremony.StepRecord, func(t *testing.T, s *crSetup) { s.failAt(crAt(t, ev, "write history/"+mgName+"/(tmp)", 3)) },
			map[string]bool{"attempt": true, "lines": true, "transcript": true, "root.json": true, "set": true}, []string{"record.json was not written"}},
		"the record stands though the writer fails": {ceremony.StepRecord, func(t *testing.T, s *crSetup) { s.failAt(len(ev)) },
			map[string]bool{"attempt": true, "lines": true, "transcript": true, "root.json": true, "set": true, "record": true},
			[]string{"record.json stands, and it closes the attempt", "the revocation files are those that the record of this ceremony lists"}},
		"the check of the key file fails before the record": {ceremony.StepArtifacts, func(t *testing.T, s *crSetup) { s.fake.checkErr = errors.New("test: the key does not sign") },
			map[string]bool{"attempt": true, "lines": true, "transcript": true, "root.json": true, "set": true},
			[]string{"the check of the key file did not pass", "root.json stands", "the trust set stands"}},
		"the check of a revocation file fails before the record": {ceremony.StepArtifacts, func(t *testing.T, s *crSetup) { s.fake.tamper = true },
			map[string]bool{"attempt": true, "lines": true, "transcript": true, "root.json": true, "set": true},
			[]string{"the check of a revocation file did not pass", "no record was written"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := crNew(t, true)
			s.writePlanFolder()
			c.setup(t, s)
			before := crTree(t, s)
			_, err := s.run(true)
			st, top := crTop(err)
			if !top {
				t.Fatalf("err = %v (%T), want a stop at the top", err, err)
			}
			if st.Step != c.step {
				t.Errorf("the step is %s, want %s", st.Step, c.step)
			}
			msg := err.Error()
			if wantOpen := c.disk["attempt"] && !c.disk["record"]; st.Attempt != wantOpen {
				t.Errorf("Attempt = %v", st.Attempt)
			}
			for _, w := range append([]string{"the exported file was not touched", "ritueel deleted nothing", "history/" + mgName}, c.words...) {
				if !strings.Contains(msg, w) {
					t.Errorf("the stop lacks %q:\n%s", w, msg)
				}
			}
			// the new certificate is in memory only until the set is written: the words say so exactly then
			lost := strings.Contains(msg, "gone with this run")
			if wantLost := !c.disk["set"] && c.disk["attempt"] && (c.step == ceremony.StepJournals || c.step == ceremony.StepTranscript || c.step == ceremony.StepArtifacts); lost != wantLost {
				t.Errorf("the stop says the certificate is lost: %v, but it should: %v", lost, wantLost)
			}
			if !c.disk["attempt"] || c.disk["record"] {
				if strings.Contains(msg, "keeps its open attempt") || strings.Contains(msg, "an attempt that is open") {
					t.Errorf("the stop says an attempt is open when none is, or the record closed it: %s", msg)
				}
			} else {
				// A stop from the step that writes root.json and the trust set on may leave one standing: the words say so, name no way to close the
				// attempt, and send the person to a new bundle. A stop before it names ritueel close with the ceremony and a reason, and then
				// ritueel apply again in this bundle with a fresh key directory, which makes a new plan.
				keeps := "this bundle keeps its open attempt until you close it with ritueel close " + mgName + " --reason \"<why>\""
				tryAgain := "the same plan is never run again, and once the attempt is closed, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan"
				if c.step == ceremony.StepArtifacts || c.step == ceremony.StepRecord {
					keeps = "this bundle keeps its open attempt, and a root file or a trust set may stand from this ceremony; closing an attempt after which one stands is not built yet, so ritueel close refuses it if one stands"
					tryAgain = "the same plan is never run again, and to try again, make a new bundle with the same wanted files and use a fresh key directory"
				}
				for _, w := range []string{keeps + "; " + tryAgain, "is not to be used as the copy for the restore check"} {
					if !strings.Contains(msg, w) {
						t.Errorf("the stop lacks %q", w)
					}
				}
				// the other way on is the one of the other kind of stop, and is not said
				other := "make a new bundle with the same wanted files and use a fresh key directory"
				if c.step == ceremony.StepArtifacts || c.step == ceremony.StepRecord {
					other = "run ritueel apply again in this bundle"
				}
				if strings.Contains(msg, other) {
					t.Errorf("the stop says %q: %s", other, msg)
				}
			}
			for _, bad := range []string{"delete the", "remove the", "edit the", "by hand", "prompt:", "software:", "fsx:", "openpgp:", "ceremony:", "passfd:"} {
				if strings.Contains(msg, bad) {
					t.Errorf("the stop says %q: %s", bad, msg)
				}
			}
			if !pfPrintable(msg) {
				t.Errorf("the stop is not printable ASCII")
			}
			// the disk is what the stop says
			after := crTree(t, s)
			added := crAdded(t, before, after)
			has := func(part string) bool { return crHas(added, part) }
			hist := "ca/history/" + mgName + "/"
			got := map[string]bool{
				"attempt":    has(hist + "attempt.json"),
				"transcript": has(hist + "transcript.txt"),
				"root.json":  has("roots/A/root.json"),
				"set":        has("ca/trust/1-") && !has("ca/trust/.rt"),
				"tmp-set":    has("ca/trust/.rt"),
				"record":     has(hist + "record.json"),
			}
			for k, want := range c.disk {
				if k == "lines" {
					continue
				}
				if got[k] != want {
					t.Errorf("on disk %s is %v, want %v (added %v)", k, got[k], want, added)
				}
			}
			if !c.disk["record"] && got["record"] {
				t.Error("a record stands")
			}
			if c.disk["lines"] {
				if b, err := os.ReadFile(filepath.Join(s.bundleDir(), "history", mgName, "signatures.jsonl")); err != nil || len(b) == 0 {
					t.Errorf("the journal of signatures holds no line: %v", err)
				}
			}
			if s.fake.closed != 1 {
				t.Errorf("the store was closed %d times", s.fake.closed)
			}
			if crSame(before, after, "keys", "export") != "" {
				t.Errorf("%s", crSame(before, after, "keys", "export"))
			}
		})
	}
}

func TestTheInputOfTheMakeStepIsCheckedOnceMoreBeforeTheAttemptIsOpened(t *testing.T) {
	s := crNew(t, true)
	s.writePlanFolder()
	armed, n := false, 0
	s.src.afterChoose = func() { armed = true }
	late := aoClock.Add(ceremony.MaxAdoptionPlanAge + time.Hour)
	s.clockHook = func(int) *time.Time {
		if !armed {
			return nil
		}
		// the first read after the passphrases is the last judgement of the preparation, the second the check before the attempt
		if n++; n == 2 {
			return &late
		}
		return nil
	}
	before := crTree(t, s)
	_, err := s.run(true)
	var ref *ceremony.RefusedError
	var st *ceremony.StoppedError
	if !errors.As(err, &ref) || errors.As(err, &st) || len(ref.Reasons) != 1 || ref.Reasons[0] != ceremony.ReasonPlanTooOld {
		t.Fatalf("err = %v (%s)", err, pfKind(err))
	}
	sameTree(t, "the refused run", before, crTree(t, s))
	if s.fake.closed != 1 {
		t.Errorf("the store was closed %d times", s.fake.closed)
	}
}

func TestAnAttemptThatAnotherRunWroteFirstIsTheRefusalOfAUsedPlan(t *testing.T) {
	s := crNew(t, true)
	s.writePlanFolder()
	armed, n := false, 0
	s.src.afterChoose = func() { armed = true }
	s.clockHook = func(int) *time.Time {
		if armed {
			// the third read after the passphrases is the time of the attempt
			if n++; n == 3 {
				if err := os.WriteFile(filepath.Join(s.bundleDir(), "history", s.f.plan.Name, "attempt.json"), []byte("{}"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		return nil
	}
	_, err := s.run(true)
	var ref *ceremony.RefusedError
	if !errors.As(err, &ref) || ref.Reasons[0] != ceremony.ReasonPlanUsed {
		t.Fatalf("err = %v (%s)", err, pfKind(err))
	}
	if !strings.Contains(err.Error(), "wrote no attempt and made no key") {
		t.Errorf("the words: %v", err)
	}
}

// After the run: a second run of the plan is stale; after a stop it meets the open attempt; a used key directory is refused.
func TestASecondRunOfAnAdoptionIsRefusedWhateverTheFirstDid(t *testing.T) {
	refill := func(s *crSetup) {
		s.src = &arSource{ev: s.ev, imports: []arAns{{pass: mgExportPass}}, chooses: []arAns{{pass: mgNewPass}}}
		s.ev.log = nil
	}
	t.Run("after a run that ended well", func(t *testing.T) {
		s := crNew(t, true)
		s.writePlanFolder()
		if _, err := s.run(true); err != nil {
			t.Fatal(err)
		}
		refill(s)
		before := crTree(t, s)
		_, err := s.run(true)
		var ref *ceremony.RefusedError
		if !errors.As(err, &ref) || ref.Reasons[0] != ceremony.ReasonPlanStale {
			t.Errorf("err = %v (%s)", err, pfKind(err))
		}
		sameTree(t, "the second run", before, crTree(t, s))
	})
	t.Run("after a stop", func(t *testing.T) {
		s := crNew(t, true)
		s.writePlanFolder()
		s.fake.failSave = errors.New("test: the key file was refused")
		if _, err := s.run(true); err == nil {
			t.Fatal("the first run did not stop")
		}
		refill(s)
		before := crTree(t, s)
		_, err := s.run(true)
		var ref *ceremony.RefusedError
		if !errors.As(err, &ref) || ref.Reasons[0] != ceremony.ReasonUnfinishedCeremony {
			t.Errorf("err = %v (%s)", err, pfKind(err))
		}
		sameTree(t, "the second run", before, crTree(t, s))
	})
	t.Run("on a fresh bundle with a used key directory", func(t *testing.T) {
		s := crNew(t, true)
		s.writePlanFolder()
		if err := os.WriteFile(filepath.Join(s.keyDir, "A.openpgp.key.age"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := s.run(true)
		var be *ceremony.BackendError
		if !errors.As(err, &be) || be.Reasons[0] != ceremony.ReasonKeyExists {
			t.Errorf("err = %v (%s)", err, pfKind(err))
		}
	})
}

// A refusal that the make step meets after the attempt is open (the clock passed the end of the plan while the key was kept) is
// a stop, exit code 1, whatever its cause is: the cause stays reachable as the refusal that it is.
func TestARefusalOfTheMakeStepAfterTheAttemptIsAStopAndNeverARefusal(t *testing.T) {
	s := crNew(t, true)
	s.writePlanFolder()
	armed, n := false, 0
	late := aoClock.Add(ceremony.MaxAdoptionPlanAge + time.Hour)
	s.src.afterChoose = func() { armed = true }
	s.clockHook = func(int) *time.Time {
		if !armed {
			return nil
		}
		if _, err := os.Stat(filepath.Join(s.bundleDir(), "history", s.f.plan.Name, "attempt.json")); err != nil {
			return nil
		}
		// the first read after the attempt is the input of the make step, the second the clock before the first signature
		if n++; n == 2 {
			return &late
		}
		return nil
	}
	_, err := s.run(true)
	var ref *ceremony.RefusedError
	st, top := crTop(err)
	if !top || !errors.As(err, &ref) || ref.Reasons[0] != ceremony.ReasonPlanTooOld {
		t.Fatalf("err = %v (%T)", err, err)
	}
	if st.Step != ceremony.StepAdoptSign || !st.Attempt {
		t.Errorf("step %s, attempt %v", st.Step, st.Attempt)
	}
}

// One run with the real store, end to end, with the self-check: the key file and the revocation files are in the key directory,
// and the key opens with the new passphrase.
func TestTheRunOfAnAdoptionWithTheRealStore(t *testing.T) {
	s := arNew(t, true)
	s.writePlanFolder()
	in := s.in(true)
	in.OpenAdoptStore = nil
	done, err := ceremony.Run(context.Background(), in)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if done.Records != 1 || done.Roots[0].OpenPGPFingerprint != s.f.key.Fingerprint {
		t.Errorf("Done %+v", done)
	}
	if got := mgFiles(t, s.keyDir); strings.Join(got, ",") != "A.openpgp.key.age,A.revocation.compromised.pgp.age,A.revocation.superseded.pgp.age" {
		t.Errorf("the key directory holds %v", got)
	}
	if rep := s.bundle.check(); !rep.Clean() {
		t.Errorf("the history check: %v", rep.Findings)
	}
	store := mgStore(t, s.bundleDir(), s.keyDir, &mgSource{})
	if err := store.CheckAdopted(context.Background(), "A", mgExpect(t, &mgFix{export: s.f.export})); err != nil {
		t.Errorf("the key does not open with the new passphrase: %v", err)
	}
	if got := s.ev.all(); got != "confirm-read,ask-import,ask-choose" {
		t.Errorf("the order of the asks: %s", got)
	}
}

// crTop returns the stop that the error is, and false when the error is anything else or wraps a stop in another type: the
// command maps the type of the error that Run returns, so a stop must be at the top.
func crTop(err error) (*ceremony.StoppedError, bool) {
	var st *ceremony.StoppedError
	if !errors.As(err, &st) {
		return nil, false
	}
	return st, err.Error() == st.Error()
}

// A clock that cannot be read, right before the first signature and in the middle of the signatures, is named as the cause of the stop.
func TestAClockThatCannotBeReadAfterTheAttemptIsNamedAsTheCauseOfTheStop(t *testing.T) {
	for name, nth := range map[string]int{"right before the first signature": 2, "in the middle of the signatures": 4} {
		t.Run(name, func(t *testing.T) {
			s := crNew(t, true)
			s.writePlanFolder()
			armed, n := false, 0
			s.src.afterChoose = func() { armed = true }
			s.clockHook = func(int) *time.Time {
				if !armed {
					return nil
				}
				if _, err := os.Stat(filepath.Join(s.bundleDir(), "history", s.f.plan.Name, "attempt.json")); err != nil {
					return nil
				}
				if n++; n == nth {
					panic("test: the clock fails")
				}
				return nil
			}
			_, err := s.run(true)
			st, top := crTop(err)
			if !top || st.Step != ceremony.StepAdoptSign || !strings.Contains(err.Error(), "stopped at adopt-sign: the clock could not be read;") {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// A direct apply whose write of the plan folder is cut stops with the words and the cause rule of the stops of the run of an adoption.
func TestAStopAtTheWriteOfThePlanFolderOfAnAdoptionHasTheWordsOfItsRun(t *testing.T) {
	s := crNew(t, true)
	s.failAt(8)
	_, err := s.run(false)
	st, top := crTop(err)
	if !top || st.Step != ceremony.StepWritePlan || st.Attempt {
		t.Fatalf("err = %v", err)
	}
	msg := err.Error()
	for _, w := range []string{
		"stopped at write-plan: a write of the ceremony folder failed, so the folder writes no more;",
		"the plan folder history/" + mgName + " may hold some of its files, and no attempt, journal line, root.json, trust set or record was written",
		"ritueel wrote nothing to the key directory",
		"the exported file was not touched; ritueel deleted nothing",
		"no attempt was opened, so nothing needs closing",
	} {
		if !strings.Contains(msg, w) {
			t.Errorf("the stop lacks %q: %s", w, msg)
		}
	}
	for _, bad := range []string{"ceremony folder:", "fsx:", "/", "this bundle keeps its open attempt"} {
		if strings.Contains(strings.ReplaceAll(msg, "history/"+mgName, ""), bad) {
			t.Errorf("the stop shows %q: %s", bad, msg)
		}
	}
}

// A key store that panics in its own check of the kept key, or in the read-back of a revocation at the artifacts, is named as the cause.
func TestAStoreThatPanicsInTheChecksBeforeTheRecordIsNamedAsTheCause(t *testing.T) {
	for name, c := range map[string]struct {
		set   func(s *crSetup)
		words string
	}{
		"in the check of the key":          {func(s *crSetup) { s.fake.panicCheck = true }, "the check of the key file did not pass; the key store failed in an unexpected way (it panicked)"},
		"in the read-back of a revocation": {func(s *crSetup) { s.fake.panicRead = true }, "the check of a revocation file did not pass; artifact check stored revocations A: compromised: cannot be read from the key store; the key store failed in an unexpected way (it panicked)"},
	} {
		t.Run(name, func(t *testing.T) {
			s := crNew(t, true)
			s.writePlanFolder()
			c.set(s)
			_, err := s.run(true)
			st, top := crTop(err)
			if !top || st.Step != ceremony.StepArtifacts || !strings.Contains(err.Error(), "stopped at artifacts: "+c.words+";") {
				t.Errorf("err = %v", err)
			}
		})
	}
}

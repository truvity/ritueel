package ceremony_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keystore/software"
)

// C, D and E, and the findings of the words of a stop.

// qsFirstWrite is the place (from 1) of the first changing call after from that holds part.
func qsFirstWrite(t *testing.T, writes []string, part string, from int) int {
	t.Helper()
	for i := from; i < len(writes); i++ {
		if strings.Contains(writes[i], part) {
			return i + 1
		}
	}
	t.Fatalf("no changing call with %q in\n%s", part, strings.Join(writes, "\n"))
	return 0
}

// qsNthRead is the place of the nth read that is exactly desc.
func qsNthRead(t *testing.T, reads []string, desc string, n int) int {
	t.Helper()
	for i, r := range reads {
		if r == desc {
			if n--; n == 0 {
				return i + 1
			}
		}
	}
	t.Fatalf("no read %q in\n%s", desc, strings.Join(reads, "\n"))
	return 0
}

// No record is written when a check of the run fails: a byte of each file that the run writes, in turn, is changed on its way to the
// disk, and so is each stored revocation read back, and the kept key is refused. Whatever is not caught as a stop is a fault: the
// only way to a record is a run whose every check passed. root.json is before the set, and the set before the record.
func TestQsNoRecordIsWrittenWhenACheckOfTheRunFails(t *testing.T) {
	base := qsBaselineOf(t, true)
	// the data writes in order, from the list of the changing calls of a whole run
	var data []string
	for _, w := range base.writes {
		if strings.HasPrefix(w, "write ") {
			data = append(data, w)
		}
	}
	for i, d := range data {
		w := qsWNew(t, true, true, false)
		w.fsst.corruptAt = i + 1
		_, err := w.run()
		what := fmt.Sprintf("a byte changed on its way in write %d (%s)", i+1, qsRxTmp.ReplaceAllString(d, ".rt-*"))
		disk := w.disk()
		if err == nil {
			t.Errorf("%s: the run ended well", what)
			continue
		}
		step := w.checkStop(what, err)
		switch {
		case strings.Contains(d, "/.rt-") && i == len(data)-1: // the record
			// the folder reads the record back as it writes it, so the change is found at the record step, with the record standing
			if step != ceremony.StepRecord || !disk.record {
				t.Errorf("%s: step %s, record %v: a record that was changed must be found when it is written", what, step, disk.record)
			}
		case strings.HasPrefix(d, "write roots/"):
			if step != ceremony.StepArtifacts || disk.record || disk.setDir {
				t.Errorf("%s: step %s, record %v, set %v: root.json is judged before the set is written", what, step, disk.record, disk.setDir)
			}
		case strings.HasPrefix(d, "write trust/"):
			if step != ceremony.StepArtifacts || disk.record || !disk.rootJSON {
				t.Errorf("%s: step %s, record %v: the set is judged before the record", what, step, disk.record)
			}
		default:
			// every other file is checked before the record is written: a record never stands for a file that was changed
			if disk.record {
				t.Errorf("%s: a record stands after a stop at %s", what, step)
			}
		}
	}
	// the files that the run reads back before it judges them, changed as they are read (the file on the disk is whole)
	for _, c := range []struct {
		part string
		step string
	}{
		{"signatures.jsonl", ceremony.StepJournals}, {"roots/A/root.json", ceremony.StepArtifacts}, {".pgp", ceremony.StepArtifacts}, {".asc", ceremony.StepArtifacts},
	} {
		w := qsWNew(t, true, true, false)
		w.fsst.flip, w.fsst.flipAt = c.part, 1
		_, err := w.run()
		what := "the first read of " + c.part + " changed"
		if err == nil {
			t.Errorf("%s: the run ended well, with a record", what)
			continue
		}
		step := w.checkStop(what, err)
		if d := w.disk(); d.record || step != c.step {
			t.Errorf("%s: step %s, record %v: want a stop at %s before the record", what, step, d.record, c.step)
		}
	}
	// the stored revocations that the artifacts step reads back, and the kept key
	for n := 1; n <= base.store["ReadRevocation"]; n++ {
		w := qsWNew(t, true, true, false)
		w.fq = &qsFaultStore{corruptRead: n}
		_, err := w.run()
		what := fmt.Sprintf("a stored revocation that reads back changed at read %d", n)
		if err == nil {
			// a revocation that no file belongs to is read as an absent file and is not compared
			continue
		}
		step := w.checkStop(what, err)
		if d := w.disk(); d.record {
			t.Errorf("%s: a record stands", what)
		}
		if n > 2 && (step != ceremony.StepArtifacts || !w.disk().setDir || !w.disk().rootJSON) {
			t.Errorf("%s: step %s: the revocations are checked after root.json and the set", what, step)
		}
	}
	w := qsWNew(t, true, true, false)
	w.storeFault("CheckAdopted", 1, errors.New("test: the key does not sign"))
	_, err := w.run()
	if err == nil {
		t.Fatal("a key that the store does not check was kept")
	}
	if step := w.checkStop("the kept key is refused", err); step != ceremony.StepArtifacts || w.disk().record || !w.disk().setDir {
		t.Errorf("the kept key is refused: step %s, record %v", step, w.disk().record)
	}
}

// strictly holds a run to every sentence that its stop says: the known false sentences of the words are the findings below.
func (w *qsW) strict(what string, err error) []string {
	w.t.Helper()
	st, top := crTop(err)
	if !top {
		w.t.Fatalf("%s: err = %v", what, err)
	}
	_ = st
	return w.falseSentences(err.Error(), w.disk())
}

func qsMustContainNoFalse(t *testing.T, _ string, bad []string) {
	t.Helper()
	for _, b := range bad {
		t.Errorf("a false sentence: %s", b)
	}
}

// G3: a stop at the attempt, when attempt.json was never written, says that the bundle keeps its open attempt (adopt_run_attempt.go:565).
func TestQsAStopAtTheAttemptThatWroteNoAttemptDoesNotSayThatTheBundleKeepsItsOpenAttempt(t *testing.T) {
	w := qsWNew(t, true, true, false)
	w.fsst.kind, w.fsst.at, w.fsst.err = "write", 1, errors.New("test: the write was cut")
	_, err := w.run()
	if err == nil || w.disk().attempt {
		t.Fatalf("the stop was not reached: %v", err)
	}
	qsMustContainNoFalse(t, "G3", w.strict("a cut at the temporary file of the attempt", err))
}

// G2: a stop at the set says that the new certificate was not written to the bundle while it stands in the temporary folder of the
// set, in trust/ (adopt_run_attempt.go:467-478).
func TestQsAStopAtTheSetThatLeftTheCertificateInATemporaryFolderDoesNotSayThatItIsGone(t *testing.T) {
	base := qsBaselineOf(t, true)
	w := qsWNew(t, true, true, false)
	at := qsFirstWrite(t, base.writes, "sync-dir trust/.rt-", 0)
	w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the flush was cut")
	_, err := w.run()
	if err == nil || !w.disk().anyCert || w.disk().setDir {
		t.Fatalf("the stop was not reached: %v %+v", err, w.disk())
	}
	qsMustContainNoFalse(t, "G2", w.strict("a cut at the flush of the temporary folder of the set", err))
}

// G4: a stop at the record that leaves the record in place (a cut at the flush of the folder) says that an attempt is open.
func TestQsAStopAtTheRecordThatLeftTheRecordStandingDoesNotSayThatTheAttemptIsOpen(t *testing.T) {
	base := qsBaselineOf(t, true)
	w := qsWNew(t, true, true, false)
	w.fsst.kind, w.fsst.at, w.fsst.err = "write", len(base.writes), errors.New("test: the flush was cut")
	_, err := w.run()
	if err == nil || !w.disk().record {
		t.Fatalf("the stop was not reached: %v", err)
	}
	qsMustContainNoFalse(t, "G4", w.strict("a cut at the flush after the record", err))
	if strings.Contains(err.Error(), "this bundle keeps its open attempt") && w.disk().record {
		t.Errorf("the bundle keeps its open attempt while the record stands: %s", err)
	}
	if !strings.Contains(err.Error(), "record.json stands, and it closes the attempt") {
		t.Errorf("the record stands and the stop does not say so: %s", err)
	}
}

// G5: the number of lines of the journal that a stop of the make step says is the number that were confirmed, and a line whose flush
// failed stands on the disk: the text says 2 lines where 3 stand.
func TestQsAStopOfTheMakeStepCountsTheLinesThatStandInTheJournal(t *testing.T) {
	base := qsBaselineOf(t, true)
	at := qsFirstWrite(t, base.writes, "sync-file history/", 0)
	// the second flush of signatures.jsonl is the flush of the first line (the first is that of the empty journal)
	n := 0
	for i, wr := range base.writes {
		if strings.Contains(wr, "sync-file history/") && strings.Contains(wr, "signatures.jsonl") {
			if n++; n == 2 {
				at = i + 1
				break
			}
		}
	}
	w := qsWNew(t, true, true, false)
	w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, errors.New("test: the flush was cut")
	_, err := w.run()
	if err == nil {
		t.Fatal("the run went on")
	}
	qsMustContainNoFalse(t, "G5", w.strict("a cut at the flush of the first line of the journal", err))
}

// G1: a stop at the self-check, with the record standing, says that the revocation files are recorded by no finished ceremony
// (adopt_run_attempt.go:574).
func TestQsAStopAtTheSelfCheckDoesNotSayThatNoFinishedCeremonyRecordsTheRevocationFiles(t *testing.T) {
	base := qsBaselineOf(t, true)
	w := qsWNew(t, true, true, false)
	w.fsst.kind, w.fsst.at, w.fsst.err = "read", qsNthRead(t, base.reads, "read history/"+mgName+"/record.json", 2), errors.New("test: the read failed")
	_, err := w.run()
	if st, _ := crTop(err); st == nil || st.Step != ceremony.StepCheck || !w.disk().record {
		t.Fatalf("the stop was not reached: %v", err)
	}
	qsMustContainNoFalse(t, "G1", w.strict("the record cannot be read back", err))
}

// D: the cause of an operating-system fault is said in fixed words from a small table at every step after the make step; no text
// of a wrapper, no path, no package name, and the number's own words are not shown.
func TestQsTheCauseOfAnOperatingSystemFaultIsSaidInFixedWords(t *testing.T) {
	base := qsBaselineOf(t, true)
	words := map[syscall.Errno]string{
		syscall.ENOSPC: "there is no space left", syscall.EDQUOT: "the quota is used up", syscall.EROFS: "the file system is read-only",
		syscall.EACCES: "permission was denied", syscall.EPERM: "the operation is not permitted", syscall.ENOENT: "a file or folder does not exist",
		syscall.ENOTDIR: "something that should be a folder is not one", syscall.EIO: "an input or output error happened",
		syscall.EBUSY: "an operating-system fault happened",
	}
	order := []syscall.Errno{syscall.ENOSPC, syscall.EDQUOT, syscall.EROFS, syscall.EACCES, syscall.EPERM, syscall.ENOENT, syscall.ENOTDIR, syscall.EIO, syscall.EBUSY}
	// at the attempt every number; at each later step two, so that every number is met at two or more steps
	type place struct {
		name  string
		at    int
		kind  string
		steps []string
	}
	places := []place{
		{"the attempt", 1, "write", []string{ceremony.StepAttempt}},
		{"the transcript", qsFirstWrite(t, base.writes, "create history/"+mgName+"/.rt-", 20), "write", []string{ceremony.StepTranscript}},
		{"root.json", qsFirstWrite(t, base.writes, "create roots/A/.rt-", 0), "write", []string{ceremony.StepArtifacts}},
		{"the set", qsFirstWrite(t, base.writes, "create trust/.rt-", 0), "write", []string{ceremony.StepArtifacts}},
		{"the record", len(base.writes) - 4, "write", []string{ceremony.StepRecord}},
	}
	for pi, p := range places {
		for ei, en := range order {
			if pi > 0 && ei%4 != pi%4 {
				continue
			}
			w := qsWNew(t, true, true, false)
			where := "/secret/outside/place/file"
			w.fsst.kind, w.fsst.at, w.fsst.err = p.kind, p.at, qsErrno(en, where)
			_, err := w.run()
			what := fmt.Sprintf("%v at %s", en, p.name)
			if err == nil {
				t.Errorf("%s: the run went on", what)
				continue
			}
			step := w.checkStop(what, err)
			if !strings.Contains(err.Error(), words[en]) {
				t.Errorf("%s (step %s): the fixed words %q are not in the text:\n%s", what, step, words[en], err)
			}
			for _, bad := range []string{"/secret", "fsx:", "open /", en.Error(), "write /"} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("%s (step %s): the text shows %q:\n%s", what, step, bad, err)
				}
			}
			if qsAnyPackage.MatchString(err.Error()) {
				t.Errorf("%s: a package name: %s", what, err)
			}
			if !errors.Is(err, en) {
				t.Errorf("%s: the cause is lost", what)
			}
		}
	}
}

// D, for the stop of the make step: the cause that its stop shows is the text of the error that the store or the journal gave,
// wrapper, path and package name included (adopt_make.go:647 shows causeText(err)); the other steps show fixed words.
func TestQsTheCauseOfAFaultInTheMakeStepIsSaidInFixedWordsToo(t *testing.T) {
	cases := map[string]func(w *qsW){
		"the key store refuses the key file": func(w *qsW) {
			w.storeFault("SaveAdopted", 1, qsErrno(syscall.ENOSPC, "/secret/outside/place/file"))
		},
		"the key store refuses a revocation": func(w *qsW) {
			w.storeFault("SaveRevocation", 1, qsErrno(syscall.EIO, "/secret/outside/place/file"))
		},
		"a line of the journal is cut": func(w *qsW) {
			base := qsBaselineOf(t, true)
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", qsFirstWrite(t, base.writes, "write history/"+mgName+"/signatures.jsonl", 0), qsErrno(syscall.ENOSPC, "/secret/outside/place/file")
		},
	}
	for name, setup := range cases {
		w := qsWNew(t, true, true, false)
		setup(w)
		_, err := w.run()
		if err == nil {
			t.Fatalf("%s: the run went on", name)
		}
		for _, bad := range []string{"/secret", "fsx:", "write /", "no space left on device", "input/output error", "ceremony folder:"} {
			if strings.Contains(err.Error(), bad) {
				t.Errorf("%s: the text shows %q:\n%s", name, bad, err)
			}
		}
	}
}

// refill gives the setup the passphrases of a person again and no fault.
func (w *qsW) refill() {
	w.src = &arSource{ev: w.ev, imports: []arAns{{pass: mgExportPass}}, chooses: []arAns{{pass: mgNewPass}}}
	w.ev.log = nil
	w.fsst.kind, w.fsst.at, w.fsst.err, w.fsst.corruptAt = "", 0, nil, 0
	w.fq = nil
	w.console.Reset()
}

// E: after a stop. A second run on the same bundle is refused as an unfinished ceremony at every stop that left the attempt open,
// and changes nothing; a stop at the self-check, which leaves the record in place, is told apart by its words and by its
// Attempt; the run that was refused does not ask for passphrases.
func TestQsASecondRunAfterAStopIsRefusedAndAStopAtTheSelfCheckIsToldApart(t *testing.T) {
	base := qsBaselineOf(t, true)
	type stopCase struct {
		name     string
		setup    func(w *qsW)
		step     string
		recorded bool
	}
	cases := []stopCase{
		{"the key file is refused", func(w *qsW) { w.storeFault("SaveAdopted", 1, errors.New("test: refused")) }, ceremony.StepAdoptKeyFile, false},
		{"a revocation is refused", func(w *qsW) { w.storeFault("SaveRevocation", 2, errors.New("test: refused")) }, ceremony.StepAdoptRevoke, false},
		{"the transcript is cut", func(w *qsW) {
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", qsFirstWrite(t, base.writes, "create history/"+mgName+"/.rt-", 20), errors.New("test: cut")
		}, ceremony.StepTranscript, false},
		{"root.json is cut", func(w *qsW) {
			w.fsst.kind, w.fsst.at, w.fsst.err = "write", qsFirstWrite(t, base.writes, "create roots/A/.rt-", 0), errors.New("test: cut")
		}, ceremony.StepArtifacts, false},
		{"the kept key is refused", func(w *qsW) { w.storeFault("CheckAdopted", 1, errors.New("test: refused")) }, ceremony.StepArtifacts, false},
		{"the record cannot be read back", func(w *qsW) {
			w.fsst.kind, w.fsst.at, w.fsst.err = "read", qsNthRead(t, base.reads, "read history/"+mgName+"/record.json", 2), errors.New("test: the read failed")
		}, ceremony.StepCheck, true},
	}
	for _, c := range cases {
		w := qsWNew(t, true, true, false)
		c.setup(w)
		_, err := w.run()
		st, top := crTop(err)
		if !top || st.Step != c.step {
			t.Errorf("%s: err = %v", c.name, err)
			continue
		}
		if st.Attempt == c.recorded {
			t.Errorf("%s: Attempt = %v", c.name, st.Attempt)
		}
		if c.recorded {
			for _, want := range []string{"the ceremony has its record: run ritueel check history", "holds the whole ceremony"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: the stop lacks %q: %s", c.name, want, err)
				}
			}
			if strings.Contains(err.Error(), "keeps its open attempt") {
				t.Errorf("%s: a recorded ceremony keeps an open attempt: %s", c.name, err)
			}
		}
		w.refill()
		before := qsList(t, w.parent())
		_, err2 := w.run()
		if err2 == nil {
			t.Errorf("%s: a second run of the plan went on", c.name)
			continue
		}
		code, reasons := qsCode(err2)
		if c.recorded {
			// the record that stands is a record that fails its own check, or a ceremony that was done: either way it is no
			// open attempt
			if code != 3 && code != 1 {
				t.Errorf("%s: the second run: %v", c.name, err2)
			}
			continue
		}
		if code != 3 || len(reasons) != 1 || reasons[0] != ceremony.ReasonUnfinishedCeremony {
			t.Errorf("%s: the second run: exit %d %v: %v", c.name, code, reasons, err2)
		}
		if d := qsDiff(before, qsList(t, w.parent())); d != "" {
			t.Errorf("%s: the second run changed the folder:\n%s", c.name, d)
		}
		if strings.Contains(w.ev.all(), "ask-") {
			t.Errorf("%s: the second run asked for passphrases: %s", c.name, w.ev.all())
		}
	}
}

// E, with the real store: a stop that leaves the key file and the revocation files in the key directory; a fresh bundle with that key
// directory is refused (the key exists) and writes nothing; a fresh bundle with a fresh key directory succeeds.
func TestQsAFreshBundleNeedsAFreshKeyDirectory(t *testing.T) {
	first := qsWNew(t, true, true, true)
	base := qsBaselineOf(t, true)
	first.fsst.kind, first.fsst.at, first.fsst.err = "write", qsFirstWrite(t, base.writes, "create history/"+mgName+"/.rt-", 20), errors.New("test: cut")
	_, err := first.run()
	if st, top := crTop(err); !top || st.Step != ceremony.StepTranscript {
		t.Fatalf("the first run: %v", err)
	}
	if got := first.keyFiles(); len(got) != 3 {
		t.Fatalf("the key directory holds %v", got)
	}
	// a fresh bundle, the old key directory
	second := qsWNew(t, true, true, true)
	second.edit = func(in *ceremony.RunIn) { in.KeyDir = first.keyDir }
	before := qsList(t, second.parent())
	keysBefore := qsList(t, first.keyDir)
	_, err = second.run()
	qsBackend(ceremony.ReasonKeyExists).check(t, "a fresh bundle with the old key directory", err)
	if d := qsDiff(before, qsList(t, second.parent())); d != "" {
		t.Errorf("a fresh bundle with the old key directory wrote:\n%s", d)
	}
	if d := qsDiff(keysBefore, qsList(t, first.keyDir)); d != "" {
		t.Errorf("the old key directory changed:\n%s", d)
	}
	if strings.Contains(err.Error(), "keydir:") || strings.Contains(err.Error(), "delete") {
		t.Errorf("the words: %v", err)
	}
	// a fresh bundle, a fresh key directory
	third := qsWNew(t, true, true, true)
	done, err := third.run()
	if err != nil || done == nil || done.Records != 1 {
		t.Fatalf("a fresh bundle with a fresh key directory: %v", err)
	}
	if got := third.keyFiles(); len(got) != 3 {
		t.Errorf("the key directory holds %v", got)
	}
	_ = os.Getenv
	_ = filepath.Join
}

// A bundle that its own check refuses after the record was written is a stop at the check, with the record standing: the check of the history
// is part of the run, and a transcript that is not the one the record names is found by it.
func TestQsABundleThatItsOwnCheckRefusesAfterTheRecordIsAStopAtTheCheck(t *testing.T) {
	base := qsBaselineOf(t, true)
	w := qsWNew(t, true, true, false)
	last := len(base.writes)
	done := false
	w.fsst.onOp = func(kind, desc string, n int) {
		if kind == "write" && n == last && !done {
			done = true
			// the record names the digest of the transcript: another transcript is a bundle that its own check refuses
			qsWrite(t, w.arSetup, "history/"+mgName+"/transcript.txt", "another transcript\n")
		}
	}
	_, err := w.run()
	st, top := crTop(err)
	if !top || st.Step != ceremony.StepCheck {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "the check of the history of the bundle did not pass") || st.Attempt || !w.disk().record {
		t.Errorf("the stop at the check: %v (attempt %v, record %v)", err, st.Attempt, w.disk().record)
	}
	w.checkStop("a transcript that the record does not name", err)
}

// A clock that passes the age of the plan after the last look of the preparation and before the attempt is found by the input check that comes
// before the attempt: the run is refused as the verification refuses it, no attempt is opened, and the plan folder of a
// direct apply says that it was written.
func TestQsAClockThatPassesTheAgeOfThePlanJustBeforeTheAttemptOpensNoAttempt(t *testing.T) {
	late := qsAt(ceremony.MaxAdoptionPlanAge + 3600e9)
	for _, saved := range []bool{true, false} {
		w := qsWNew(t, saved, true, false)
		armed, n := false, 0
		w.src.afterChoose = func() { armed = true }
		w.clockHook = func(int) *time.Time {
			if armed {
				// the first reading after the passphrases is the last judgement of the preparation, the second the check before the attempt
				if n++; n == 2 {
					return &late
				}
			}
			return nil
		}
		_, err := w.run()
		qsRefused(ceremony.ReasonPlanTooOld).check(t, "a clock past the age of the plan", err)
		if st, _ := crTop(err); st != nil {
			t.Errorf("saved %v: a refusal before the attempt is a stop: %v", saved, err)
		}
		if d := w.disk(); d.attempt || d.births != 0 || len(d.keyFiles) != 0 {
			t.Errorf("saved %v: something of the run stands: %+v", saved, d)
		}
		if got := strings.Contains(err.Error(), "wrote the plan folder"); got == saved {
			t.Errorf("saved %v: the words about the plan folder: %v", saved, err)
		}
		if w.fq.closed != 1 {
			t.Errorf("saved %v: the store was closed %d times", saved, w.fq.closed)
		}
	}
}

// A stop whose cause is a refusal (of the key store, or of the clock) is a stop at the top, a failure for the command, and the refusal stays
// reachable as its cause.
func TestQsAStopWhoseCauseIsARefusalIsAStopAndNeverARefusal(t *testing.T) {
	refused := &ceremony.RefusedError{Reasons: []string{ceremony.ReasonPlanTooOld}, Msg: "a refusal of the clock"}
	backend := &ceremony.BackendError{Reasons: []string{ceremony.ReasonKeyExists}, Msg: "a refusal of the key store"}
	for _, m := range []string{"SaveAdopted", "OpenAdopted", "SaveRevocation", "ReadRevocation", "CheckAdopted"} {
		for name, cause := range map[string]error{"a refusal": refused, "a refusal of the key store": backend} {
			w := qsWNew(t, true, true, false)
			w.storeFault(m, 1, cause)
			_, err := w.run()
			what := fmt.Sprintf("%s at %s", name, m)
			if err == nil {
				t.Errorf("%s: the run went on", what)
				continue
			}
			w.checkStop(what, err)
			var r *ceremony.RefusedError
			var b *ceremony.BackendError
			if !errors.As(err, &r) && !errors.As(err, &b) {
				t.Errorf("%s: the cause is lost: %v", what, err)
			}
			if c := qsApplyClass(err); c != 1 {
				t.Errorf("%s: the command gives exit code %d", what, c)
			}
		}
	}
}

// An attempt that another run wrote between the last judgement and the rename of this run's own is the refusal plan-used: this
// run wrote no attempt and made no key, and the other attempt is as it was. It is no stop.
func TestQsAnAttemptThatAppearsAtTheMomentOfTheWriteIsTheRefusalOfAUsedPlan(t *testing.T) {
	w := qsWNew(t, true, true, false)
	other := filepath.Join(w.bundleDir(), "history", mgName, "attempt.json")
	w.fsst.onAny = func(kind, desc string) {
		if kind == "write" && desc == "rename history/"+mgName+"/attempt.json" {
			if err := os.WriteFile(other, []byte("{}"), 0o644); err != nil {
				t.Error(err)
			}
		}
	}
	_, err := w.run()
	qsRefused(ceremony.ReasonPlanUsed).check(t, "an attempt that another run wrote first", err)
	if st, _ := crTop(err); st != nil {
		t.Errorf("a refusal is a stop: %v", err)
	}
	if b, rerr := os.ReadFile(other); rerr != nil || string(b) != "{}" {
		t.Errorf("the attempt of the other run changed: %v %q", rerr, b)
	}
	if d := w.disk(); d.births != 0 || d.sigs != 0 || len(d.keyFiles) != 0 || d.record {
		t.Errorf("something of this run stands: %+v", d)
	}
}

// The set is judged again at the self-check against the digest of its certificate IN THE RECORD: a set that reads differently then is a stop at the
// check, with the record standing, whichever read of it is the changed one.
func TestQsTheSetIsJudgedAgainstTheRecordAtTheSelfCheck(t *testing.T) {
	for at := 2; at <= 4; at++ {
		w := qsWNew(t, true, true, false)
		w.fsst.flip, w.fsst.flipAt = ".pgp", at
		_, err := w.run()
		what := fmt.Sprintf("the %dth read of the certificate changed", at)
		if err == nil {
			t.Errorf("%s: the run ended well", what)
			continue
		}
		step := w.checkStop(what, err)
		if d := w.disk(); step != ceremony.StepCheck || !d.record {
			t.Errorf("%s: step %s, record %v: want a stop at the check with the record standing", what, step, d.record)
		}
	}
}

// The record that the self-check reads is the record that was written: a record that reads differently by a change that its reader
// accepts (a digit of a date) is a stop at the check.
func TestQsARecordThatReadsDifferentlyAtTheSelfCheckIsAStopAtTheCheck(t *testing.T) {
	w := qsWNew(t, true, true, false)
	w.fsst.flip, w.fsst.flipAt = "history/"+mgName+"/record.json", 2
	w.fsst.flipTo = func(b []byte) []byte {
		i := bytes.Index(b, []byte("started_at"))
		if i < 0 {
			t.Error("no started_at in the record")
			return b
		}
		j := bytes.Index(b[i:], []byte("2026"))
		b[i+j+3] = '7'
		return b
	}
	_, err := w.run()
	if err == nil {
		t.Fatal("the run ended well")
	}
	step := w.checkStop("a record that reads differently", err)
	if d := w.disk(); step != ceremony.StepCheck || !d.record {
		t.Errorf("step %s, record %v", step, d.record)
	}
}

// A stop that looks up attempt.json or record.json on the disk says what it finds, and every sentence of it is true whether the
// file is absent, present or cannot be looked at, and for a record that is present whole or half written.
func TestQsAStopThatLooksUpAttemptAndRecordIsTrueWhateverTheLookupFinds(t *testing.T) {
	base := qsBaselineOf(t, true)
	attemptRename := qsFirstWrite(t, base.writes, "rename history/"+mgName+"/attempt.json", 0)
	recordRename := qsFirstWrite(t, base.writes, "rename history/"+mgName+"/record.json", 0)
	last := len(base.writes)
	unreadable := errors.New("test: the look failed")
	recordPath := filepath.Join("history", mgName, "record.json")
	cases := []struct {
		name   string
		at     int
		rdPart string
		half   bool
		want   []string
		not    []string
	}{
		{"attempt.json absent", 1, "", false, []string{"no attempt was opened"}, []string{"so an attempt is open", "this bundle keeps its open attempt"}},
		{"attempt.json present", attemptRename + 1, "", false, []string{"attempt.json was written, so an attempt is open", "this bundle keeps its open attempt"}, []string{"no attempt was opened, so nothing"}},
		{"attempt.json cannot be looked at, and stands", attemptRename + 1, "attempt.json", false, []string{"attempt.json may or may not have been written", "if it does not stand, no attempt was opened"}, nil},
		{"attempt.json cannot be looked at, and is absent", 1, "attempt.json", false, []string{"attempt.json may or may not have been written", "if it does not stand, no attempt was opened"}, nil},
		{"record.json absent", recordRename, "", false, []string{"record.json was not written", "this bundle keeps its open attempt"}, []string{"it closes the attempt"}},
		{"record.json present", last, "", false, []string{"record.json stands, and it closes the attempt"}, []string{"may or may not stand"}},
		{"record.json present and half written", last, "", true, []string{"record.json stands, and it closes the attempt"}, nil},
		{"record.json cannot be looked at, and stands", last, "record.json", false, []string{"record.json may or may not stand"}, nil},
		{"record.json cannot be looked at, and is absent", recordRename, "record.json", false, []string{"record.json may or may not stand"}, nil},
	}
	for _, c := range cases {
		w := qsWNew(t, true, true, false)
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", c.at, errors.New("test: the write was cut")
		if c.rdPart != "" {
			w.fsst.rdPart, w.fsst.rdErr = c.rdPart, unreadable
		}
		if c.half {
			path := filepath.Join(w.bundleDir(), recordPath)
			w.fsst.onOp = func(kind, _ string, n int) {
				if kind == "write" && n == last {
					if b, err := os.ReadFile(path); err == nil {
						_ = os.WriteFile(path, b[:len(b)/2], 0o644)
					}
				}
			}
		}
		_, err := w.run()
		if err == nil {
			t.Errorf("%s: the run went on", c.name)
			continue
		}
		w.checkStop(c.name, err)
		for _, s := range c.want {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("%s: the stop lacks %q:\n%s", c.name, s, err)
			}
		}
		for _, s := range c.not {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: the stop says %q:\n%s", c.name, s, err)
			}
		}
	}
}

// Still false: the make step counts the revocation files that it wrote and read back, and a file that was stored and could not be read back
// stands in the key directory although the sentence says "(0 of 2)" stand (adopt_make.go, the count of m.stored).
func TestQsAStopOfTheMakeStepCountsTheRevocationFileThatWasStoredAndNotReadBack(t *testing.T) {
	w := qsWNew(t, true, true, false)
	w.storeFault("ReadRevocation", 1, errors.New("test: the read failed"))
	_, err := w.run()
	if err == nil {
		t.Fatal("the run went on")
	}
	qsMustContainNoFalse(t, "", w.strict("a revocation that was stored and not read back", err))
}

// Still open: the stop of a plan folder that could not be written (a direct apply, the step write-plan) shows the text of the cause, with its wrappers, its
// paths and package names (run.go, the stop of the step).
func TestQsTheCauseOfAStopAtTheWriteOfThePlanFolderIsSaidInFixedWords(t *testing.T) {
	w := qsWNew(t, false, true, false)
	w.fsst.kind, w.fsst.at, w.fsst.err = "write", 5, qsErrno(syscall.ENOSPC, "/secret/outside/place/file")
	_, err := w.run()
	if st, top := crTop(err); !top || st.Step != ceremony.StepWritePlan {
		t.Fatalf("err = %v", err)
	}
	for _, bad := range []string{"/secret", "fsx:", "ceremony folder:", "no space left on device"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("the text shows %q: %s", bad, err)
		}
	}
}

// The refusals of the key store, at the key file and at the check of the kept key: each is said in fixed words, with no package name, no
// text of its own and nothing of the wrapper.
func TestQsEveryRefusalOfTheKeyStoreIsSaidInFixedWords(t *testing.T) {
	for _, c := range []struct {
		name  string
		cause error
		want  string
	}{
		{"a key file that stands", softwareErr(software.ErrKeyExists), "a key file of that name stands already in the key directory"},
		{"a wrong passphrase", softwareErr(software.ErrWrongPassphrase), "the passphrase did not open the key file"},
		{"a key file of another shape", softwareErr(software.ErrKeyFile), "a key file is missing, or is not of the shape that ritueel writes"},
		{"a key file of the other mode", softwareErr(software.ErrWrongMode), "a key file of the other mode stands in the key directory"},
		{"a key directory that is refused", softwareErr(software.ErrKeyDir), "the key directory is refused"},
		{"an opening before a passphrase was chosen", softwareErr(software.ErrOpenBeforeChosen), "the key file was asked to open before a new passphrase was chosen"},
		{"a passphrase that the rules refuse", softwareErr(software.ErrPassphrase), "the passphrase is not accepted"},
		{"a request that the store refuses", softwareErr(software.ErrParams), "the key store refused a request of the program"},
	} {
		for _, m := range []string{"SaveAdopted", "OpenAdopted", "CheckAdopted"} {
			w := qsWNew(t, true, true, false)
			w.storeFault(m, 1, c.cause)
			_, err := w.run()
			what := c.name + " at " + m
			if err == nil {
				t.Errorf("%s: the run went on", what)
				continue
			}
			w.checkStop(what, err)
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: the fixed words %q are not in the text:\n%s", what, c.want, err)
			}
			if qsAnyPackage.MatchString(err.Error()) || strings.Contains(err.Error(), "the passphrase is not acceptable") {
				t.Errorf("%s: the text of the error is shown: %s", what, err)
			}
			if !errors.Is(err, c.cause) {
				t.Errorf("%s: the cause is lost", what)
			}
		}
	}
}

// softwareErr is an error of the key store as it gives one: its sentinel behind its own words and a wrapper.
func softwareErr(kind error) error {
	return fmt.Errorf("software: %w: a text of the store's own", kind)
}

// qsSeamCauses are the faults of the seams that a stop names in fixed words.
var qsSeamCauses = []struct {
	name  string
	err   error
	words string
}{
	{"a deadline", context.DeadlineExceeded, "the time that the run was given ran out"},
	{"permission denied", fs.ErrPermission, "permission was denied"},
	{"already exists", fs.ErrExist, "a file or folder of that name stands already"},
	{"does not exist", fs.ErrNotExist, "a file or folder does not exist"},
	{"a link", fsx.ErrLink, "a link stands where a file belongs"},
	{"not a plain file", fsx.ErrNotRegular, "something that is not a plain file stands where a file belongs"},
	{"too large", fsx.ErrTooLarge, "a file is longer than a read takes"},
}

// qsSeamCausesAt injects each fault of a seam at the first changing call that holds part (from the place from) and holds the stop to
// naming it.
func qsSeamCausesAt(t *testing.T, writes []string, name, part string, from int) {
	t.Helper()
	at := qsFirstWrite(t, writes, part, from)
	for _, c := range qsSeamCauses {
		if errors.Is(c.err, fs.ErrExist) && part == "create history/"+mgName+"/.rt-" && from == 0 {
			continue // an attempt that stands is the refusal plan-used, not a stop
		}
		w := qsWNew(t, true, true, false)
		w.fsst.kind, w.fsst.at, w.fsst.err = "write", at, fmt.Errorf("fsx: write /secret/place: %w", c.err)
		_, err := w.run()
		what := c.name + " at " + name
		if err == nil {
			t.Errorf("%s: the run went on", what)
			continue
		}
		w.checkStop(what, err)
		if !strings.Contains(err.Error(), c.words) {
			t.Errorf("%s: the cause is not named (%q):\n%s", what, c.words, err)
		}
	}
}

// A fault of a seam of the run is named in fixed words in its stop: a deadline, the folder writer's faults (a link, a file that is not
// plain or too long, permission denied, already exists, does not exist) at the writes that the run makes itself (root.json and the
// set), the clock (out of range, or one that panics), a console that cannot print, and a store that panics. The faults that the
// sweeps inject (an error of the test's own that no word describes) are deliberately not described: their stops carry no
// text of the error.
func TestQsEveryFaultOfASeamIsNamedInFixedWords(t *testing.T) {
	base := qsBaselineOf(t, true)
	qsSeamCausesAt(t, base.writes, "root.json", "create roots/A/.rt-", 0)
	qsSeamCausesAt(t, base.writes, "the set", "create trust/.rt-", 0)
	// the clock: out of range at each reading after the attempt, and a clock that panics
	for _, mode := range []string{"range", "panic"} {
		for k := 1; k <= base.clock; k++ {
			w := qsWNew(t, true, true, false)
			n := 0
			w.clockHook = func(int) *time.Time {
				if w.fsst.isArmed() {
					if n++; n == k {
						if mode == "panic" {
							panic("test: the clock panics")
						}
						return &qsNowBad
					}
				}
				return nil
			}
			_, err := w.run()
			what := fmt.Sprintf("a clock that is %s at its reading %d", mode, k)
			if err == nil {
				t.Errorf("%s: the run went on", what)
				continue
			}
			w.checkStop(what, err)
			want := "the clock gives a time outside the years 1 to 9999"
			if mode == "panic" {
				want = "the clock could not be read"
			}
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the cause is not named (%q):\n%s", what, want, err)
			}
		}
	}
	// a console that cannot print
	w := qsWNew(t, true, true, false)
	w.edit = func(in *ceremony.RunIn) {
		in.Env.Out = ceremony.NewConsole(&qsTickWriter{out: w.console, tick: func() error {
			if w.fsst.isArmed() {
				return errors.New("test: the console failed")
			}
			return nil
		}}, &bytes.Buffer{})
	}
	if _, err := w.run(); err == nil {
		t.Error("a console that cannot print: the run went on")
	} else {
		w.checkStop("a console that cannot print", err)
		if !strings.Contains(err.Error(), "a line of the console could not be shown") {
			t.Errorf("a console that cannot print: the cause is not named:\n%s", err)
		}
	}
	// a store that panics, at each call of it that the make step makes
	for _, m := range []string{"SaveAdopted", "OpenAdopted", "SaveRevocation", "ReadRevocation"} {
		w := qsWNew(t, true, true, false)
		w.storeFault(m, 1, nil)
		w.fq.panics = true
		_, err := w.run()
		if err == nil {
			t.Errorf("a store that panics at %s: the run went on", m)
			continue
		}
		w.checkStop("a store that panics at "+m, err)
		if !strings.Contains(err.Error(), "the key store failed in an unexpected way (it panicked)") {
			t.Errorf("a store that panics at %s: the cause is not named:\n%s", m, err)
		}
	}
	// the faults that no word describes are not shown (the sweeps check that no text of an error of the test is in a stop)
	w = qsWNew(t, true, true, false)
}

// Still open: at the steps that go through the ceremony folder (the attempt, the transcript, the record) the folder's own words ("a write of the
// ceremony folder failed, so the folder writes no more") come before the cause in the list of words (seamWords, adopt_run_attempt.go), so a
// permission denied, a link, a file that is not plain or too long, a name that stands or does not exist is not named.
func TestQsTheFaultsOfTheSeamsAreNamedAtTheStepsOfTheCeremonyFolderToo(t *testing.T) {
	base := qsBaselineOf(t, true)
	qsSeamCausesAt(t, base.writes, "the attempt", "create history/"+mgName+"/.rt-", 0)
	qsSeamCausesAt(t, base.writes, "the transcript", "create history/"+mgName+"/.rt-", 20)
	qsSeamCausesAt(t, base.writes, "the record", "create history/"+mgName+"/.rt-", 40)
}

// Still open: a store that panics at the check of the kept key (adopt_run_attempt.go:222 calls guard and not guardAdopt) or at the read of a
// stored revocation that the artifacts step checks: the stop names no cause.
func TestQsAStoreThatPanicsAtTheChecksOfTheArtifactsStepIsNamed(t *testing.T) {
	for _, c := range []struct {
		m string
		n int
	}{{"CheckAdopted", 1}, {"ReadRevocation", 3}} {
		w := qsWNew(t, true, true, false)
		w.storeFault(c.m, c.n, nil)
		w.fq.panics = true
		_, err := w.run()
		if err == nil {
			t.Fatalf("%s: the run went on", c.m)
		}
		if !strings.Contains(err.Error(), "the key store failed in an unexpected way (it panicked)") {
			t.Errorf("a store that panics at %s %d: the cause is not named:\n%s", c.m, c.n, err)
		}
	}
}

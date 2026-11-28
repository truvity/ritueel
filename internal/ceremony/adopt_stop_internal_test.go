package ceremony

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keydir"
	"ritueel.id/ritueel/internal/keystore/software"
)

// The words of a stop for a cause that holds an operating-system error number, and for each check of the self-check.

func stopRun() *run {
	return &run{plan: &PlanOut{Name: "20261126T120000Z-apply", Adoption: &Adoption{Label: "A", Reasons: []string{"compromised", "superseded"}}}, ad: &adoptProgress{attempt: 2}}
}

func TestACauseWithAnErrorNumberIsShownInFixedWordsAndNeverAsTheTextOfAPathError(t *testing.T) {
	for _, c := range []struct {
		en   syscall.Errno
		want string
	}{
		{syscall.ENOSPC, "there is no space left"},
		{syscall.EDQUOT, "the quota is used up"},
		{syscall.EROFS, "the file system is read-only"},
		{syscall.EACCES, "permission was denied"},
		{syscall.EPERM, "the operation is not permitted"},
		{syscall.ENOENT, "a file or folder does not exist"},
		{syscall.ENOTDIR, "something that should be a folder is not one"},
		{syscall.EIO, "an input or output error happened"},
		{syscall.EBUSY, "an operating-system fault happened"},
	} {
		cause := fmt.Errorf("fsx: write /secret/place/file: %w", &fs.PathError{Op: "open", Path: "/secret/place/file", Err: c.en})
		err := stopRun().adoptStop(StepArtifacts, cause)
		msg := err.Error()
		if !strings.Contains(msg, "stopped at artifacts: ") || !strings.Contains(msg, c.want) {
			t.Errorf("%v: the stop lacks %q: %s", c.en, c.want, msg)
		}
		for _, bad := range []string{"/secret", "fsx:", "open /", c.en.Error()} {
			if strings.Contains(msg, bad) {
				t.Errorf("%v: the stop shows %q: %s", c.en, bad, msg)
			}
		}
		if !errors.Is(err, c.en) {
			t.Errorf("%v: the cause is lost", c.en)
		}
	}
	// a cause that holds no error number shows nothing of itself
	err := stopRun().adoptStop(StepArtifacts, errors.New("strictjson: a wrapper with a path /secret/x"))
	if strings.Contains(err.Error(), "/secret") || strings.Contains(err.Error(), "strictjson") || strings.Contains(err.Error(), "stopped at artifacts:") {
		t.Errorf("an unknown cause is shown: %s", err)
	}
	// the program's own fault shows its own words
	err = stopRun().adoptStop(StepCheck, &adoptFault{msg: "record.json on disk is not what was written"})
	if !strings.Contains(err.Error(), "stopped at check: record.json on disk is not what was written") {
		t.Errorf("an own fault: %s", err)
	}
}

func TestEachCheckOfTheSelfCheckIsNamedInFixedWords(t *testing.T) {
	for _, what := range []string{checkRecord, checkTrustSet, checkHistory, checkRevocations, checkKeyFile} {
		r := stopRun()
		r.ad.recorded = true
		err := r.adoptStop(StepCheck, &checkFault{what: what, err: errors.New("software: a cause that is not shown")})
		want := "stopped at check: the check of " + what + " did not pass"
		if !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "software:") {
			t.Errorf("%s: %s", what, err)
		}
	}
}

func TestAFaultOfTheDirectFormBeforeAnAttemptDoesNotPromiseThatThePlanCanBeRunAgain(t *testing.T) {
	r := stopRun()
	r.ad.attempt = 0
	err := r.adoptStop(StepAttempt, errors.New("test: a fault"))
	msg := err.Error()
	if !strings.Contains(msg, "no attempt was opened, so nothing needs closing, and the plan folder stands") || strings.Contains(msg, "run again") {
		t.Errorf("the words: %s", msg)
	}
}

func TestTheFoldersThatMayStandAreNamedOnlyWhenTheirMakingWasReached(t *testing.T) {
	r := stopRun()
	if got := r.bundleWords(StepArtifacts, r.ad); strings.Contains(got, "the folders roots/") {
		t.Errorf("folders that were never tried: %s", got)
	}
	r.ad.try("folders")
	if got := r.bundleWords(StepArtifacts, r.ad); !strings.Contains(got, "the folders roots/, roots/A/ and trust/ may stand, some of them empty") {
		t.Errorf("folders that were tried: %s", got)
	}
}

func TestAFaultOfTheKeyDirectoryThatIsNoRefusalIsInPlainWordsAndKeepsItsCause(t *testing.T) {
	cause := fmt.Errorf("the key directory cannot be checked, and nothing was written: %w", fmt.Errorf("keydir: %w", &fs.PathError{Op: "open", Path: "/secret/keys", Err: syscall.EACCES}))
	got := plainBackend(cause)
	msg := got.Error()
	if msg != "the key directory cannot be checked, or the key store cannot be opened: the operating system says that permission was denied; nothing was written" || !errors.Is(got, syscall.EACCES) {
		t.Errorf("%s", msg)
	}
	if strings.Contains(msg, "keydir:") || strings.Contains(msg, "/secret") {
		t.Errorf("the text shows a package or a path: %s", msg)
	}
}

// G1: at the self-check the ceremony is recorded, and the revocation files are the ones that its record lists.
func TestAStopAtTheSelfCheckSaysThatTheRecordListsTheRevocationFiles(t *testing.T) {
	r := stopRun()
	r.ad.recorded = true
	msg := r.adoptStop(StepCheck, &checkFault{what: checkHistory, err: errAdoptedBundleRefused}).Error()
	if !strings.Contains(msg, "the revocation files are those that the record of this ceremony lists") || strings.Contains(msg, "no finished ceremony records") {
		t.Errorf("%s", msg)
	}
}

// The inner plain words of a fault are shown with the outer ones, and the refusals of the key store have fixed words.
func TestAStopShowsWhichCheckFailedAndAnyRefusalOfTheKeyStoreInFixedWords(t *testing.T) {
	inner := ownErr(ownf("its reason is not what the plan says"), "the signature %d (%s of %s) does not verify with the library", 3, "user-id-revocation", "A/user-id-2")
	msg := stopRun().adoptStop(StepAdoptSign, inner).Error()
	if !strings.Contains(msg, "stopped at adopt-sign: the signature 3 (user-id-revocation of A/user-id-2) does not verify with the library: its reason is not what the plan says;") {
		t.Errorf("%s", msg)
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{software.ErrKeyExists, "a key file of that name stands already"},
		{software.ErrWrongPassphrase, "the passphrase did not open the key file"},
		{software.ErrKeyFile, "a key file is missing, or is not of the shape"},
		{software.ErrWrongMode, "a key file of the other mode stands in the key directory"},
		{software.ErrKeyDir, "the key directory is refused"},
		{keydir.ErrKeyDir, "the key directory is refused"},
		{software.ErrOpenBeforeChosen, "before a new passphrase was chosen"},
		{software.RuleRefusal("the passphrase is shorter than 15 characters"), "the passphrase is not accepted: the passphrase is shorter than 15 characters"},
		{software.ErrParams, "the key store refused a request of the program"},
	} {
		got := stopRun().adoptStop(StepArtifacts, fmt.Errorf("software: a wrapper at /secret: %w", c.err)).Error()
		if !strings.Contains(got, c.want) || strings.Contains(got, "software:") || strings.Contains(got, "/secret") {
			t.Errorf("%v: %s", c.err, got)
		}
	}
}

// Each fault of a seam of the run is named in fixed words in its stop, and never with the text of a wrapper.
func TestEveryFaultOfASeamIsNamedInFixedWordsInItsStop(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{errClockRead, "the clock could not be read"},
		{errClockRange, "the clock gives a time outside the years 1 to 9999"},
		{errNoClock, "there is no clock to read"},
		{context.DeadlineExceeded, "the time that the run was given ran out"},
		{ErrPrintFailed, "a line of the console could not be shown"},
		{ErrNotConfirmed, "what was passed is not the digest of the plan that was confirmed"},
		{fsx.ErrStopped, "the writer stopped after an earlier fault, and writes no more"},
		{ErrFolderStopped, "a write of the ceremony folder failed, so the folder writes no more"},
		{ErrDiskMismatch, "a file in the ceremony folder is not what was written"},
		{ErrInvalidInput, "the ceremony folder refused what it was given"},
		{ErrOutOfOrder, "a step of the ceremony folder came out of order"},
		{fsx.ErrLink, "a link stands where a file belongs"},
		{fsx.ErrNotRegular, "something that is not a plain file stands where a file belongs"},
		{fsx.ErrTooLarge, "a file is longer than a read takes"},
		{fs.ErrPermission, "permission was denied"},
		{fs.ErrExist, "a file or folder of that name stands already"},
		{fs.ErrNotExist, "a file or folder does not exist"},
		{makeErr("input", errors.New("a cause"), "the journals are not usable"), "the journals are not usable"},
	} {
		r := stopRun()
		r.ad.made = &AdoptionMade{}
		got := r.adoptStop(StepJournals, fmt.Errorf("fsx: a wrapper at /secret: %w", c.err)).Error()
		if !strings.Contains(got, "stopped at journals: "+c.want+";") || strings.Contains(got, "fsx:") || strings.Contains(got, "/secret") || strings.Contains(got, "a cause") {
			t.Errorf("%v: %s", c.err, got)
		}
	}
}

// The folder's own words and the fault under them are both said, once each, at every step; a fault that the operating system names has one phrase.
func TestTheWordsOfTheFolderAndOfTheFaultUnderThemAreBothSaidOnceEach(t *testing.T) {
	folder := "a write of the ceremony folder failed, so the folder writes no more"
	for _, c := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "open", Path: "/secret", Err: syscall.EACCES}, "the operating system says that permission was denied"},
		{fs.ErrPermission, "permission was denied"},
		{fsx.ErrLink, "a link stands where a file belongs"},
		{fsx.ErrNotRegular, "something that is not a plain file stands where a file belongs"},
		{fsx.ErrTooLarge, "a file is longer than a read takes"},
		{fs.ErrExist, "a file or folder of that name stands already"},
		{&fs.PathError{Op: "open", Path: "/secret", Err: syscall.ENOENT}, "the operating system says that a file or folder does not exist"},
	} {
		for _, step := range []string{StepAttempt, StepTranscript, StepRecord, StepArtifacts} {
			r := stopRun()
			r.ad.made = &AdoptionMade{}
			err := r.adoptStop(step, fmt.Errorf("ceremony folder: %w", errors.Join(ErrFolderStopped, c.err)))
			msg := err.Error()
			if strings.Count(msg, folder) != 1 || strings.Count(msg, c.want) != 1 || strings.Contains(msg, "/secret") {
				t.Errorf("%s, %v: %s", step, c.err, msg)
			}
			if strings.Count(msg, "permission was denied") > 1 || strings.Count(msg, "does not exist") > 1 {
				t.Errorf("%s, %v: two phrases for one cause: %s", step, c.err, msg)
			}
		}
	}
}

package ceremony

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"syscall"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keydir"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/personalset"
)

// checkFault is a check that refused what was written, or could not be done: which check, in fixed words, and the cause, which
// stays reachable with errors.Is and errors.As.
type checkFault struct {
	what string
	err  error
}

func (e *checkFault) Error() string { return "the check of " + e.what + " did not pass" }

func (e *checkFault) Unwrap() error { return e.err }

// errAdoptedBundleRefused is the fault of a finished bundle that its own check refuses.
var errAdoptedBundleRefused = errors.New("the history check refuses the bundle that was just written, or does not end at the new record")

// plainCause says what failed in fixed words: the program's own faults in their own plain words, and an operating-system fault
// from a small table of words, never the text of a wrapper or of a path error. Any other cause is not shown, and stays reachable
// with errors.Is and errors.As.
func plainCause(err error) string {
	var parts []string
	add := func(w string) {
		for _, p := range parts {
			if strings.Contains(p, w) {
				return
			}
		}
		parts = append(parts, w)
	}
	// every own fault of the chain, the outer words first, so that a person sees which check failed and what failed under it
	group := -1
	for e := err; e != nil; e = errors.Unwrap(e) {
		switch f := e.(type) { //nolint:errorlint // the chain is walked by hand
		case *checkFault:
			add(f.Error())
		case *adoptFault:
			// the own faults of one chain read as one phrase, the outer words first: "the signature 3 does not verify: its reason is not ..."
			if group >= 0 {
				parts[group] += ": " + f.msg
			} else {
				add(f.msg)
				group = len(parts) - 1
			}
		case *ArtifactError:
			add(f.Error())
		case *personalset.Error:
			add(f.Error())
		case *RefusedError:
			add(strings.TrimSuffix(f.Msg, "; nothing was written"))
		case *ExportPassphraseError:
			add(f.Error())
		}
	}
	switch {
	case errors.Is(err, context.Canceled):
		add("the run was cancelled")
	case errors.Is(err, errAdoptedBundleRefused):
		add(errAdoptedBundleRefused.Error())
	}
	system := systemWords(err)
	for _, w := range seamWords(err) {
		// one phrase for one cause: the operating system's own words stand for a permission or a missing file that it names
		if system != "" && (w == wordsPermission || w == wordsNotExist) {
			continue
		}
		add(w)
	}
	if w := storeWords(err); w != "" {
		add(w)
	}
	// the general words of an error number that the table does not name give way to a more specific phrase
	if system != "" && !(system == wordsOtherFault && len(parts) > 0 && slices.ContainsFunc(parts, func(p string) bool { return p == wordsExist })) {
		add(system)
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + jsonset.Escape(strings.Join(parts, "; "))
}

// Words of seamWords and systemWords that stand for one cause.
const (
	wordsPermission = "permission was denied"
	wordsNotExist   = "a file or folder does not exist"
	wordsExist      = "a file or folder of that name stands already"
	wordsOtherFault = "an operating-system fault happened"
)

// seamWords is the fixed words for the faults that come from the seams of the run: the clock, the context, the console, the
// ceremony folder and its writer, the kind of a file, and the make step's own input check. A fault can be of more than one of these
// (the folder's own words and the kind of the file under them), and each is said once. It is nil for any other cause.
func seamWords(err error) []string {
	var out []string
	var me *MakeError
	for _, c := range []struct {
		is    error
		words string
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
		{fsx.ErrTooMany, "a file is longer than a read takes"},
		{fs.ErrPermission, wordsPermission},
		{fs.ErrExist, wordsExist},
		{fs.ErrNotExist, wordsNotExist},
	} {
		if errors.Is(err, c.is) && !slices.Contains(out, c.words) {
			out = append(out, c.words)
		}
	}
	if errors.As(err, &me) && me.plain != "" {
		out = append(out, me.plain)
	}
	return out
}

// storeWords is the fixed words for the refusals of the key store that a stop can carry, and "" for any other cause.
func storeWords(err error) string {
	switch {
	case errors.Is(err, software.ErrKeyExists):
		return "a key file of that name stands already in the key directory"
	case errors.Is(err, software.ErrWrongPassphrase):
		return "the passphrase did not open the key file"
	case errors.Is(err, software.ErrKeyFile):
		return "a key file is missing, or is not of the shape that ritueel writes"
	case errors.Is(err, software.ErrWrongMode):
		return "a key file of the other mode stands in the key directory"
	case errors.Is(err, software.ErrKeyDir), errors.Is(err, keydir.ErrKeyDir):
		return "the key directory is refused"
	case errors.Is(err, software.ErrOpenBeforeChosen):
		return "the key file was asked to open before a new passphrase was chosen"
	case errors.Is(err, software.ErrPassphrase):
		return "the passphrase is not accepted: " + ruleWords(err)
	case errors.Is(err, software.ErrParams):
		return "the key store refused a request of the program"
	}
	return ""
}

// systemWords is the fixed words for an operating-system error number that the cause holds, and "" for a cause that holds none.
func systemWords(err error) string {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return ""
	}
	switch en {
	case syscall.ENOSPC:
		return "the operating system says that there is no space left"
	case syscall.EDQUOT:
		return "the operating system says that the quota is used up"
	case syscall.EROFS:
		return "the operating system says that the file system is read-only"
	case syscall.EACCES:
		return "the operating system says that permission was denied"
	case syscall.EPERM:
		return "the operating system says that the operation is not permitted"
	case syscall.ENOENT:
		return "the operating system says that a file or folder does not exist"
	case syscall.ENOTDIR:
		return "the operating system says that something that should be a folder is not one"
	case syscall.EIO:
		return "the operating system says that an input or output error happened"
	}
	return wordsOtherFault
}

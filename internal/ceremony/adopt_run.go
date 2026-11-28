package ceremony

import (
	"fmt"

	"ritueel.id/ritueel/internal/keystore/software"
)

// adoptFault is a fault of the run of an adoption before its attempt: a fixed text for a person and the cause, which stays
// reachable with errors.Is and errors.As and is not part of the text.
type adoptFault struct {
	msg string
	err error
}

func (e *adoptFault) Error() string { return e.msg }

func (e *adoptFault) Unwrap() error { return e.err }

// ownf is a fault of the program in its own plain words.
func ownf(format string, args ...any) error { return &adoptFault{msg: fmt.Sprintf(format, args...)} }

// ownErr is a fault of the program in its own plain words, with the cause kept for errors.Is and errors.As and not shown.
func ownErr(cause error, format string, args ...any) error {
	return &adoptFault{msg: fmt.Sprintf(format, args...), err: cause}
}

// guardMake calls fn and turns a panic of it into a fault in plain words, for the steps of the make step.
func guardMake(what string, fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = &adoptFault{msg: "the " + what + " failed in an unexpected way (it panicked)"}
		}
	}()
	return fn()
}

// ruleWords is the words of the rule that refused a passphrase, as the rule says them: they hold no byte of the input. A text
// that is not a rule's own words is replaced by a fixed sentence.
func ruleWords(err error) string {
	if w, ok := software.RuleWords(err); ok && len(w) <= 120 && printableASCII(w) {
		return w
	}
	return "the passphrase does not follow the rules"
}

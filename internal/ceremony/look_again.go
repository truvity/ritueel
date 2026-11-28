package ceremony

import (
	"fmt"
	"strings"

	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/jsonset"
)

// StepLookAgain is the step of a run of an adoption or of a change that found, when it looked at the history once more right after its attempt was written, that it
// is not the only run of the bundle: no signature was made, and the attempt of this ceremony stands.
const StepLookAgain = "look-again"

// lookAgain is the look of a run at the history right after its attempt was written and flushed, and before the make step is called: before the key signs and before
// anything of the set is written. It holds two things: no OTHER attempt is open (a folder with an attempt file that no record and no closing record settles), and the end
// of the history is still the record that the plan names (none for a first adoption). The run writes first and looks second, so of two runs that start together at
// least one sees the other; when both see each other both stop, with two open attempts, no signature and no set, which close settles one after the other.
//
// WHAT THE LOOK HOLDS AND WHAT IT DOES NOT. It is the rule that an open attempt refuses a new run (record 0005, rule 10), applied once more at a later moment. It holds
// against another command on the same folder that has written its attempt before this one looked. It does not hold: for two copies of one bundle (two machines, or two
// folders), which no look at one of them can see; for a file system whose listings are not consistent with its writes (a network folder that shows a name late); and for
// the short moment between this look and the next write, in which a run that has not yet written its attempt can still start (it then looks at the history itself, and sees
// this attempt, so at least one of the two stops). One command at a time in a bundle remains the rule; nothing here is a lock. A fault of a read is a stop too: a run that
// cannot look does not sign.
func (r *run) lookAgain() error {
	insp, err := history.Inspect(r.ctx, r.in.Writer.FS)
	if err != nil {
		return err
	}
	var seen []string
	var others []string
	for _, n := range insp.Unfinished {
		if n != r.plan.Name {
			others = append(others, n)
		}
	}
	if len(others) > 0 {
		shown := make([]string, 0, 3)
		for i, n := range others {
			if i == 3 {
				break
			}
			shown = append(shown, "history/"+jsonset.EscapeExact(n))
		}
		text := "another attempt is open in " + strings.Join(shown, ", ")
		if more := len(others) - 3; more > 0 {
			text += fmt.Sprintf(" and %d more", more)
		}
		seen = append(seen, text)
	}
	switch {
	case !insp.Report.Clean() || insp.State == nil:
		seen = append(seen, "the history of the bundle does not hold now: run ritueel check history and read what it says")
	case insp.State.End != r.plan.Plan.LastRecordSHA256:
		seen = append(seen, "the history moved since the plan was made: its end is not the record that the plan names")
	}
	if len(seen) == 0 {
		return nil
	}
	return &adoptFault{msg: strings.Join(seen, "; ")}
}

// lookStopWords are the words of a stop at [StepLookAgain] that say what stands and what to do, for both kinds of run (nothing is what the run did not do, [lookNothingChange] or [lookNothingAdoption]): the attempt of this ceremony stands and is open, its
// two journals hold no line, the key signed nothing and nothing of the set was written, and the way on is to close this attempt by its name, and the other one by its own name
// when it stopped too, and then to make a new plan.
func lookStopWords(name, nothing string) string {
	n := jsonset.EscapeExact(name)
	return "the plan folder history/" + n + " stands, attempt.json was written, so an attempt is open, and its two journals hold no line; " + nothing + ", and no transcript, trust set or record was written by this run; " +
		"close this attempt with ritueel close " + n + " --reason \"<why>\", and an attempt of another run that stopped too by its own name (an attempt that made signatures first), and then make a new plan"
}

// What each kind of run says that it did not do when it stopped at [StepLookAgain]: a change signs with a key that exists, an adoption makes the key first.
const (
	lookNothingChange   = "the key signed nothing and no signature was made"
	lookNothingAdoption = "no key was made and nothing was signed"
)

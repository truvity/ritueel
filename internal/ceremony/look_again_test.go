package ceremony_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
)

// A run of an adoption looks again too: another attempt that appears right after its attempt was written (here made by the test, in the call of the writer that follows the
// attempt) stops it before the key is made.
func TestLaAnAdoptionLooksAgainAfterItsAttempt(t *testing.T) {
	s := crNew(t, true)
	placed := false
	s.bundle.r.hook = func(_ int, desc string) {
		if !placed && strings.Contains(desc, "births.jsonl") {
			placed = true
			other := filepath.Join(s.bundleDir(), "history", "20261120T090000Z-apply")
			if err := os.MkdirAll(other, 0o755); err != nil {
				t.Error(err)
				return
			}
			if err := os.WriteFile(filepath.Join(other, "attempt.json"), []byte("{}\n"), 0o644); err != nil {
				t.Error(err)
			}
		}
	}
	keysBefore := tree(t, s.keyDir)
	done, err := s.run(false)
	var st *ceremony.StoppedError
	if done != nil || !errors.As(err, &st) || st.Step != ceremony.StepLookAgain || !st.Attempt {
		t.Fatalf("the run: %v %v", done, err)
	}
	if strings.Contains(err.Error(), "the key signed nothing") {
		t.Errorf("the adoption says what a change says:\n%s", err.Error())
	}
	for _, w := range []string{"another attempt is open in history/20261120T090000Z-apply", "no key was made and nothing was signed", "ritueel wrote nothing to the key directory", "close this attempt with ritueel close"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the stop lacks %q:\n%s", w, err.Error())
		}
	}
	if d := treeDiff(keysBefore, tree(t, s.keyDir)); d != "" {
		t.Errorf("the key directory changed:\n%s", d)
	}
}

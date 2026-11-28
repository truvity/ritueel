package personalset_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/personalset"
)

// SetNumber reads exactly the spelling that SetName writes.
func TestSetNumberReadsTheSpellingThatSetNameWrites(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	for _, n := range []int64{1, 2, 9, 10, 64, 1 << 40, 1<<53 - 1} {
		name := personalset.SetName(n, digest)
		got, ok := personalset.SetNumber(name)
		if !ok || got != n {
			t.Errorf("%s: (%d, %v), want %d", name, got, ok, n)
		}
	}
	for _, name := range []string{"", "-abababab", "1", "1-", "1-abababa", "1-abababab0", "1-ABABABAB", "01-abababab", "0-abababab", "-1-abababab", "+1-abababab",
		"1-abababag", "9007199254740992-abababab", "99999999999999999999-abababab", " 1-abababab", "1-abababab\n", "1-abababab/x", "1 -abababab"} {
		if n, ok := personalset.SetNumber(name); ok {
			t.Errorf("%q is read as %d", name, n)
		}
	}
}

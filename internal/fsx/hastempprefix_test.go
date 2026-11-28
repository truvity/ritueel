package fsx_test

import (
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// The one test of what a temporary name is folds the ASCII letters of the prefix and nothing else, so that every reader that uses it agrees with every other.
func TestHasTempPrefixFoldsAsciiOnly(t *testing.T) {
	for name, want := range map[string]bool{
		".rt-abcdefghijk": true, ".RT-abcdefghijk": true, ".Rt-x": true, ".rt-": true, ".rt": false, "rt-x": false, ".rt_x": false, "": false,
		"\u212a" + "rt-x": false, ".r\u0074-x": true, ".\u017ft-x": false,
	} {
		if got := fsx.HasTempPrefix(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

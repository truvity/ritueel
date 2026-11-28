package bundle_test

import (
	"errors"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/bundle"
)

// The newest trust set of a personal bundle can be a set that a stopped run of a change left (a closed set): one file, or two. A command that asks for a root list is
// told that its question does not apply to a personal bundle, as for a whole personal set, and not that a file is not found.
func TestANewestSetThatHoldsOnlyFilesOfAPersonalSetIsAnsweredAsAPersonalSet(t *testing.T) {
	fp := strings.Repeat("ab", 20)
	for name, set := range map[string]tree{
		"one file":  {"trust/2-0badc0de/" + fp + ".pgp": []byte("x")},
		"two files": {"trust/2-0badc0de/" + fp + ".pgp": []byte("x"), "trust/2-0badc0de/" + fp + ".asc": []byte("y")},
	} {
		t.Run(name, func(t *testing.T) {
			dir := makeBundle(t, merge(tree{"ritueel.yaml": []byte(settingsText(developmentStores))}, set))
			b := openBundle(t, dir)
			if _, _, err := b.Roots(); !errors.Is(err, bundle.ErrPersonalSet) {
				t.Errorf("Roots: %v", err)
			}
			if _, _, err := b.Primaries(); !errors.Is(err, bundle.ErrPersonalSet) {
				t.Errorf("Primaries: %v", err)
			}
		})
	}
	// the neighbour: a set that has no root list and holds other files is a fault of a file, as before
	dir := makeBundle(t, merge(tree{"ritueel.yaml": []byte(settingsText(developmentStores))}, tree{"trust/2-0badc0de/keys.txt": []byte("x")}))
	if _, _, err := openBundle(t, dir).Roots(); err == nil || errors.Is(err, bundle.ErrPersonalSet) {
		t.Errorf("a set with other files: %v", err)
	}
}

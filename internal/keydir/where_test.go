package keydir

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Where gives the judgement of Check for a folder that is not a key directory.

func TestWhereSaysIfAFolderIsInTheBundleInEverySpellingAndNotElsewhere(t *testing.T) {
	f := newTree(t)
	link := filepath.Join(f.outside, "to-bundle")
	if err := os.Symlink(f.bundle, link); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		folder string
		in     bool
	}{
		"the bundle":                {f.bundle, true},
		"inside it":                 {filepath.Join(f.bundle, "history", "deep"), true},
		"a link to it":              {link, true},
		"a spelling with a dot dot": {filepath.Join(f.outside, "..", "bundle", "history"), true},
		"a sibling":                 {f.outside, false},
		"the key folder":            {f.keys, false},
		"the parent of the bundle":  {f.root, false},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := Where(tc.folder, f.bundle)
			if err != nil || p.InBundle != tc.in || p.InRepository {
				t.Errorf("Where = %+v, %v", p, err)
			}
		})
	}
	for name, args := range map[string][2]string{"a missing folder": {filepath.Join(f.root, "none"), f.bundle}, "a missing bundle": {f.keys, filepath.Join(f.root, "none")}} {
		if _, err := Where(args[0], args[1]); !errors.Is(err, ErrKeyDir) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Where("", f.bundle); !errors.Is(err, ErrParams) {
		t.Errorf("an empty folder: %v", err)
	}
}

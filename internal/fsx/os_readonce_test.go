//go:build linux || darwin

package fsx_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
)

// ReadFileOnce reads a file that may hold a secret into one buffer whose size comes from the open file.

func TestReadFileOnceReadsTheWholeFileAndRefusesWhatReadFileRefuses(t *testing.T) {
	dir := t.TempDir()
	content := bytes.Repeat([]byte("secret!"), 100)
	for name, data := range map[string][]byte{"plain": content, "empty": nil, "limit": make([]byte, fsx.MaxReadSize), "over": make([]byte, fsx.MaxReadSize+1)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("plain", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for name, tc := range map[string]struct {
		want []byte
		err  error
	}{
		"plain":   {content, nil},
		"empty":   {[]byte{}, nil},
		"limit":   {make([]byte, fsx.MaxReadSize), nil},
		"over":    {nil, fsx.ErrTooLarge},
		"link":    {nil, fsx.ErrLink},
		"folder":  {nil, fsx.ErrNotRegular},
		"missing": {nil, os.ErrNotExist},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := fsx.ReadFileOnce(root, name)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || got != nil {
					t.Errorf("got %d bytes, %v; want %v", len(got), err, tc.err)
				}
				return
			}
			if err != nil || !bytes.Equal(got, tc.want) || cap(got) != len(got) {
				t.Errorf("err %v, %d bytes (cap %d), want %d", err, len(got), cap(got), len(tc.want))
			}
		})
	}
	// The same bytes as ReadFile gives, and a path with a folder in it.
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "d", "f"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err1 := fsx.ReadFile(root, "d/f")
	b, err2 := fsx.ReadFileOnce(root, "d/f")
	if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
		t.Errorf("ReadFile %v, ReadFileOnce %v", err1, err2)
	}
	if _, err := fsx.ReadFileOnce(nil, "x"); !errors.Is(err, fsx.ErrNoRoot) {
		t.Errorf("no root: %v", err)
	}
}

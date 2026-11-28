package ceremony_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
)

// The reading of the exported file: once into one buffer, never inside the bundle, and no text names its path or name.

func aoWrite(t testing.TB, dir, name string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadExportFileReadsTheFileOutsideTheBundle(t *testing.T) {
	root := t.TempDir()
	bundle := filepath.Join(root, "bundle")
	if err := os.Mkdir(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("k"), 300)
	p := aoWrite(t, filepath.Join(root, "elsewhere"), "key.gpg", data)
	got, err := ceremony.ReadExportFile(p, bundle)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%v", err)
	}
}

func TestReadExportFileRefusesAFileInTheBundleOrItsRepositoryByTheJudgementOfTheKeyDirectory(t *testing.T) {
	root := t.TempDir()
	bundle := filepath.Join(root, "bundle")
	inside := filepath.Join(bundle, "history", "deep")
	for name, p := range map[string]string{
		"the bundle folder":      aoWrite(t, bundle, "key.gpg", []byte("x")),
		"a folder inside it":     aoWrite(t, inside, "key.gpg", []byte("x")),
		"a spelling with dotdot": filepath.Join(root, "bundle", "history", "..", "key.gpg"),
	} {
		t.Run(name, func(t *testing.T) {
			if name == "a spelling with dotdot" {
				aoWrite(t, filepath.Join(bundle, "history"), "x", nil)
				aoWrite(t, bundle, "key.gpg", []byte("x"))
			}
			_, err := ceremony.ReadExportFile(p, bundle)
			var refused *ceremony.RefusedError
			if !errors.As(err, &refused) || refused.Reasons[0] != ceremony.ReasonImportInBundle || !strings.HasSuffix(err.Error(), "nothing was written") {
				t.Fatalf("err = %v", err)
			}
			if strings.Contains(err.Error(), root) || strings.Contains(err.Error(), "key.gpg") {
				t.Errorf("the text names the path or the name: %v", err)
			}
		})
	}
	// A folder that is a link to the bundle is the bundle, and a folder in the work tree of the repository that
	// holds the bundle is refused too.
	link := filepath.Join(root, "link")
	if err := os.Symlink(bundle, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ceremony.ReadExportFile(filepath.Join(link, "key.gpg"), bundle); err == nil || pfKind(err) != "refused" {
		t.Errorf("through a link: %v", err)
	}
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(filepath.Join(work, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	wb := filepath.Join(work, "bundle")
	if err := os.Mkdir(wb, 0o755); err != nil {
		t.Fatal(err)
	}
	p := aoWrite(t, filepath.Join(work, "other"), "key.gpg", []byte("x"))
	if _, err := ceremony.ReadExportFile(p, wb); pfKind(err) != "refused" || !strings.Contains(err.Error(), "work tree of the repository") {
		t.Errorf("in the repository: %v", err)
	}
}

func TestNoErrorOfReadingTheExportedFileNamesItsPathOrItsName(t *testing.T) {
	root := t.TempDir()
	bundle := filepath.Join(root, "bundle")
	if err := os.Mkdir(bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	files := filepath.Join(root, "very-private-folder")
	good := aoWrite(t, files, "very-private-name.gpg", []byte("x"))
	if err := os.Symlink(good, filepath.Join(files, "link-name.gpg")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(files, "folder-name"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(files, "big-name.gpg"), make([]byte, fsx.MaxReadSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	aoWrite(t, files, "my key.gpg", []byte("x"))
	if err := os.Symlink(files, filepath.Join(root, "folder-link")); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ path, words string }{
		"a missing file":          {filepath.Join(files, "missing-name.gpg"), "the exported file does not exist"},
		"a link":                  {filepath.Join(files, "link-name.gpg"), "the exported file is a symbolic link"},
		"a folder":                {filepath.Join(files, "folder-name"), "the exported file is not a regular file"},
		"a file that is too long": {filepath.Join(files, "big-name.gpg"), "the exported file is longer than 8388608 bytes"},
		"a name that fsx refuses": {filepath.Join(files, "my key.gpg"), "the exported file cannot be read (its name must be"},
		"a missing folder":        {filepath.Join(root, "no-folder", "x.gpg"), "the folder of the exported file does not exist"},
		"a folder that is a file": {filepath.Join(good, "x.gpg"), "the folder of the exported file is not a folder"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ceremony.ReadExportFile(tc.path, bundle)
			if err == nil || !strings.Contains(err.Error(), tc.words) {
				t.Fatalf("err = %v, want %q", err, tc.words)
			}
			if strings.Contains(err.Error(), "keydir") || strings.Contains(err.Error(), "key directory") {
				t.Errorf("the text names the key directory: %v", err)
			}
			for _, bad := range []string{root, "very-private", "link-name", "folder-name", "big-name", "missing-name", "my key", "no-folder", "x.gpg"} {
				if strings.Contains(err.Error(), bad) {
					t.Errorf("the text holds %q: %v", bad, err)
				}
			}
			if !pfPrintable(err.Error()) {
				t.Errorf("not printable ASCII: %+q", err)
			}
			// A file that is too long is the refusal import-refused, as the reader of a key gives for that size.
			var refused *ceremony.RefusedError
			if (name == "a file that is too long") != errors.As(err, &refused) || (refused != nil && refused.Reasons[0] != ceremony.ReasonImportRefused) {
				t.Errorf("the kind of the error: %v", err)
			}
		})
	}
}

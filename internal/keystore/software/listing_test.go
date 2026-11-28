package software

import (
	"os"
	"path/filepath"
	"testing"
)

// The listing of the revocation files of a key directory: by name only, in both modes, and it works in a folder that cannot be
// written.
func TestRevocationFilesAreListedByTheirNamesAndNothingIsWritten(t *testing.T) {
	keys, bundle := filepath.Join(t.TempDir(), "keys"), t.TempDir()
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"A.revocation.superseded.pgp.age", "A.revocation.compromised.pgp.age", "B.revocation.retired.pgp.age",
		"A.revocation.no-reason.asc", "A.openpgp.key.age", "A.revocation.expired.pgp.age", "notes.txt", "a.revocation.retired.pgp.age",
	} {
		if err := os.WriteFile(filepath.Join(keys, name), []byte("x"), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(keys, "A.revocation.retired.pgp.age.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keys, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(keys, 0o700) })
	st, err := Open(Config{KeyDir: keys, BundleDir: bundle, Mode: ModePassphrase, Passphrases: newPassSource(testPass)})
	if err != nil {
		t.Fatalf("a folder that cannot be written is not opened: %v", err)
	}
	defer func() { _ = st.Close() }()
	got, err := st.RevocationFiles()
	if err != nil {
		t.Fatal(err)
	}
	want := []RevocationFile{
		{"A", "compromised", true}, {"A", "no-reason", false}, {"A", "superseded", true}, {"B", "retired", true},
	}
	if len(got) != len(want) {
		t.Fatalf("%v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %v, want %v", i, got[i], want[i])
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RevocationFiles(); err == nil {
		t.Error("a closed store lists")
	}
	var nilStore *Store
	if _, err := nilStore.RevocationFiles(); err == nil {
		t.Error("a nil store lists")
	}
}

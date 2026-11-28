package files_test

import (
	"bytes"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/testrepo"
)

// The record that an earlier build wrote (testdata/recorded-bundles) is still read, and is written back to the same
// bytes: a change to the readers of the files of a ceremony does not reach a history that was written before it.
func TestTheRecordOfTheRecordedBundleIsReadAndWrittenToTheSameBytes(t *testing.T) {
	b := testrepo.Read(t, "testdata", "recorded-bundles", "first-apply-x509-test-root", "history", "20261120T100000Z-apply", "record.json")
	rec, err := files.ReadRecord(b)
	if err != nil {
		t.Fatalf("ReadRecord: %v", err)
	}
	out, err := rec.Canonical()
	if err != nil || !bytes.Equal(out, b) {
		t.Errorf("Canonical = %s, %v", out, err)
	}
	if rec.Root == nil || rec.Root.OpenPGP != "" || len(rec.Revocations) != 0 {
		t.Errorf("the record holds an OpenPGP part: %+v", rec.Root)
	}
	// the root.json files that the record lists are the files of the bundle, which the test of root.json reads
	var roots int
	for _, a := range rec.Artifacts {
		if len(a.Path) > 6 && a.Path[:6] == "roots/" {
			roots++
			got := files.Digest(testrepo.Read(t, "testdata", "recorded-bundles", "first-apply-x509-test-root", a.Path))
			if got != a.SHA256 {
				t.Errorf("%s: the digest in the record is %s, the file's is %s", a.Path, a.SHA256, got)
			}
		}
	}
	if roots != 2 {
		t.Errorf("%d root.json files are listed, want 2", roots)
	}
}

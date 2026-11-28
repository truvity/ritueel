//go:build linux

package drills

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

func report(started string) *files.RestoreReport {
	r := &files.RestoreReport{
		Version: files.FormatVersion, Kind: files.RestoreReportKind, StartedAt: started, FinishedAt: started,
		Ritueel: &buildinfo.Program{Version: "v0.1.0", OSArch: "linux/amd64", SHA256: strings.Repeat("c", 64)}, Outcome: files.ReportIncomplete,
	}
	for i, name := range files.RestoreStepNames {
		s := files.ReportStep{N: int64(i + 1), Name: name, Result: files.ReportPassed, StartedAt: started}
		if i == 1 {
			s.Result, s.Reasons = files.ReportNotRun, []string{"not-run"}
		}
		r.Steps = append(r.Steps, s)
	}
	return r
}

func listing(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func write(t *testing.T, dir string, r *files.RestoreReport) (string, error) {
	t.Helper()
	w, err := fsx.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	return WriteRestore(w, r)
}

func list(t *testing.T, dir string) *Listing {
	t.Helper()
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	l, err := ListRestore(fsys, 0)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestAReportIsWrittenOnceInAFolderThatIsMadeAndNeverReplaced(t *testing.T) {
	dir := t.TempDir()
	path, err := write(t, dir, report("2026-11-20T10:00:00Z"))
	if err != nil || path != "drills/20261120T100000Z-restore.json" {
		t.Fatalf("%q, %v", path, err)
	}
	if got := listing(t, dir); strings.Join(got, ",") != ".,drills,drills/20261120T100000Z-restore.json" {
		t.Errorf("the bundle holds %v: nothing else may be written, not even a temporary file", got)
	}
	b, err := os.ReadFile(filepath.Join(dir, path))
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(filepath.Join(dir, path)); info.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", info.Mode())
	}
	again := report("2026-11-20T10:00:00Z")
	again.Ritueel.Version = "other"
	if _, err := write(t, dir, again); !errors.Is(err, ErrExists) {
		t.Errorf("a second report of the name: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(dir, path)); !bytes.Equal(now, b) {
		t.Error("the report was replaced")
	}
	if got := listing(t, dir); len(got) != 3 {
		t.Errorf("a refused write left something: %v", got)
	}
	// a second report goes into the folder that is there
	if _, err := write(t, dir, report("2026-11-20T10:00:01Z")); err != nil {
		t.Errorf("a second report: %v", err)
	}
}

func TestAReportIsNotWrittenInABundleThatCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := write(t, dir, report("2026-11-20T10:00:00Z")); err == nil {
		t.Fatal("written")
	}
	if got := listing(t, dir); len(got) != 1 {
		t.Errorf("%v", got)
	}
	if _, err := write(t, dir, nil); err == nil {
		t.Error("a nil report is written")
	}
	bad := report("2026-11-20T10:00:00Z")
	bad.Outcome = files.ReportPassed
	if _, err := write(t, dir, bad); err == nil {
		t.Error("a report that disagrees with itself is written")
	}
}

func TestTheListingGivesTheReportsNewestFirstAndEveryOtherFileAsInvalidWithAFixedReason(t *testing.T) {
	dir := t.TempDir()
	for _, at := range []string{"2026-11-20T10:00:00Z", "2026-11-22T10:00:00Z", "2026-11-21T10:00:00Z"} {
		if _, err := write(t, dir, report(at)); err != nil {
			t.Fatal(err)
		}
	}
	d := filepath.Join(dir, "drills")
	good, _ := os.ReadFile(filepath.Join(d, "20261120T100000Z-restore.json"))
	put := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(d, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("20261123T100000Z-restore.json", append(bytes.Clone(good), '\n')) // not canonical
	put("20261124T100000Z-restore.json", good)                            // the name does not say the time of the report
	put("notatime-restore.json", good)                                    // the name is not a time
	put("20261125T100000Z-restore.json", bytes.Repeat([]byte{' '}, MaxReportBytes+1))
	put("20261126T100000Z-restore.json", []byte(`{"version":2}`))
	put("20261127T100000Z-restore.json", []byte(`{"version":1,"kind":"restore","secret":"hunter2"}`))
	put("20261120T100000Z-adoption.json", good) // another kind of report: not listed
	put("README.txt", good)
	if err := os.Symlink("/etc/passwd", filepath.Join(d, "20261128T100000Z-restore.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(d, "20261129T100000Z-restore.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	l := list(t, dir)
	want := []struct{ name, invalid string }{
		{"20261129T100000Z-restore.json", InvalidNotFile},
		{"20261128T100000Z-restore.json", InvalidNotFile},
		{"20261127T100000Z-restore.json", InvalidForm},
		{"20261126T100000Z-restore.json", InvalidVersion},
		{"20261125T100000Z-restore.json", InvalidTooLong},
		{"20261124T100000Z-restore.json", InvalidTime},
		{"20261123T100000Z-restore.json", InvalidForm},
		{"20261122T100000Z-restore.json", ""},
		{"20261121T100000Z-restore.json", ""},
		{"20261120T100000Z-restore.json", ""},
	}
	if len(l.Other) != 1 || l.Other[0].Name != "notatime-restore.json" || l.Other[0].Invalid != InvalidName || l.Other[0].Report != nil {
		t.Errorf("a name of another form: %+v", l.Other)
	}
	if len(l.Entries) != len(want) || l.Omitted != 0 {
		t.Fatalf("%d entries, %d omitted: %+v", len(l.Entries), l.Omitted, l.Entries)
	}
	for i, w := range want {
		e := l.Entries[i]
		if e.Name != w.name || e.Invalid != w.invalid || (w.invalid == "") != (e.Report != nil) {
			t.Errorf("%d: %q %q %v, want %q %q", i, e.Name, e.Invalid, e.Report != nil, w.name, w.invalid)
		}
		if strings.Contains(e.Invalid, "hunter2") {
			t.Error("a word of the file is in a reason")
		}
	}
}

func TestTheListingStopsAtItsLimitAndReadsNothingBeyondIt(t *testing.T) {
	dir := t.TempDir()
	for _, at := range []string{"2026-11-20T10:00:00Z", "2026-11-21T10:00:00Z", "2026-11-22T10:00:00Z"} {
		if _, err := write(t, dir, report(at)); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	l, err := ListRestore(fsys, 2)
	if err != nil || len(l.Entries) != 2 || l.Omitted != 1 || l.Entries[0].Name != "20261122T100000Z-restore.json" {
		t.Errorf("%+v %v", l, err)
	}
	empty, err := ListRestore(fsys, 0)
	if err != nil || len(empty.Entries) != 3 {
		t.Errorf("the default limit: %v", err)
	}
}

func TestABundleWithNoFolderOfReportsHasAnEmptyListing(t *testing.T) {
	if l := list(t, t.TempDir()); len(l.Entries) != 0 || l.Omitted != 0 {
		t.Errorf("%+v", l)
	}
	// a file where the folder should be is a failure of the folder, and not a listing
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "drills"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	fsys, _ := fsx.OpenFS(dir)
	defer func() { _ = fsys.Close() }()
	if _, err := ListRestore(fsys, 0); err == nil {
		t.Error("a file named drills is listed")
	}
	if _, err := write(t, dir, report("2026-11-20T10:00:00Z")); err == nil {
		t.Error("a report is written where drills is a file")
	}
}

// Names of another form never take the place of a name of the form of a report, whatever they sort as, and a folder with very many of
// them costs no read and no more than the cap of its own.
func TestNamesOfAnotherFormDoNotDisplaceTheReports(t *testing.T) {
	dir := t.TempDir()
	for _, at := range []string{"2026-11-20T10:00:00Z", "2026-11-21T10:00:00Z", "2026-11-22T10:00:00Z"} {
		if _, err := write(t, dir, report(at)); err != nil {
			t.Fatal(err)
		}
	}
	d := filepath.Join(dir, "drills")
	for i := 0; i < 100; i++ {
		if err := os.WriteFile(filepath.Join(d, "zzz"+strconv.Itoa(i)+"-restore.json"), []byte("junk"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	l, err := ListRestore(fsys, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 2 || l.Omitted != 1 || l.Entries[0].Name != "20261122T100000Z-restore.json" || l.Entries[1].Name != "20261121T100000Z-restore.json" ||
		l.Entries[0].Report == nil || l.Entries[1].Report == nil {
		t.Errorf("the reports: %+v, omitted %d", l.Entries, l.Omitted)
	}
	if len(l.Other) != MaxOtherListed || l.OtherOmitted != 100-MaxOtherListed {
		t.Errorf("the other names: %d listed, %d omitted", len(l.Other), l.OtherOmitted)
	}
	for _, e := range l.Other {
		if e.Invalid != InvalidName || e.Report != nil {
			t.Errorf("%+v", e)
		}
	}
}

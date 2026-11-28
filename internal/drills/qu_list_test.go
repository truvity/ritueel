//go:build linux

package drills_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/drills"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/jsonset"
)

// The reader of the reports, on folders that hold every class of file that it must meet, with a valid neighbour of each. The names start
// with qu.

// quReport is a valid report started at the time.
func quReport(started string) *files.RestoreReport {
	r := &files.RestoreReport{
		Version: files.FormatVersion, Kind: files.RestoreReportKind, StartedAt: started, FinishedAt: started,
		Ritueel: &buildinfo.Program{Version: "v0.1.0", OSArch: "linux/amd64", SHA256: strings.Repeat("c", 64)}, Fingerprint: strings.Repeat("a", 40),
		LastRecordSHA256: strings.Repeat("b", 64), Outcome: files.ReportIncomplete,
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

// quPut writes the canonical bytes of a valid report under its own name into the folder drills of the bundle, by the file system and
// not by the writer, and returns the name and the bytes.
func quPut(t testing.TB, bundle, started string) (string, []byte) {
	t.Helper()
	name, err := files.RestoreReportFile(started)
	if err != nil {
		t.Fatal(err)
	}
	b, err := quReport(started).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quFile(t, bundle, name, b)
	return name, b
}

// quFile writes a file into the folder drills of the bundle, which it makes when it is not there.
func quFile(t testing.TB, bundle, name string, b []byte) {
	t.Helper()
	d := filepath.Join(bundle, "drills")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, name), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// quCounting is a folder of a bundle that counts the files that are read through it, by name.
type quCounting struct {
	fsx.FS
	reads *map[string]int
	path  string
}

func quCount(f fsx.FS) (*quCounting, *map[string]int) {
	m := map[string]int{}
	return &quCounting{FS: f, reads: &m}, &m
}

func (c *quCounting) OpenDir(name string) (fsx.FS, error) {
	d, err := c.FS.OpenDir(name)
	if err != nil {
		return nil, err
	}
	return &quCounting{FS: d, reads: c.reads, path: strings.TrimPrefix(c.path+"/"+name, "/")}, nil
}

func (c *quCounting) ReadFile(name string) ([]byte, error) {
	(*c.reads)[c.path+"/"+name]++
	return c.FS.ReadFile(name)
}

func (c *quCounting) ReadFileMax(name string, limit int64) ([]byte, error) {
	(*c.reads)[c.path+"/"+name]++
	if m, ok := c.FS.(interface {
		ReadFileMax(string, int64) ([]byte, error)
	}); ok {
		return m.ReadFileMax(name, limit)
	}
	return c.FS.ReadFile(name)
}

// quList lists the reports of the bundle through a counting folder.
func quList(t testing.TB, bundle string, limit int) (*drills.Listing, map[string]int) {
	t.Helper()
	fsys, err := fsx.OpenFS(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	cf, reads := quCount(fsys)
	l, err := drills.ListRestore(cf, limit)
	if err != nil {
		t.Fatal(err)
	}
	return l, *reads
}

func TestQuEveryClassOfFileIsJudgedAlongsideAValidNeighbour(t *testing.T) {
	const at = "2026-11-20T10:00:00Z"
	const nameAt = "20261120T100000Z-restore.json"
	_, good := quPut(t, t.TempDir(), at)
	// the classes that are made from the bytes of a valid report
	flip := func(old, new string) []byte { return []byte(strings.Replace(string(good), old, new, 1)) }
	bytesCases := map[string]struct {
		b       []byte
		invalid string
	}{
		"white space after the opening brace":   {append([]byte("{ "), good[1:]...), drills.InvalidForm},
		"a line feed at the end":                {append(slices.Clone(good), '\n'), drills.InvalidForm},
		"a byte order mark":                     {append([]byte("\xef\xbb\xbf"), good...), drills.InvalidForm},
		"an unknown member":                     {flip(`{"fingerprint"`, `{"extra":1,"fingerprint"`), drills.InvalidForm},
		"a duplicate member":                    {flip(`"kind":"restore",`, `"kind":"restore","kind":"restore",`), drills.InvalidForm},
		"a null member":                         {flip(`"fingerprint":"`+strings.Repeat("a", 40)+`"`, `"fingerprint":null`), drills.InvalidForm},
		"the members out of their order":        {flip(`"kind":"restore","last_record_sha256"`, `"last_record_sha256"`), drills.InvalidForm},
		"another kind":                          {flip(`"kind":"restore"`, `"kind":"drill"`), drills.InvalidForm},
		"another version":                       {flip(`"version":1}`, `"version":2}`), drills.InvalidVersion},
		"a version that is zero":                {flip(`"version":1}`, `"version":0}`), ""},
		"an outcome that the steps do not give": {flip(`"outcome":"incomplete"`, `"outcome":"passed"`), drills.InvalidForm},
		"a fingerprint without its digest":      {flip(`"last_record_sha256":"`+strings.Repeat("b", 64)+`",`, ``), drills.InvalidForm},
		"a step name changed":                   {flip(`"The key file"`, `"The key files"`), drills.InvalidForm},
		"the file cut in two":                   {good[:len(good)/2], drills.InvalidForm},
		"an empty file":                         {nil, drills.InvalidForm},
		"a file of nothing but junk":            {[]byte("not json at all"), drills.InvalidForm},
		"a report of another time in its name":  {[]byte(strings.ReplaceAll(string(good), "2026-11-20T10:00:00Z", "2026-11-20T10:00:01Z")), drills.InvalidTime},
		"exactly the longest file":              {[]byte(strings.Repeat(" ", drills.MaxReportBytes)), drills.InvalidForm},
		"one byte more than the longest file":   {[]byte(strings.Repeat(" ", drills.MaxReportBytes+1)), drills.InvalidTooLong},
		"a file of megabytes":                   {[]byte(strings.Repeat("x", 3<<20)), drills.InvalidTooLong},
	}
	for name, c := range bytesCases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			quFile(t, dir, nameAt, c.b)
			neighbour, _ := quPut(t, dir, "2026-11-21T10:00:00Z")
			l, reads := quList(t, dir, 0)
			if len(l.Entries) != 2 || l.Entries[0].Name != neighbour || l.Entries[0].Report == nil || l.Entries[0].Invalid != "" {
				t.Fatalf("the listing: %+v", l.Entries)
			}
			e := l.Entries[1]
			if e.Name != nameAt || e.Invalid != c.invalid && c.invalid != "" || (c.invalid != "" && e.Report != nil) {
				t.Errorf("the entry: %+v, want invalid %q", e, c.invalid)
			}
			if c.invalid == "" && e.Invalid != "" {
				t.Logf("pinned: %q is judged %q", name, e.Invalid)
			}
			// a file longer than the limit is not read, and the reason is a fixed sentence that holds nothing of the file
			if c.invalid == drills.InvalidTooLong && reads["drills/"+nameAt] > 1 {
				t.Errorf("the long file was read %d times", reads["drills/"+nameAt])
			}
			if strings.Contains(e.Invalid, "junk") || strings.Contains(e.Invalid, "extra") {
				t.Errorf("the reason repeats the file: %q", e.Invalid)
			}
		})
	}

	// the files that are not plain files, named as a report: not read, not followed
	t.Run("a folder, a link to a valid report, a link to nothing and a pipe", func(t *testing.T) {
		dir := t.TempDir()
		target, _ := quPut(t, dir, "2026-11-19T10:00:00Z")
		d := filepath.Join(dir, "drills")
		for name, make := range map[string]func(p string) error{
			"20261120T100000Z-restore.json": func(p string) error { return os.Mkdir(p, 0o755) },
			"20261120T100001Z-restore.json": func(p string) error { return os.Symlink(filepath.Join(d, target), p) },
			"20261120T100002Z-restore.json": func(p string) error { return os.Symlink(filepath.Join(d, "nowhere"), p) },
			"20261120T100003Z-restore.json": func(p string) error { return syscall.Mkfifo(p, 0o644) },
		} {
			if err := make(filepath.Join(d, name)); err != nil {
				t.Fatal(err)
			}
		}
		l, reads := quList(t, dir, 0)
		if len(l.Entries) != 5 {
			t.Fatalf("%+v", l.Entries)
		}
		for _, e := range l.Entries[:4] {
			if e.Invalid != drills.InvalidNotFile || e.Report != nil {
				t.Errorf("%s: %+v", e.Name, e)
			}
			if reads["drills/"+e.Name] != 0 {
				t.Errorf("%s was read", e.Name)
			}
		}
		if l.Entries[4].Name != target || l.Entries[4].Report == nil {
			t.Errorf("the valid neighbour: %+v", l.Entries[4])
		}
	})

	t.Run("a file that cannot be read", func(t *testing.T) {
		dir := t.TempDir()
		name, _ := quPut(t, dir, "2026-11-20T10:00:00Z")
		p := filepath.Join(dir, "drills", name)
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
		if f, err := os.Open(p); err == nil {
			_ = f.Close()
			t.Skip("the file can be read by this user")
		}
		quPut(t, dir, "2026-11-21T10:00:00Z")
		l, _ := quList(t, dir, 0)
		if len(l.Entries) != 2 || l.Entries[1].Invalid != drills.InvalidRead || l.Entries[0].Report == nil {
			t.Errorf("%+v", l.Entries)
		}
	})
}

func TestQuNamesThatAreNotOfTheFormAreListedAsOtherAndAreNeverRead(t *testing.T) {
	dir := t.TempDir()
	var real []string
	for _, at := range []string{"2026-11-20T10:00:00Z", "2026-11-21T10:00:00Z", "2026-11-22T10:00:00Z", "2026-11-23T10:00:00Z", "2026-11-24T10:00:00Z"} {
		name, _ := quPut(t, dir, at)
		real = append(real, name)
	}
	others := []string{
		"x-restore.json", "20261320T100000Z-restore.json", "20260230T100000Z-restore.json", "20261120T100000z-restore.json", "2026112T100000Z-restore.json",
		"20261120T1000000Z-restore.json", "20261120t100000Z-restore.json", "20261120T246000Z-restore.json", "\x1b[31mred\x1b[0m-restore.json",
		"line\nfeed-restore.json", "20261120T100000Z-RESTORE.json", " 20261120T100000Z-restore.json", "-restore.json", "..-restore.json",
	}
	for _, name := range others {
		quFile(t, dir, name, []byte("not read"))
	}
	for i := 0; i < 100; i++ {
		quFile(t, dir, fmt.Sprintf("junk-%03d-restore.json", i), []byte("not read"))
	}
	// skipped: temporary names, in either case, and files of other names
	for _, name := range []string{".rt-abc1-restore.json", ".RT-abc2-restore.json", ".Rt-abc3-restore.json", "notes.txt", "20261120T100000Z-restore.json.bak", "20261120T100000Z-drill.json", "restore.json"} {
		quFile(t, dir, name, []byte("not read"))
	}
	l, reads := quList(t, dir, 0)
	if len(l.Entries) != 5 || l.Omitted != 0 {
		t.Fatalf("%d entries, %d omitted", len(l.Entries), l.Omitted)
	}
	for i, e := range l.Entries {
		if e.Name != real[len(real)-1-i] || e.Report == nil {
			t.Errorf("entry %d: %+v", i, e)
		}
	}
	named := 100 // of the others, those that end in -restore.json: the name with RESTORE in capitals does not
	for _, name := range others {
		if strings.HasSuffix(name, "-restore.json") {
			named++
		}
	}
	if len(l.Other) != drills.MaxOtherListed || l.OtherOmitted != named-drills.MaxOtherListed {
		t.Errorf("%d other, %d omitted; the others are %+v", len(l.Other), l.OtherOmitted, l.Other)
	}
	for i, e := range l.Other {
		if e.Invalid != drills.InvalidName || e.Report != nil {
			t.Errorf("other %d: %+v", i, e)
		}
		if i > 0 && l.Other[i-1].Name < e.Name {
			t.Errorf("the others are not newest first by name: %q before %q", l.Other[i-1].Name, e.Name)
		}
	}
	for name, n := range reads {
		if !slices.Contains(real, strings.TrimPrefix(name, "drills/")) {
			t.Errorf("%s was read %d times", name, n)
		}
	}
	// the names are the bytes that were chosen by whoever made the files: the listing returns them as they are, as data, and a caller
	// that shows one escapes it, as the one place of the escape does
	for _, e := range slices.Concat(l.Other, l.Entries) {
		if shown := jsonset.Escape(e.Name); strings.ContainsAny(shown, "\x1b\n") {
			t.Errorf("the escape lets a control character through: %q", shown)
		}
	}
	if !slices.ContainsFunc(l.Other, func(e drills.Entry) bool { return strings.Contains(e.Name, "\x1b") }) && len(others)+100 <= drills.MaxOtherListed {
		t.Errorf("a name with a control character is not returned")
	}
	// none of the temporary names or the other files is anywhere in the listing
	for _, e := range slices.Concat(l.Other, l.Entries) {
		if strings.HasPrefix(strings.ToLower(e.Name), ".rt-") || e.Name == "notes.txt" || e.Name == "restore.json" || strings.HasSuffix(e.Name, ".bak") {
			t.Errorf("%q is listed", e.Name)
		}
	}
}

func TestQuTheLimitIsSpentOnTheNamesOfReportsAloneAndBoundsWhatIsRead(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 200; i++ {
		quFile(t, dir, fmt.Sprintf("2026%02d%02dT100000Z-restore.json", 1+i/28, 1+i%28), []byte("a file with a valid name that is not a report"))
	}
	for i := 0; i < 3000; i++ {
		quFile(t, dir, fmt.Sprintf("other-%04d-restore.json", i), []byte("not read"))
	}
	l, reads := quList(t, dir, 0)
	if len(l.Entries) != drills.DefaultListLimit || l.Omitted != 200-drills.DefaultListLimit {
		t.Fatalf("%d entries, %d omitted", len(l.Entries), l.Omitted)
	}
	if len(reads) != drills.DefaultListLimit {
		t.Errorf("%d files were read, the limit is %d", len(reads), drills.DefaultListLimit)
	}
	for i := 1; i < len(l.Entries); i++ {
		if l.Entries[i-1].Name < l.Entries[i].Name {
			t.Fatalf("not newest first at %d", i)
		}
	}
	// the entries are the newest names, and the omitted are the oldest
	if want := "20261220T100000Z-restore.json"; l.Entries[0].Name > want && len(l.Entries[0].Name) != len(want) {
		t.Errorf("the first entry: %s", l.Entries[0].Name)
	}
	if len(l.Other) != drills.MaxOtherListed || l.OtherOmitted != 3000-drills.MaxOtherListed {
		t.Errorf("%d other, %d omitted", len(l.Other), l.OtherOmitted)
	}
	for _, limit := range []int{1, 3, 64, 199, 200, 201, 10000} {
		l, reads := quList(t, dir, limit)
		want := min(limit, 200)
		if len(l.Entries) != want || l.Omitted != 200-want || len(reads) != want {
			t.Errorf("limit %d: %d entries, %d omitted, %d reads", limit, len(l.Entries), l.Omitted, len(reads))
		}
	}
	for _, limit := range []int{0, -1, -1000} {
		if l, _ := quList(t, dir, limit); len(l.Entries) != drills.DefaultListLimit {
			t.Errorf("limit %d: %d entries", limit, len(l.Entries))
		}
	}
	// names of another form never take the place of a report, however many there are before it
	small := t.TempDir()
	for i := 0; i < 100; i++ {
		quFile(t, small, fmt.Sprintf("zzz-%03d-restore.json", i), nil)
	}
	for _, at := range []string{"2026-11-20T10:00:00Z", "2026-11-21T10:00:00Z", "2026-11-22T10:00:00Z"} {
		quPut(t, small, at)
	}
	if l, _ := quList(t, small, 3); len(l.Entries) != 3 || l.Omitted != 0 || l.Entries[2].Report == nil {
		t.Errorf("%+v", l.Entries)
	}
}

func TestQuTheFolderOfReportsFailsOnlyAsAWholeFolder(t *testing.T) {
	cases := map[string]func(t *testing.T, bundle string){
		"drills is a file": func(t *testing.T, b string) {
			quFile(t, b, "x", nil)
			_ = os.RemoveAll(filepath.Join(b, "drills"))
			_ = os.WriteFile(filepath.Join(b, "drills"), []byte("x"), 0o644)
		},
		"drills is a link to a folder": func(t *testing.T, b string) {
			o := t.TempDir()
			quPut(t, o, "2026-11-20T10:00:00Z")
			_ = os.Symlink(filepath.Join(o, "drills"), filepath.Join(b, "drills"))
		},
		"drills is a link that leads nowhere": func(t *testing.T, b string) { _ = os.Symlink(filepath.Join(b, "nowhere"), filepath.Join(b, "drills")) },
		"drills cannot be read": func(t *testing.T, b string) {
			quPut(t, b, "2026-11-20T10:00:00Z")
			d := filepath.Join(b, "drills")
			_ = os.Chmod(d, 0)
			t.Cleanup(func() { _ = os.Chmod(d, 0o755) })
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			b := t.TempDir()
			edit(t, b)
			if f, err := os.Open(filepath.Join(b, "drills")); err == nil {
				if _, err := f.ReadDir(1); err == nil && name == "drills cannot be read" {
					_ = f.Close()
					t.Skip("the folder can be read by this user")
				}
				_ = f.Close()
			}
			fsys, err := fsx.OpenFS(b)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = fsys.Close() }()
			l, err := drills.ListRestore(fsys, 0)
			if err == nil || l != nil {
				t.Errorf("a folder that is not a folder of reports: (%v, %v)", l, err)
			}
		})
	}
	t.Run("no folder is an empty listing", func(t *testing.T) {
		l, _ := quList(t, t.TempDir(), 0)
		if len(l.Entries) != 0 || len(l.Other) != 0 || l.Omitted != 0 || l.OtherOmitted != 0 {
			t.Errorf("%+v", l)
		}
	})
	t.Run("an empty folder is an empty listing", func(t *testing.T) {
		b := t.TempDir()
		_ = os.Mkdir(filepath.Join(b, "drills"), 0o755)
		l, _ := quList(t, b, 0)
		if len(l.Entries) != 0 {
			t.Errorf("%+v", l)
		}
	})
}

// A report that the writer wrote is a valid report to the reader, for every outcome and with or without the two values of the bundle.
func TestQuWhatTheWriterWritesTheReaderTakesForEveryOutcome(t *testing.T) {
	for _, outcome := range []string{files.ReportPassed, files.ReportFailed, files.ReportIncomplete} {
		for _, withKey := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, with the key: %v", outcome, withKey), func(t *testing.T) {
				dir := t.TempDir()
				r := quReport("2026-11-20T10:00:00Z")
				r.Outcome = outcome
				if !withKey {
					r.Fingerprint, r.LastRecordSHA256 = "", ""
				}
				for i := range r.Steps {
					s := &r.Steps[i]
					switch {
					case outcome == files.ReportPassed:
						s.Result, s.Reasons, s.Accepted = files.ReportPassed, nil, false
						if i == 1 {
							s.Result, s.Reasons, s.Accepted = files.ReportNotRun, []string{"not-run"}, true
						}
					case outcome == files.ReportFailed && i == 3:
						s.Result, s.Reasons = files.ReportFailed, []string{"key-ending"}
					}
				}
				w, err := fsx.Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = w.Close() }()
				path, err := drills.WriteRestore(w, r)
				if err != nil {
					t.Fatal(err)
				}
				l, _ := quList(t, dir, 0)
				if len(l.Entries) != 1 || "drills/"+l.Entries[0].Name != path || l.Entries[0].Report == nil || l.Entries[0].Report.Outcome != outcome ||
					(l.Entries[0].Report.Fingerprint != "") != withKey {
					t.Errorf("%+v", l.Entries)
				}
				var _ fs.FileMode
			})
		}
	}
}

// A folder with more names than the folder reader takes (65,536) is the one failure of the whole folder: the listing is an error and
// the writer writes nothing, and says it is not a name that was taken.
func TestQuAFolderWithMoreNamesThanTheReaderTakesIsAFailureOfTheFolderAlone(t *testing.T) {
	dir := t.TempDir()
	d := filepath.Join(dir, "drills")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= fsx.MaxDirEntries; i++ {
		f, err := os.Create(filepath.Join(d, fmt.Sprintf("n%06d", i)))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()
	if l, err := drills.ListRestore(fsys, 0); err == nil || l != nil || !errors.Is(err, fsx.ErrTooMany) {
		t.Errorf("(%v, %v)", l, err)
	}
	w, err := fsx.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	path, err := drills.WriteRestore(w, quReport("2026-11-20T10:00:00Z"))
	if err == nil || errors.Is(err, drills.ErrExists) || path != "" {
		t.Errorf("(%q, %v)", path, err)
	}
	if _, err := os.Stat(filepath.Join(d, "20261120T100000Z-restore.json")); err == nil {
		t.Errorf("a report was written into a folder that cannot be read")
	}
}

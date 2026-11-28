// Package drills writes and reads the reports of the restore check, the files drills/<time>-restore.json of a bundle (docs/reference/
// drill.md, "The report"; record 0007, rules 24 and 26). A report is not a ceremony record and stays out of the hash chain; the holder
// commits it in their own repository.
//
// A report is a file that anyone who can write into the bundle can write, so nothing in one is trusted by itself: [ListRestore] says
// whether a file has the form that ritueel writes and nothing else. A report proves nothing alone; it is the person's note that a check
// ran, and the reader of a report that wants to know whether a copy of the key is whole runs the check again.
package drills

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
)

// Folder is the folder of the reports in a bundle.
const Folder = "drills"

// MaxReportBytes is the most bytes of a report that the reader takes, judged on the open file before a byte is read. A report is some
// two kilobytes; this is more than ten times that.
const MaxReportBytes = 32 << 10

// DefaultListLimit is the most files that a listing reads when the caller gives no limit.
const DefaultListLimit = 64

// The modes of a new folder of reports and of a report: those of a ceremony folder and its files.
const (
	folderMode fs.FileMode = 0o755
	fileMode   fs.FileMode = 0o644
)

// The reasons that an entry of the listing is invalid, in fixed words: nothing of the file is repeated.
const (
	InvalidName    = "the name is not the name of a restore report"
	InvalidNotFile = "it is not a plain file"
	InvalidTooLong = "it is longer than a report may be"
	InvalidRead    = "it cannot be read"
	InvalidVersion = "it has a version that this release does not read"
	InvalidForm    = "it is not a restore report of the form that ritueel writes"
	InvalidTime    = "its name does not say the time that the report says"
)

// ErrExists is the error of a report whose name is taken already: a report is never overwritten.
var ErrExists = errors.New("a report of that name exists already")

// FileName is the name of the report of a check that started at the time the report says.
func FileName(r *files.RestoreReport) (string, error) {
	if r == nil {
		return "", errors.New("there is no report")
	}
	return files.RestoreReportFile(r.StartedAt)
}

// WriteRestore writes the report into the folder of the writer as drills/<time>-restore.json, in the canonical form, and returns its
// path in the bundle. The folder drills is made when it is missing. A file of that name is never replaced: it is an error that wraps
// [ErrExists] and nothing is written. The writer's own durability is the one of every file of a bundle: the content under a temporary
// name, a flush, a rename that refuses to replace, a flush of the folder. Nothing else is written.
func WriteRestore(w *fsx.Writer, r *files.RestoreReport) (string, error) {
	name, err := FileName(r)
	if err != nil {
		return "", err
	}
	data, err := r.Canonical()
	if err != nil {
		return "", err
	}
	ents, err := fsx.ReadDir(w.FS, Folder)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := w.Mkdir(Folder, folderMode); err != nil {
			return "", err
		}
	case err != nil:
		return "", err
	case slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return e.Name() == name }):
		return "", ErrExists
	}
	path := Folder + "/" + name
	if err := w.WriteFile(path, data, fileMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", ErrExists
		}
		return "", err
	}
	return path, nil
}

// Entry is one file of the folder of reports that has the name of a restore report, valid or not.
type Entry struct {
	// Name is the name of the file in drills/, as the folder holds it: data from the bundle, to be shown only through the escape of
	// internal/jsonset.
	Name string
	// Report is the report when the file is valid, and nil otherwise.
	Report *files.RestoreReport
	// Invalid is one of the fixed reasons above when the file is not a valid report, and empty when it is.
	Invalid string
}

// MaxOtherListed is the most files of another form than <time>-restore.json that a listing names: they are of no use to a reader and
// are named only so that a person sees them; the rest is counted.
const MaxOtherListed = 16

// Listing is the result of [ListRestore].
type Listing struct {
	// Entries are the files whose names are of the form <YYYYMMDDThhmmssZ>-restore.json with a real time, newest first by name; at
	// most the limit. A file of this form may still be invalid by what it holds.
	Entries []Entry
	// Omitted is how many such files were left out because of the limit: the oldest by name.
	Omitted int
	// Other are files that end in -restore.json and are not of that form, by name, at most [MaxOtherListed]; each has the reason
	// [InvalidName] and is never read. They never take the place of an Entry. OtherOmitted counts those that are not listed. Their
	// names, like Entry.Name, are bytes chosen by whoever wrote the file name: a caller shows them only escaped (jsonset.Escape, or %+q).
	Other        []Entry
	OtherOmitted int
}

// ListRestore lists drills/*-restore.json of the bundle that fsys reads. The names of the form <time>-restore.json come first, newest
// first, and the limit (DefaultListLimit when it is 0 or less) applies to them alone; names of another form are listed after, within
// a cap of their own, and never displace a name of the form. The work is bounded by the folder reader (at most fsx.MaxDirEntries
// names) and by the limit: no more than the limit of files is read. Each file is a valid report (canonical bytes, known members only, version 1, kind restore,
// and a name that agrees with the time that the report says) or an [Entry] with an Invalid reason; an invalid or foreign file never
// makes the listing fail and is never trusted. The size of a file is judged before it is read. Files that are not named like a
// restore report (reports of another kind, other files) are not listed. A bundle with no folder drills has an empty listing. Only a
// failure of the folder itself (it cannot be read, it is not a folder, too many names) is an error.
//
// A report proves nothing by itself: anyone who can write into the bundle can write one, and a valid file says only that it has the
// form that ritueel writes. A later reader of the listing, such as status, shows what a report says and does not rely on it. A valid
// report may also be a copy of a report of another bundle or of another key: before it shows a report as speaking of the key of a
// bundle, it compares the report's Fingerprint and LastRecordSHA256 with the verified state of that bundle (personalstate.Read), and a
// report with neither says nothing about which key it is of.
func ListRestore(fsys fsx.FS, limit int) (*Listing, error) {
	if limit <= 0 {
		limit = DefaultListLimit
	}
	ents, err := fsx.ReadDir(fsys, Folder)
	if errors.Is(err, fs.ErrNotExist) {
		return &Listing{}, nil
	}
	if err != nil {
		return nil, err
	}
	var names, others []fs.DirEntry
	for _, e := range ents {
		switch {
		case !strings.HasSuffix(e.Name(), "-"+files.RestoreReportKind+".json") || strings.HasPrefix(strings.ToLower(e.Name()), fsx.TempPrefix):
		case validName(e.Name()):
			names = append(names, e)
		default:
			others = append(others, e)
		}
	}
	newestFirst := func(a, b fs.DirEntry) int { return strings.Compare(b.Name(), a.Name()) }
	slices.SortFunc(names, newestFirst)
	slices.SortFunc(others, newestFirst)
	out := &Listing{}
	for i, e := range names {
		if i >= limit {
			out.Omitted = len(names) - limit
			break
		}
		out.Entries = append(out.Entries, readEntry(fsys, e))
	}
	for i, e := range others {
		if i >= MaxOtherListed {
			out.OtherOmitted = len(others) - MaxOtherListed
			break
		}
		out.Other = append(out.Other, Entry{Name: e.Name(), Invalid: InvalidName})
	}
	return out, nil
}

// readEntry judges one file.
func readEntry(fsys fsx.FS, e fs.DirEntry) Entry {
	entry := Entry{Name: e.Name()}
	if !e.Type().IsRegular() {
		entry.Invalid = InvalidNotFile
		return entry
	}
	data, err := fsx.ReadFileMax(fsys, Folder+"/"+e.Name(), MaxReportBytes)
	switch {
	case errors.Is(err, fsx.ErrTooLarge):
		entry.Invalid = InvalidTooLong
		return entry
	case errors.Is(err, fsx.ErrLink), errors.Is(err, fsx.ErrNotRegular):
		entry.Invalid = InvalidNotFile
		return entry
	case err != nil:
		entry.Invalid = InvalidRead
		return entry
	}
	r, err := files.ReadRestoreReport(data)
	var ve *files.VersionError
	switch {
	case errors.As(err, &ve):
		entry.Invalid = InvalidVersion
		return entry
	case err != nil:
		entry.Invalid = InvalidForm
		return entry
	}
	if want, err := files.RestoreReportFile(r.StartedAt); err != nil || want != e.Name() {
		entry.Invalid = InvalidTime
		return entry
	}
	entry.Report = r
	return entry
}

// validName reports whether a name is <YYYYMMDDThhmmssZ>-restore.json with a real time.
func validName(name string) bool {
	stem, ok := strings.CutSuffix(name, "-"+files.RestoreReportKind+".json")
	if !ok || len(stem) != len(files.ReportTimeName) {
		return false
	}
	t, err := time.Parse(files.ReportTimeName, stem)
	return err == nil && t.UTC().Format(files.ReportTimeName) == stem
}

package ceremony_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The kit of the tests of the run of an adoption before its attempt that look at what is on the disk, at what is let go
// and at what a person is told. The names start with qs.

// qsList describes every entry under dir without following links: its kind, mode, size, the digest of a file, the target
// of a link and the time of its last change. Two listings that are equal say that nothing was created, removed, written
// or touched.
func qsList(t testing.TB, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %04o size %d mtime %d", map[bool]string{true: "dir", false: "other"}[info.IsDir()], info.Mode().Perm(), info.Size(), info.ModTime().UnixNano())
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			line = fmt.Sprintf("link %s -> %s", info.Mode(), target)
		case info.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(b)
			line = fmt.Sprintf("file %04o size %d mtime %d sha %s", info.Mode().Perm(), info.Size(), info.ModTime().UnixNano(), hex.EncodeToString(sum[:]))
		}
		out[rel] = line
		return nil
	})
	if err != nil {
		t.Fatalf("qsList: %v", err)
	}
	return out
}

// qsDiff is the lines in which two listings differ, sorted.
func qsDiff(before, after map[string]string) string { return treeDiff(before, after) }

// qsCode says the exit code and the reasons that the command maps an error to.
func qsCode(err error) (int, []string) {
	var usage *ceremony.UsageError
	var ref *ceremony.RefusedError
	var be *ceremony.BackendError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &usage):
		return 2, nil
	case errors.As(err, &ref):
		return 3, ref.Reasons
	case errors.As(err, &be):
		return 4, be.Reasons
	case errors.Is(err, ceremony.ErrNotConfirmed):
		return 5, nil
	}
	return 1, nil
}

// qsRig is a setup with a context, a store that knows how many times it was closed and written to, and the means to break
// each seam at a chosen moment.
type qsRig struct {
	*arSetup
	saved   bool
	protect bool
	// external is the name of the folder that the test itself wrote while the run was going on, which the listing excuses.
	external string
	ctx      context.Context
	cancel   context.CancelFunc
	edit     func(in *ceremony.RunIn)
	before   map[string]string
	parent   string
	store2   *qsStore
}

// qsStore is the store of the rig: the store of the setup, with a Close that may panic.
type qsStore struct {
	*arStore
	panicClose bool
}

func (s *qsStore) Close() error {
	_ = s.arStore.Close()
	if s.panicClose {
		panic("test: the store fails to close")
	}
	return nil
}

// qsNew makes the rig of a form and of an export that is protected or not. A saved plan has its plan folder written.
func qsNew(t *testing.T, saved, protect bool) *qsRig {
	return qsNewWith(t, saved, protect, aoUntil, "")
}

// qsNewUntil is qsNew for a key that the wanted file lets end at 00:00 UTC of the day until.
func qsNewUntil(t *testing.T, saved, protect bool, until string) *qsRig {
	return qsNewWith(t, saved, protect, until, "")
}

// qsNewWith is qsNew for a bundle of a variant: "requests" is a bundle that holds a request at the time of the plan, which an
// adoption leaves out and names in its plan, and "nousers" is a bundle without the file of the wanted user IDs.
func qsNewWith(t *testing.T, saved, protect bool, until, variant string) *qsRig {
	t.Helper()
	s := arNewUntil(t, protect, until)
	switch variant {
	case "requests":
		s.f.files["requests/one"] = "x"
		qsWrite(t, s, "requests/one", "x")
		s.f.plan = aoPlan(t, s.f.files, s.f.export)
	case "nousers":
		delete(s.f.files, "want/openpgp.yaml")
		if err := os.Remove(filepath.Join(s.bundleDir(), "want", "openpgp.yaml")); err != nil {
			t.Fatal(err)
		}
		s.f.plan = aoPlan(t, s.f.files, s.f.export)
		s.typed = s.f.plan.Prefix + "\n"
	}
	if variant == "requests" {
		s.typed = s.f.plan.Prefix + "\n"
	}
	q := &qsRig{arSetup: s, saved: saved, protect: protect, ctx: context.Background()}
	q.parent = filepath.Dir(s.root)
	if saved {
		s.writePlanFolder()
	}
	q.store2 = &qsStore{arStore: s.store}
	return q
}

// in is the RunIn of the rig.
func (q *qsRig) in() ceremony.RunIn {
	in := q.arSetup.in(q.saved)
	in.OpenAdoptStore = func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
		q.opened++
		return q.store2, nil
	}
	if q.edit != nil {
		q.edit(&in)
	}
	return in
}

// snap takes the listing of the folder that holds everything of the setup: the bundle, the key directory, the folder of the
// plan, the folder of the exported file and their parent.
func (q *qsRig) snap() {
	q.t.Helper()
	q.before = qsList(q.t, q.parent)
}

// qsRun is one run, with what the run held and what it returned.
type qsRun struct {
	prep *ceremony.Preparation
	got  *ceremony.PreparedAdoption
	held *ceremony.PreparedAdoption
	err  error
	pan  any
}

// run runs the part before the attempt once; a panic is caught and kept.
func (q *qsRig) run() *qsRun {
	q.t.Helper()
	r := &qsRun{prep: ceremony.NewPreparation(q.ctx, q.in())}
	func() {
		defer func() { r.pan = recover() }()
		r.got, r.err = r.prep.Run()
	}()
	r.held = r.prep.Held()
	return r
}

// qsClosed says that a session is closed: it refuses an ask for its own sake, before it asks its source.
func qsClosed(s *software.Session) bool {
	if s == nil {
		return true
	}
	_, err := s.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose})
	return err != nil && errors.Is(err, software.ErrParams)
}

// qsReleased checks what a run that did not go on must have let go: the value is not returned, the verified plan is wiped,
// the session is closed, and the store was closed exactly as often as it was opened (and never more than once).
func (q *qsRig) released(r *qsRun, what string) {
	q.t.Helper()
	if r.got != nil {
		q.t.Errorf("%s: a value was returned with the error", what)
	}
	if r.held != nil {
		if r.held.Verified != nil && !arWiped(r.held) {
			q.t.Errorf("%s: the verified plan was not wiped", what)
		}
		if !qsClosed(r.held.Session) {
			q.t.Errorf("%s: the session was not closed", what)
		}
	}
	if q.store.closed != q.opened || q.opened > 1 {
		q.t.Errorf("%s: the store was opened %d times and closed %d", what, q.opened, q.store.closed)
	}
	if q.store.writes != 0 {
		q.t.Errorf("%s: the store was asked to write %d times", what, q.store.writes)
	}
}

// nothingWritten checks that the listing is as it was: a saved plan and a direct apply that did not reach its plan
// folder write nothing, and no call of the writer changed the bundle.
func (q *qsRig) nothingWritten(what string) {
	q.t.Helper()
	d := qsDiff(q.before, qsList(q.t, q.parent))
	if q.external != "" {
		// another run wrote this while the passphrases were typed: it is the test's own change, and nothing else is
		var keep []string
		for _, l := range strings.Split(d, "\n") {
			if !strings.Contains(l, q.external) && !strings.HasSuffix(l, "ca/history") {
				keep = append(keep, l)
			}
		}
		d = strings.TrimSpace(strings.Join(keep, "\n"))
	}
	if d != "" {
		q.t.Errorf("%s: the listing changed:\n%s", what, d)
	}
	if got := q.bundle.r.since(q.mark); len(got) != 0 {
		q.t.Errorf("%s: the bundle was written: %v", what, got)
	}
}

// folderOnly checks that nothing changed but the plan folder of a direct apply: every entry that existed is as it was, but
// the folders that hold the plan folder, and every new entry is of it.
func (q *qsRig) folderOnly(what string) {
	q.t.Helper()
	after := qsList(q.t, q.parent)
	prefix := filepath.ToSlash(filepath.Join(filepath.Base(q.root), "ca", "history"))
	for k, v := range q.before {
		switch w, ok := after[k]; {
		case !ok:
			q.t.Errorf("%s: %s was removed", what, k)
		case w != v && filepath.ToSlash(k) != prefix && filepath.Base(k) != "ca" && k != filepath.Base(q.root):
			q.t.Errorf("%s: %s changed", what, k)
		}
	}
	for k := range after {
		if _, had := q.before[k]; !had && !strings.HasPrefix(filepath.ToSlash(k), prefix) {
			q.t.Errorf("%s: %s appeared and is not of the plan folder", what, k)
		}
	}
	for _, c := range q.bundle.r.since(q.mark) {
		if !strings.Contains(c, "history") && c != "sync-dir " {
			q.t.Errorf("%s: a call that is not of the plan folder: %s", what, c)
		}
	}
}

// qsExpect is what a failure must be.
type qsExpect struct {
	exit    int
	reasons []string
}

// check holds an error to its exit code and reasons.
func (e qsExpect) check(t testing.TB, what string, err error) {
	t.Helper()
	code, reasons := qsCode(err)
	if code != e.exit {
		t.Errorf("%s: exit code %d (%v), want %d", what, code, err, e.exit)
	}
	if e.reasons != nil && strings.Join(reasons, ",") != strings.Join(e.reasons, ",") {
		t.Errorf("%s: reasons %v, want %v (%v)", what, reasons, e.reasons, err)
	}
}

// qsTokens is the events with the asks of the exported file taken out, for an export that is not protected.
func qsPlain(events string) string {
	var out []string
	for _, e := range strings.Split(events, ",") {
		if e != "ask-import" && e != "" {
			out = append(out, e)
		}
	}
	return strings.Join(out, ",")
}

// qsOther is another export of the same key as the setup's, not protected when the setup's is and protected when it is not.
func qsOther(t testing.TB, s *arSetup, protect bool) []byte {
	t.Helper()
	spec := aoSpec(exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}, exporttest.Identity{Name: "Old Name", Email: "old@example.org"})
	if !protect {
		spec.Passphrase = mgExportPass
	}
	return exporttest.Make(t, spec).File
}

// qsFlip is a copy of b with one bit of the byte at i changed.
func qsFlip(b []byte, i int) []byte {
	c := bytes.Clone(b)
	c[i] ^= 1
	return c
}

// qsWrite writes a file under the bundle of the setup, making its folder.
func qsWrite(t testing.TB, s *arSetup, rel, text string) {
	t.Helper()
	p := filepath.Join(s.bundleDir(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// qsEdit changes a file under the bundle of the setup.
func qsEdit(t testing.TB, s *arSetup, rel string, change func(string) string) {
	t.Helper()
	p := filepath.Join(s.bundleDir(), filepath.FromSlash(rel))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(change(string(b))), 0o644); err != nil {
		t.Fatal(err)
	}
}

// qsPlanFolder is the folder of the plan under the bundle.
func qsPlanFolder(s *arSetup) string {
	return filepath.Join(s.bundleDir(), "history", s.f.plan.Name)
}

// qsAt is a clock time of the ceremony, offset from the time of the plan.
func qsAt(d time.Duration) time.Time { return aoClock.Add(d) }

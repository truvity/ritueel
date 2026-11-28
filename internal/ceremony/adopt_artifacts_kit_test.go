package ceremony_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/wanted"
)

// The kit of the tests of the artifacts, the journals and the record of an adoption. The adoption is made once for the
// test binary, with the fake store that opens a real key file, and every test builds its own bundle from what was made:
// the signature lines are written again into the journal of that bundle, byte for byte.

type aaMadeOnce struct {
	plan   *ceremony.PlanOut
	made   *ceremony.AdoptionMade
	copies []wanted.File
}

var (
	aaOnce   sync.Once
	aaCached *aaMadeOnce
	aaErr    error
)

// aaMade returns the plan of the fixture and what the make step made of it.
func aaMade(t testing.TB) *aaMadeOnce {
	t.Helper()
	aaOnce.Do(func() {
		f := mgFixture(t, exporttest.P384, true)
		v, err := ceremony.VerifyAdoptionPlan(f.plan, f.export, f.copies(), f.plan.LeavesOut, mgEnv())
		if err != nil {
			aaErr = err
			return
		}
		fake, ctx := mgFakeFor(t)
		made, err := ceremony.MakeAdoption(ctx, ceremony.AdoptMakeIn{Env: mgEnv(), Store: fake, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
		if err != nil {
			aaErr = err
			return
		}
		aaCached = &aaMadeOnce{plan: f.plan, made: made, copies: f.copies()}
	})
	if aaErr != nil {
		t.Fatalf("making the adoption once: %v", aaErr)
	}
	return aaCached
}

// aaRun is a bundle with the folder of the adoption written as far as a test took it.
type aaRun struct {
	t      testing.TB
	b      *bundle
	a      *aaMadeOnce
	folder *ceremony.Folder
	trace  ceremony.Trace
	arts   *ceremony.AdoptedArtifacts
}

// aaStart makes a bundle with the plan folder, the attempt and the journals, and writes the lines of the made signatures.
func aaStart(t testing.TB) *aaRun {
	t.Helper()
	a := aaMade(t)
	return aaStartWith(t, a.plan.JSON, a.made.Journal.Lines)
}

// aaStartWith is aaStart for the bytes of a plan and the lines of the journal of signatures that a test gives: the
// folder takes any plan that the reader of the files reads, as a run would write one.
func aaStartWith(t testing.TB, planJSON []byte, lines [][]byte) *aaRun {
	t.Helper()
	a := aaMade(t)
	b := newBundle(t)
	f, err := ceremony.NewFolder(b.w, a.plan.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WritePlan(planJSON, a.copies); err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	tr, err := f.Start(files.Attempt{Version: 1, Ceremony: a.plan.Name, PlanSHA256: files.Digest(planJSON), Root: "A", StartedAt: "2026-11-26T12:10:00Z"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	for _, line := range lines {
		if err := tr.Signatures().Append(line); err != nil {
			t.Fatal(err)
		}
	}
	return &aaRun{t: t, b: b, a: a, folder: f, trace: tr}
}

// journals closes the journals and reads them back from their files.
func (r *aaRun) journals() (births, sigs ceremony.JournalRead) {
	r.t.Helper()
	if err := r.folder.End(); err != nil {
		r.t.Fatalf("End: %v", err)
	}
	dir := "history/" + r.a.plan.Name + "/"
	read := func(name string) ceremony.JournalRead {
		lines, partial, err := fsx.ReadJournal(r.b.w.FS, dir+name)
		if err != nil {
			r.t.Fatal(err)
		}
		return ceremony.JournalRead{Lines: lines, Partial: partial}
	}
	return read(files.BirthsFile), read(files.SignaturesFile)
}

// artifacts builds the artifacts and writes them as a run does: the folders, root.json, then the set.
func (r *aaRun) artifacts() {
	r.t.Helper()
	arts, err := ceremony.BuildAdoptedArtifacts(r.a.plan, r.a.made)
	if err != nil {
		r.t.Fatalf("BuildAdoptedArtifacts: %v", err)
	}
	r.arts = arts
	for _, d := range []string{"roots", "roots/A", "trust"} {
		if err := r.b.w.Mkdir(d, 0o755); err != nil {
			r.t.Fatal(err)
		}
	}
	if err := r.b.w.WriteFile(arts.RootJSONPath, arts.RootJSON, 0o644); err != nil {
		r.t.Fatal(err)
	}
	if err := arts.WriteSet(r.b.w); err != nil {
		r.t.Fatalf("WriteSet: %v", err)
	}
}

// recordIn is the input of the record of the adoption, as a run gives it.
func (r *aaRun) recordIn() ceremony.RecordIn {
	root := r.a.made.Record
	return ceremony.RecordIn{
		Command: files.CommandApply, Outcome: files.OutcomeCompleted, StartedAt: "2026-11-26T12:10:00Z", FinishedAt: "2026-11-26T12:12:00Z",
		Root: &root, Confirmation: &files.Confirmation{By: "typed", At: "2026-11-26T12:09:00Z"}, RanOn: ceremony.RanOnWorkstation,
		LimitShown: true, Artifacts: r.arts.Paths(), Revocations: r.arts.Revocations,
	}
}

// whole takes the bundle to the end: journals, transcript, artifacts and the record.
func (r *aaRun) whole() []byte {
	r.t.Helper()
	r.journals()
	if err := r.folder.WriteTranscript([]byte("the plan was shown\nthe plan was confirmed\n")); err != nil {
		r.t.Fatalf("WriteTranscript: %v", err)
	}
	r.artifacts()
	rb, err := r.folder.Record(r.recordIn())
	if err != nil {
		r.t.Fatalf("Record: %v", err)
	}
	return rb
}

// setDir is the folder of the personal trust set on disk.
func (r *aaRun) setDir() string { return filepath.Join(r.b.dir, filepath.FromSlash(r.arts.SetDir)) }

func aaWrite(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

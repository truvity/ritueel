//go:build linux

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// Every refusal and failure of a run of an adoption, through the command: the exit code, the reason, the words, and a listing of the bundle,
// the key directory and the folder of the export before and after (and the export itself, down to its time).

// qtPlanned is a rig with the plan saved in its bundle, and the path of the plan.
func qtPlanned(t *testing.T, protected bool) (*qtRig, string) {
	t.Helper()
	rig := qtNewRig(t, protected)
	return rig, rig.savePlan(t)
}

// savedArgs is the saved form of the plan with a descriptor, in JSON.
func (r *qtRig) savedArgs(plan, fd string, extra ...string) []string {
	return append([]string{"--output", "json", "--dir", r.bundle, "apply", plan, "--import", r.file, "--key-dir", r.keys, "--confirm", r.digest, "--passphrase-fd", fd}, extra...)
}

// qtGood is the two lines that a descriptor gives for a rig.
func (r *qtRig) good() string {
	if r.protected {
		return qtLines(qtExportPass, qtNewPass)
	}
	return qtLines("", qtNewPass)
}

// qtRefused holds a result to its exit code, its reason (JSON) and its words, and the disk to what it was.
func qtRefused(t *testing.T, rig *qtRig, res result, before qtState, code ExitCode, reason, words string) {
	t.Helper()
	if res.code != code || !strings.Contains(res.stderr, words) {
		t.Errorf("(%d, %q), want %d with %q", int(res.code), res.stderr, int(code), words)
	}
	obj := qtObject(t, res)
	switch code {
	case ExitRefused, ExitBackend:
		if reasons := qtReasons(t, res); !slices.Equal(reasons, []string{reason}) || obj["outcome"] != "refused" {
			t.Errorf("the reasons %v and the outcome %v, want [%s]", reasons, obj["outcome"], reason)
		}
	case ExitNotConfirmed:
		if obj["outcome"] != "not-confirmed" {
			t.Errorf("the outcome %v", obj["outcome"])
		}
	}
	rig.same(t, words, before)
}

func TestEachRefusalOfARunOfAnAdoptionIsItsCodeItsReasonAndItsWordsAndWritesNothing(t *testing.T) {
	t.Run("a wrong digest", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		before := rig.take(t)
		for name, digest := range map[string]string{"zeros": strings.Repeat("0", 64), "capitals": strings.ToUpper(rig.digest), "a prefix": rig.digest[:8], "empty": ""} {
			fd := qtPipeFD(t, false, rig.good())
			args := rig.savedArgs(plan, fd.arg())
			args[slices.Index(args, "--confirm")+1] = digest
			res := rig.run(t, nil, args...)
			qtRefused(t, rig, res, before, ExitNotConfirmed, "", "not confirmed")
			if fd.open() {
				t.Errorf("%s: the descriptor was not closed", name)
			}
		}
	})
	t.Run("another export", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		other := exporttest.Make(t, exporttest.Spec{Variant: 1, Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, Subkeys: exporttest.EncryptionAndSigning})
		file := filepath.Join(rig.folder, "qt-other.gpg")
		if err := os.WriteFile(file, other.File, 0o600); err != nil {
			t.Fatal(err)
		}
		before := rig.take(t)
		args := rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())
		args[slices.Index(args, "--import")+1] = file
		res := rig.run(t, nil, args...)
		qtRefused(t, rig, res, before, ExitRefused, "export-changed", "the exported file is not the one that the plan was made from")
	})
	t.Run("an export inside the bundle", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		before := rig.take(t)
		inside := filepath.Join(rig.bundle, "qt-export.gpg")
		if err := os.WriteFile(inside, rig.key.File, 0o600); err != nil {
			t.Fatal(err)
		}
		args := rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())
		args[slices.Index(args, "--import")+1] = inside
		res := qtDo(t, nil, args...)
		if err := os.Remove(inside); err != nil {
			t.Fatal(err)
		}
		rig.scan(t, res)
		qtRefused(t, rig, res, before, ExitRefused, "import-in-bundle", "the exported file lies inside the bundle folder")
	})
	t.Run("an export that the reader refuses for its size", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		big := filepath.Join(rig.folder, "qt-big.gpg")
		if err := os.WriteFile(big, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(big, fsx.MaxReadSize+1); err != nil {
			t.Fatal(err)
		}
		before := rig.take(t)
		args := rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())
		args[slices.Index(args, "--import")+1] = big
		res := rig.run(t, nil, args...)
		qtRefused(t, rig, res, before, ExitRefused, "import-refused", "the exported file is longer than")
		if strings.Contains(res.stderr, "qt-big") {
			t.Error("the words name the file")
		}
	})
	t.Run("an export that does not exist, is a link or is a folder", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		link := filepath.Join(rig.folder, "qt-link.gpg")
		if err := os.Symlink(rig.file, link); err != nil {
			t.Fatal(err)
		}
		folder := filepath.Join(rig.folder, "qt-folder")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		before := rig.take(t)
		for words, file := range map[string]string{"does not exist": filepath.Join(rig.folder, "qt-nothing.gpg"), "is a symbolic link": link, "is not a regular file": folder} {
			args := rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())
			args[slices.Index(args, "--import")+1] = file
			res := rig.run(t, nil, args...)
			if res.code != ExitFailure || !strings.Contains(res.stderr, "the exported file "+words) {
				t.Errorf("%s: (%d, %q)", words, int(res.code), res.stderr)
			}
			rig.same(t, words, before)
		}
	})
	t.Run("a wanted file changed since the plan", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		wanted := filepath.Join(rig.bundle, "want", "roots", "openpgp.yaml")
		text, err := os.ReadFile(wanted)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wanted, []byte(strings.Replace(string(text), "2029-11-20", "2029-11-19", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		before := rig.take(t)
		res := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		qtRefused(t, rig, res, before, ExitRefused, "wanted-changed", "is not the file that the plan was made from")
	})
	t.Run("a plan that is too old, a clock that is behind", func(t *testing.T) {
		for name, c := range map[string]struct {
			now    time.Time
			reason string
			words  string
		}{
			"a day and an hour later": {apClock.Add(25 * time.Hour), "plan-too-old", "which is more than 24 hours later"},
			"an hour before":          {apClock.Add(-time.Hour), "clock-behind", "which is before the ceremony time of the plan"},
		} {
			rig, plan := qtPlanned(t, true)
			before := rig.take(t)
			call := qtNewCall()
			call.Now = c.now
			res := rig.run(t, call, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
			t.Run(name, func(t *testing.T) { qtRefused(t, rig, res, before, ExitRefused, c.reason, c.words) })
		}
	})
	t.Run("a clock that is at the end of the key", func(t *testing.T) {
		// The plan is made on the day before the end that the bundle gives the key, and run when that end has come.
		rig := qtNewRig(t, false)
		call := qtNewCall()
		call.Now = time.Date(2029, 11, 19, 12, 0, 0, 0, time.UTC)
		made := qtDo(t, call, "--dir", rig.bundle, "--output", "json", "apply", "--plan-only", "--import", rig.file)
		if made.code != ExitOK {
			t.Fatalf("a plan made on the day before the end of the key: %d %s", int(made.code), made.stderr)
		}
		pl := qtObject(t, made)["plan"].(map[string]any)
		before := rig.take(t)
		run := qtNewCall()
		run.Now = time.Date(2029, 11, 20, 0, 0, 0, 0, time.UTC)
		args := rig.savedArgs(pl["path"].(string), qtPipeFD(t, false, rig.good()).arg())
		args[slices.Index(args, "--confirm")+1] = pl["sha256"].(string)
		res := rig.run(t, run, args...)
		qtRefused(t, rig, res, before, ExitRefused, "expiry-passed", "which is not before the end that the plan gives the key")
	})
	t.Run("a key directory that was used", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		if err := os.WriteFile(filepath.Join(rig.keys, "A.openpgp.key.age"), []byte("a key file of an earlier run"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := rig.take(t)
		res := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		qtRefused(t, rig, res, before, ExitBackend, "key-exists", "")
	})
	t.Run("a key directory inside the bundle", func(t *testing.T) {
		rig, plan := qtPlanned(t, false)
		rig.keys = filepath.Join(rig.bundle, "keys")
		if err := os.Mkdir(rig.keys, 0o700); err != nil {
			t.Fatal(err)
		}
		before := rig.take(t)
		res := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
		qtRefused(t, rig, res, before, ExitBackend, "key-dir", "")
	})
	t.Run("a wrong passphrase of the export on the descriptor", func(t *testing.T) {
		rig, plan := qtPlanned(t, true)
		before := rig.take(t)
		fd := qtPipeFD(t, false, qtLines("qt a wrong passphrase of the exported file", qtNewPass))
		res := rig.run(t, nil, rig.savedArgs(plan, fd.arg())...)
		qtRefused(t, rig, res, before, ExitBackend, "wrong-passphrase", "that passphrase did not open the exported file")
		if fd.open() {
			t.Error("the descriptor was not closed")
		}
	})
	t.Run("a plan that is not in the bundle", func(t *testing.T) {
		rig := qtNewRig(t, false)
		before := rig.take(t)
		fd := qtPipeFD(t, false, rig.good())
		res := rig.run(t, nil, rig.savedArgs("history/"+apName+"/plan.json", fd.arg())...)
		if res.code != ExitFailure {
			t.Errorf("(%d, %q)", int(res.code), res.stderr)
		}
		rig.same(t, "a plan that is not there", before)
		if !fd.open() || fd.consumed() != 0 {
			t.Error("the descriptor was taken by a run that did not get to it")
		}
	})
}

func qtReasons(t testing.TB, res result) []string {
	t.Helper()
	obj := qtObject(t, res)
	var out []string
	rs, _ := obj["reasons"].([]any)
	for _, r := range rs {
		out = append(out, r.(string))
	}
	return out
}

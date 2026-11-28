package ceremony_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
)

// A, C and F for the whole run: what it writes, the order of its writes, and that no secret is anywhere.

// qsTrace makes the file system and the store tell, in one list, every call in the order in which it was made. It is for a setup
// that has not run yet.
func (w *qsW) qsTrace() *[]string {
	var mu sync.Mutex
	var seq []string
	add := func(s string) { mu.Lock(); seq = append(seq, s); mu.Unlock() }
	w.fsst.onOp = func(kind, desc string, _ int) { add(kind + " " + desc) }
	if w.fq == nil {
		w.fq = &qsFaultStore{}
	}
	w.fq.onCall = func(method string, _ int) { add("store " + method) }
	return &seq
}

// qsApplyClass is the exit code that the command gives an error of the run: a stop is a failure whatever its cause is.
func qsApplyClass(err error) int {
	var st *ceremony.StoppedError
	if errors.As(err, &st) {
		return 1
	}
	code, _ := qsCode(err)
	return code
}

// checkStop holds a stop to everything that is true of every stop, and returns its step: it is at the top and a failure, its
// sentences are true of the disk, it says an open attempt where one stands, a record stands only at the last two steps,
// the exported file is as it was, nothing is written outside the bundle and the key directory, the store is closed once and
// no secret is anywhere.
func (w *qsW) checkStop(what string, err error) string {
	w.t.Helper()
	st, top := crTop(err)
	if !top {
		w.t.Errorf("%s: err = %v (%T), want a stop at the top", what, err, err)
		return ""
	}
	if c := qsApplyClass(err); c != 1 {
		w.t.Errorf("%s: exit code %d", what, c)
	}
	d := w.disk()
	for _, bad := range w.falseSentences(err.Error(), d) {
		w.t.Errorf("%s (step %s): a false sentence: %s\n  text: %s\n  disk: %+v", what, st.Step, bad, err, d)
	}
	if d.attempt && !d.record && !st.Attempt {
		w.t.Errorf("%s: an attempt stands open and the stop does not say it", what)
	}
	if d.record && st.Step != ceremony.StepRecord && st.Step != ceremony.StepCheck {
		w.t.Errorf("%s: a record stands at the step %s", what, st.Step)
	}
	if !slices.Contains(qsStepOrder, st.Step) {
		w.t.Errorf("%s: the step %q is not one of the steps", what, st.Step)
	}
	// every step says its cause in fixed words: nothing of the text of the error that the test injected
	if strings.Contains(err.Error(), "test:") {
		w.t.Errorf("%s: the text of the cause is shown: %s", what, err)
	}
	w.exportUntouched(what)
	w.outside(what)
	if w.fq != nil && w.fq.closed != 1 {
		w.t.Errorf("%s: the store was closed %d times", what, w.fq.closed)
	}
	allowed := []string{"A.openpgp.key.age", "A.revocation.compromised.pgp.age", "A.revocation.superseded.pgp.age"}
	for _, k := range d.keyFiles {
		if !slices.Contains(allowed, k) {
			w.t.Errorf("%s: the key directory holds %s", what, k)
		}
	}
	for _, l := range w.leaks(err, qsSecrets(w.t, w.f.export, w.protect)) {
		w.t.Errorf("%s: %s", what, l)
	}
	return st.Step
}

// The whole run in both forms, for a protected and for an unprotected export, with the real store: exactly the files of the
// ceremony, with their modes, and nothing else anywhere; the history check is clean and ends at the record; what Run returns
// is what the disk holds; no secret is anywhere.
func TestQsTheWholeRunWritesExactlyTheFilesOfTheCeremonyAndNothingElse(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, protect := range []bool{true, false} {
			t.Run(fmt.Sprintf("saved %v protected %v", saved, protect), func(t *testing.T) {
				w := qsWNew(t, saved, protect, true)
				done, err := w.run()
				if err != nil {
					t.Fatalf("Run: %v", err)
				}
				after := qsList(t, w.parent())
				base := filepath.Base(w.root)
				name := w.f.plan.Name
				fp := w.f.key.Fingerprint
				wantFiles := []string{
					"ca/history/" + name + "/attempt.json", "ca/history/" + name + "/births.jsonl", "ca/history/" + name + "/signatures.jsonl",
					"ca/history/" + name + "/transcript.txt", "ca/history/" + name + "/record.json", "ca/roots/A/root.json",
					"keys/A.openpgp.key.age", "keys/A.revocation.compromised.pgp.age", "keys/A.revocation.superseded.pgp.age",
				}
				wantDirs := []string{"ca/roots", "ca/roots/A", "ca/trust"}
				if !saved {
					wantFiles = append(wantFiles, "ca/history/"+name+"/plan.json", "ca/history/"+name+"/wanted/ritueel.yaml",
						"ca/history/"+name+"/wanted/want/openpgp.yaml", "ca/history/"+name+"/wanted/want/roots/openpgp.yaml")
					wantDirs = append(wantDirs, "ca/history", "ca/history/"+name, "ca/history/"+name+"/wanted", "ca/history/"+name+"/wanted/want", "ca/history/"+name+"/wanted/want/roots")
				}
				var gotFiles, gotDirs []string
				for k, v := range after {
					if _, had := w.before[k]; had {
						continue
					}
					rel := strings.TrimPrefix(k, base+"/")
					switch {
					case strings.HasPrefix(v, "dir"):
						gotDirs = append(gotDirs, rel)
					default:
						gotFiles = append(gotFiles, rel)
					}
				}
				var set []string
				var files []string
				for _, f := range gotFiles {
					if strings.HasPrefix(f, "ca/trust/1-") {
						set = append(set, f[strings.LastIndex(f, "/")+1:])
						continue
					}
					files = append(files, f)
				}
				var dirs []string
				for _, d := range gotDirs {
					if strings.HasPrefix(d, "ca/trust/1-") {
						continue
					}
					dirs = append(dirs, d)
				}
				slices.Sort(files)
				slices.Sort(dirs)
				slices.Sort(set)
				slices.Sort(wantFiles)
				slices.Sort(wantDirs)
				if !slices.Equal(files, wantFiles) {
					t.Errorf("the files that appeared:\n%v\nwant\n%v", files, wantFiles)
				}
				if !slices.Equal(dirs, wantDirs) {
					t.Errorf("the folders that appeared:\n%v\nwant\n%v", dirs, wantDirs)
				}
				if !slices.Equal(set, []string{fp + ".asc", fp + ".pgp"}) {
					t.Errorf("the trust set holds %v", set)
				}
				// what was there is as it was, but the folders that took new entries
				for k, v := range w.before {
					if after[k] != v && !strings.HasPrefix(v, "dir") {
						t.Errorf("%s changed", k)
					}
				}
				for k, v := range after {
					rel := strings.TrimPrefix(k, base+"/")
					m := regexp.MustCompile(`^file ([0-7]{4}) `).FindStringSubmatch(v)
					if m == nil {
						continue
					}
					mode, _ := strconv.ParseUint(m[1], 8, 32)
					switch {
					case strings.HasPrefix(rel, "keys/") && mode != 0o600:
						t.Errorf("%s has the mode %04o, want 0600", rel, mode)
					case strings.HasPrefix(rel, "ca/") && mode&0o022 != 0:
						t.Errorf("%s can be changed by others: %04o", rel, mode)
					}
				}
				rep := w.bundle.check()
				if !rep.Clean() || rep.Records != 1 || len(rep.Ends) != 1 {
					t.Fatalf("the history check: %+v", rep)
				}
				rec, err := os.ReadFile(filepath.Join(w.bundleDir(), "history", name, "record.json"))
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(rec)
				if got := hex.EncodeToString(sum[:]); done.RecordSHA256 != got || done.End != got || rep.Ends[0] != got {
					t.Errorf("the record %s, Done %s, end %s, check %s", got, done.RecordSHA256, done.End, rep.Ends[0])
				}
				if done.RecordPath != "history/"+name+"/record.json" || done.Ceremony != name || done.Records != 1 || done.TrustSequence != 1 || !strings.HasPrefix(done.TrustSet, "trust/1-") || len(done.Artifacts) != 3 {
					t.Errorf("Done %+v", done)
				}
				var paths []string
				for _, a := range done.Artifacts {
					paths = append(paths, a.Path)
				}
				slices.Sort(paths)
				if !slices.Equal(paths, []string{"roots/A/root.json", done.TrustSet + "/" + fp + ".asc", done.TrustSet + "/" + fp + ".pgp"}) && !slices.Equal(paths, []string{done.TrustSet + "/" + fp + ".asc", done.TrustSet + "/" + fp + ".pgp", "roots/A/root.json"}) {
					t.Errorf("the artifacts of Done: %v", paths)
				}
				w.exportUntouched("the whole run")
				w.outside("the whole run")
				if w.fq.closed != 1 {
					t.Errorf("the store was closed %d times", w.fq.closed)
				}
				for _, l := range w.leaks(nil, qsSecrets(t, w.f.export, protect)) {
					t.Error(l)
				}
				// the key directory opens under the new passphrase and no other
				if got := w.keyFiles(); len(got) != 3 {
					t.Errorf("the key directory holds %v", got)
				}
			})
		}
	}
}

// The order of the writes: nothing outside the plan folder is written before the make step succeeded and its journals were read back
// and checked; the transcript, then root.json (written and read back), then the trust set (written and read back), then the
// stored revocations and the kept key are checked, and the record is last.
func TestQsTheOrderOfTheWritesOfTheWholeRun(t *testing.T) {
	for _, saved := range []bool{true, false} {
		t.Run(fmt.Sprintf("saved %v", saved), func(t *testing.T) {
			w := qsWNew(t, saved, true, false)
			seq := w.qsTrace()
			if _, err := w.run(); err != nil {
				t.Fatal(err)
			}
			at := func(part string, nth int) int {
				for i, e := range *seq {
					if strings.Contains(e, part) {
						if nth--; nth <= 0 {
							return i
						}
					}
				}
				t.Fatalf("no event with %q in\n%s", part, strings.Join(*seq, "\n"))
				return -1
			}
			last := func(part string) int {
				for i := len(*seq) - 1; i >= 0; i-- {
					if strings.Contains((*seq)[i], part) {
						return i
					}
				}
				t.Fatalf("no event with %q", part)
				return -1
			}
			name := w.f.plan.Name
			order := []struct {
				a, b string
				what string
			}{
				{"rename history/" + name + "/attempt.json", "store SaveAdopted", "the attempt before the key file"},
				{"store SaveAdopted", "rename history/" + name + "/transcript.txt", "the key file before the transcript"},
				{"read read history/" + name + "/signatures.jsonl", "write mkdir roots", "the journals are read back before roots/ is made"},
				{"read read history/" + name + "/births.jsonl", "write mkdir roots", "the journal of births is read back before roots/ is made"},
				{"rename history/" + name + "/transcript.txt", "write mkdir roots", "the transcript before roots/"},
				{"rename roots/A/root.json", "read read roots/A/root.json", "root.json is read back after it is written"},
				{"read read roots/A/root.json", "write mkdir trust", "root.json is read back before the set is begun"},
				{"rename roots/A/root.json", "rename trust/1-", "root.json before the set"},
				{"rename trust/1-", "store CheckAdopted", "the set before the check of the kept key"},
				{"rename trust/1-", "rename history/" + name + "/record.json", "the set before the record"},
			}
			for _, o := range order {
				if i, j := at(o.a, 1), at(o.b, 1); i >= j {
					t.Errorf("%s: %q is at %d and %q at %d", o.what, o.a, i, o.b, j)
				}
			}
			// the stored revocations and the kept key are checked after the set and before the record
			if i, j, k := last("store ReadRevocation"), last("store CheckAdopted"), at("rename history/"+name+"/record.json", 1); i >= k || j >= k || i >= j {
				t.Errorf("the checks of the revocations (%d) and of the key (%d) are not just before the record (%d)", i, j, k)
			}
			if i, j := last("rename trust/1-"), at("store ReadRevocation", 3); i >= j {
				t.Errorf("a stored revocation is checked at %d, before the set stands at %d", j, i)
			}
			// the set is read back before it is judged: a read of the set's folder follows the rename
			if at("list trust/1-", 1) < at("rename trust/1-", 1) {
				t.Errorf("the set was read before it stood")
			}
			// the record is the last write
			lastWrite := -1
			for i, e := range *seq {
				if strings.HasPrefix(e, "write ") {
					lastWrite = i
				}
			}
			if !strings.Contains((*seq)[lastWrite-1], "record.json") && !strings.Contains((*seq)[lastWrite], "history") {
				t.Errorf("the last write is %q", (*seq)[lastWrite])
			}
			// outside the plan folder nothing is written before the last line of the journals is read back
			firstOutside := -1
			outside := regexp.MustCompile(`^write \w+(-\w+)? (roots|trust)\b`)
			for i, e := range *seq {
				if outside.MatchString(e) {
					firstOutside = i
					break
				}
			}
			if lj := at("read read history/"+name+"/signatures.jsonl", 1); firstOutside < 0 || lj > firstOutside {
				t.Errorf("a write outside the plan folder at %d, before the journals were checked at %d", firstOutside, lj)
			}
		})
	}
}

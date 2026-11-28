//go:build linux

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/drills"
	"ritueel.id/ritueel/internal/fsx"
)

// The kit of the tests of the report of the restore check: what a run may add to the bundle, and what the report that it adds must be.

var quReportName = regexp.MustCompile(`^drills/[0-9]{8}T[0-9]{6}Z-restore\.json$`)

// quPlanted are the texts that were put into the cases and that no report may hold: the passphrases, the names of the files of the
// copy and of the bundle, the person's user ID, and the words of the reasons of a step. The report holds codes and nothing else that comes
// from a person or a bundle but a fingerprint and a digest.
var quPlanted = []string{
	adNewPass, adExportPass, quPass2, rcWrong, "Quokka", "quokka@example.org", "key.gpg", ".age", ".asc", ".pgp", "root.json", "roots/", "trust/",
	"history/", "attempt.json", "openpgp", "is not", "did not", "was not", "not built", "ceremony attempt is", "states no end", "not in the copy",
	"passphrase", "damaged", "the copy", "of the form", "Compare", "Keep the original", "refused", "0001-01-01", "/tmp", "/home",
}

// isRestoreRun says whether the arguments are those of check restore.
func isRestoreRun(args []string) bool {
	return slices.Contains(args, "check") && slices.Contains(args, "restore")
}

// checkReport holds what a run did to the bundle: nothing, for any command but check restore; for check restore, one new report, and the
// folder drills when it was missing, exactly when the output says that a report was written, and nothing else except what the case
// allows. The report is held to the page.
func (c *quCase) checkReport(call *qtCall, res result, args []string, before, after map[string]string) {
	c.t.Helper()
	added, removed, changed := quDiff(before, after)
	c.reports, c.report = nil, nil
	var other []string
	for _, a := range added {
		switch {
		case quReportName.MatchString(a):
			c.reports = append(c.reports, a)
		case a == "drills":
		case c.allowed(a):
		default:
			other = append(other, a)
		}
	}
	if len(removed) != 0 || len(other) != 0 {
		c.t.Errorf("the bundle lost %v and gained %v that it must not", removed, other)
	}
	for _, ch := range changed {
		if ch != "." && ch != "drills" && !c.allowed(ch) {
			c.t.Errorf("the bundle has a changed entry %q", ch)
		}
	}
	if !isRestoreRun(args) {
		if len(c.reports) != 0 || slices.Contains(added, "drills") {
			c.t.Errorf("a command that is not check restore wrote into the bundle: %v", added)
		}
		return
	}
	if len(c.reports) > 1 {
		c.t.Errorf("a run wrote %d reports: %v", len(c.reports), c.reports)
	}
	mention := ""
	if m := regexp.MustCompile(`Report written: (drills/\S+)\n`).FindStringSubmatch(res.stdout); m != nil {
		mention = m[1]
	}
	var obj map[string]any
	if strings.HasPrefix(res.stdout, "{") {
		dec := json.NewDecoder(strings.NewReader(res.stdout))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil {
			c.t.Errorf("the object does not decode: %v", err)
		} else if r, ok := obj["report"].(string); ok {
			mention = r
		}
	}
	if (mention != "") != (len(c.reports) == 1) {
		c.t.Errorf("the output says the report is %q and the bundle gained %v\n%s", mention, c.reports, res.stdout)
		return
	}
	if len(c.reports) == 0 {
		if slices.Contains(added, "drills") && !c.allowed("drills") {
			c.t.Errorf("the folder drills was made and no report was written")
		}
		return
	}
	name := c.reports[0]
	if mention != name {
		c.t.Errorf("the output names %q, the bundle has %q", mention, name)
	}
	data, err := os.ReadFile(filepath.Join(c.bundle, filepath.FromSlash(name)))
	if err != nil {
		c.t.Fatal(err)
	}
	c.report = data
	c.holdReport(call, res, obj, name, data)
}

// allowed says whether the case allows a path to appear in the bundle.
func (c *quCase) allowed(path string) bool {
	for _, a := range c.allow {
		if path == a || strings.HasPrefix(path, a) {
			return true
		}
	}
	return false
}

// holdReport holds the bytes of a report to the page and to the output of the run that wrote it.
func (c *quCase) holdReport(call *qtCall, res result, obj map[string]any, name string, data []byte) {
	c.t.Helper()
	rep, err := files.ReadRestoreReport(data)
	if err != nil {
		c.t.Errorf("the report is not valid: %v\n%s", err, data)
		return
	}
	// canonical: the bytes are what the canonical form of the value gives, and there is no newline at the end
	again, err := rep.Canonical()
	if err != nil || !bytes.Equal(again, data) || bytes.HasSuffix(data, []byte("\n")) {
		c.t.Errorf("the report is not canonical: %v", err)
	}
	// exactly the members of the page, and no others
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		c.t.Fatal(err)
	}
	want := []string{"finished_at", "kind", "outcome", "ritueel", "started_at", "steps", "version"}
	if rep.Fingerprint != "" {
		want = append(want, "fingerprint", "last_record_sha256")
	}
	slices.Sort(want)
	var got []string
	for k := range m {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		c.t.Errorf("the members are %v, want %v", got, want)
	}
	for i, st := range rep.Steps {
		var sm map[string]json.RawMessage
		var raw struct{ Steps []json.RawMessage }
		_ = json.Unmarshal(data, &raw)
		_ = json.Unmarshal(raw.Steps[i], &sm)
		w := []string{"duration_ms", "n", "name", "result", "started_at"}
		if len(st.Reasons) > 0 {
			w = append(w, "reasons")
		}
		if st.Accepted {
			w = append(w, "accepted")
		}
		slices.Sort(w)
		var g []string
		for k := range sm {
			g = append(g, k)
		}
		slices.Sort(g)
		if !slices.Equal(g, w) {
			c.t.Errorf("the members of the step %d are %v, want %v", i+1, g, w)
		}
	}
	if rep.Version != 1 || rep.Kind != "restore" {
		c.t.Errorf("version %d kind %q", rep.Version, rep.Kind)
	}
	if file, err := files.RestoreReportFile(rep.StartedAt); err != nil || "drills/"+file != name {
		c.t.Errorf("the name %q does not say the start %q", name, rep.StartedAt)
	}
	if c.self == nil && (rep.Ritueel == nil || *rep.Ritueel != quProgram) {
		c.t.Errorf("the member ritueel: %+v", rep.Ritueel)
	}
	// the clock of the case is one instant: every time is that instant, to the second, and every duration is 0
	if call.NowFunc == nil {
		at := call.Now.UTC().Format(time.RFC3339)
		if rep.StartedAt != at || rep.FinishedAt != at {
			c.t.Errorf("the times %s %s, the clock says %s", rep.StartedAt, rep.FinishedAt, at)
		}
		for _, st := range rep.Steps {
			if st.StartedAt != at || st.DurationMS != 0 {
				c.t.Errorf("the step %d: %s %d ms", st.N, st.StartedAt, st.DurationMS)
			}
		}
	}
	// nothing planted, and nothing of the key but the fingerprint and the digest
	for _, p := range append(slices.Clone(quPlanted), c.keys, c.bundle, c.root, c.tmp, filepath.Base(c.keys)+"/") {
		if bytes.Contains(data, []byte(p)) {
			c.t.Errorf("the report holds %q:\n%s", p, data)
		}
	}
	if bytes.Contains(data, []byte(`"A"`)) {
		c.t.Errorf("the report holds the label of the key")
	}
	for _, w := range qyWindows(c.fx.secret, nil) {
		if bytes.Contains(data, w) {
			c.t.Errorf("the report holds a window of the secret")
			break
		}
	}
	// the reader of the reports lists the file as a valid report of its own, with the same value
	if fsys, err := fsx.OpenFS(c.bundle); err != nil {
		c.t.Errorf("the bundle cannot be opened: %v", err)
	} else {
		listing, err := drills.ListRestore(fsys, 0)
		_ = fsys.Close()
		found := false
		if err != nil {
			c.t.Errorf("the listing of the reports: %v", err)
		} else {
			for _, e := range listing.Entries {
				if "drills/"+e.Name == name {
					found = true
					if e.Report == nil || e.Invalid != "" || !reflect.DeepEqual(e.Report, rep) {
						c.t.Errorf("the reader does not take the report as it is: %+v", e)
					}
				}
			}
			if !found && listing.Omitted == 0 {
				c.t.Errorf("the reader does not list the report %s", name)
			}
		}
	}
	// the outcome, the exit code and the verdict agree
	switch {
	case res.code == ExitOK && rep.Outcome == files.ReportPassed:
	case res.code == ExitRefused && (rep.Outcome == files.ReportFailed || rep.Outcome == files.ReportIncomplete):
	default:
		c.t.Errorf("the exit code %d and the outcome %q", int(res.code), rep.Outcome)
	}
	// the steps agree with the lines or with the object that the run printed
	if obj != nil {
		c.holdObject(rep, obj)
		return
	}
	for _, st := range rep.Steps {
		line := fmt.Sprintf("%d. %s: ", st.N, st.Name)
		at := strings.Index(res.stdout, line)
		if at < 0 {
			c.t.Errorf("the line of the step %d is not printed", st.N)
			continue
		}
		words := strings.SplitN(res.stdout[at+len(line):], "\n", 2)[0]
		result, accepted := quResultOf(words)
		if result != st.Result || accepted != st.Accepted {
			c.t.Errorf("the step %d is %q accepted %v in the report and %q in the line %q", st.N, st.Result, st.Accepted, result, words)
		}
	}
	if (rep.Outcome == files.ReportPassed) != strings.Contains(res.stdout, "\nThe copy passed the restore check.\n") {
		c.t.Errorf("the outcome %q and the words", rep.Outcome)
	}
}

// quResultOf reads the result and the acceptance from the words of a line.
func quResultOf(words string) (result string, accepted bool) {
	switch {
	case strings.HasPrefix(words, "passed"):
		return quPassed, false
	case strings.HasPrefix(words, "failed"):
		return quFailed, false
	case strings.HasPrefix(words, "not run, accepted"):
		return quNotRun, true
	case strings.HasPrefix(words, "not run"):
		return quNotRun, false
	}
	return "?", false
}

// holdObject holds the report to the object that the run printed.
func (c *quCase) holdObject(rep *files.RestoreReport, obj map[string]any) {
	c.t.Helper()
	list, _ := obj["steps"].([]any)
	if len(list) != 7 {
		c.t.Errorf("the object has %d steps", len(list))
		return
	}
	for i, e := range list {
		m := e.(map[string]any)
		acc, _ := m["accepted"].(bool)
		if m["result"] != rep.Steps[i].Result || acc != rep.Steps[i].Accepted || m["name"] != rep.Steps[i].Name {
			c.t.Errorf("the step %d: object %v, report %+v", i+1, m, rep.Steps[i])
		}
		// the codes of the report are the codes that the object lists as reasons, for a step that was not accepted
		if len(rep.Steps[i].Reasons) > 0 && !rep.Steps[i].Accepted {
			reasons, _ := obj["reasons"].([]any)
			for _, code := range rep.Steps[i].Reasons {
				if !slices.Contains(reasons, any(code)) {
					c.t.Errorf("the code %q of the step %d is not in the reasons %v", code, i+1, reasons)
				}
			}
		}
	}
	verdict, _ := obj["verdict"].(string)
	if (verdict == "passed") != (rep.Outcome == files.ReportPassed) {
		c.t.Errorf("verdict %q and outcome %q", verdict, rep.Outcome)
	}
	fp, _ := obj["fingerprint"].(string)
	last, _ := obj["last_record_sha256"].(string)
	if fp != rep.Fingerprint || last != rep.LastRecordSHA256 {
		c.t.Errorf("the object has %q %q, the report %q %q", fp, last, rep.Fingerprint, rep.LastRecordSHA256)
	}
}

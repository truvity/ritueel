package files

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/buildinfo"
)

// validReport is a report of a check in which every step ran and passed but the last digest and the signed commits, which were
// accepted.
func validReport() *RestoreReport {
	r := &RestoreReport{
		Version: FormatVersion, Kind: RestoreReportKind, StartedAt: "2026-11-20T10:00:00Z", FinishedAt: "2026-11-20T10:00:09Z",
		Ritueel: &buildinfo.Program{Version: "v0.1.0", OSArch: "linux/amd64", SHA256: strings.Repeat("c", 64)}, Fingerprint: strings.Repeat("a", 40), LastRecordSHA256: strings.Repeat("b", 64),
		Outcome: ReportPassed,
	}
	for i, name := range RestoreStepNames {
		s := ReportStep{N: int64(i + 1), Name: name, Result: ReportPassed, StartedAt: "2026-11-20T10:00:01Z", DurationMS: 1500}
		if i == 1 || i == 2 {
			s.Result, s.Reasons, s.Accepted = ReportNotRun, []string{"not-run"}, true
		}
		r.Steps = append(r.Steps, s)
	}
	return r
}

func TestARestoreReportIsWrittenCanonicallyAndReadBackExactly(t *testing.T) {
	r := validReport()
	b, err := r.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"ritueel":{"os_arch":"linux/amd64","sha256":"`+strings.Repeat("c", 64)+`","version":"v0.1.0"}`) {
		t.Errorf("the member ritueel is not the member of the plan: %s", b)
	}
	if strings.HasSuffix(string(b), "\n") || !strings.HasPrefix(string(b), `{"fingerprint":"`) {
		t.Errorf("not canonical: %s", b)
	}
	got, err := ReadRestoreReport(b)
	if err != nil {
		t.Fatalf("read back: %v\n%s", err, b)
	}
	again, err := got.Canonical()
	if err != nil || string(again) != string(b) {
		t.Errorf("the bytes changed: %v", err)
	}
	name, err := RestoreReportFile(r.StartedAt)
	if err != nil || name != "20261120T100000Z-restore.json" {
		t.Errorf("name %q, %v", name, err)
	}
	// a report of a check that reached no verified state has neither value
	r.Fingerprint, r.LastRecordSHA256 = "", ""
	if _, err := r.Canonical(); err != nil {
		t.Errorf("without the two values: %v", err)
	}
}

func TestARestoreReportThatBreaksARuleIsRefused(t *testing.T) {
	good, _ := validReport().Canonical()
	text := string(good)
	for name, c := range map[string]struct{ from, to string }{
		"a member that is not known":         {`"outcome":"passed"`, `"outcome":"passed","note":"x"`},
		"a version that is not read":         {`"version":1`, `"version":2`},
		"another kind":                       {`"kind":"restore"`, `"kind":"adoption"`},
		"a member twice":                     {`"kind":"restore"`, `"kind":"restore","kind":"restore"`},
		"a null":                             {`"os_arch":"linux/amd64"`, `"os_arch":null`},
		"white space":                        {`"kind":"restore"`, `"kind": "restore"`},
		"an empty fingerprint":               {`"fingerprint":"` + strings.Repeat("a", 40) + `",`, `"fingerprint":"",`},
		"a time that is not in UTC":          {`"started_at":"2026-11-20T10:00:00Z"`, `"started_at":"2026-11-20T10:00:00+01:00"`},
		"a finish before the start":          {`"finished_at":"2026-11-20T10:00:09Z"`, `"finished_at":"2026-11-20T09:59:59Z"`},
		"a name that is not the step's":      {`"name":"The key file"`, `"name":"/etc/passwd"`},
		"an outcome that disagrees":          {`"outcome":"passed"`, `"outcome":"failed"`},
		"a code with a path in it":           {`"reasons":["not-run"]`, `"reasons":["/tmp/key"]`},
		"an os_arch that is not a pair":      {`"os_arch":"linux/amd64"`, `"os_arch":"linux"`},
		"a digest in capitals":               {`"sha256":"` + strings.Repeat("c", 64) + `"`, `"sha256":"` + strings.Repeat("C", 64) + `"`},
		"a commit, which the member has not": {`"os_arch":"linux/amd64"`, `"commit":"abc","os_arch":"linux/amd64"`},
		"a version with a space":             {`"version":"v0.1.0"`, `"version":"v 0.1"`},
		"a duration below zero":              {`"duration_ms":1500`, `"duration_ms":-1`},
		"a duration that is not integer":     {`"duration_ms":1500`, `"duration_ms":1.5`},
	} {
		bad := strings.Replace(text, c.from, c.to, 1)
		if bad == text {
			t.Fatalf("%s: the text was not changed", name)
		}
		if _, err := ReadRestoreReport([]byte(bad)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	for name, edit := range map[string]func(*RestoreReport){
		"six steps":                        func(r *RestoreReport) { r.Steps = r.Steps[:6] },
		"a step out of place":              func(r *RestoreReport) { r.Steps[0].N = 2 },
		"a passed step with a code":        func(r *RestoreReport) { r.Steps[0].Reasons = []string{"history"} },
		"a failed step with no code":       func(r *RestoreReport) { r.Steps[4].Result, r.Outcome = ReportFailed, ReportFailed },
		"an accepted step that ran":        func(r *RestoreReport) { r.Steps[0].Accepted = true },
		"a fingerprint without a digest":   func(r *RestoreReport) { r.LastRecordSHA256 = "" },
		"a code twice":                     func(r *RestoreReport) { r.Steps[1].Reasons = []string{"not-run", "not-run"} },
		"an outcome passed with a not-run": func(r *RestoreReport) { r.Steps[2].Accepted = false },
		"no program":                       func(r *RestoreReport) { r.Ritueel = nil },
	} {
		r := validReport()
		edit(r)
		if _, err := r.Canonical(); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	var nilReport *RestoreReport
	if _, err := nilReport.Canonical(); err == nil {
		t.Error("a nil report is written")
	}
}

// The outcomes: failed when a step failed, incomplete when nothing failed and a step did not run and was not accepted.
func TestTheOutcomeOfAReportAgreesWithItsSteps(t *testing.T) {
	r := validReport()
	r.Steps[2].Accepted, r.Outcome = false, ReportIncomplete
	if _, err := r.Canonical(); err != nil {
		t.Errorf("incomplete: %v", err)
	}
	r.Steps[4].Result, r.Steps[4].Reasons, r.Outcome = ReportFailed, []string{"key-file"}, ReportFailed
	if _, err := r.Canonical(); err != nil {
		t.Errorf("failed: %v", err)
	}
	r.Outcome = ReportIncomplete
	if _, err := r.Canonical(); err == nil {
		t.Error("incomplete with a failed step")
	}
}

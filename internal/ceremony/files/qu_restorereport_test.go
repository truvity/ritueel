package files_test

import (
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The rules of the report of the restore check, one rule at a time, each with the valid report beside it. The names start with qu.

func quValid() *files.RestoreReport {
	r := &files.RestoreReport{
		Version: files.FormatVersion, Kind: files.RestoreReportKind, StartedAt: "2026-11-20T10:00:00Z", FinishedAt: "2026-11-20T10:00:09Z",
		Ritueel: &buildinfo.Program{Version: "v0.1.0", OSArch: "linux/amd64", SHA256: strings.Repeat("c", 64)}, Fingerprint: strings.Repeat("a", 40),
		LastRecordSHA256: strings.Repeat("b", 64), Outcome: files.ReportIncomplete,
	}
	for i, name := range files.RestoreStepNames {
		s := files.ReportStep{N: int64(i + 1), Name: name, Result: files.ReportPassed, StartedAt: "2026-11-20T10:00:01Z", DurationMS: 1500}
		if i == 1 {
			s.Result, s.Reasons, s.DurationMS = files.ReportNotRun, []string{"not-run"}, 0
		}
		r.Steps = append(r.Steps, s)
	}
	return r
}

func TestQuEveryRuleOfTheReportIsHeldAndTheValidReportBesideItIsRead(t *testing.T) {
	if b, err := quValid().Canonical(); err != nil {
		t.Fatal(err)
	} else if _, err := files.ReadRestoreReport(b); err != nil {
		t.Fatalf("the valid report: %v", err)
	}
	refused := map[string]func(r *files.RestoreReport){
		"the version":                                func(r *files.RestoreReport) { r.Version = 2 },
		"the kind":                                   func(r *files.RestoreReport) { r.Kind = "walk" },
		"no program":                                 func(r *files.RestoreReport) { r.Ritueel = nil },
		"a version of the program with a space":      func(r *files.RestoreReport) { r.Ritueel.Version = "v 1" },
		"an empty version of the program":            func(r *files.RestoreReport) { r.Ritueel.Version = "" },
		"a version of the program of 129 characters": func(r *files.RestoreReport) { r.Ritueel.Version = strings.Repeat("v", 129) },
		"a system with no architecture":              func(r *files.RestoreReport) { r.Ritueel.OSArch = "linux" },
		"a system in capitals":                       func(r *files.RestoreReport) { r.Ritueel.OSArch = "Linux/amd64" },
		"a digest of the program in capitals":        func(r *files.RestoreReport) { r.Ritueel.SHA256 = strings.Repeat("C", 64) },
		"a digest of the program that is short":      func(r *files.RestoreReport) { r.Ritueel.SHA256 = strings.Repeat("c", 63) },
		"a report that ends before it starts":        func(r *files.RestoreReport) { r.FinishedAt = "2026-11-20T09:59:59Z" },
		"a start with an offset":                     func(r *files.RestoreReport) { r.StartedAt = "2026-11-20T11:00:00+01:00" },
		"a start with fractions":                     func(r *files.RestoreReport) { r.StartedAt = "2026-11-20T10:00:00.5Z" },
		"a start with no zone":                       func(r *files.RestoreReport) { r.StartedAt = "2026-11-20T10:00:00" },
		"a finish that is not a time":                func(r *files.RestoreReport) { r.FinishedAt = "later" },
		"a step time that is not a time":             func(r *files.RestoreReport) { r.Steps[3].StartedAt = "2026-13-20T10:00:00Z" },
		"six steps":                                  func(r *files.RestoreReport) { r.Steps = r.Steps[:6] },
		"eight steps":                                func(r *files.RestoreReport) { r.Steps = append(r.Steps, r.Steps[0]) },
		"no steps":                                   func(r *files.RestoreReport) { r.Steps = nil },
		"two steps swapped":                          func(r *files.RestoreReport) { r.Steps[3], r.Steps[4] = r.Steps[4], r.Steps[3] },
		"a step with another number":                 func(r *files.RestoreReport) { r.Steps[2].N = 9 },
		"a step with another name":                   func(r *files.RestoreReport) { r.Steps[4].Name = "The key file of Quokka" },
		"a result that is none":                      func(r *files.RestoreReport) { r.Steps[0].Result = "ok" },
		"a passed step with a code":                  func(r *files.RestoreReport) { r.Steps[0].Reasons = []string{"history"} },
		"a failed step with no code":                 func(r *files.RestoreReport) { r.Steps[0].Result, r.Outcome = files.ReportFailed, files.ReportFailed },
		"a step that did not run with no code":       func(r *files.RestoreReport) { r.Steps[1].Reasons = nil },
		"nine codes":                                 func(r *files.RestoreReport) { r.Steps[1].Reasons = strings.Split("a,b,c,d,e,f,g,h,i", ",") },
		"a code twice":                               func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"not-run", "not-run"} },
		"a code in capitals":                         func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"Not-run"} },
		"a code with a digit":                        func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"step7"} },
		"a code with a space":                        func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"not run"} },
		"a code that is words":                       func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"the key file is not in the copy"} },
		"a code of 33 characters":                    func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{strings.Repeat("a", 33)} },
		"a code that starts with a hyphen":           func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"-a"} },
		"an empty code":                              func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{""} },
		"a code with a path":                         func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"roots/a"} },
		"a passed step that is accepted":             func(r *files.RestoreReport) { r.Steps[0].Accepted = true },
		"a failed step that is accepted": func(r *files.RestoreReport) {
			r.Steps[3].Result, r.Steps[3].Reasons, r.Steps[3].Accepted, r.Outcome = files.ReportFailed, []string{"key-ending"}, true, files.ReportFailed
		},
		"a negative duration":                                       func(r *files.RestoreReport) { r.Steps[0].DurationMS = -1 },
		"a duration over seven days":                                func(r *files.RestoreReport) { r.Steps[0].DurationMS = files.MaxDurationMS + 1 },
		"an outcome that is none":                                   func(r *files.RestoreReport) { r.Outcome = "done" },
		"passed, with a step that did not run and was not accepted": func(r *files.RestoreReport) { r.Outcome = files.ReportPassed },
		"incomplete, with every step passed or accepted":            func(r *files.RestoreReport) { r.Steps[1].Accepted = true },
		"failed, with no failed step":                               func(r *files.RestoreReport) { r.Outcome = files.ReportFailed },
		"incomplete, with a failed step": func(r *files.RestoreReport) {
			r.Steps[3].Result, r.Steps[3].Reasons = files.ReportFailed, []string{"key-ending"}
		},
		"a fingerprint in capitals":            func(r *files.RestoreReport) { r.Fingerprint = strings.Repeat("A", 40) },
		"a fingerprint of 39 digits":           func(r *files.RestoreReport) { r.Fingerprint = strings.Repeat("a", 39) },
		"a fingerprint with a letter beyond f": func(r *files.RestoreReport) { r.Fingerprint = strings.Repeat("g", 40) },
		"a digest in capitals":                 func(r *files.RestoreReport) { r.LastRecordSHA256 = strings.Repeat("B", 64) },
		"a digest of 63 digits":                func(r *files.RestoreReport) { r.LastRecordSHA256 = strings.Repeat("b", 63) },
		"a fingerprint with no digest":         func(r *files.RestoreReport) { r.LastRecordSHA256 = "" },
		"a digest with no fingerprint":         func(r *files.RestoreReport) { r.Fingerprint = "" },
	}
	for name, edit := range refused {
		t.Run(name, func(t *testing.T) {
			r := quValid()
			edit(r)
			if b, err := r.Canonical(); err == nil {
				t.Errorf("a report that breaks the rule is written:\n%s", b)
			} else if b != nil {
				t.Errorf("bytes come with the error")
			}
		})
	}
}

// Rules that the reader does not hold. Each is a report that the page's words call odd, and the reader takes it: it is pinned here, so that a change is seen.
func TestQuWhatTheReaderTakesThatTheWriterNeverWrites(t *testing.T) {
	taken := map[string]func(r *files.RestoreReport){
		"a step that did not run, with a duration":                 func(r *files.RestoreReport) { r.Steps[1].DurationMS = 5000 },
		"a step that starts before the report":                     func(r *files.RestoreReport) { r.Steps[0].StartedAt = "2000-01-01T00:00:00Z" },
		"a step that starts after the report ended":                func(r *files.RestoreReport) { r.Steps[0].StartedAt = "2056-01-01T00:00:00Z" },
		"a step that did not run, with a code that is not not-run": func(r *files.RestoreReport) { r.Steps[1].Reasons = []string{"history"} },
		"a failed step with the code of a step that did not run": func(r *files.RestoreReport) {
			r.Steps[3].Result, r.Steps[3].Reasons, r.Outcome = files.ReportFailed, []string{"not-run"}, files.ReportFailed
		},
		"a fingerprint of zeros and a digest of zeros": func(r *files.RestoreReport) {
			r.Fingerprint, r.LastRecordSHA256 = strings.Repeat("0", 40), strings.Repeat("0", 64)
		},
		"a duration of exactly seven days": func(r *files.RestoreReport) { r.Steps[0].DurationMS = files.MaxDurationMS },
		"a start in the year 0": func(r *files.RestoreReport) {
			r.StartedAt, r.FinishedAt = "0000-11-20T10:00:00Z", "0000-11-20T10:00:00Z"
		},
		"a report that starts and ends at once": func(r *files.RestoreReport) { r.FinishedAt = r.StartedAt },
	}
	for name, edit := range taken {
		t.Run(name, func(t *testing.T) {
			r := quValid()
			edit(r)
			b, err := r.Canonical()
			if err != nil {
				t.Fatalf("the writer refuses it: %v", err)
			}
			if _, err := files.ReadRestoreReport(b); err != nil {
				t.Errorf("the reader refuses it: %v", err)
			}
		})
	}
}

// The name of the file of a report says its start in UTC, whatever zone the time is written in, and only a time of the form of a report
// has one.
func TestQuTheNameOfAReportFile(t *testing.T) {
	for in, want := range map[string]string{
		"2026-11-20T10:00:00Z":      "20261120T100000Z-restore.json",
		"2026-12-31T23:59:59Z":      "20261231T235959Z-restore.json",
		"2029-02-28T00:00:00Z":      "20290228T000000Z-restore.json",
		"2024-02-29T12:00:00Z":      "20240229T120000Z-restore.json",
		"2026-11-20T11:00:00+01:00": "",
		"2026-11-20 10:00:00Z":      "",
		"":                          "",
		"2026-11-20T10:00:00":       "",
		"2026-02-30T10:00:00Z":      "",
		"2026-11-20T10:00:00.1Z":    "",
	} {
		got, err := files.RestoreReportFile(in)
		if (err == nil) != (want != "") || got != want {
			t.Errorf("%q: (%q, %v), want %q", in, got, err, want)
		}
	}
}

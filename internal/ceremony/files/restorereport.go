package files

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/canonjson"
)

// RestoreReportKind is the member kind of the report of a restore check (docs/reference/drill.md, "The report").
const RestoreReportKind = "restore"

// RestoreSteps is the number of steps of the restore check, and RestoreStepNames their names, in the order of their numbers. They are
// the one place of the names: a report holds exactly these, so that no word of a bundle can stand in a step.
const RestoreSteps = 7

// RestoreStepNames are the names of the seven steps.
var RestoreStepNames = [RestoreSteps]string{
	"The ceremony records",
	"The last digest",
	"The signed commits",
	"The key and what expires",
	"The key file",
	"The revocation files",
	"The trust files",
}

// The results of a step and the outcomes of a report.
const (
	ReportPassed = "passed"
	ReportFailed = "failed"
	// ReportNotRun is the result of a step that did not run.
	ReportNotRun = "not-run"
	// ReportIncomplete is the outcome of a check in which nothing failed and something did not run and was not accepted.
	ReportIncomplete = "incomplete"
)

// MaxDurationMS is the longest duration of a step that a report holds, in milliseconds: seven days.
const MaxDurationMS = 7 * 24 * 60 * 60 * 1000

// Limits of a report: the codes of a step. A report is a few kilobytes.
const (
	maxReportCodes = 8
	maxReportCode  = 32
)

// ReportStep is one step of a report.
type ReportStep struct {
	// N is the number of the step, 1 to 7, and Name its name from [RestoreStepNames].
	N    int64  `json:"n"`
	Name string `json:"name"`
	// Result is [ReportPassed], [ReportFailed] or [ReportNotRun].
	Result string `json:"result"`
	// StartedAt is when the step began, and DurationMS how long it took, from the clock of the command.
	StartedAt  string `json:"started_at"`
	DurationMS int64  `json:"duration_ms"`
	// Reasons are the codes of a step that did not pass, never words; a step that passed has none.
	Reasons []string `json:"reasons,omitempty"`
	// Accepted is true for a step that did not run and that the person accepted by its number.
	Accepted bool `json:"accepted,omitempty"`
}

// RestoreReport is drills/<time>-restore.json, version 1: the report of one restore check of a copy of a key directory. It is not a
// ceremony record and not part of the hash chain, and it signs nothing (record 0007, rules 24 and 26). It holds no secret, no
// signature, no path, no file name, no label and no free text: the two values that come from the bundle, Fingerprint and
// LastRecordSHA256, are written only from a state that was read and verified without a fault, and both stand or both are left out. A
// report is a file that anyone can write: a reader trusts nothing in it by itself. A valid report may also be a copy of a report of
// another bundle or of another key: a caller that shows a report as speaking of the key of a bundle first compares its Fingerprint and
// LastRecordSHA256 with the verified state of that bundle, and a report with neither says nothing about which key it is of.
type RestoreReport struct {
	Version    int64  `json:"version"`
	Kind       string `json:"kind"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
	// Ritueel is the copy of ritueel that made the report: the same member, of the same type, as the plan of a ceremony has.
	Ritueel *buildinfo.Program `json:"ritueel"`
	// Fingerprint is the fingerprint of the adopted key that the check read from the bundle, and LastRecordSHA256 the digest of the
	// newest ceremony record, so that a later reader can tell which key and which point of the history the report speaks of.
	Fingerprint      string `json:"fingerprint,omitempty"`
	LastRecordSHA256 string `json:"last_record_sha256,omitempty"`
	// Steps are the seven steps, in order.
	Steps []ReportStep `json:"steps"`
	// Outcome is [ReportPassed], [ReportFailed] or [ReportIncomplete]; it agrees with the steps.
	Outcome string `json:"outcome"`
}

const restoreReportWhat = "restore report"

var restoreReportNoEmpty = []string{"fingerprint", "last_record_sha256"}

// ReadRestoreReport reads the bytes of a report with the strict reader of the files of a ceremony: the version first and alone, a
// member once, no unknown member, no null, and the canonical form, so that what is read is exactly what [RestoreReport.Canonical]
// writes. It holds the members to the rules of the page: seven steps with their numbers and names, a result, a time and a duration
// for each, codes for each step that did not pass, an outcome that agrees with the steps, and the two values of the bundle together
// or not at all. A report that passes proves nothing by itself: see the type.
func ReadRestoreReport(data []byte) (*RestoreReport, error) {
	var r RestoreReport
	if err := readVersioned(data, restoreReportWhat, &r, restoreReportNoEmpty...); err != nil {
		return nil, err
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	again, err := r.Canonical()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(again, data) {
		return nil, formatError(restoreReportWhat, "file", "is not in the canonical form that ritueel writes")
	}
	return &r, nil
}

// Canonical returns the report in the canonical form of RFC 8785, with no trailing newline: the bytes that ritueel writes. A value
// that breaks the rules of [ReadRestoreReport], and a nil value, are an error and no bytes come with it.
func (r *RestoreReport) Canonical() ([]byte, error) {
	if r == nil {
		return nil, errors.New("restore report: there is no value")
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	return canonjson.Marshal(r)
}

// ReportTimeName is the time in the name of a report file, YYYYMMDDThhmmssZ in UTC, as the name of a ceremony folder has it.
const ReportTimeName = "20060102T150405Z"

// RestoreReportFile is the name of the file of a report that was started at the time the text says: <time>-restore.json.
func RestoreReportFile(startedAt string) (string, error) {
	if err := CheckTime(startedAt); err != nil {
		return "", errors.New("the time of the report is not in its form")
	}
	t, err := time.Parse(time.RFC3339, startedAt)
	if err != nil {
		return "", err
	}
	return t.UTC().Format(ReportTimeName) + "-" + RestoreReportKind + ".json", nil
}

func (r *RestoreReport) validate() error {
	c := checker{what: restoreReportWhat}
	if r.Version != FormatVersion {
		return &VersionError{What: c.what, Version: r.Version}
	}
	if r.Kind != RestoreReportKind {
		return formatError(c.what, "kind", "is not restore")
	}
	for _, err := range []error{c.time("started_at", r.StartedAt, true), c.time("finished_at", r.FinishedAt, true)} {
		if err != nil {
			return err
		}
	}
	started, _ := time.Parse(time.RFC3339, r.StartedAt)
	finished, _ := time.Parse(time.RFC3339, r.FinishedAt)
	if finished.Before(started) {
		return formatError(c.what, "finished_at", "is before started_at")
	}
	if p := r.Ritueel; p == nil {
		return c.missing("ritueel")
	} else if err := p.Check(); err != nil {
		return formatError(c.what, "ritueel", "%s", err)
	}
	if err := c.digest("last_record_sha256", r.LastRecordSHA256, false); err != nil {
		return err
	}
	if r.Fingerprint != "" && !isHex(r.Fingerprint, 40) {
		return formatError(c.what, "fingerprint", "is not an OpenPGP fingerprint of 40 lower-case hexadecimal characters")
	}
	if (r.Fingerprint == "") != (r.LastRecordSHA256 == "") {
		return formatError(c.what, "fingerprint", "stands with last_record_sha256, both or neither")
	}
	if len(r.Steps) != RestoreSteps {
		return formatError(c.what, "steps", "does not hold the %d steps", RestoreSteps)
	}
	failed, open := false, false
	for i, s := range r.Steps {
		if err := checkReportStep(c, i, s); err != nil {
			return err
		}
		switch {
		case s.Result == ReportFailed:
			failed = true
		case s.Result == ReportNotRun && !s.Accepted:
			open = true
		}
	}
	want := ReportPassed
	switch {
	case failed:
		want = ReportFailed
	case open:
		want = ReportIncomplete
	}
	if r.Outcome != want {
		return formatError(c.what, "outcome", "does not agree with the steps")
	}
	return nil
}

// checkReportStep holds one step to the rules of the page.
func checkReportStep(c checker, i int, s ReportStep) error {
	at := "steps[" + string(rune('0'+i)) + "]"
	if s.N != int64(i+1) || s.Name != RestoreStepNames[i] {
		return formatError(c.what, at, "is not the step %d with its name", i+1)
	}
	if err := c.oneOf(at+".result", s.Result, ReportPassed, ReportFailed, ReportNotRun); err != nil {
		return err
	}
	if err := c.time(at+".started_at", s.StartedAt, true); err != nil {
		return err
	}
	if s.DurationMS < 0 || s.DurationMS > MaxDurationMS {
		return formatError(c.what, at+".duration_ms", "is not from 0 to %d", MaxDurationMS)
	}
	if (s.Result == ReportPassed) != (len(s.Reasons) == 0) {
		return formatError(c.what, at+".reasons", "stands for a step that did not pass, and for no other")
	}
	if len(s.Reasons) > maxReportCodes {
		return formatError(c.what, at+".reasons", "holds more than %d codes", maxReportCodes)
	}
	for j, code := range s.Reasons {
		if !reportCode(code) || slices.Contains(s.Reasons[:j], code) {
			return formatError(c.what, at+".reasons", "holds a code that is not a lower-case word, or one twice")
		}
	}
	if s.Accepted && s.Result != ReportNotRun {
		return formatError(c.what, at+".accepted", "is for a step that did not run")
	}
	return nil
}

// reportCode reports whether s is a reason code: 1 to 32 lower-case letters and hyphens, starting with a letter.
func reportCode(s string) bool {
	if s == "" || len(s) > maxReportCode || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && c != '-' {
			return false
		}
	}
	return true
}

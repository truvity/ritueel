package ceremony

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/personalstate"
)

// The words of the step 4, for the attempts that stay open and for a key that is held to an end.
func TestTheWordsOfTheStepOfTheKeyAndWhatExpires(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	withEnd := &personalstate.State{Certificate: []byte{1}, HasEnd: true, End: now.AddDate(3, 0, 0)}
	noEnd := &personalstate.State{Certificate: []byte{1}}
	for name, c := range map[string]struct {
		f      restoreFacts
		result string
		reason string
	}{
		"one attempt":  {restoreFacts{open: true, unfinished: 1, st: withEnd}, RestoreFailed, "1 ceremony attempt is open: no record settles it"},
		"two attempts": {restoreFacts{open: true, unfinished: 2, st: withEnd}, RestoreFailed, "2 ceremony attempts are open: no record settles them"},
		"no end":       {restoreFacts{st: noEnd}, RestoreFailed, "the certificate states no end: an adopted key always has one"},
		"no end and an attempt": {restoreFacts{open: true, unfinished: 1, st: noEnd}, RestoreFailed,
			"1 ceremony attempt is open: no record settles it; the certificate states no end: an adopted key always has one"},
		"an end far off":  {restoreFacts{st: withEnd}, RestorePassed, ""},
		"no certificate":  {restoreFacts{}, RestoreNotRun, "the certificate could not be read (step 7), so the end of the key is not known"},
		"an attempt only": {restoreFacts{open: true, unfinished: 1}, RestoreFailed, "1 ceremony attempt is open: no record settles it"},
	} {
		s := &RestoreStep{}
		stepKey(s, c.f, now)
		if s.Result != c.result || s.Reason != c.reason {
			t.Errorf("%s: (%s, %q), want (%s, %q)", name, s.Result, s.Reason, c.result, c.reason)
		}
	}
}

// The report file of a check: the codes and not the words, the times in whole seconds of UTC, a clock that went back clamped, and
// the two values of the bundle only when the check had them.
func TestTheReportFileHoldsTheCodesAndNoWords(t *testing.T) {
	at := time.Date(2026, 11, 20, 10, 0, 0, 900_000_000, time.FixedZone("x", 3600))
	r := &RestoreReport{
		StartedAt: at, FinishedAt: at.Add(-time.Hour), Outcome: files.ReportFailed,
		Fingerprint: strings.Repeat("a", 40), Last: strings.Repeat("b", 64),
	}
	for i := 1; i <= restoreSteps; i++ {
		s := RestoreStep{N: i, Name: restoreNames[i], Result: RestorePassed, StartedAt: at.Add(-time.Minute), Duration: 1500 * time.Millisecond}
		switch i {
		case 2:
			s.Result, s.Reason, s.Codes, s.Accepted = RestoreNotRun, "--expect-last was not given", []string{ReasonRestoreNotRun}, true
		case 5:
			s.Duration = 30 * 24 * time.Hour // a clock that jumped forward
		case 4:
			s.Result, s.Reason, s.Codes, s.Duration = RestoreFailed, "the key ends on 2027-01-01, within 30 days", []string{ReasonAttemptOpen, ReasonKeyEnding, ReasonKeyEnding}, -time.Second
		}
		r.Steps = append(r.Steps, s)
	}
	f, err := r.File(buildinfo.Program{Version: "v1", OSArch: "linux/amd64", SHA256: strings.Repeat("d", 64)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.Canonical()
	if err != nil {
		t.Fatalf("%v\n%+v", err, f)
	}
	for _, word := range []string{"expect-last", "30 days", "2027", "ends"} {
		if strings.Contains(string(b), word) {
			t.Errorf("the report holds the word %q: %s", word, b)
		}
	}
	if f.StartedAt != "2026-11-20T09:00:00Z" || f.FinishedAt != f.StartedAt || f.Steps[0].StartedAt != f.StartedAt {
		t.Errorf("times %s %s %s", f.StartedAt, f.FinishedAt, f.Steps[0].StartedAt)
	}
	if got := f.Steps[3]; fmt.Sprint(got.Reasons) != "[attempt-open key-ending]" || got.DurationMS != 0 || f.Steps[0].DurationMS != 1500 {
		t.Errorf("step 4 %+v", got)
	}
	if got := f.Steps[4]; got.DurationMS != files.MaxDurationMS {
		t.Errorf("a duration beyond the range is not clamped: %d", got.DurationMS)
	}
	var none *RestoreReport
	if _, err := none.File(buildinfo.Program{}); err == nil {
		t.Error("a nil report")
	}
	// a check that had no verified state has neither value
	r.Fingerprint, r.Last = "", ""
	if f, err := r.File(buildinfo.Program{Version: "v1", OSArch: "linux/amd64", SHA256: strings.Repeat("d", 64)}); err != nil || f.Fingerprint != "" || f.LastRecordSHA256 != "" {
		t.Errorf("%v %+v", err, f)
	}
}

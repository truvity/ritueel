//go:build linux

package cli

import "testing"

// The tests of check restore that try to make it write, to pass a copy that is not the kept key, and to say what it must not. The
// adoptions are made once here, with the real key store, and each group works on copies. The groups are the sub-tests, so that one
// can be run alone: -run 'TestQuCheckRestore/falsepass'.
func TestQuCheckRestore(t *testing.T) {
	fx := quMake(t)
	t.Run("nothing-written", func(t *testing.T) { quNothingWritten(t, fx) })
	t.Run("falsepass-key", func(t *testing.T) { quFalsePassKeyFiles(t, fx) })
	t.Run("keydir", func(t *testing.T) { quKeyDirs(t, fx) })
	t.Run("falsepass-crafted", func(t *testing.T) { quFalsePassCraftedKeyFiles(t, fx) })
	t.Run("falsepass-revocations", func(t *testing.T) { quFalsePassRevocations(t, fx) })
	t.Run("falsepass-bundle", func(t *testing.T) { quFalsePassBundle(t, fx) })
	t.Run("report-when", func(t *testing.T) { quReportWhen(t, fx) })
	t.Run("report-exclusive", func(t *testing.T) { quReportExclusive(t, fx) })
	t.Run("report-notwritable", func(t *testing.T) { quReportNotWritable(t, fx) })
	t.Run("report-self", func(t *testing.T) { quReportSelf(t, fx) })
	t.Run("report-clock", func(t *testing.T) { quReportClock(t, fx) })
	t.Run("report-refusal", func(t *testing.T) { quReportRefusal(t, fx) })
	t.Run("report-others", func(t *testing.T) { quReportOthers(t, fx) })
	t.Run("report-samehandle", func(t *testing.T) { quReportSameHandle(t, fx) })
	t.Run("report-clocknote", func(t *testing.T) { quReportClockNote(t, fx) })
	t.Run("report-durations", func(t *testing.T) { quReportDurations(t, fx) })
	t.Run("advice", func(t *testing.T) { quAdviceGroup(t, fx) })
	t.Run("words", func(t *testing.T) { quWordsGroup(t, fx) })
	t.Run("verdict", func(t *testing.T) { quVerdictTable(t, fx) })
	t.Run("clock", func(t *testing.T) { quClock(t, fx) })
	t.Run("expect-last", func(t *testing.T) { quExpectLast(t, fx) })
	t.Run("passphrase", func(t *testing.T) { quPassphrase(t, fx) })
	t.Run("output", func(t *testing.T) { quOutput(t, fx) })
}

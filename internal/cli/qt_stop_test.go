//go:build linux

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A stop after the attempt was opened, made without a change of source: the bundle folder is read-only from the plan on, so the run
// writes the attempt, makes the key files, writes the journals and the transcript in the plan folder, and then cannot make the folder
// roots/. The words of the stop are held to the disk, and the bundle is then an unfinished ceremony.
func TestAStopAfterTheAttemptWasOpenedSaysWhatStandsAndLeavesAnUnfinishedCeremony(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only folder does not stop the superuser")
	}
	rig, plan := qtPlanned(t, false)
	if err := os.Chmod(rig.bundle, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(rig.bundle, 0o755) })
	before := rig.take(t)
	fd := qtPipeFD(t, false, rig.good())
	res := rig.run(t, nil, rig.savedArgs(plan, fd.arg())...)
	obj := qtObject(t, res)
	text, _ := obj["error"].(string)
	if res.code != ExitFailure || obj["outcome"] != "failed" || text == "" {
		t.Fatalf("(%d, %v)", int(res.code), obj)
	}
	if _, has := obj["reasons"]; has {
		t.Errorf("a stop has reasons: %v", obj)
	}
	if fd.open() {
		t.Error("the descriptor was not closed")
	}
	name := apName
	base := filepath.Join(rig.bundle, "history", name)
	exists := func(rel string) bool {
		_, err := os.Lstat(filepath.Join(rig.bundle, filepath.FromSlash(rel)))
		return err == nil
	}
	say := func(sentence string) {
		t.Helper()
		if !strings.Contains(text, sentence) {
			t.Errorf("the words lack %q", sentence)
		}
	}
	say("the ceremony history/" + name + " stopped at artifacts: the operating system says that permission was denied")
	// What the words say stands, stands: the plan folder with an attempt that is open and its two journals, and the transcript.
	say("the plan folder history/" + name + " stands, with an attempt that is open and its two journals")
	for _, f := range []string{"plan.json", "attempt.json", "births.jsonl", "signatures.jsonl"} {
		if _, err := os.Lstat(filepath.Join(base, f)); err != nil {
			t.Errorf("history/%s/%s does not stand: %v", name, f, err)
		}
	}
	say("transcript.txt was written")
	if fi, err := os.Stat(filepath.Join(base, "transcript.txt")); err != nil || fi.Size() == 0 {
		t.Errorf("transcript.txt: %v %v", fi, err)
	}
	// What it says was not written, was not written.
	say("no record was written")
	for _, rel := range []string{"history/" + name + "/record.json", "roots/A/root.json", "trust"} {
		if exists(rel) {
			t.Errorf("%s stands", rel)
		}
	}
	say("root.json was not written")
	say("the trust set was not written")
	// The key directory holds what the words say.
	keyFiles := []string{"A.openpgp.key.age", "A.revocation.compromised.pgp.age", "A.revocation.superseded.pgp.age"}
	say("the key directory holds " + strings.Join(keyFiles, ", "))
	ents, err := os.ReadDir(rig.keys)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, keyFiles) {
		t.Errorf("the key directory holds %v", names)
	}
	say("the exported file was not touched")
	rig.exportUntouched(t, "a stop", before)
	say("ritueel deleted nothing")
	for _, line := range before.bundle {
		if !slices.Contains(crqSnapshot(t, rig.bundle), line) && !strings.HasPrefix(line, ".") {
			t.Errorf("a file of the bundle was changed or deleted: %s", line)
		}
	}
	say("this bundle keeps its open attempt")
	say("the same plan is never run again, and once the attempt is closed, run ritueel apply again in this bundle with a fresh key directory: it makes a new plan")
	say("a key file in the old key directory is an encrypted copy of the key under the new passphrase")
	say("and the old key directory is not to be used as the copy for the restore check")
	if _, err := qtDecrypt(filepath.Join(rig.keys, keyFiles[0]), qtNewPass); err != nil {
		t.Errorf("the key file does not open with the new passphrase: %v", err)
	}
	if strings.Contains(text, "run ritueel check history") {
		t.Error("the stop speaks of a ceremony that has its record")
	}
	// A further run is refused as an unfinished ceremony: nothing is written. The folder is writable again, so that nothing but the
	// refusal stops it.
	if err := os.Chmod(rig.bundle, 0o755); err != nil {
		t.Fatal(err)
	}
	after := rig.take(t)
	fresh := apKeys(t)
	freshBefore := crqSnapshot(t, fresh)
	for name, args := range map[string][]string{
		"the saved plan":  {"--output", "json", "--dir", rig.bundle, "apply", plan, "--import", rig.file, "--key-dir", fresh, "--confirm", rig.digest, "--passphrase-fd", qtPipeFD(t, false, rig.good()).arg()},
		"the direct form": {"--output", "json", "--dir", rig.bundle, "apply", "--import", rig.file, "--key-dir", fresh, "--confirm", rig.digest, "--passphrase-fd", qtPipeFD(t, false, rig.good()).arg()},
		"a new plan":      {"--output", "json", "--dir", rig.bundle, "apply", "--plan-only", "--import", rig.file},
	} {
		again := rig.run(t, nil, args...)
		var o map[string]any
		if err := json.Unmarshal([]byte(again.stdout), &o); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		reasons := qtReasons(t, again)
		if again.code != ExitRefused || !slices.Contains([]string{"unfinished-ceremony", "plan-used"}, reasons[0]) || len(reasons) != 1 {
			t.Errorf("%s: (%d, %v, %q)", name, int(again.code), reasons, again.stderr)
		}
	}
	rig.same(t, "the runs after a stop", after)
	crqSame(t, "the fresh key directory", freshBefore, crqSnapshot(t, fresh))
	// check history reads files and knows an unfinished ceremony only by a trust set that no record lists (the page: the notice
	// unfinished-ceremony); this stop was before the trust set, so there is nothing for it to see and it says what it says of a bundle with no record.
	// What tells a person is the stop text of the run (it says the attempt stays open and how to go on), and apply, which refuses this bundle as an
	// unfinished ceremony (held above, exit code 3).
	c := qtDo(t, nil, "--dir", rig.bundle, "check", "history", "--output", "json")
	if c.code != ExitOK || !strings.Contains(c.stdout, `"warnings":[]`) {
		t.Errorf("check history of a bundle with an open attempt and no trust set: (%d, %q, %q)", int(c.code), c.stdout, c.stderr)
	}
}

// A stop at the key store, after the attempt was opened and before any key file was written: the key directory cannot be written. The
// words of the stop are held to the disk, and the exit code is 1 although the cause is a fault of the key store, which is a refusal
// (exit code 4) when it is found before the attempt.
func TestAStopAtTheKeyStoreAfterTheAttemptIsAFailureAndItsWordsAreTrue(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only folder does not stop the superuser")
	}
	rig, plan := qtPlanned(t, false)
	if err := os.Chmod(rig.keys, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(rig.keys, 0o700) })
	fd := qtPipeFD(t, false, rig.good())
	res := rig.run(t, nil, rig.savedArgs(plan, fd.arg())...)
	obj := qtObject(t, res)
	text, _ := obj["error"].(string)
	if res.code != ExitFailure || obj["outcome"] != "failed" || text == "" {
		t.Fatalf("(%d, %v)", int(res.code), obj)
	}
	if _, has := obj["reasons"]; has {
		t.Errorf("a stop has reasons: %v", obj)
	}
	if fd.open() {
		t.Error("the descriptor was not closed")
	}
	name := apName
	base := filepath.Join(rig.bundle, "history", name)
	say := func(sentence string) {
		t.Helper()
		if !strings.Contains(text, sentence) {
			t.Errorf("the words lack %q", sentence)
		}
	}
	say("stopped at adopt-key-file")
	say("ritueel wrote no revocation file")
	say("the journal of signatures holds 0 lines")
	say("the plan folder history/" + name + " stands, with an attempt that is open and its two journals")
	say("no transcript, root.json, trust set or record was written by this run")
	say("this bundle keeps its open attempt")
	for _, f := range []string{"plan.json", "attempt.json", "births.jsonl", "signatures.jsonl"} {
		if _, err := os.Lstat(filepath.Join(base, f)); err != nil {
			t.Errorf("history/%s/%s does not stand: %v", name, f, err)
		}
	}
	if sig, err := os.ReadFile(filepath.Join(base, "signatures.jsonl")); err != nil || len(sig) != 0 {
		t.Errorf("the journal of signatures holds %d bytes: %v", len(sig), err)
	}
	for _, rel := range []string{"transcript.txt", "record.json"} {
		if _, err := os.Lstat(filepath.Join(base, rel)); err == nil {
			t.Errorf("%s stands", rel)
		}
	}
	for _, rel := range []string{"roots", "trust"} {
		if _, err := os.Lstat(filepath.Join(rig.bundle, rel)); err == nil {
			t.Errorf("%s stands", rel)
		}
	}
	if ents, err := os.ReadDir(rig.keys); err != nil || len(ents) != 0 {
		t.Errorf("the key directory holds %d entries: %v", len(ents), err)
	}
	// The ceremony is unfinished: the same plan is refused.
	again := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
	if reasons := qtReasons(t, again); again.code != ExitRefused || !slices.Equal(reasons, []string{"unfinished-ceremony"}) {
		t.Errorf("the plan again: (%d, %v, %q)", int(again.code), reasons, again.stderr)
	}
}

// A stop whose cause is a refusal is still a failure: the clock jumps a day and more forward as soon as the attempt stands on the disk, so that
// the make step, which holds the clock to the plan again at its input, refuses it after the attempt was opened. The exit code is 1 and not 3,
// the words are those of a stop, and the ceremony is unfinished.
func TestAStopWhoseCauseIsARefusalIsExitCode1AndNotTheCodeOfTheRefusal(t *testing.T) {
	rig, plan := qtPlanned(t, false)
	attempt := filepath.Join(rig.bundle, "history", apName, "attempt.json")
	call := qtNewCall()
	call.NowFunc = func() time.Time {
		if _, err := os.Lstat(attempt); err == nil {
			return apClock.Add(48 * time.Hour)
		}
		return apClock
	}
	before := rig.take(t)
	fd := qtPipeFD(t, false, rig.good())
	res := rig.run(t, call, rig.savedArgs(plan, fd.arg())...)
	obj := qtObject(t, res)
	text, _ := obj["error"].(string)
	if res.code != ExitFailure || obj["outcome"] != "failed" || obj["reasons"] != nil {
		t.Fatalf("(%d, %v)", int(res.code), obj)
	}
	for _, s := range []string{"stopped at adopt-input", "ritueel wrote nothing to the key directory: the make step refused its input before it wrote", "this bundle keeps its open attempt", "the plan folder history/" + apName + " stands, with an attempt that is open and its two journals"} {
		if !strings.Contains(text, s) {
			t.Errorf("the words lack %q: %s", s, text)
		}
	}
	if fd.open() {
		t.Error("the descriptor was not closed")
	}
	if _, err := os.Lstat(attempt); err != nil {
		t.Errorf("the attempt does not stand: %v", err)
	}
	if ents, err := os.ReadDir(rig.keys); err != nil || len(ents) != 0 {
		t.Errorf("the key directory holds %d entries: %v", len(ents), err)
	}
	for _, rel := range []string{"history/" + apName + "/record.json", "history/" + apName + "/transcript.txt", "roots", "trust"} {
		if _, err := os.Lstat(filepath.Join(rig.bundle, filepath.FromSlash(rel))); err == nil {
			t.Errorf("%s stands", rel)
		}
	}
	rig.exportUntouched(t, "a stop", before)
	again := rig.run(t, nil, rig.savedArgs(plan, qtPipeFD(t, false, rig.good()).arg())...)
	if reasons := qtReasons(t, again); again.code != ExitRefused || !slices.Equal(reasons, []string{"unfinished-ceremony"}) {
		t.Errorf("the plan again: (%d, %v, %q)", int(again.code), reasons, again.stderr)
	}
}

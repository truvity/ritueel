package ceremony_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/prompt"
)

// A and D: what the run of an adoption before its attempt writes, and what it lets go, on success and on every way to fail.

// qsDefault is what a person who types everything right sees: the order of what happened.
const qsDefault = "confirm-read,ask-import,ask-choose"

// A success writes nothing: the listing of the bundle, the key directory, the plan folder, the folder of the exported file
// and their parent is as it was (a direct apply: only its plan folder appeared), and nothing is let go until the caller
// does it.
func TestQsASuccessWritesNothingAndLetsNothingGoUntilTheCallerDoesIt(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, protect := range []bool{true, false} {
			t.Run(fmt.Sprintf("saved %v protected %v", saved, protect), func(t *testing.T) {
				q := qsNew(t, saved, protect)
				q.snap()
				r := q.run()
				if r.err != nil || r.pan != nil || r.got == nil {
					t.Fatalf("the run: %v, %v", r.err, r.pan)
				}
				if r.got != r.held {
					t.Error("the value that the run returned is not the one that it held")
				}
				if saved {
					q.nothingWritten("a saved plan")
				} else {
					q.folderOnly("a direct apply")
					if got := qsList(t, q.parent); len(got) <= len(q.before) {
						t.Error("the plan folder of a direct apply was not written")
					}
				}
				want := qsDefault
				if !protect {
					want = qsPlain(want)
				}
				if got := q.ev.all(); got != want {
					t.Errorf("what happened: %s, want %s", got, want)
				}
				// nothing is let go before the caller does it
				if arWiped(r.got) || q.store.closed != 0 || qsClosed(r.got.Session) || q.opened != 1 || q.store.writes != 0 {
					t.Errorf("wiped %v, store closed %d, session closed %v, opened %d, writes %d", arWiped(r.got), q.store.closed, qsClosed(r.got.Session), q.opened, q.store.writes)
				}
				if (r.got.Folder != nil) != true {
					t.Error("the value holds no folder")
				}
				r.got.Release()
				if !arWiped(r.got) || q.store.closed != 1 || !qsClosed(r.got.Session) {
					t.Errorf("after Release: wiped %v, store closed %d, session closed %v", arWiped(r.got), q.store.closed, qsClosed(r.got.Session))
				}
			})
		}
	}
}

// qsCase is one way for the run to fail before its attempt.
type qsCase struct {
	name string
	// only limits the case to a form ("saved", "direct") or to an export ("protected", "plain"); "" is all four.
	only    string
	variant string
	setup   func(t *testing.T, q *qsRig)
	want    qsExpect
	// asked is what happened before the refusal, for a protected export; "-" is not judged.
	asked string
	// opened is how many times the store was opened.
	opened int
	// wrote says that a direct apply got as far as its plan folder, which is then on the disk.
	wrote bool
}

func (c qsCase) applies(saved, protect bool) bool {
	switch c.only {
	case "saved":
		return saved
	case "direct":
		return !saved
	case "protected":
		return protect
	case "plain":
		return !protect
	}
	return true
}

var qsRefused = func(reason string) qsExpect { return qsExpect{exit: 3, reasons: []string{reason}} }
var qsBackend = func(reason string) qsExpect { return qsExpect{exit: 4, reasons: []string{reason}} }

// qsFailures are the ways to fail that nothing is written for, and nothing is asked of a person before the confirmation for
// the first of them.
func qsFailures(t *testing.T) []qsCase {
	other := exporttest.Make(t, func() exporttest.Spec { sp := aoSpec(); sp.Variant = 1; return sp }())
	otherAlgo := exporttest.Make(t, func() exporttest.Spec { sp := aoSpec(); sp.Algorithm = exporttest.Ed25519; return sp }())
	end := func(q *qsRig) { q.t.Helper() }
	_ = end
	short := arAns{pass: "short"}
	cases := []qsCase{
		// the export
		{name: "the export changed by one bit in its first byte", setup: func(t *testing.T, q *qsRig) { q.f.export = qsFlip(q.f.export, 0) }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "the export changed by one bit in its middle", setup: func(t *testing.T, q *qsRig) { q.f.export = qsFlip(q.f.export, len(q.f.export)/2) }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "the export changed by one bit in its last byte", setup: func(t *testing.T, q *qsRig) { q.f.export = qsFlip(q.f.export, len(q.f.export)-1) }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "the export with a byte more", setup: func(t *testing.T, q *qsRig) { q.f.export = append(bytes.Clone(q.f.export), 0) }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "the export with a byte less", setup: func(t *testing.T, q *qsRig) { q.f.export = q.f.export[:len(q.f.export)-1] }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "the export in armour", setup: func(t *testing.T, q *qsRig) { q.f.export = exporttest.Armour(t, q.f.export) }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "another export of the same key", setup: func(t *testing.T, q *qsRig) { q.f.export = qsOther(t, q.arSetup, q.protect) }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "the export of another key", setup: func(t *testing.T, q *qsRig) { q.f.export = other.File }, want: qsRefused(ceremony.ReasonExportChanged)},
		{name: "the export of a key of another algorithm", setup: func(t *testing.T, q *qsRig) { q.f.export = otherAlgo.File }, want: qsRefused(ceremony.ReasonExportChanged)},
		// the wanted files of the bundle as they are now
		{name: "the wanted root file changed", setup: func(t *testing.T, q *qsRig) {
			qsEdit(t, q.arSetup, "want/roots/openpgp.yaml", func(s string) string { return strings.Replace(s, aoUntil, "2028-11-26", 1) })
		}, want: qsRefused(ceremony.ReasonWantedChanged)},
		{name: "the settings changed", setup: func(t *testing.T, q *qsRig) {
			qsEdit(t, q.arSetup, "ritueel.yaml", func(s string) string { return s + "# a comment\n" })
		}, want: qsRefused(ceremony.ReasonWantedChanged)},
		{name: "the wanted users file changed", setup: func(t *testing.T, q *qsRig) {
			qsEdit(t, q.arSetup, "want/openpgp.yaml", func(s string) string { return s + "# a comment\n" })
		}, want: qsRefused(ceremony.ReasonWantedChanged)},
		{name: "the wanted users file removed", setup: func(t *testing.T, q *qsRig) {
			if err := os.Remove(filepath.Join(q.bundleDir(), "want", "openpgp.yaml")); err != nil {
				t.Fatal(err)
			}
		}, want: qsRefused(ceremony.ReasonWantedChanged)},
		{name: "the wanted root file removed", setup: func(t *testing.T, q *qsRig) {
			if err := os.Remove(filepath.Join(q.bundleDir(), "want", "roots", "openpgp.yaml")); err != nil {
				t.Fatal(err)
			}
		}, want: qsExpect{exit: 1}},
		{name: "a request added", setup: func(t *testing.T, q *qsRig) { qsWrite(t, q.arSetup, "requests/two", "x") }, want: qsRefused(ceremony.ReasonPlanDiffers)},
		{name: "a request removed", variant: "requests", setup: func(t *testing.T, q *qsRig) {
			if err := os.Remove(filepath.Join(q.bundleDir(), "requests", "one")); err != nil {
				t.Fatal(err)
			}
		}, want: qsRefused(ceremony.ReasonPlanDiffers)},
		{name: "a request replaced by another", variant: "requests", setup: func(t *testing.T, q *qsRig) {
			if err := os.Rename(filepath.Join(q.bundleDir(), "requests", "one"), filepath.Join(q.bundleDir(), "requests", "two")); err != nil {
				t.Fatal(err)
			}
		}, want: qsRefused(ceremony.ReasonPlanDiffers)},
		{name: "the wanted users file added", variant: "nousers", setup: func(t *testing.T, q *qsRig) {
			qsWrite(t, q.arSetup, "want/openpgp.yaml", "version: 1\nuser_ids:\n"+mgUsers)
		}, want: qsRefused(ceremony.ReasonWantedChanged)},
		// the copies of the plan folder
		{name: "a copy of the settings in the plan folder changed", only: "saved", setup: func(t *testing.T, q *qsRig) {
			qsEdit(t, q.arSetup, "history/"+q.f.plan.Name+"/wanted/ritueel.yaml", func(s string) string { return s + "#" })
		}, want: qsExpect{exit: 1}},
		{name: "a copy of the root file in the plan folder changed", only: "saved", setup: func(t *testing.T, q *qsRig) {
			qsEdit(t, q.arSetup, "history/"+q.f.plan.Name+"/wanted/want/roots/openpgp.yaml", func(s string) string { return strings.Replace(s, aoUntil, "2028-11-26", 1) })
		}, want: qsExpect{exit: 1}},
		{name: "a copy in the plan folder removed", only: "saved", setup: func(t *testing.T, q *qsRig) {
			if err := os.Remove(filepath.Join(qsPlanFolder(q.arSetup), "wanted", "want", "openpgp.yaml")); err != nil {
				t.Fatal(err)
			}
		}, want: qsExpect{exit: 1}},
		{name: "a file added to the plan folder", only: "saved", setup: func(t *testing.T, q *qsRig) {
			qsWrite(t, q.arSetup, "history/"+q.f.plan.Name+"/notes.txt", "x")
		}, want: qsExpect{exit: 1}},
		{name: "the plan of the plan folder changed", only: "saved", setup: func(t *testing.T, q *qsRig) {
			qsEdit(t, q.arSetup, "history/"+q.f.plan.Name+"/plan.json", func(s string) string { return s + " " })
		}, want: qsExpect{exit: 1}},
		// the program, the state of the bundle
		{name: "the program is another version", only: "saved", setup: func(t *testing.T, q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				self := in.Env.Self
				in.Env.Self = func() (p buildinfo.Program, err error) { p, err = self(); p.Version = "v9.9.9"; return }
			}
		}, want: qsRefused(ceremony.ReasonPlanVersion)},
		{name: "the plan was started", only: "saved", setup: func(t *testing.T, q *qsRig) {
			qsWrite(t, q.arSetup, "history/"+q.f.plan.Name+"/attempt.json", "{}")
		}, want: qsRefused(ceremony.ReasonUnfinishedCeremony)},
		{name: "an attempt is open in another folder", setup: func(t *testing.T, q *qsRig) {
			qsWrite(t, q.arSetup, "history/20260101T000000Z-apply/attempt.json", "{}")
		}, want: qsRefused(ceremony.ReasonUnfinishedCeremony)},
		// the clock at the start
		{name: "the clock is a second behind the plan", setup: func(t *testing.T, q *qsRig) { q.now = qsAt(-time.Second) }, want: qsRefused(ceremony.ReasonClockBehind)},
		{name: "the plan is a second older than its age", setup: func(t *testing.T, q *qsRig) { q.now = qsAt(ceremony.MaxAdoptionPlanAge + time.Second) }, want: qsRefused(ceremony.ReasonPlanTooOld)},
		// the key directory
		{name: "the key directory is used by a key file", setup: func(t *testing.T, q *qsRig) {
			if err := os.WriteFile(filepath.Join(q.keyDir, "A.openpgp.key.age"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: qsBackend(ceremony.ReasonKeyExists)},
		{name: "the key directory is used by a removal authorisation", setup: func(t *testing.T, q *qsRig) {
			if err := os.WriteFile(filepath.Join(q.keyDir, "A.removal.jws"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, want: qsBackend(ceremony.ReasonKeyExists)},
		{name: "the key directory is not there", setup: func(t *testing.T, q *qsRig) { q.keyDir = filepath.Join(q.root, "nowhere") }, want: qsBackend(ceremony.ReasonKeyDir)},
		{name: "the key directory is a file", setup: func(t *testing.T, q *qsRig) { q.keyDir = q.export }, want: qsBackend(ceremony.ReasonKeyDir)},
		{name: "the key directory is a link that leads nowhere", setup: func(t *testing.T, q *qsRig) {
			link := filepath.Join(q.root, "link")
			if err := os.Symlink(filepath.Join(q.root, "nowhere"), link); err != nil {
				t.Fatal(err)
			}
			q.keyDir = link
		}, want: qsBackend(ceremony.ReasonKeyDir)},
		{name: "the key directory is the bundle", setup: func(t *testing.T, q *qsRig) { q.keyDir = q.bundleDir() }, want: qsBackend(ceremony.ReasonKeyDir)},
		{name: "the key directory is in the bundle", setup: func(t *testing.T, q *qsRig) {
			q.keyDir = filepath.Join(q.bundleDir(), "want")
		}, want: qsBackend(ceremony.ReasonKeyDir)},
		// the key store
		{name: "the store refuses to open", setup: func(t *testing.T, q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				in.OpenAdoptStore = func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
					return nil, &ceremony.BackendError{Reasons: []string{ceremony.ReasonKeyDir}, Msg: "the store says no"}
				}
			}
		}, want: qsBackend(ceremony.ReasonKeyDir)},
		{name: "the store opens a nil store", setup: func(t *testing.T, q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				in.OpenAdoptStore = func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
					return nil, nil
				}
			}
		}, want: qsExpect{exit: 1}},
		{name: "the store panics when it opens", setup: func(t *testing.T, q *qsRig) {
			q.edit = func(in *ceremony.RunIn) {
				in.OpenAdoptStore = func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
					panic("test: the store fails to open")
				}
			}
		}, want: qsExpect{exit: 1}},
		{name: "the store does not give one new passphrase", setup: func(t *testing.T, q *qsRig) { q.store.notOne = true }, want: qsExpect{exit: 1}, opened: 1},
		// the confirmation
		{name: "the confirmation is a wrong line", setup: func(t *testing.T, q *qsRig) { q.typed = "00000000\n" }, want: qsExpect{exit: 5}, asked: "confirm-read", opened: 1},
		{name: "the confirmation is empty", setup: func(t *testing.T, q *qsRig) { q.typed = "" }, want: qsExpect{exit: 5}, asked: "confirm-read", opened: 1},
		{name: "the confirmation is an empty line", setup: func(t *testing.T, q *qsRig) { q.typed = "\n" }, want: qsExpect{exit: 5}, asked: "confirm-read", opened: 1},
		{name: "the confirmation has no line ending", setup: func(t *testing.T, q *qsRig) { q.typed = q.f.plan.Prefix }, want: qsExpect{exit: 5}, asked: "confirm-read,confirm-read", opened: 1},
		{name: "the confirmation is seven characters", setup: func(t *testing.T, q *qsRig) { q.typed = q.f.plan.Prefix[:7] + "\n" }, want: qsExpect{exit: 5}, asked: "confirm-read", opened: 1},
		{name: "the confirmation is nine characters", setup: func(t *testing.T, q *qsRig) { q.typed = q.f.plan.Prefix + "0\n" }, want: qsExpect{exit: 5}, asked: "confirm-read", opened: 1},
		{name: "the confirmation is declined at a pipe", setup: func(t *testing.T, q *qsRig) { q.term = false }, want: qsExpect{exit: 5}, opened: 1},
		{name: "the flag is a wrong digest", setup: func(t *testing.T, q *qsRig) {
			q.flag = true
			q.edit = func(in *ceremony.RunIn) { in.Confirm.Digest = strings.Repeat("0", 64) }
		}, want: qsExpect{exit: 5}, opened: 1},
		{name: "the flag is the prefix and not the digest", setup: func(t *testing.T, q *qsRig) {
			q.flag = true
			q.edit = func(in *ceremony.RunIn) { in.Confirm.Digest = q.f.plan.Prefix }
		}, want: qsExpect{exit: 5}, opened: 1},
		{name: "the flag is empty", setup: func(t *testing.T, q *qsRig) {
			q.flag = true
			q.edit = func(in *ceremony.RunIn) { in.Confirm.Digest = "" }
		}, want: qsExpect{exit: 5}, opened: 1},
		// the prompts
		{name: "three wrong passphrases of the exported file", only: "protected", setup: func(t *testing.T, q *qsRig) {
			q.src.imports = []arAns{{pass: "wrong one number one"}, {pass: "wrong one number two"}, {pass: "wrong one number three"}}
		}, want: qsBackend(ceremony.ReasonWrongPassphrase), asked: "confirm-read,ask-import,ask-import,ask-import", opened: 1},
		{name: "the new passphrase refused three times", setup: func(t *testing.T, q *qsRig) { q.src.chooses = []arAns{short, short, short} }, want: qsBackend(ceremony.ReasonPassphraseRefused), asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose", opened: 1},
		{name: "the entries of the new passphrase differ three times", setup: func(t *testing.T, q *qsRig) {
			q.src.chooses = []arAns{{err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}}
		}, want: qsBackend(ceremony.ReasonPassphraseRefused), asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose", opened: 1},
		{name: "a source that cannot be asked again is asked once for the export", only: "protected", setup: func(t *testing.T, q *qsRig) {
			q.again = false
			q.src.imports = []arAns{{pass: "wrong one number one"}, {pass: mgExportPass}}
		}, want: qsBackend(ceremony.ReasonWrongPassphrase), asked: "confirm-read,ask-import", opened: 1},
		{name: "a source that cannot be asked again is asked once for the new passphrase", setup: func(t *testing.T, q *qsRig) {
			q.again = false
			q.src.chooses = []arAns{{err: prompt.ErrMismatch}, {pass: mgNewPass}}
		}, want: qsBackend(ceremony.ReasonPassphraseRefused), asked: "confirm-read,ask-import,ask-choose", opened: 1},
		{name: "a source that cannot be read at the exported file", only: "protected", setup: func(t *testing.T, q *qsRig) {
			q.src.imports = []arAns{{err: prompt.ErrRead}}
		}, want: qsExpect{exit: 1}, asked: "confirm-read,ask-import", opened: 1},
		{name: "a source that cannot be read at the new passphrase", setup: func(t *testing.T, q *qsRig) {
			q.src.chooses = []arAns{{err: prompt.ErrRead}}
		}, want: qsExpect{exit: 1}, asked: "confirm-read,ask-import,ask-choose", opened: 1},
		{name: "an interrupt at the exported file", only: "protected", setup: func(t *testing.T, q *qsRig) {
			q.src.imports = []arAns{{err: prompt.ErrInterrupted}, {pass: mgExportPass}}
		}, want: qsExpect{exit: 1}, asked: "confirm-read,ask-import", opened: 1},
		{name: "an interrupt at the new passphrase", setup: func(t *testing.T, q *qsRig) {
			q.src.chooses = []arAns{{err: prompt.ErrInterrupted}, {pass: mgNewPass}}
		}, want: qsExpect{exit: 1}, asked: "confirm-read,ask-import,ask-choose", opened: 1},
		// the clock between the confirmation and the end
		{name: "the plan grows older than its age while the passphrases are typed", setup: func(t *testing.T, q *qsRig) {
			q.src.onAsk = func() { q.now = qsAt(ceremony.MaxAdoptionPlanAge + time.Second) }
		}, want: qsRefused(ceremony.ReasonPlanTooOld), asked: "-", opened: 1},
		{name: "the clock falls behind the plan while the passphrases are typed", setup: func(t *testing.T, q *qsRig) {
			q.src.onAsk = func() { q.now = qsAt(-time.Second) }
		}, want: qsRefused(ceremony.ReasonClockBehind), asked: "-", opened: 1},
		// a bundle that another run changed while the passphrases were typed
		{name: "an attempt appears while the passphrases are typed", setup: func(t *testing.T, q *qsRig) {
			q.external = "20260101T000000Z-apply"
			q.src.afterChoose = func() { qsWrite(t, q.arSetup, "history/20260101T000000Z-apply/attempt.json", "{}") }
		}, want: qsRefused(ceremony.ReasonUnfinishedCeremony), asked: "-", opened: 1, wrote: true},
	}
	return cases
}

// every way to fail leaves the listing as it was (a direct apply: only its plan folder, and only when the run got as far as
// writing it) and lets everything go, in both forms, for a protected and an unprotected export.
func TestQsEveryWayToFailBeforeTheAttemptWritesNothingAndLetsEverythingGo(t *testing.T) {
	for _, c := range qsFailures(t) {
		for _, saved := range []bool{true, false} {
			for _, protect := range []bool{true, false} {
				if !c.applies(saved, protect) {
					continue
				}
				if !protect && c.asked == "" && c.opened == 0 {
					// a refusal before the store is opened and before anything is asked does not look at the export's passphrase
					continue
				}
				t.Run(fmt.Sprintf("%s/saved %v/protected %v", c.name, saved, protect), func(t *testing.T) {
					q := qsNewWith(t, saved, protect, aoUntil, c.variant)
					c.setup(t, q)
					q.snap()
					r := q.run()
					if r.pan != nil {
						t.Fatalf("a panic came through: %v", r.pan)
					}
					if r.err == nil {
						t.Fatal("the run was not refused")
					}
					c.want.check(t, c.name, r.err)
					if c.wrote && !saved {
						q.folderOnly(c.name)
					} else {
						q.nothingWritten(c.name)
					}
					q.released(r, c.name)
					if c.asked != "-" {
						want := c.asked
						if !protect {
							want = qsPlain(want)
						}
						if got := q.ev.all(); got != want {
							t.Errorf("what happened: %q, want %q", got, want)
						}
					}
					if q.opened != c.opened {
						t.Errorf("the store was opened %d times, want %d", q.opened, c.opened)
					}
				})
			}
		}
	}
}

// The key store of a run that was given none is the real one, in the passphrase mode, over the key directory and the session of
// the run: opening it writes nothing, and neither does letting it go, in both forms. A key directory that is a link to a
// folder is either refused or used, and in both cases nothing is written.
func TestQsTheRealKeyStoreIsOpenedOverTheSessionAndWritesNothing(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, viaLink := range []bool{false, true} {
			t.Run(fmt.Sprintf("saved %v link %v", saved, viaLink), func(t *testing.T) {
				q := qsNew(t, saved, true)
				q.edit = func(in *ceremony.RunIn) { in.OpenAdoptStore = nil }
				if viaLink {
					link := filepath.Join(q.root, "keys-link")
					if err := os.Symlink(q.keyDir, link); err != nil {
						t.Fatal(err)
					}
					q.keyDir = link
				}
				q.snap()
				r := q.run()
				if r.err != nil {
					if !viaLink {
						t.Fatalf("the run: %v", r.err)
					}
					q.nothingWritten("a key directory that is a link")
					q.released(r, "a key directory that is a link")
					return
				}
				if r.got.Store == nil || r.got.Store.OneNewPassphrase() != true {
					t.Fatal("the store is not one over a session of one new passphrase")
				}
				check := func(what string) {
					if saved {
						q.nothingWritten(what)
					} else {
						q.folderOnly(what)
					}
				}
				check("a real key store, opened")
				r.got.Release()
				r.got.Release()
				check("a real key store, let go")
				if !arWiped(r.got) || !qsClosed(r.got.Session) {
					t.Error("the value was not let go")
				}
			})
		}
	}
}

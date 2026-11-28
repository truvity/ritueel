package ceremony_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
)

// The run of an adoption up to its attempt: what a person is asked and in which order, what is refused before anything is
// written, and that nothing is written (the plan folder of a direct apply excepted) and everything is let go when the run
// does not go on.

// arFail runs the saved form and fails unless it is refused, with nothing written and everything let go.
func arFail(t *testing.T, s *arSetup, saved bool) (*ceremony.PreparedAdoption, error) {
	t.Helper()
	before := tree(t, s.root)
	p, err := s.prepare(saved)
	if err == nil {
		t.Fatal("the run was not refused")
	}
	sameTree(t, "a refused run", before, tree(t, s.root))
	if got := s.bundle.r.since(s.mark); len(got) != 0 {
		t.Errorf("the bundle was changed: %v", got)
	}
	if s.store.writes != 0 {
		t.Errorf("the store was asked to write %d times", s.store.writes)
	}
	if s.store.closed != s.opened {
		t.Errorf("the store was opened %d times and closed %d", s.opened, s.store.closed)
	}
	if p != nil && p.Verified != nil && !arWiped(p) {
		t.Error("the verified plan was not wiped")
	}
	if p != nil && p.Session != nil {
		if _, serr := p.Session.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose}); serr == nil {
			t.Error("the session was not closed")
		}
	}
	if !pfPrintable(err.Error()) || strings.Contains(err.Error(), "prompt:") || strings.Contains(err.Error(), "software:") || strings.Contains(err.Error(), "passfd:") || strings.Contains(err.Error(), "ceremony:") {
		t.Errorf("the text of the refusal is not plain: %v", err)
	}
	return p, err
}

func TestARunOfAnAdoptionBeforeItsAttemptWritesNothingAndAsksInOrder(t *testing.T) {
	s := arNew(t, true)
	s.writePlanFolder()
	before := tree(t, s.root)
	p, err := s.prepare(true)
	if err != nil {
		t.Fatalf("the run: %v", err)
	}
	defer p.Release()
	sameTree(t, "the run", before, tree(t, s.root))
	if got := s.bundle.r.since(s.mark); len(got) != 0 {
		t.Errorf("the bundle was changed: %v", got)
	}
	// nothing is asked before the confirmation, and the passphrase of the exported file is asked before the new one
	if got := s.ev.all(); got != "confirm-read,ask-import,ask-choose" {
		t.Errorf("the order of what happened: %s", got)
	}
	if s.opened != 1 || s.store.writes != 0 || s.store.closed != 0 {
		t.Errorf("the store: opened %d, asked to write %d, closed %d", s.opened, s.store.writes, s.store.closed)
	}
	// what the rest of the run needs
	if p.Verified == nil || p.Store == nil || p.Session == nil || p.Folder == nil || p.Plan() == nil || p.Plan().SHA256 != s.f.plan.SHA256 {
		t.Fatalf("the value: %+v", p)
	}
	if p.Confirmed != s.f.plan.Prefix || p.ConfirmedAt == "" {
		t.Errorf("confirmed %q at %q", p.Confirmed, p.ConfirmedAt)
	}
	// the session remembers both passphrases, so that the make step asks nobody
	ctx := context.Background()
	imp, err := p.Session.Passphrase(ctx, software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Import})
	if err != nil || string(imp) != mgExportPass {
		t.Errorf("the session and the passphrase of the exported file: %v", err)
	}
	ch, err := p.Session.Passphrase(ctx, software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose})
	if err != nil || string(ch) != mgNewPass {
		t.Errorf("the session and the new passphrase: %v", err)
	}
	if got := s.ev.all(); got != "confirm-read,ask-import,ask-choose" {
		t.Errorf("the session asked the source again: %s", got)
	}
	// the plan was shown before it was confirmed
	if out := s.console.String(); !strings.Contains(out, s.f.plan.SHA256) || !strings.Contains(out, "confirmed by typing") {
		t.Errorf("the console: %s", out)
	}
	// release lets everything go, once
	p.Release()
	p.Release()
	if !arWiped(p) || s.store.closed != 1 {
		t.Errorf("after the release: wiped %v, store closed %d", arWiped(p), s.store.closed)
	}
	if _, err := p.Session.Passphrase(ctx, software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose}); err == nil {
		t.Error("the session was not closed")
	}
}

func TestARunOfAnAdoptionOfAnExportThatIsNotProtectedAsksNoPassphraseForIt(t *testing.T) {
	s := arNew(t, false)
	s.flag = true
	s.writePlanFolder()
	p, err := s.prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	if got := s.ev.all(); got != "ask-choose" || p.Confirmed != s.f.plan.SHA256 {
		t.Errorf("the order %s, confirmed %q", got, p.Confirmed)
	}
}

func TestADirectApplyOfAnAdoptionWritesTheFolderOfThePlanAndNothingElse(t *testing.T) {
	s := arNew(t, true)
	before := tree(t, s.root)
	p, err := s.prepare(false)
	if err != nil {
		t.Fatalf("the run: %v", err)
	}
	defer p.Release()
	after := tree(t, s.root)
	for k := range before {
		if after[k] != before[k] {
			t.Errorf("%s changed", k)
		}
	}
	prefix := "ca/history/" + s.f.plan.Name
	added := 0
	for k := range after {
		if _, had := before[k]; had {
			continue
		}
		added++
		if k != "ca/history" && !strings.HasPrefix(k, prefix) {
			t.Errorf("a file that is not of the folder of the plan was written: %s", k)
		}
	}
	if added == 0 || after[prefix+"/plan.json"] == "" || after[prefix+"/attempt.json"] != "" {
		t.Errorf("the plan folder: %d entries, plan.json %q, attempt.json %q", added, after[prefix+"/plan.json"], after[prefix+"/attempt.json"])
	}
	if got := s.ev.all(); got != "confirm-read,ask-import,ask-choose" {
		t.Errorf("the order: %s", got)
	}
}

func TestARunOfAnAdoptionIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	type refusal struct {
		code string
		kind string // refused, backend or failure
	}
	wantReason := func(t *testing.T, err error, r refusal) {
		t.Helper()
		var ref *ceremony.RefusedError
		var be *ceremony.BackendError
		switch {
		case r.kind == "refused" && errors.As(err, &ref):
			if len(ref.Reasons) != 1 || ref.Reasons[0] != r.code {
				t.Errorf("reasons %v, want %s", ref.Reasons, r.code)
			}
		case r.kind == "backend" && errors.As(err, &be):
			if len(be.Reasons) != 1 || be.Reasons[0] != r.code {
				t.Errorf("reasons %v, want %s", be.Reasons, r.code)
			}
		default:
			t.Errorf("err = %v (%s), want a %s refusal %s", err, pfKind(err), r.kind, r.code)
		}
	}
	other := exporttest.Make(t, func() exporttest.Spec { sp := aoSpec(); sp.Variant = 1; return sp }())
	cases := map[string]struct {
		saved  bool
		setup  func(s *arSetup)
		want   refusal
		asked  string // what happened before the refusal
		opened int
	}{
		"the export was swapped": {true, func(s *arSetup) { s.f.export = other.File }, refusal{ceremony.ReasonExportChanged, "refused"}, "", 0},
		"a wanted file of the bundle changed since the plan": {true, func(s *arSetup) {
			p := filepath.Join(s.bundleDir(), "want", "roots", "openpgp.yaml")
			b, _ := os.ReadFile(p)
			if err := os.WriteFile(p, []byte(strings.Replace(string(b), aoUntil, "2028-11-26", 1)), 0o644); err != nil {
				t.Fatal(err)
			}
		}, refusal{ceremony.ReasonWantedChanged, "refused"}, "", 0},
		"a wanted file of the bundle was removed since the plan": {true, func(s *arSetup) {
			if err := os.Remove(filepath.Join(s.bundleDir(), "want", "openpgp.yaml")); err != nil {
				t.Fatal(err)
			}
		}, refusal{ceremony.ReasonWantedChanged, "refused"}, "", 0},
		"a copy that the caller holds is not the live file": {false, func(s *arSetup) {
			s.f.files["ritueel.yaml"] += "# a comment\n"
		}, refusal{ceremony.ReasonWantedChanged, "refused"}, "", 0},
		"the clock is behind the plan": {true, func(s *arSetup) { s.now = aoClock.Add(-time.Minute) }, refusal{ceremony.ReasonClockBehind, "refused"}, "", 0},
		"the plan is too old":          {true, func(s *arSetup) { s.now = aoClock.Add(ceremony.MaxAdoptionPlanAge + time.Hour) }, refusal{ceremony.ReasonPlanTooOld, "refused"}, "", 0},
		"the key directory was used": {true, func(s *arSetup) {
			if err := os.WriteFile(filepath.Join(s.keyDir, "A.openpgp.key.age"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, refusal{ceremony.ReasonKeyExists, "backend"}, "", 0},
		"the key directory is not there":      {true, func(s *arSetup) { s.keyDir = filepath.Join(s.root, "nowhere") }, refusal{ceremony.ReasonKeyDir, "backend"}, "", 0},
		"a typed line that is not the digest": {true, func(s *arSetup) { s.typed = "00000000\n" }, refusal{}, "confirm-read", 1},
		"standard input is not a terminal":    {true, func(s *arSetup) { s.term = false }, refusal{}, "", 1},
		"three wrong passphrases of the exported file": {true, func(s *arSetup) {
			s.src.imports = []arAns{{pass: "wrong one number one"}, {pass: "wrong one number two"}, {pass: "wrong one number three"}}
		}, refusal{ceremony.ReasonWrongPassphrase, "backend"}, "confirm-read,ask-import,ask-import,ask-import", 1},
		"a wrong passphrase of the exported file asked of a source that cannot be asked again": {true, func(s *arSetup) {
			s.again = false
			s.src.imports = []arAns{{pass: "wrong one number one"}, {pass: mgExportPass}}
		}, refusal{ceremony.ReasonWrongPassphrase, "backend"}, "confirm-read,ask-import", 1},
		"an empty passphrase of the exported file three times": {true, func(s *arSetup) {
			s.src.imports = []arAns{{pass: ""}, {pass: ""}, {pass: ""}}
		}, refusal{ceremony.ReasonWrongPassphrase, "backend"}, "confirm-read,ask-import,ask-import,ask-import", 1},
		"the two entries of the new passphrase differ three times": {true, func(s *arSetup) {
			s.src.chooses = []arAns{{err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}}
		}, refusal{ceremony.ReasonPassphraseRefused, "backend"}, "confirm-read,ask-import,ask-choose,ask-choose,ask-choose", 1},
		"a new passphrase that the rules refuse three times": {true, func(s *arSetup) {
			s.src.chooses = []arAns{{pass: "short"}, {pass: "short"}, {pass: "short"}}
		}, refusal{ceremony.ReasonPassphraseRefused, "backend"}, "confirm-read,ask-import,ask-choose,ask-choose,ask-choose", 1},
		"a mismatch of a source that cannot be asked again": {true, func(s *arSetup) {
			s.again = false
			s.src.chooses = []arAns{{err: prompt.ErrMismatch}, {pass: mgNewPass}}
		}, refusal{ceremony.ReasonPassphraseRefused, "backend"}, "confirm-read,ask-import,ask-choose", 1},
		"an interrupt at the passphrase of the exported file": {true, func(s *arSetup) {
			s.src.imports = []arAns{{err: prompt.ErrInterrupted}, {pass: mgExportPass}}
		}, refusal{"", "failure"}, "confirm-read,ask-import", 1},
		"an interrupt at the new passphrase": {true, func(s *arSetup) {
			s.src.chooses = []arAns{{err: prompt.ErrInterrupted}, {pass: mgNewPass}}
		}, refusal{"", "failure"}, "confirm-read,ask-import,ask-choose", 1},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := arNew(t, true)
			c.setup(s)
			if c.saved {
				s.writePlanFolder()
			}
			p, err := arFail(t, s, c.saved)
			if c.want.code != "" {
				wantReason(t, err, c.want)
			}
			if got := s.ev.all(); got != c.asked {
				t.Errorf("what happened: %q, want %q", got, c.asked)
			}
			if s.opened != c.opened {
				t.Errorf("the store was opened %d times, want %d", s.opened, c.opened)
			}
			if strings.Contains(name, "typed line") || strings.Contains(name, "not a terminal") {
				if !errors.Is(err, ceremony.ErrNotConfirmed) {
					t.Errorf("err = %v, want not confirmed", err)
				}
			}
			if strings.Contains(name, "interrupt") && !errors.Is(err, prompt.ErrInterrupted) {
				t.Errorf("err = %v, want the interrupt", err)
			}
			_ = p
		})
	}
}

func TestACopyOfAWantedFileInThePlanFolderThatChangedIsRefused(t *testing.T) {
	s := arNew(t, true)
	s.writePlanFolder()
	p := filepath.Join(s.bundleDir(), "history", s.f.plan.Name, "wanted", "ritueel.yaml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(b, '#'), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = arFail(t, s, true)
	if err == nil || s.ev.all() != "" {
		t.Errorf("err = %v, what happened %q", err, s.ev.all())
	}
}

func TestThePassphraseOfTheExportedFileIsAskedAgainAfterAWrongOne(t *testing.T) {
	s := arNew(t, true)
	s.src.imports = []arAns{{pass: "wrong one number one"}, {pass: mgExportPass}}
	s.writePlanFolder()
	p, err := s.prepare(true)
	if err != nil {
		t.Fatalf("the run: %v", err)
	}
	defer p.Release()
	if got := s.ev.all(); got != "confirm-read,ask-import,ask-import,ask-choose" {
		t.Errorf("the order: %s", got)
	}
	if !strings.Contains(s.console.String(), "2 tries left") {
		t.Errorf("the person was not told: %s", s.console.String())
	}
	// the wrong passphrase was forgotten, and the right one is what the session holds
	imp, err := p.Session.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Import})
	if err != nil || string(imp) != mgExportPass {
		t.Errorf("the session holds another passphrase: %v", err)
	}
}

func TestTheNewPassphraseIsAskedAgainAfterEntriesThatDifferOrAreRefused(t *testing.T) {
	for name, first := range map[string]arAns{
		"two entries that differ": {err: prompt.ErrMismatch},
		"a refused passphrase":    {pass: "short"},
	} {
		t.Run(name, func(t *testing.T) {
			s := arNew(t, true)
			s.src.chooses = []arAns{first, {pass: mgNewPass}}
			s.writePlanFolder()
			p, err := s.prepare(true)
			if err != nil {
				t.Fatalf("the run: %v", err)
			}
			defer p.Release()
			if got := s.ev.all(); got != "confirm-read,ask-import,ask-choose,ask-choose" {
				t.Errorf("the order: %s", got)
			}
			ch, err := p.Session.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose})
			if err != nil || string(ch) != mgNewPass {
				t.Errorf("the session: %v", err)
			}
		})
	}
}

func TestTheRunOfAnAdoptionRefusesWhatItCannotRunWithBeforeAnythingIsRead(t *testing.T) {
	s := arNew(t, true)
	s.writePlanFolder()
	for name, edit := range map[string]func(in *ceremony.RunIn){
		"no exported file":           func(in *ceremony.RunIn) { in.Export = nil },
		"no source of passphrases":   func(in *ceremony.RunIn) { in.Passphrases = nil },
		"a plan that is no adoption": func(in *ceremony.RunIn) { in.Plan = pfPlan(t, pfFiles()) },
	} {
		in := s.in(true)
		edit(&in)
		before := tree(t, s.root)
		p, err := ceremony.PrepareAdoption(context.Background(), in)
		if err == nil {
			t.Errorf("%s: the run was not refused", name)
		}
		_ = p
		sameTree(t, name, before, tree(t, s.root))
	}
	if got := s.ev.all(); got != "" {
		t.Errorf("something was asked: %s", got)
	}
}

// Another run that wrote into the bundle while the person typed the passphrases is found by the last judgement of the
// state, before the attempt: a saved plan writes nothing and says so, and a direct apply says that it wrote its plan folder.
func TestABundleThatChangedWhilePassphrasesWereTypedIsRefusedBeforeTheAttempt(t *testing.T) {
	for _, saved := range []bool{true, false} {
		s := arNew(t, true)
		if saved {
			s.writePlanFolder()
		}
		other := filepath.Join(s.bundleDir(), "history", "20260101T000000Z-apply")
		s.src.afterChoose = func() {
			if err := os.MkdirAll(other, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "attempt.json"), []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		p, err := s.prepare(saved)
		var ref *ceremony.RefusedError
		if !errors.As(err, &ref) {
			t.Errorf("saved %v: err = %v (%s)", saved, err, pfKind(err))
			continue
		}
		if got := strings.Contains(err.Error(), "wrote the plan folder"); got == saved {
			t.Errorf("saved %v: the words about the plan folder: %v", saved, err)
		}
		if !arWiped(p) || s.store.closed != 1 || s.store.writes != 0 {
			t.Errorf("saved %v: wiped %v, store closed %d, writes %d", saved, arWiped(p), s.store.closed, s.store.writes)
		}
	}
}

// What the person is told at the prompts, and the class of each refusal.
func TestWhatAPersonIsToldAtThePromptsAndTheReasonOfEachRefusal(t *testing.T) {
	short := arAns{pass: "short"}
	cases := map[string]struct {
		setup  func(s *arSetup)
		reason string // the reason of a refusal of the key store class, or "" for a plain failure
		words  []string
		cause  error
	}{
		"the new passphrase refused by the rules three times": {func(s *arSetup) { s.src.chooses = []arAns{short, short, short} },
			ceremony.ReasonPassphraseRefused, []string{"the new passphrase is not accepted: the passphrase is shorter than 15 characters"}, nil},
		"the two entries of the new passphrase differ three times": {func(s *arSetup) {
			s.src.chooses = []arAns{{err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}, {err: prompt.ErrMismatch}}
		}, ceremony.ReasonPassphraseRefused, []string{"the two entries of the new passphrase differ"}, nil},
		"the passphrase of the exported file refused by the rules": {func(s *arSetup) {
			s.src.imports = []arAns{{pass: ""}, {pass: ""}, {pass: ""}}
		}, ceremony.ReasonWrongPassphrase, []string{"that passphrase is not accepted: the passphrase of the exported file is empty"}, nil},
		"a wrong passphrase of the exported file": {func(s *arSetup) {
			s.src.imports = []arAns{{pass: "wrong one number one"}, {pass: "wrong one number two"}, {pass: "wrong one number three"}}
		}, ceremony.ReasonWrongPassphrase, []string{"that passphrase did not open the exported file"}, nil},
		"a descriptor that does not follow its protocol, at the exported file": {func(s *arSetup) {
			s.src.imports = []arAns{{err: passfd.ErrProtocol}}
		}, "", []string{"could not be read from its source"}, passfd.ErrProtocol},
		"a descriptor that does not follow its protocol, at the new passphrase": {func(s *arSetup) {
			s.src.chooses = []arAns{{err: passfd.ErrProtocol}}
		}, "", []string{"could not be read from its source"}, passfd.ErrProtocol},
		"a descriptor that gave nothing in time": {func(s *arSetup) { s.src.imports = []arAns{{err: passfd.ErrTimeout}} }, "", []string{"could not be read from its source"}, passfd.ErrTimeout},
		"a terminal that cannot be read":         {func(s *arSetup) { s.src.chooses = []arAns{{err: prompt.ErrRead}} }, "", []string{"could not be read from its source"}, prompt.ErrRead},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := arNew(t, true)
			c.setup(s)
			s.writePlanFolder()
			_, err := arFail(t, s, true)
			var be *ceremony.BackendError
			switch {
			case c.reason != "":
				if !errors.As(err, &be) || len(be.Reasons) != 1 || be.Reasons[0] != c.reason {
					t.Errorf("err = %v (%s), want the refusal %s", err, pfKind(err), c.reason)
				}
			case errors.As(err, &be) || errors.As(err, new(*ceremony.RefusedError)):
				t.Errorf("a fault of the source is a refusal: %v", err)
			}
			for _, w := range c.words {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the text lacks %q: %v", w, err)
				}
			}
			if c.cause != nil && !errors.Is(err, c.cause) {
				t.Errorf("the cause is lost: %v", err)
			}
			if c.reason == ceremony.ReasonWrongPassphrase && strings.Contains(name, "source") {
				t.Error("a fault of the source is wrong-passphrase")
			}
		})
	}
}

// The make step's own refusals before it writes are found before the attempt, with the reason and the exit code that the
// verification gives for the same fault.
func TestAClockThatPassesTheAgeOrTheEndOfTheKeyAtThePromptsIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	for name, c := range map[string]struct {
		until string
		now   time.Time
		code  string
	}{
		"the plan grows older than a day": {aoUntil, aoClock.Add(ceremony.MaxAdoptionPlanAge + time.Hour), ceremony.ReasonPlanTooOld},
		"the end of the key passes":       {"2026-11-27", time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC), ceremony.ReasonExpiryPassed},
	} {
		for _, saved := range []bool{true, false} {
			s := arNewUntil(t, true, c.until)
			if saved {
				s.writePlanFolder()
			}
			s.src.afterChoose = func() { s.now = c.now }
			_, err := arFail(t, s, saved)
			var ref *ceremony.RefusedError
			if !errors.As(err, &ref) || len(ref.Reasons) != 1 || ref.Reasons[0] != c.code {
				t.Errorf("%s (saved %v): err = %v (%s), want %s", name, saved, err, pfKind(err), c.code)
			}
			if got := s.ev.all(); got != "confirm-read,ask-import,ask-choose" {
				t.Errorf("%s: what happened: %s", name, got)
			}
		}
	}
}

func TestAStoreThatDoesNotGiveOneNewPassphraseIsRefusedWhenItIsOpened(t *testing.T) {
	s := arNew(t, true)
	s.store.notOne = true
	s.writePlanFolder()
	_, err := arFail(t, s, true)
	var me *ceremony.MakeError
	if !errors.As(err, &me) || !strings.Contains(err.Error(), "one new passphrase") {
		t.Errorf("err = %v (%s)", err, pfKind(err))
	}
	if got := s.ev.all(); got != "" || strings.Contains(s.console.String(), s.f.plan.SHA256) {
		t.Errorf("something was asked or shown before the refusal: %q", got)
	}
}

// A panic of the source or of a seam lets everything go, and the secret of the export is wiped.
func TestAPanicAtThePromptsReleasesWhatTheRunHolds(t *testing.T) {
	s := arNew(t, false)
	s.writePlanFolder()
	s.src.onAsk = func() { panic("test: the source fails") }
	q := ceremony.NewPreparation(context.Background(), s.in(true))
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not come through")
			}
		}()
		_, _ = q.Run()
	}()
	h := q.Held()
	if h == nil || !arWiped(h) || s.store.closed != 1 {
		t.Errorf("held %v, wiped %v, store closed %d", h != nil, arWiped(h), s.store.closed)
	}
	if _, err := h.Session.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose}); err == nil {
		t.Error("the session was not closed")
	}
}

func TestTheTimeOfTheConfirmationIsTakenAtTheConfirmationAndNotAfterThePrompts(t *testing.T) {
	s := arNew(t, true)
	s.writePlanFolder()
	s.src.onAsk = func() { s.now = s.now.Add(5 * time.Minute) }
	p, err := s.prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	if want := "2026-11-26T12:10:00Z"; p.ConfirmedAt != want {
		t.Errorf("ConfirmedAt = %q, want %q", p.ConfirmedAt, want)
	}
}

func TestThePlanInUseIsANewCopyOfTheVerifiedPlanOnEveryCall(t *testing.T) {
	s := arNew(t, true)
	s.writePlanFolder()
	p, err := s.prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()
	a := p.Plan()
	a.JSON[0] ^= 1
	a.Adoption.Label = "Z"
	b := p.Plan()
	if b.JSON[0] == a.JSON[0] || b.Adoption.Label != "A" || b.SHA256 != s.f.plan.SHA256 {
		t.Error("a change of the plan that was returned reached the next one")
	}
}

// arFdReader is a descriptor for the source of passphrases of a script: each call of the reader does what the next step says.
type arFdReader struct {
	steps []func(p []byte) (int, error)
}

func (r *arFdReader) ReadWithin(p []byte, _ time.Duration) (int, time.Duration, error) {
	if len(r.steps) == 0 {
		return 0, 0, io.EOF
	}
	step := r.steps[0]
	if len(r.steps) > 1 {
		r.steps = r.steps[1:]
	}
	n, err := step(p)
	return n, 0, err
}

// The four faults of a descriptor wrap the sentinel of the rules of a passphrase, and are faults of the source: told apart
// from a rule's own sentence, they get the plain words of a source and never wrong-passphrase or passphrase-refused.
func TestAFaultOfTheDescriptorIsAFaultOfTheSourceAtBothPrompts(t *testing.T) {
	failed := errors.New("test: the descriptor failed")
	lines := func(protected bool) []byte {
		if protected {
			return []byte(mgExportPass + "\n" + mgNewPass + "\n")
		}
		return []byte("\n" + mgNewPass + "\n")
	}
	faults := map[string]func(protected bool) passfd.Reader{
		"no descriptor": func(bool) passfd.Reader { return nil },
		"a descriptor that gives nothing": func(bool) passfd.Reader {
			return &arFdReader{steps: []func([]byte) (int, error){func([]byte) (int, error) { return 0, nil }}}
		},
		"a descriptor that cannot be read": func(bool) passfd.Reader {
			return &arFdReader{steps: []func([]byte) (int, error){func([]byte) (int, error) { return 0, failed }}}
		},
		"a descriptor that cannot be read after the lines": func(protected bool) passfd.Reader {
			return &arFdReader{steps: []func([]byte) (int, error){
				func(p []byte) (int, error) { return copy(p, lines(protected)), nil },
				func([]byte) (int, error) { return 0, failed },
			}}
		},
	}
	for name, mk := range faults {
		for _, protected := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				s := arNew(t, protected)
				s.alt = passfd.ForAdoption(mk(protected), protected)
				s.again = false
				s.writePlanFolder()
				_, err := arFail(t, s, true)
				var be *ceremony.BackendError
				var ref *ceremony.RefusedError
				if errors.As(err, &be) || errors.As(err, &ref) {
					t.Fatalf("a fault of the source is a refusal: %v", err)
				}
				for _, w := range []string{"could not be read from its source", "nothing was written"} {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("the text lacks %q: %v", w, err)
					}
				}
				for _, w := range []string{"rules", "wrong", "not accepted", "damaged"} {
					if strings.Contains(err.Error(), w) {
						t.Errorf("the text says %q of a fault of the source: %v", w, err)
					}
				}
				if !errors.Is(err, software.ErrPassphrase) {
					t.Errorf("the cause is lost: %v", err)
				}
			})
		}
	}
}

// B1: a descriptor is read and judged whole at its first ask. A rule fault of its second line, the new passphrase, comes up at the
// prompt of the passphrase of the exported file and is the refusal of the NEW passphrase; a rule fault of the first line stays with the
// export; a descriptor that ends early or cannot be read is a fault of the source.
func TestTheRuleFaultOfTheNewPassphraseOnTheDescriptorIsTheRefusalOfTheNewPassphraseAtEitherPrompt(t *testing.T) {
	text := func(lines ...string) passfd.Reader {
		return passfd.FromReader(strings.NewReader(strings.Join(lines, "\n")))
	}
	cases := map[string]struct {
		protected bool
		reader    passfd.Reader
		reason    string // "" for a fault of the source
		words     string
	}{
		"the export right and the new passphrase too short, at the prompt of the export": {true, text(mgExportPass, "short", ""), ceremony.ReasonPassphraseRefused,
			"the new passphrase is not accepted: the passphrase is shorter than 15 characters"},
		"the export not protected and the new passphrase too short": {false, text("", "short", ""), ceremony.ReasonPassphraseRefused,
			"the new passphrase is not accepted: the passphrase is shorter than 15 characters"},
		"the export's own line empty": {true, text("", mgNewPass, ""), ceremony.ReasonWrongPassphrase,
			"that passphrase is not accepted: the passphrase of the exported file is empty"},
		"a descriptor that ends after the first line": {true, text(mgExportPass, ""), "", "could not be read from its source"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := arNew(t, c.protected)
			s.alt = passfd.ForAdoption(c.reader, c.protected)
			s.again = false
			s.writePlanFolder()
			_, err := arFail(t, s, true)
			var be *ceremony.BackendError
			if c.reason == "" {
				if errors.As(err, &be) {
					t.Fatalf("a fault of the source is a refusal: %v", err)
				}
			} else if !errors.As(err, &be) || be.Reasons[0] != c.reason {
				t.Fatalf("err = %v (%s), want %s", err, pfKind(err), c.reason)
			}
			if !strings.Contains(err.Error(), c.words) {
				t.Errorf("the text lacks %q: %v", c.words, err)
			}
		})
	}
}

// B2: the texts of the key directory and of a store that panics have no package name.
func TestTheKeyDirectoryAndAStoreThatPanicsAreShownInPlainWords(t *testing.T) {
	s := arNew(t, true)
	s.keyDir = filepath.Join(s.root, "nowhere")
	s.writePlanFolder()
	_, err := arFail(t, s, true)
	var be *ceremony.BackendError
	if !errors.As(err, &be) || be.Reasons[0] != ceremony.ReasonKeyDir || strings.Contains(err.Error(), "keydir:") || !strings.HasPrefix(err.Error(), "the key directory is refused") {
		t.Errorf("a key directory that is not there: %v", err)
	}
	s = arNew(t, true)
	s.writePlanFolder()
	in := s.in(true)
	in.OpenAdoptStore = func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
		panic("test: the store panics")
	}
	_, err = ceremony.PrepareAdoption(context.Background(), in)
	if err == nil || strings.Contains(err.Error(), "ceremony:") || !strings.Contains(err.Error(), "the key store failed in an unexpected way; nothing was written") {
		t.Errorf("a store that panics: %v", err)
	}
}

// B3: a store whose Close panics still lets the verified value be wiped and the session be cleared and closed, and the panic is passed on after.
func TestAStoreThatPanicsWhenItIsClosedLeavesNothingOpen(t *testing.T) {
	s := arNew(t, true)
	s.writePlanFolder()
	s.store.closePanics = true
	p, err := s.prepare(true)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic of the store was swallowed")
			}
		}()
		p.Release()
	}()
	if !arWiped(p) {
		t.Error("the verified plan was not wiped")
	}
	if _, serr := p.Session.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose}); serr == nil {
		t.Error("the session was not closed")
	}
	p.Release() // a second release does nothing
}

// B4: the end of the key of a saved plan is the same refusal at the start of the run as at any later look.
func TestTheEndOfTheKeyOfASavedPlanIsTheSameRefusalAtTheStartOfTheRun(t *testing.T) {
	s := arNewUntil(t, true, "2026-11-27")
	s.writePlanFolder()
	s.now = time.Date(2026, 11, 27, 1, 0, 0, 0, time.UTC)
	_, err := arFail(t, s, true)
	var ref *ceremony.RefusedError
	if !errors.As(err, &ref) || ref.Reasons[0] != ceremony.ReasonExpiryPassed {
		t.Fatalf("err = %v (%s)", err, pfKind(err))
	}
	if got := s.ev.all(); got != "" {
		t.Errorf("something was asked or shown: %q", got)
	}
}

// B5: bytes of the wanted files that the caller changes while a person types do not stop the direct form at the writing of the plan folder.
func TestTheWantedBytesThatTheCallerChangesWhilePassphrasesAreTypedAreNotUsed(t *testing.T) {
	s := arNew(t, true)
	in := s.in(false)
	wantedFiles := in.Wanted
	s.src.afterChoose = func() {
		for _, f := range wantedFiles {
			f.Data[0] ^= 1
		}
	}
	p, err := ceremony.PrepareAdoption(context.Background(), in)
	if err != nil {
		t.Fatalf("the run: %v", err)
	}
	defer p.Release()
}

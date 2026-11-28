package ceremony_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
)

// B and C: how often and in which order a person is asked, and what a person is told when a passphrase fails.

// qsModel is what the run must ask, from the answers of a person: for each role the try at which the right answer comes (0
// is never) and the number of tries that the source allows.
type qsModel struct {
	protect bool
	again   bool
	impAt   int
	chAt    int
}

// outcome says the events and the end that the model gives.
func (m qsModel) outcome() (events string, reason string) {
	n := 1
	if m.again {
		n = maxTries
	}
	ev := []string{"confirm-read"}
	if m.protect {
		ok := false
		for i := 1; i <= n && !ok; i++ {
			ev = append(ev, "ask-import")
			ok = m.impAt == i
		}
		if !ok {
			return strings.Join(ev, ","), ceremony.ReasonWrongPassphrase
		}
	}
	ok := false
	for i := 1; i <= n && !ok; i++ {
		ev = append(ev, "ask-choose")
		ok = m.chAt == i
	}
	if !ok {
		return strings.Join(ev, ","), ceremony.ReasonPassphraseRefused
	}
	return strings.Join(ev, ","), ""
}

// maxTries is the number of tries that the run allows a source that can be asked again.
const maxTries = 3

// qsAnswers makes the answers of a person: wrong ones (of a kind) until the try that is right, or only wrong ones.
func qsAnswers(at int, wrong arAns, right arAns) []arAns {
	var out []arAns
	for i := 1; i < at; i++ {
		out = append(out, wrong)
	}
	if at == 0 {
		return append(out, wrong, wrong, wrong, wrong, wrong)
	}
	return append(out, right)
}

// The order and the count of the asks, over the export that is protected or not, the source that can be asked again or not, the
// try at which each passphrase is right, and the kind of the wrong ones.
func TestQsTheAsksAreInOrderAndAtMostThreeAndOneForASourceThatCannotBeAskedAgain(t *testing.T) {
	impWrong := map[string]arAns{"a wrong passphrase": {pass: "wrong passphrase of the export"}, "an empty passphrase": {pass: ""}}
	chWrong := map[string]arAns{"entries that differ": {err: prompt.ErrMismatch}, "a short passphrase": {pass: "short"}}
	for _, protect := range []bool{true, false} {
		for _, again := range []bool{true, false} {
			for impAt := 0; impAt <= 3; impAt++ {
				for chAt := 0; chAt <= 3; chAt++ {
					if !protect && impAt != 1 {
						continue
					}
					if impAt == 0 && chAt > 1 {
						continue
					}
					for _, ik := range []string{"a wrong passphrase", "an empty passphrase"} {
						for _, ck := range []string{"entries that differ", "a short passphrase"} {
							if (impAt <= 1 && ik != "a wrong passphrase") || (chAt <= 1 && ck != "entries that differ") {
								continue
							}
							m := qsModel{protect, again, impAt, chAt}
							name := fmt.Sprintf("protected %v again %v export right at %d (%s) new right at %d (%s)", protect, again, impAt, ik, chAt, ck)
							t.Run(name, func(t *testing.T) {
								q := qsNew(t, true, protect)
								q.again = again
								if protect {
									q.src.imports = qsAnswers(impAt, impWrong[ik], arAns{pass: mgExportPass})
								}
								q.src.chooses = qsAnswers(chAt, chWrong[ck], arAns{pass: mgNewPass})
								wantEvents, wantReason := m.outcome()
								q.snap()
								r := q.run()
								if got := q.ev.all(); got != wantEvents {
									t.Errorf("what happened: %s, want %s", got, wantEvents)
								}
								// the tries that were told as left: one line for each try that was followed by another
								lines := strings.Count(q.console.String(), " left\n")
								wantLines := qsRetryLines(wantEvents)
								if lines != wantLines {
									t.Errorf("%d lines that tell the tries that are left, want %d:\n%s", lines, wantLines, q.console.String())
								}
								if wantReason != "" {
									qsBackend(wantReason).check(t, name, r.err)
									q.nothingWritten(name)
									q.released(r, name)
									return
								}
								if r.err != nil {
									t.Fatalf("the run: %v", r.err)
								}
								defer r.got.Release()
								// the session answers both roles from memory, and the right passphrases are what it holds
								ctx := context.Background()
								if protect {
									imp, err := r.got.Session.Passphrase(ctx, software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Import})
									if err != nil || string(imp) != mgExportPass {
										t.Errorf("the session and the exported file: %v", err)
									}
								}
								for _, role := range []software.Role{software.Choose, software.KeyFile} {
									pass, err := r.got.Session.Passphrase(ctx, software.Purpose{Label: "A", File: software.FileOpenPGP, Role: role})
									if err != nil || string(pass) != mgNewPass {
										t.Errorf("the session and the role %v: %v", role, err)
									}
								}
								if got := q.ev.all(); got != wantEvents {
									t.Errorf("the session asked the source again: %s, want %s", got, wantEvents)
								}
							})
						}
					}
				}
			}
		}
	}
}

// qsRetryLines is the number of lines that tell the tries that are left: one for each ask that was followed by another of
// the same role.
func qsRetryLines(events string) int {
	n := 0
	for _, role := range []string{"ask-import", "ask-choose"} {
		if asks := strings.Count(events, role); asks > 0 {
			n += asks - 1
		}
	}
	return n
}

// Nothing is asked before the confirmation: whatever the answer to the confirmation is, no source is asked.
func TestQsNothingIsAskedBeforeTheConfirmation(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, typed := range []string{"", "\n", "00000000\n", "zzzzzzzz\n", strings.Repeat("a", 100) + "\n"} {
			q := qsNew(t, saved, true)
			q.typed = typed
			r := q.run()
			if r.err == nil {
				t.Fatalf("typed %q: the run went on", typed)
			}
			if strings.Contains(q.ev.all(), "ask-") {
				t.Errorf("typed %q: something was asked: %s", typed, q.ev.all())
			}
			if q.console.Len() == 0 || !strings.Contains(q.console.String(), q.f.plan.SHA256) {
				t.Errorf("typed %q: the plan was not shown before it was asked for", typed)
			}
		}
	}
}

// after a wrong passphrase of the exported file the session has forgotten it: the next ask reaches the source, and the
// wrong passphrase is never given back.
func TestQsAWrongPassphraseOfTheExportedFileIsForgottenAtOnce(t *testing.T) {
	q := qsNew(t, true, true)
	q.src.imports = []arAns{{pass: "wrong one number one"}, {pass: "wrong one number two"}, {pass: mgExportPass}}
	r := q.run()
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.got.Release()
	if got := q.ev.all(); got != "confirm-read,ask-import,ask-import,ask-import,ask-choose" {
		t.Errorf("what happened: %s", got)
	}
	imp, err := r.got.Session.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Import})
	if err != nil || string(imp) != mgExportPass {
		t.Errorf("the session holds another passphrase: %v", err)
	}
}

// The forms in which a passphrase could be written: as it is, in hexadecimal in both cases, and in every alphabet of base64.
func qsForms(p string) []string {
	b := []byte(p)
	forms := []string{p, hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b))}
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		forms = append(forms, e.EncodeToString(b))
	}
	return forms
}

// qsChain is the text of an error and of every error that it wraps.
func qsChain(err error) []string {
	var out []string
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		out = append(out, e.Error())
		if u, ok := e.(interface{ Unwrap() error }); ok {
			walk(u.Unwrap())
		}
		if u, ok := e.(interface{ Unwrap() []error }); ok {
			for _, w := range u.Unwrap() {
				walk(w)
			}
		}
	}
	walk(err)
	return out
}

var (
	qsPackagePrefix = regexp.MustCompile(`^[a-z][a-z0-9]*: `)
	qsAnyPackage    = regexp.MustCompile(`\b(keydir|software|ceremony|passfd|prompt|openpgp|fsx|files|personalset): `)
	qsIdentifier    = regexp.MustCompile(`\bErr[A-Z]\w*|\b[a-z]+\.[A-Z]\w*|\*[a-z]+\.[A-Z]`)
)

// qsPlainWords fails when a text that a person reads starts with a package name, holds a Go identifier or a path, or
// names the exported file.
func qsPlainWords(t testing.TB, what, text string, q *qsRig) {
	t.Helper()
	switch {
	case qsPackagePrefix.MatchString(text):
		t.Errorf("%s: the text starts with a package name: %q", what, text)
	case qsIdentifier.MatchString(text):
		t.Errorf("%s: the text holds a Go identifier: %q", what, text)
	case strings.ContainsAny(text, "/\\"):
		t.Errorf("%s: the text holds a path: %q", what, text)
	case strings.Contains(text, "key.asc") || strings.Contains(text, q.root) || strings.Contains(text, q.export):
		t.Errorf("%s: the text names the exported file or a folder: %q", what, text)
	case !pfPrintable(text) || strings.Contains(text, "\n"):
		t.Errorf("%s: the text is not one printable line: %q", what, text)
	}
}

// qsToldCase is what a person is told for one failure of a passphrase.
type qsToldCase struct {
	name    string
	imports []arAns
	chooses []arAns
	again   bool
	// between are the lines shown between the tries (each is a line of the console), final the end of the final text, and
	// the reason and exit code of the end.
	between []string
	final   string
	exit    int
	reason  string
	asked   string
	cause   error
}

var qsTooLong = strings.Repeat("secret-sentinel-0123456789", 41) // 1066 bytes
var qsHuge = strings.Repeat("secret-sentinel-0123456789", 164)   // 4264 bytes

func qsToldCases() []qsToldCase {
	wrongRetry := []string{
		"that passphrase did not open the exported file; 2 tries left",
		"that passphrase did not open the exported file; 1 try left",
	}
	wrongEnd := "that passphrase did not open the exported file, or the file is damaged; nothing was written, and the key directory is as it was"
	three := func(a arAns) []arAns { return []arAns{a, a, a} }
	chooseRetry := func(said string) []string { return []string{said + "; 2 tries left", said + "; 1 try left"} }
	chooseEnd := func(said string) string { return said + ", so the run stopped; nothing was written" }
	const unreadable = "could not be read from its source, so the run stopped; nothing was written"
	ex := "the passphrase of the exported file "
	nw := "the new passphrase "
	cases := []qsToldCase{
		{name: "a wrong passphrase of the exported file", imports: three(arAns{pass: "wrong sentinel one"}), again: true, between: wrongRetry, final: wrongEnd, exit: 4, reason: ceremony.ReasonWrongPassphrase, asked: "confirm-read,ask-import,ask-import,ask-import"},
		{name: "an empty passphrase of the exported file", imports: three(arAns{pass: ""}), again: true,
			between: chooseRetry("that passphrase is not accepted: the passphrase of the exported file is empty"),
			final:   "that passphrase is not accepted: the passphrase of the exported file is empty, or the file is damaged; nothing was written, and the key directory is as it was",
			exit:    4, reason: ceremony.ReasonWrongPassphrase, asked: "confirm-read,ask-import,ask-import,ask-import"},
		{name: "a passphrase of the exported file that is too long", imports: three(arAns{pass: qsHuge}), again: true,
			between: chooseRetry("that passphrase is not accepted: the passphrase of the exported file is longer than 4096 bytes"),
			final:   "that passphrase is not accepted: the passphrase of the exported file is longer than 4096 bytes, or the file is damaged; nothing was written, and the key directory is as it was",
			exit:    4, reason: ceremony.ReasonWrongPassphrase, asked: "confirm-read,ask-import,ask-import,ask-import"},
		{name: "two entries of the new passphrase that differ", chooses: three(arAns{err: prompt.ErrMismatch}), again: true,
			between: chooseRetry("the two entries of the new passphrase differ"), final: chooseEnd("the two entries of the new passphrase differ"),
			exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose"},
		{name: "a new passphrase that is too short", chooses: three(arAns{pass: "short sentinel"}), again: true,
			between: chooseRetry(nw + "is not accepted: the passphrase is shorter than 15 characters"), final: chooseEnd(nw + "is not accepted: the passphrase is shorter than 15 characters"),
			exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose"},
		{name: "a new passphrase that is too long", chooses: three(arAns{pass: qsTooLong}), again: true,
			between: chooseRetry(nw + "is not accepted: the passphrase is longer than 1024 bytes"), final: chooseEnd(nw + "is not accepted: the passphrase is longer than 1024 bytes"),
			exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose"},
		{name: "a new passphrase that is not UTF-8", chooses: three(arAns{pass: "secret-sentinel-\xff\xfe-and-more-text"}), again: true,
			between: chooseRetry(nw + "is not accepted: the passphrase is not valid UTF-8"), final: chooseEnd(nw + "is not accepted: the passphrase is not valid UTF-8"),
			exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose"},
		{name: "a new passphrase with a control character", chooses: three(arAns{pass: "secret-sentinel-\x01-and-more-text"}), again: true,
			between: chooseRetry(nw + "is not accepted: the passphrase holds a control or a format character"), final: chooseEnd(nw + "is not accepted: the passphrase holds a control or a format character"),
			exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose"},
		{name: "a new passphrase with a format character", chooses: three(arAns{pass: "secret-sentinel-\u200e-and-more-text"}), again: true,
			between: chooseRetry(nw + "is not accepted: the passphrase holds a control or a format character"), final: chooseEnd(nw + "is not accepted: the passphrase holds a control or a format character"),
			exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose"},
		{name: "an empty new passphrase", chooses: three(arAns{pass: ""}), again: true,
			between: chooseRetry(nw + "is not accepted: the passphrase is shorter than 15 characters"), final: chooseEnd(nw + "is not accepted: the passphrase is shorter than 15 characters"),
			exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose"},
		{name: "two entries that differ at a source that cannot be asked again", chooses: three(arAns{err: prompt.ErrMismatch}),
			final: chooseEnd("the two entries of the new passphrase differ"), exit: 4, reason: ceremony.ReasonPassphraseRefused, asked: "confirm-read,ask-import,ask-choose"},
		{name: "a wrong passphrase at a source that cannot be asked again", imports: three(arAns{pass: "wrong sentinel one"}),
			final: wrongEnd, exit: 4, reason: ceremony.ReasonWrongPassphrase, asked: "confirm-read,ask-import"},
	}
	for _, f := range []struct {
		name string
		err  error
	}{
		{"a terminal that cannot be read", prompt.ErrRead},
		{"an input that ends early", prompt.ErrNoEntry},
		{"an input that is not a terminal", prompt.ErrNotTerminal},
		{"a question that cannot be written", prompt.ErrWrite},
		{"a descriptor that does not follow its protocol", passfd.ErrProtocol},
		{"a descriptor that gave nothing in time", passfd.ErrTimeout},
		{"a context that ended", context.Canceled},
		{"a deadline that passed", context.DeadlineExceeded},
		{"a fault that nothing knows", errors.New("test: the source failed")},
		{"a terminal that could not be put back", prompt.ErrRestore},
	} {
		cases = append(cases,
			qsToldCase{name: f.name + " at the exported file", imports: []arAns{{err: f.err}, {pass: mgExportPass}}, again: true,
				final: ex + unreadable, exit: 1, asked: "confirm-read,ask-import", cause: f.err},
			qsToldCase{name: f.name + " at the new passphrase", chooses: []arAns{{err: f.err}, {pass: mgNewPass}}, again: true,
				final: nw + unreadable, exit: 1, asked: "confirm-read,ask-import,ask-choose", cause: f.err})
	}
	cases = append(cases,
		qsToldCase{name: "an interrupt at the exported file", imports: []arAns{{err: prompt.ErrInterrupted}, {pass: mgExportPass}}, again: true,
			final: "the entry of " + ex + "was interrupted, so the run stopped; nothing was written", exit: 1, asked: "confirm-read,ask-import", cause: prompt.ErrInterrupted},
		qsToldCase{name: "an interrupt at the new passphrase", chooses: []arAns{{err: prompt.ErrInterrupted}, {pass: mgNewPass}}, again: true,
			final: "the entry of " + nw + "was interrupted, so the run stopped; nothing was written", exit: 1, asked: "confirm-read,ask-import,ask-choose", cause: prompt.ErrInterrupted},
		qsToldCase{name: "an interrupt after a wrong passphrase of the exported file", imports: []arAns{{pass: "wrong sentinel one"}, {err: prompt.ErrInterrupted}, {pass: mgExportPass}}, again: true,
			between: wrongRetry[:1], final: "the entry of " + ex + "was interrupted, so the run stopped; nothing was written", exit: 1, asked: "confirm-read,ask-import,ask-import", cause: prompt.ErrInterrupted},
		qsToldCase{name: "an interrupt after two entries that differ", chooses: []arAns{{err: prompt.ErrMismatch}, {err: prompt.ErrInterrupted}, {pass: mgNewPass}}, again: true,
			between: chooseRetry("the two entries of the new passphrase differ")[:1], final: "the entry of " + nw + "was interrupted, so the run stopped; nothing was written", exit: 1, asked: "confirm-read,ask-import,ask-choose,ask-choose", cause: prompt.ErrInterrupted},
		qsToldCase{name: "an interrupt after two failed tries", chooses: []arAns{{pass: "tiny sentinel"}, {pass: "tiny sentinel"}, {err: prompt.ErrInterrupted}, {pass: mgNewPass}}, again: true,
			between: chooseRetry(nw + "is not accepted: the passphrase is shorter than 15 characters"), final: "the entry of " + nw + "was interrupted, so the run stopped; nothing was written", exit: 1, asked: "confirm-read,ask-import,ask-choose,ask-choose,ask-choose", cause: prompt.ErrInterrupted})
	return cases
}

// What a person is told when a passphrase fails: the lines shown between the tries, the final text, its reason and its exit code,
// and that no text holds a byte that was typed, or starts with a package name, or holds a Go identifier, a path or the
// name of the exported file; a fault of the source is never a wrong passphrase, and an interrupt ends the run at once.
func TestQsWhatAPersonIsToldWhenAPassphraseFails(t *testing.T) {
	for _, c := range qsToldCases() {
		for _, saved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/saved %v", c.name, saved), func(t *testing.T) {
				q := qsNew(t, saved, true)
				q.again = c.again
				if c.imports != nil {
					q.src.imports = c.imports
				}
				if c.chooses != nil {
					q.src.chooses = c.chooses
				}
				q.snap()
				r := q.run()
				if r.err == nil {
					t.Fatal("the run was not refused")
				}
				code, reasons := qsCode(r.err)
				if code != c.exit {
					t.Errorf("exit code %d (%v), want %d", code, r.err, c.exit)
				}
				switch {
				case c.reason != "" && (len(reasons) != 1 || reasons[0] != c.reason):
					t.Errorf("reasons %v, want %s", reasons, c.reason)
				case c.reason == "" && len(reasons) != 0:
					t.Errorf("reasons %v for a fault that is not a refusal", reasons)
				}
				if got := q.ev.all(); got != c.asked {
					t.Errorf("what happened: %s, want %s", got, c.asked)
				}
				if !strings.HasSuffix(r.err.Error(), c.final) {
					t.Errorf("the final text is\n  %q\nwant it to end with\n  %q", r.err.Error(), c.final)
				}
				lines := qsTold(q.console.String())
				if strings.Join(lines, "\n") != strings.Join(c.between, "\n") {
					t.Errorf("the lines between the tries are\n%q\nwant\n%q", lines, c.between)
				}
				for _, l := range lines {
					qsPlainWords(t, "a line between the tries", l, q)
				}
				qsPlainWords(t, "the final text", r.err.Error(), q)
				if c.cause != nil && !errors.Is(r.err, c.cause) {
					t.Errorf("the cause is lost: %v", r.err)
				}
				if c.reason == "" && (strings.Contains(r.err.Error(), "wrong") || strings.Contains(r.err.Error(), "did not open")) {
					t.Errorf("a fault of the source reads as a wrong passphrase: %v", r.err)
				}
				// nothing that was typed is anywhere
				var secrets []string
				for _, l := range [][]arAns{c.imports, c.chooses} {
					for _, a := range l {
						if a.pass != "" {
							secrets = append(secrets, a.pass)
						}
					}
				}
				secrets = append(secrets, mgExportPass, mgNewPass)
				all := append(qsChain(r.err), q.console.String())
				all = append(all, fmt.Sprintf("%v|%+v|%#v|%s", r.err, r.err, r.err, r.err))
				for _, s := range secrets {
					for _, form := range qsForms(s) {
						for _, text := range all {
							if strings.Contains(text, form) {
								t.Errorf("the text holds a passphrase (%d bytes) as %q: %q", len(s), form[:min(len(form), 12)], text)
							}
						}
					}
				}
				q.nothingWritten(c.name)
				q.released(r, c.name)
			})
		}
	}
}

// qsTold are the lines of the console that tell the tries that are left.
func qsTold(console string) []string {
	var out []string
	for _, l := range strings.Split(console, "\n") {
		if strings.HasSuffix(l, " left") {
			out = append(out, l)
		}
	}
	return out
}

// An exported file that is not protected asks the new passphrase and nothing else, and the table above for it differs only
// by the missing asks of the first role.
func TestQsAnUnprotectedExportAsksTheNewPassphraseOnlyAndSaysNothingOfTheExport(t *testing.T) {
	for _, saved := range []bool{true, false} {
		q := qsNew(t, saved, false)
		q.src.chooses = []arAns{{err: prompt.ErrMismatch}, {pass: "short"}, {pass: mgNewPass}}
		r := q.run()
		if r.err != nil {
			t.Fatal(r.err)
		}
		if got := q.ev.all(); got != "confirm-read,ask-choose,ask-choose,ask-choose" {
			t.Errorf("what happened: %s", got)
		}
		// the plan's own words say what a run asks for; the lines after the confirmation are the tries
		told := q.console.String()
		if i := strings.Index(told, "confirmed by typing"); i >= 0 {
			told = told[i:]
		}
		if strings.Contains(told, "that passphrase") || strings.Contains(told, "passphrase of the exported file") {
			t.Errorf("the console speaks of a passphrase of the exported file that was never asked: %s", told)
		}
		r.got.Release()
	}
}

// qsDescriptor is the real source of passphrases of a descriptor, over a reader.
func qsDescriptor(r io.Reader, protected bool) *passfd.Source {
	return passfd.ForAdoption(passfd.FromReader(r), protected)
}

// qsFailReader is a reader that fails.
type qsFailReader struct{}

func (qsFailReader) Read([]byte) (int, error) { return 0, errors.New("test: the read failed") }

// qsNothingReader gives nothing, and says no error.
type qsNothingReader struct{}

func (qsNothingReader) Read([]byte) (int, error) { return 0, nil }

// qsReal runs the part before the attempt over a real source of passphrases.
func qsReal(t *testing.T, saved, protect bool, src software.PassphraseSource) (*qsRig, *qsRun) {
	t.Helper()
	q := qsNew(t, saved, protect)
	q.again = false
	q.edit = func(in *ceremony.RunIn) { in.Passphrases = src }
	q.snap()
	return q, q.run()
}

// A descriptor is read once: the run asks it for both passphrases, and the session answers every later ask.
func TestQsADescriptorThatHoldsBothPassphrasesIsAskedOnce(t *testing.T) {
	for _, saved := range []bool{true, false} {
		for _, protect := range []bool{true, false} {
			data := "\n" + mgNewPass + "\n"
			if protect {
				data = mgExportPass + "\n" + mgNewPass + "\n"
			}
			q, r := qsReal(t, saved, protect, qsDescriptor(strings.NewReader(data), protect))
			if r.err != nil {
				t.Fatalf("saved %v protected %v: %v", saved, protect, r.err)
			}
			if got := q.ev.all(); got != "confirm-read" {
				t.Errorf("what happened: %s", got)
			}
			if pass, err := r.got.Session.Passphrase(context.Background(), software.Purpose{Label: "A", File: software.FileOpenPGP, Role: software.Choose}); err != nil || string(pass) != mgNewPass {
				t.Errorf("the session: %v", err)
			}
			r.got.Release()
		}
	}
}

// A descriptor that is wrong in the passphrase of the exported file is a wrong passphrase, once: it cannot be asked again.
func TestQsADescriptorThatHoldsAWrongPassphraseOfTheExportedFileIsRefusedAfterOneTry(t *testing.T) {
	q, r := qsReal(t, true, true, qsDescriptor(strings.NewReader("a wrong passphrase of the export\n"+mgNewPass+"\n"), true))
	qsBackend(ceremony.ReasonWrongPassphrase).check(t, "a wrong passphrase at a descriptor", r.err)
	q.nothingWritten("a wrong passphrase at a descriptor")
	q.released(r, "a wrong passphrase at a descriptor")
	if strings.Contains(q.console.String(), "left") {
		t.Errorf("a source that cannot be asked again was told to try again: %s", q.console.String())
	}
}

// A descriptor that does not hold its lines is a fault of the source, never a wrong passphrase.
func TestQsADescriptorThatDoesNotFollowItsProtocolIsAFaultOfTheSource(t *testing.T) {
	for name, c := range map[string]struct {
		data    string
		protect bool
	}{
		"nothing at all":                          {"", true},
		"one line only":                           {mgExportPass + "\n", true},
		"a line more":                             {mgExportPass + "\n" + mgNewPass + "\nmore\n", true},
		"a carriage return":                       {mgExportPass + "\r\n" + mgNewPass + "\n", true},
		"no line feed at the end":                 {mgExportPass + "\n" + mgNewPass, true},
		"a passphrase for the unprotected export": {"a passphrase that is not wanted\n" + mgNewPass + "\n", false},
		"nothing for an unprotected export":       {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			q, r := qsReal(t, true, c.protect, qsDescriptor(strings.NewReader(c.data), c.protect))
			if r.err == nil {
				t.Fatal("the run was not refused")
			}
			if code, reasons := qsCode(r.err); code != 1 || len(reasons) != 0 {
				t.Errorf("exit code %d, reasons %v (%v), want a failure that is no refusal", code, reasons, r.err)
			}
			if !strings.Contains(r.err.Error(), "could not be read from its source") {
				t.Errorf("the text: %v", r.err)
			}
			qsPlainWords(t, name, r.err.Error(), q)
			q.nothingWritten(name)
			q.released(r, name)
		})
	}
}

// A descriptor is read and judged whole at its first ask, which is the ask of the passphrase of the exported file when that file is
// protected. A rule fault of the line of the NEW passphrase is passphrase-refused (exit 4), with the rule's words and the
// words "new passphrase", whichever prompt it comes up at; a rule fault of the export's own line stays wrong-passphrase.
func TestQsADescriptorRuleFaultIsToldForTheLineThatItBelongsTo(t *testing.T) {
	for name, c := range map[string]struct {
		data    string
		protect bool
		reason  string
		words   string
	}{
		"a short new passphrase, protected export":                    {mgExportPass + "\nshort sentinel\n", true, ceremony.ReasonPassphraseRefused, "the new passphrase is not accepted: the passphrase is shorter than 15 characters, so the run stopped; nothing was written"},
		"a control character in the new passphrase, protected export": {mgExportPass + "\nsecret-sentinel-\x01-and-more-text\n", true, ceremony.ReasonPassphraseRefused, "the new passphrase is not accepted: the passphrase holds a control or a format character, so the run stopped; nothing was written"},
		"a short new passphrase, plain export":                        {"\nshort sentinel\n", false, ceremony.ReasonPassphraseRefused, "the new passphrase is not accepted: the passphrase is shorter than 15 characters, so the run stopped; nothing was written"},
		"an empty line for the protected export":                      {"\n" + mgNewPass + "\n", true, ceremony.ReasonWrongPassphrase, "that passphrase is not accepted: the passphrase of the exported file is empty, or the file is damaged"},
		"both lines refused, protected export":                        {"\nshort sentinel\n", true, ceremony.ReasonWrongPassphrase, "that passphrase is not accepted: the passphrase of the exported file is empty, or the file is damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			q, r := qsReal(t, true, c.protect, qsDescriptor(strings.NewReader(c.data), c.protect))
			qsBackend(c.reason).check(t, name, r.err)
			if !strings.Contains(r.err.Error(), c.words) {
				t.Errorf("the text is\n  %q\nwant it to hold\n  %q", r.err, c.words)
			}
			if strings.Contains(r.err.Error(), "sentinel") || strings.Contains(q.console.String(), "sentinel") {
				t.Error("a passphrase is in a text")
			}
			qsPlainWords(t, name, r.err.Error(), q)
			q.nothingWritten(name)
			q.released(r, name)
		})
	}
}

// A descriptor that cannot be read, or that gives nothing, is a fault of the source: exit 1, plain words, no reason and no
// word of a rule, however the descriptor is asked.
func TestQsADescriptorThatCannotBeReadIsAFaultOfTheSource(t *testing.T) {
	for name, rd := range map[string]io.Reader{"a read that fails": qsFailReader{}, "a read that gives nothing": qsNothingReader{}, "an input that ends before a line": strings.NewReader("")} {
		for _, protect := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/protected %v", name, protect), func(t *testing.T) {
				q, r := qsReal(t, true, protect, qsDescriptor(rd, protect))
				if code, reasons := qsCode(r.err); code != 1 || len(reasons) != 0 {
					t.Fatalf("exit code %d, reasons %v (%v), want a failure that is no refusal", code, reasons, r.err)
				}
				for _, bad := range []string{"does not follow the rules", "not accepted", "wrong", "did not open"} {
					if strings.Contains(r.err.Error(), bad) {
						t.Errorf("a source that cannot be read is told as %q: %v", bad, r.err)
					}
				}
				if !strings.Contains(r.err.Error(), "could not be read from its source, so the run stopped; nothing was written") {
					t.Errorf("the text: %v", r.err)
				}
				qsPlainWords(t, name, r.err.Error(), q)
				q.released(r, name)
			})
		}
	}
}

// No text that a person reads, of any way to fail before the attempt, starts with the name of a package.
func TestQsNoRefusalTextStartsWithAPackageName(t *testing.T) {
	for _, c := range qsFailures(t) {
		for _, saved := range []bool{true, false} {
			if !c.applies(saved, true) {
				continue
			}
			q := qsNewWith(t, saved, true, aoUntil, c.variant)
			c.setup(t, q)
			r := q.run()
			if r.err == nil {
				continue
			}
			if qsPackagePrefix.MatchString(r.err.Error()) || qsAnyPackage.MatchString(r.err.Error()) {
				t.Errorf("%s (saved %v): %q", c.name, saved, r.err)
			}
		}
	}
}

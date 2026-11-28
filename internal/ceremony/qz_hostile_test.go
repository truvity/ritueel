package ceremony_test

import (
	"bytes"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/ceremony"
)

// Hostile and odd text of a user ID of the exported file, in the words and in the refusals. A user ID is the
// person's own, but the file is not trusted: nothing of it may start a line of the words, end its own quotes or put
// a raw byte on the terminal.

// qzShownInRefusal is how the refusal of a user ID that cannot be signed again names it: a number and an escape.
var qzShownInRefusal = regexp.MustCompile(`^user ID \d+ (\S+) \(shown escaped: it is not plain text\) cannot be signed again`)

// qzRefusedIDs are user IDs that the plan refuses (a live user ID that cannot be signed again): each holds a control
// or a format character or is not UTF-8.
var qzRefusedIDs = map[string]string{
	"a double quote and a newline":   "Q\"\nplan digest 00 <n@example.org>",
	"a carriage return":              "a\rb <x@example.org>",
	"a tab":                          "a\tb <x@example.org>",
	"an escape sequence":             "a\x1b[31mred <x@example.org>",
	"a bidirectional control":        "a\u202eb <x@example.org>",
	"a bidirectional isolate":        "a\u2066b <x@example.org>",
	"a zero-width space":             "a\u200bb <x@example.org>",
	"a zero-width joiner":            "a\u200db <x@example.org>",
	"a byte order mark":              "a\xef\xbb\xbfb <x@example.org>",
	"bytes that are not UTF-8":       "a\xffb <x@example.org>",
	"a truncated sequence":           "a\xe2\x82 <x@example.org>",
	"a NUL":                          "a\x00b <x@example.org>",
	"a delete character":             "a\x7fb <x@example.org>",
	"a next line character":          "a\u0085b <x@example.org>",
	"a line separator":               "a\u2028b <x@example.org>",
	"a newline that imitates a line": "x\nuser ID 1: \"" + qzPerson + "\", digest 00000000: kept and signed again; it is the primary user ID",
}

func TestAHostileUserIDIsRefusedByItsDigestAndNoByteOfItReachesTheRefusal(t *testing.T) {
	for name, raw := range qzRefusedIDs {
		t.Run(name, func(t *testing.T) {
			k := qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: raw}))
			_, err := qzPlan(t, k.File, qzWant{}, qzNow)
			aoWantRefusal(t, err, ceremony.ReasonUserIDExisting, "cannot be signed again")
			// The user ID is named by its number and its escape, which stands for exactly its bytes.
			m := qzShownInRefusal.FindStringSubmatch(err.Error())
			if m == nil {
				t.Fatalf("the refusal does not name the user ID by its number and its shown form: %v", err)
			}
			if got, ok := qzUnescape(m[1]); !ok || string(got) != raw {
				t.Errorf("the escape %q in the refusal does not stand for the user ID: %q", m[1], got)
			}
			for _, bad := range []string{raw, strings.TrimSpace(raw)} {
				if bad != "" && strings.Contains(err.Error(), bad) {
					t.Errorf("the refusal holds the user ID: %v", err)
				}
			}
			// The neighbour: the same key without that user ID is planned.
			if _, err := qzPlan(t, qzMake(t, qzBase()).File, qzWant{}, qzNow); err != nil {
				t.Errorf("the neighbour is refused: %v", err)
			}
		})
	}
}

func TestTwoHostileUserIDsAreBothRefusedByTheOneNamed(t *testing.T) {
	k := qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "a\tb <x@example.org>"}, qzUID{Raw: "a\rb <y@example.org>"}))
	_, err := qzPlan(t, k.File, qzWant{}, qzNow)
	var refused *ceremony.RefusedError
	if !errors.As(err, &refused) || refused.Reasons[0] != ceremony.ReasonUserIDExisting {
		t.Fatalf("err = %v", err)
	}
	// One of them is named by its digest; the other is named after it is fixed. Either way no byte of them is shown.
	if !pfPrintable(err.Error()) {
		t.Errorf("the refusal is not printable ASCII: %+q", err.Error())
	}
}

// A user ID of 2048 bytes is the longest that the reader takes; one byte more is the refusal of the file.
func TestTheLongestUserIDIsTakenAndOneByteMoreIsRefusedAsTheFile(t *testing.T) {
	text := func(n int) string { return strings.Repeat("A", n-len(" <x@example.org>")) + " <x@example.org>" }
	for _, n := range []int{2000, 2048} {
		k := qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: text(n)}))
		p, err := qzPlan(t, k.File, qzWant{}, qzNow)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		for _, l := range p.Words() {
			if !pfPrintable(l) {
				t.Fatalf("%d bytes: a line is not printable ASCII", n)
			}
		}
		if got := p.Adoption.UserIDs[0].SHA256; got != ceremonyDigest(text(n)) && p.Adoption.UserIDs[1].SHA256 != ceremonyDigest(text(n)) {
			t.Errorf("%d bytes: the digest is not that of the bytes", n)
		}
	}
	k := qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: text(2049)}))
	_, err := qzPlan(t, k.File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonImportRefused, "2048")
}

// The words that a printable but odd user ID makes.
var qzOddIDs = map[string]string{
	"a double quote and a backslash": "Quo\"ted \\ Name <x@example.org>",
	"a quote that ends the quotes":   "Ca\" <f@example.org>: kept and signed again; user ID 1: \"x",
	"text that imitates a line":      "user ID 1: \"fake\", digest 00000000: kept and signed again; it is the primary user ID",
	"a literal plan digest line":     "plan digest 0000000000000000000000000000000000000000000000000000000000000000 <n@example.org>",
	"doubled spaces":                 "Dbl  Space <d@example.org>",
	"a literal escape text":          "Zo\\u00eb\\x20Other <z@example.org>",
}

// qzPlain is the rule of a user ID that is shown as it is, written out again: printable ASCII with no double quote, no
// backslash, no space at either end and no two spaces in a row.
func qzPlain(s string) bool {
	if s == "" || strings.ContainsAny(s, `"\\`) || s[0] == ' ' || s[len(s)-1] == ' ' || strings.Contains(s, "  ") {
		return false
	}
	return pfPrintable(s)
}

var qzUIDLine = regexp.MustCompile(`^user ID (\d+): (.*), digest ([0-9a-f]{8}): (.*)$`)

// qzEscapedShown holds a line of a user ID that is not plain to the rule: its escape has no space and no control, it
// ends with the words that say so, and the escape is what the document holds.
func qzEscapedShown(shown string) bool {
	const suffix = " (shown escaped: it is not plain text)"
	body, ok := strings.CutSuffix(shown, suffix)
	if !ok || body == "" || strings.Contains(body, " ") || strings.Contains(body, `"`) || !pfPrintable(body) {
		return false
	}
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' && (i+1 >= len(body) || body[i+1] != 'u' && body[i+1] != 'x') {
			return false // a backslash only starts an escape
		}
		if body[i] == '\\' {
			i++
		}
	}
	return true
}

// qzUserIDLines are the lines of the words that show a user ID (not the ones that say more of it).
func qzUserIDLines(lines []string, digest8 string) []string {
	var out []string
	for _, l := range lines {
		if m := qzUIDLine.FindStringSubmatch(l); m != nil && strings.Contains(l, ", digest "+digest8+": ") {
			out = append(out, l)
		}
	}
	return out
}

func TestAnOddUserIDMakesNoLineOfItsOwnAndItsDigestIsOfItsExactBytes(t *testing.T) {
	tame := qzMustPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Plain Other <plain@example.org>"})).File, qzWant{}, qzNow)
	for name, raw := range qzOddIDs {
		t.Run(name, func(t *testing.T) {
			p := qzMustPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: raw})).File, qzWant{}, qzNow)
			words := p.Words()
			if len(words) != len(tame.Words()) {
				t.Errorf("the plan has %d lines, a plan with an ordinary user ID %d: the text made or ended a line", len(words), len(tame.Words()))
			}
			for i, l := range words {
				if !pfPrintable(l) {
					t.Errorf("line %d is not printable ASCII: %+q", i+1, l)
				}
				if !qzKnownOpening(l) {
					t.Errorf("a line that the plan does not make: %.80q", l)
				}
			}
			lines := qzUserIDLines(words, ceremonyDigest(raw)[:8])
			if len(lines) != 1 {
				t.Fatalf("%d lines show the user ID", len(lines))
			}
			m := qzUIDLine.FindStringSubmatch(lines[0])
			shown := m[2]
			if qzPlain(raw) {
				if shown != `"`+raw+`"` {
					t.Errorf("a plain user ID is not shown as it is between quotes: %s", lines[0])
				}
			} else {
				// Not plain: shown in its escape, and said to be, and nothing of it can end a quote or imitate a word.
				if !qzEscapedShown(shown) {
					t.Errorf("a user ID that is not plain is not shown escaped and said to be: %s", lines[0])
				}
				if strings.Contains(lines[0], raw) && strings.ContainsAny(raw, " \"") {
					t.Errorf("the raw text of a user ID that is not plain is in the line: %s", lines[0])
				}
			}
			// A plain user ID has no quote of its own, so its line has the two that the program writes.
			if n := strings.Count(lines[0], `"`); qzPlain(raw) && n != 2 {
				t.Errorf("the line has %d quotes: %s", n, lines[0])
			}
			// The digest of the document is of the exact bytes, and text and escaped follow the rule of plain.
			var seen bool
			for _, u := range p.Adoption.UserIDs {
				if u.SHA256 != ceremonyDigest(raw) {
					continue
				}
				seen = true
				if (u.Text != "") != qzPlain(raw) || (u.Text != "" && u.Text != raw) || (u.Escaped != "") == qzPlain(raw) {
					t.Errorf("the document holds text %q escaped %q for %q", u.Text, u.Escaped, raw)
				}
			}
			if !seen {
				t.Error("the document has no user ID with the digest of the bytes")
			}
		})
	}
}

// qzKnownOpening says whether a line starts like one of the lines of the plan.
func qzKnownOpening(l string) bool {
	for _, p := range []string{
		"ceremony ", "adopts the OpenPGP key", "the secret in the exported file", "the exported file has", "the public certificate", "the key ", "the signatures of the key", "the new end",
		"user ID ", "the primary user ID is", "a new user ID takes", "the direct-key signature", "signatures: ", "signature ", "revocations of the whole key", "subkey ", "not done: ",
		"the secret of an encryption subkey", "limit: ", "a run writes: ", "leaves out", "wanted file ", "running this plan", "if a run stops after", "the exported file is never", "to stop here", "plan digest ", "every signature names its issuer twice",
		"1 ", "2 ", "3 ", "4 ", "5 ",
	} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// The user ID cannot end its own quotes: a double quote, a backslash, two spaces and a space at an end are shown in
// the escape. What a double quote and a backslash looked like before is in the history of this test:
//
//	user ID 1: "Quo"ted \ Name <x@example.org>", digest b143607f: not in the wanted files, kept and signed again
func TestAUserIDWithAQuoteOrABackslashOrSpacesDoesNotEndItsOwnQuotesAndIsPlannedWhateverItsSpaces(t *testing.T) {
	for name, raw := range map[string]string{
		"a double quote and a backslash": qzOddIDs["a double quote and a backslash"], "a quote that ends the quotes": qzOddIDs["a quote that ends the quotes"],
		"text that imitates a line": qzOddIDs["text that imitates a line"], "a trailing space": "Trail Name <t@example.org> ", "a leading space": " Lead Name <t@example.org>",
		"a space at each end": " Both Name <t@example.org> ", "doubled spaces": qzOddIDs["doubled spaces"],
	} {
		t.Run(name, func(t *testing.T) {
			p := qzMustPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: raw})).File, qzWant{}, qzNow)
			var shown string
			for _, l := range p.Words() {
				if m := qzUIDLine.FindStringSubmatch(l); m != nil && strings.Contains(l, "digest "+ceremonyDigest(raw)[:8]) {
					shown = m[2]
				}
			}
			if !qzEscapedShown(shown) {
				t.Errorf("shown as %q", shown)
			}
			if _, err := ceremony.ReadPlanOut(p.JSON); err != nil {
				t.Errorf("the reader refuses what the facts produce: %v", err)
			}
		})
	}
}

// Whatever user ID the kit can make, what the facts produce is accepted by the reader: the plan is made (or refused
// with a reason, as a user ID that cannot be signed again is), never a failure of the plan's own reader, and the
// words hold no raw byte, no quote inside a quote and no line of a user ID's making.
func TestForEveryUserIDTheKitCanMakeTheFactsAreAcceptedByTheReader(t *testing.T) {
	corpus := qzCorpus()
	var planned, refused int
	for start := 0; start < len(corpus); start += 24 {
		end := min(start+24, len(corpus))
		// A key holds the person's user ID and a batch of others; a user ID that appears twice in a batch is made once.
		ids := []qzUID{{Raw: qzPerson}}
		seen := map[string]bool{qzPerson: true}
		for _, raw := range corpus[start:end] {
			if !seen[raw] && raw != "" {
				seen[raw] = true
				ids = append(ids, qzUID{Raw: raw})
			}
		}
		// The reader of the key takes 32 user IDs at most: one key for each batch of 24.
		k := qzMake(t, qzBase(ids...))
		p, err := qzPlan(t, k.File, qzWant{}, qzNow)
		if err != nil {
			var r *ceremony.RefusedError
			if !errors.As(err, &r) {
				t.Errorf("batch %d: a failure that is not a refusal: %v", start/24, err)
				continue
			}
			refused++
			// Find the ones that are refused one at a time, so that the batch does not hide what it holds.
			for _, raw := range corpus[start:end] {
				if raw == "" || raw == qzPerson {
					continue
				}
				q, err := qzPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: raw})).File, qzWant{}, qzNow)
				qzOneUserID(t, raw, q, err)
			}
			continue
		}
		planned++
		qzOneUserIDs(t, ids, p)
	}
	if planned == 0 || refused == 0 {
		t.Errorf("%d batches were planned and %d refused: the corpus does not hold both", planned, refused)
	}
}

// qzOneUserID holds the plan of a key with the person's user ID and raw, or the refusal of it, to the rules.
func qzOneUserID(t *testing.T, raw string, p *ceremony.PlanOut, err error) {
	t.Helper()
	if err != nil {
		var r *ceremony.RefusedError
		if !errors.As(err, &r) {
			t.Errorf("%+q: a failure that is not a refusal: %v", raw, err)
			return
		}
		if !pfPrintable(err.Error()) || strings.Contains(err.Error(), raw) && len(raw) > 3 {
			t.Errorf("%+q: the refusal shows the user ID or is not printable: %v", raw, err)
		}
		if r.Reasons[0] == ceremony.ReasonUserIDExisting {
			m := qzShownInRefusal.FindStringSubmatch(err.Error())
			if m == nil {
				t.Errorf("%+q: the refusal does not name the user ID by number and shown form: %v", raw, err)
			} else if got, ok := qzUnescape(m[1]); !ok || string(got) != raw {
				t.Errorf("%+q: the escape in the refusal stands for %q", raw, got)
			}
		}
		return
	}
	qzOneUserIDs(t, []qzUID{{Raw: raw}}, p)
}

func qzOneUserIDs(t *testing.T, ids []qzUID, p *ceremony.PlanOut) {
	t.Helper()
	if again, err := ceremony.ReadPlanOut(p.JSON); err != nil || !bytes.Equal(again.JSON, p.JSON) {
		t.Errorf("the reader does not take what the facts produce: %v", err)
	}
	for _, id := range ids {
		for _, u := range p.Adoption.UserIDs {
			if u.SHA256 != ceremonyDigest(id.Raw) {
				continue
			}
			if (u.Text != "") != qzPlain(id.Raw) || (u.Text != "" && u.Text != id.Raw) || (u.Escaped != "") == qzPlain(id.Raw) {
				t.Errorf("%+q: the document holds text %q and escaped %q", id.Raw, u.Text, u.Escaped)
			}
		}
	}
	for i, l := range p.Words() {
		if !pfPrintable(l) || !qzKnownOpening(l) {
			t.Errorf("line %d is not printable or not a line of the plan: %.100q", i+1, l)
		}
		if m := qzUIDLine.FindStringSubmatch(l); m != nil {
			// What is shown is a plain user ID between two quotes, or an escape with no space that says so.
			if (!strings.HasPrefix(m[2], `"`) || !strings.HasSuffix(m[2], `"`) || strings.Count(m[2], `"`) != 2) && !qzEscapedShown(m[2]) {
				t.Errorf("line %d shows a user ID in neither form: %.200s", i+1, l)
			}
		}
	}
}

func TestUserIDsThatLookAlikeCarryDifferentDigestsAndEscapes(t *testing.T) {
	latin, cyrillic := "Zoe Look <z@example.org>", "Zoе Look <z@example.org>"
	composed, decomposed := "Áda Look <a@example.org>", "Áda Look <a@example.org>"
	k := qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: latin}, qzUID{Raw: cyrillic}, qzUID{Raw: composed}, qzUID{Raw: decomposed}))
	p := qzMustPlan(t, k.File, qzWant{}, qzNow)
	digests := map[string]bool{}
	for _, u := range p.Adoption.UserIDs {
		if digests[u.SHA256[:8]] {
			t.Errorf("two user IDs share the first eight characters of a digest")
		}
		digests[u.SHA256[:8]] = true
	}
	if len(digests) != 5 {
		t.Fatalf("%d user IDs", len(digests))
	}
	for _, raw := range []string{latin, cyrillic, composed, decomposed} {
		var line string
		for _, l := range p.Words() {
			if strings.HasPrefix(l, "user ID ") && strings.Contains(l, "digest "+ceremonyDigest(raw)[:8]) {
				line = l
			}
		}
		if line == "" {
			t.Errorf("no line has the digest of %+q", raw)
		}
	}
	// The one that is plain ASCII is shown as it is and the others escaped, which tells them apart at a glance.
	for _, l := range p.Words() {
		if strings.Contains(l, "Zoe Look") && strings.Contains(l, `\u`) {
			t.Errorf("the Latin user ID is shown escaped: %s", l)
		}
		if strings.Contains(l, `Zoе`) && !strings.Contains(l, "shown escaped") {
			t.Errorf("the Cyrillic user ID is not said to be escaped: %s", l)
		}
	}
}

func TestNoLineOfAnyPlanHoldsARawControlOrNonASCIIByte(t *testing.T) {
	for n, p := range qzRich(t) {
		for i, l := range p.Words() {
			if !pfPrintable(l) {
				t.Errorf("plan %d line %d: %+q", n+1, i+1, l)
			}
		}
	}
}

// qzCorpus is the user IDs of the round trips: every printable ASCII character alone, at both ends and doubled, letters of
// other scripts, format and unassigned characters, and lengths up to the limit.
func qzCorpus() []string {
	var corpus []string
	add := func(s string) { corpus = append(corpus, s) }
	for c := byte(0x20); c < 0x7f; c++ { // every printable ASCII character, alone and at both ends and doubled
		ch := string(rune(c))
		add("A" + ch + "B <a@example.org>")
		add(ch + "Edge <a@example.org>")
		add("Edge" + ch + " <a@example.org>")
		add("Edge <a@example.org>" + ch)
		add("Dbl" + ch + ch + "x <a@example.org>")
	}
	for _, r := range []string{"\u00e9", "\u0301", "\u0435", "\u05d0", "\u0627", "\u4e2d", "\U0001f600", "\u00a0", "\u2003", "\u3000", "\u00ad", "\ue000", "\ufffd", "\ufffe", "\u0378", "\U0010ffff"} {
		add("U" + r + "x <a@example.org>")
		add(r)
		add(" " + r + " ")
	}
	for _, n := range []int{1, 2, 3, 100, 1023, 1024, 1025, 2047, 2048} {
		add(strings.Repeat("A", n))
		add(strings.Repeat(" ", n))
		add(strings.Repeat("\"", n))
		add(strings.Repeat("\\", n))
	}
	var refused []string
	for _, raw := range qzRefusedIDs {
		refused = append(refused, raw)
	}
	sort.Strings(refused) // a map has no order; the batches must not depend on it
	for _, raw := range refused {
		add(raw)
	}
	add("<>")
	add("")
	add("x")
	add("A (comment) <a@example.org>")
	return corpus
}

// qzUnescape is the inverse of the escape of a user ID that is not plain, written here from the form of the escape: \xHH
// is a byte, \uHHHH a character (a pair for one beyond the plane), and any other character stands for itself. It is false
// for a backslash that starts nothing.
func qzUnescape(e string) ([]byte, bool) {
	var out []byte
	for i := 0; i < len(e); i++ {
		if e[i] != '\\' {
			out = append(out, e[i])
			continue
		}
		if i+1 >= len(e) {
			return nil, false
		}
		var n int
		switch e[i+1] {
		case 'x':
			n = 2
		case 'u':
			n = 4
		default:
			return nil, false
		}
		if i+2+n > len(e) {
			return nil, false
		}
		v, err := strconv.ParseUint(e[i+2:i+2+n], 16, 32)
		if err != nil {
			return nil, false
		}
		i += 1 + n
		if n == 2 {
			out = append(out, byte(v))
			continue
		}
		r := rune(v)
		if r >= 0xd800 && r < 0xdc00 {
			if i+7 > len(e) || e[i+1] != '\\' || e[i+2] != 'u' {
				return nil, false
			}
			lo, err := strconv.ParseUint(e[i+3:i+7], 16, 32)
			if err != nil {
				return nil, false
			}
			r = 0x10000 + (r-0xd800)<<10 + (rune(lo) - 0xdc00)
			i += 6
		}
		out = utf8.AppendRune(out, r)
	}
	return out, true
}

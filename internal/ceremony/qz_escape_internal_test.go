package ceremony

import (
	"bytes"
	"strings"
	"testing"
)

// The escape of a user ID and its inverse, held to each other: the writer's escape holds no space, no double quote and no
// backslash that does not start \u or \x, it stands for the bytes and nothing else, and what the reader takes as a
// canonical escape is exactly the writer's form.

func qzEscapeProperties(t *testing.T, raw string) {
	t.Helper()
	e := escapeUserID(raw)
	if strings.ContainsAny(e, "\" ") || !printableASCII(e) {
		t.Fatalf("the escape of %+q holds a space, a quote or a byte that is not printable: %q", raw, e)
	}
	for i := 0; i < len(e); i++ {
		if e[i] == '\\' {
			if i+1 >= len(e) || e[i+1] != 'u' && e[i+1] != 'x' {
				t.Fatalf("the escape of %+q has a backslash that starts nothing: %q", raw, e)
			}
			i++
		}
	}
	b, ok := unescapeUserID(e)
	if !ok || string(b) != raw {
		t.Fatalf("the escape %q of %+q stands for %+q (%v)", e, raw, b, ok)
	}
	// The reader takes it, for a user ID that is not plain, with the digest of the bytes and with no other.
	digest := digestHex([]byte(raw))
	// (and one that is no longer than a user ID of a key can be: the reader refuses an escape of more than 2048 bytes)
	if got := escapeIsCanonical(e, digest); got != (!isPlainUserID(raw) && len(raw) <= 2048) {
		t.Fatalf("escapeIsCanonical(%q) = %v for %+q", e, got, raw)
	}
	if escapeIsCanonical(e, digestHex([]byte(raw+"x"))) {
		t.Fatalf("an escape is taken with the digest of other bytes: %q", e)
	}
}

func TestTheEscapeOfEveryUserIDIsOneToOneAndInTheFormOfAnEscape(t *testing.T) {
	cases := []string{"", " ", "\"", "\\", "\\\\", "\\x20", "\\u00e9", "a b", "a  b", " a", "a ", "\t", "\x00", "\x7f", "\xff", "a\xffb", "\xe2\x82", "\u00e9", "\u200b", "\u202e", "\U0001f600", "\U0010ffff", "\ufffd", "x\"y\\z w", "\\\"", "\"\\"}
	for c := 0; c < 256; c++ {
		cases = append(cases, string([]byte{byte(c)}), "A"+string([]byte{byte(c)})+"B")
	}
	for _, raw := range cases {
		qzEscapeProperties(t, raw)
	}
}

// What the inverse refuses: a backslash that starts nothing, a short or bad number, a lone surrogate.
func TestTheUnescapeRefusesWhatIsNoEscape(t *testing.T) {
	for _, e := range []string{`\`, `a\`, `\q`, `\x`, `\x1`, `\xzz`, `\u`, `\u12`, `\u12g4`, `\ud83d`, `\ud83dx`, `\ud83dA`, `\ud83d\ud83d`, `\x2`, `\u00e`} {
		if b, ok := unescapeUserID(e); ok {
			t.Errorf("%q is taken as an escape of %+q", e, b)
		}
	}
	// A non-canonical escape that stands for the bytes is read by the inverse and refused by the reader's rule.
	if b, ok := unescapeUserID(`a\x20b`); !ok || string(b) != "a b" {
		t.Fatal("the inverse does not read an escape")
	}
	if escapeIsCanonical(`\u0061\x20b`, digestHex([]byte("a b"))) || escapeIsCanonical(`a\x20b`, digestHex([]byte("a b"))) {
		t.Error("a plain user ID, or a form that the writer does not write, is taken as a canonical escape")
	}
	// A non-plain user ID read through an escape that is not the writer's form (a character written by its code in the place
	// of itself) is not canonical, whatever its digest.
	for _, e := range []string{`a\u0020\x20b`, `\x61\x20\x20b`, `a\x20\x20\u0062`} {
		if b, ok := unescapeUserID(e); ok && escapeIsCanonical(e, digestHex(b)) {
			t.Errorf("%q is taken as the writer's escape of %+q", e, b)
		}
	}
	if !escapeIsCanonical(`a\x20\x20b`, digestHex([]byte("a  b"))) {
		t.Error("the escape of a user ID with two spaces is not canonical")
	}
}

// FuzzQzUnescapeUserID: any text read as an escape gives bytes whose escape is canonical and reads back to the same
// bytes; any bytes have an escape that reads back to them.
func FuzzQzUnescapeUserID(f *testing.F) {
	for _, s := range []string{"", `a\x20b`, `\u00e9`, `😀`, `\\`, `\x`, `\u12`, `\q`, "plain", "\x00\xff\"", `\x22\x5c`, `\ud83d`, `a`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if b, ok := unescapeUserID(s); ok {
			again, ok2 := unescapeUserID(escapeUserID(string(b)))
			if !ok2 || !bytes.Equal(again, b) {
				t.Fatalf("the bytes %+q of the escape %q do not read back", b, s)
			}
			if escapeIsCanonical(s, digestHex(b)) && escapeUserID(string(b)) != s {
				t.Fatalf("%q is taken as canonical and is not the writer's form of %+q", s, b)
			}
		}
		qzEscapeProperties(t, s)
	})
}

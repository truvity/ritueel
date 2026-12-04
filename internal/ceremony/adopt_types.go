package ceremony

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"ritueel.id/ritueel/internal/jsonset"
)

// This file is the plan of an adoption as typed values: the members that the plan of an adoption adds to the plan of
// the first apply of a test root (adoption and a list of signatures of its own). The members that it shares with
// that plan are the same ones in this package, and the two plans are told apart by the change word of applies.

// The values of an adoption plan.
const (
	// kindPrimarySelf and kindPrimaryRevocation are the kinds of signature that the plan of the first apply
	// has too (docs/reference/ceremony-record.md, "The plan"); kindUserIDRevocation is the kind of the
	// revocation of a user ID that is retired.
	kindPrimarySelf       = "primary-self-signature"
	kindPrimaryRevocation = "primary-revocation"
	kindUserIDRevocation  = "user-id-revocation"
	// The actions of a user ID.
	actionKeep   = "keep"
	actionAdd    = "add"
	actionRetire = "retire"
	// endNever is the end of a key that has none.
	endNever = "never"
	// reasonUserIDGone is the word of the reason of the revocation of a user ID that is retired.
	reasonUserIDGone = "no-longer-valid"
	// trustSetName names the trust set that a run writes, by its number and a place for the digest.
	trustSetName = "trust/1-*"
)

// Adoption is the member adoption of the plan of an adoption: what the key is, what the plan does to each of
// its user IDs, what it leaves as it is and which files a run writes. It holds public facts only: the digest of
// the exported file is its only trace, and neither the path nor the name of that file is in it.
type Adoption struct {
	// Label is the label of the key in the bundle.
	Label string `json:"label"`
	// Fingerprint is the version 4 fingerprint of the primary, 40 lower-case hexadecimal digits.
	Fingerprint string `json:"fingerprint"`
	// Created is the creation time of the primary, Algorithm is "RSA 4096", "ECDSA P-384" or "EdDSA Ed25519",
	// and SecretProtected says whether the secret in the exported file is protected by a passphrase.
	Created         string `json:"created"`
	Algorithm       string `json:"algorithm"`
	SecretProtected bool   `json:"secret_protected"`
	// ExportSHA256 is the SHA-256 of the exported file, whole.
	ExportSHA256 string `json:"export_sha256"`
	// CertificateSHA256 is the SHA-256 of the public certificate that the reader of the key assembled from
	// the signatures that the primary made, before the adoption.
	CertificateSHA256 string `json:"certificate_sha256"`
	// ValidUntil is the new end of the key: 00:00 UTC of the day of the wanted file.
	ValidUntil string `json:"valid_until"`
	// EndBefore is the end of the key before: the earliest end that a signature of it says, or "never".
	// EndSourcesAgree says whether every signature that says an end says the same one.
	EndBefore       string `json:"end_before"`
	EndSourcesAgree bool   `json:"end_sources_agree"`
	// DirectKey says that the key has a direct-key signature, which is made again, and DirectEnd is the end
	// of the key that it says today: a time, or "never". DirectEnd is there exactly when DirectKey is true.
	DirectKey bool   `json:"direct_key"`
	DirectEnd string `json:"direct_end,omitempty"`
	// DirectUncounted is the same for the direct-key signatures, and is there only when DirectKey is true.
	DirectUncounted int64 `json:"direct_uncounted,omitempty"`
	// Reasons are the reasons of the key revocations that are made in advance and stored, in order.
	Reasons []string `json:"reasons"`
	// Writes are the names of the files that a run writes: the key file and the revocations in the key
	// directory, the root.json of the key and the certificate in the trust set.
	Writes []string `json:"writes"`
	// UserIDs are the live user IDs of the key and the ones that are added, with what happens to each.
	UserIDs []AdoptUserID `json:"user_ids"`
	// Subkeys are the subkeys of the key, which the adoption leaves as they are.
	Subkeys []AdoptSubkey `json:"subkeys,omitempty"`
	// Counts are what the certificate leaves out and what it keeps without a new signature.
	Counts AdoptCounts `json:"counts"`
}

// AdoptUserID is one user ID of the plan: the text (or, for a text that is not printable ASCII, its escape),
// the digest of the exact bytes and the action. The place of a user ID in the list, from 1, is its k in the
// subject user-id-k of a signature.
type AdoptUserID struct {
	// Text is the user ID when it is plain (see [isPlainUserID]), and Escaped is its escape for any other (see
	// [escapeUserID]): exactly one is there.
	Text    string `json:"text,omitempty"`
	Escaped string `json:"escaped,omitempty"`
	// SHA256 is the digest of the exact bytes of the user ID.
	SHA256 string `json:"sha256"`
	// Action is keep (signed again), add (new) or retire (revoked: no longer valid).
	Action string `json:"action"`
	// Named says that a wanted file names the user ID: the person of ritueel.yaml, or an entry of
	// want/openpgp.yaml. A user ID that is kept and is not named is kept as it is, without a word of the
	// wanted files. Every user ID that is added or retired is named.
	Named bool `json:"named,omitempty"`
	// Primary marks the one user ID that gets the primary flag: the person of ritueel.yaml. WasPrimary says that
	// the newest signature of the user ID carried the primary mark before: it is there for a user ID that is kept
	// or retired, any number of them can say it, and each that is not the primary now loses the mark.
	Primary    bool `json:"primary,omitempty"`
	WasPrimary bool `json:"was_primary,omitempty"`
	// End is the end of the key that the newest signature of this user ID says today: a time, or "never". It
	// is there for a user ID that is kept or retired, since each of them is a source of the end of the key.
	End string `json:"end,omitempty"`
	// Uncounted is the number of signatures on this user ID that claim to be made by the key and that ritueel
	// cannot count, every one of them older than the signature that it counted for the user ID: they are shown and
	// not refused.
	Uncounted int64 `json:"uncounted,omitempty"`
	// Weak says that the newest signature that holds the user ID is made with SHA-1: a new signature takes
	// over what that signature says, and the confirmation of the plan is the confirmation of it. Tied says
	// that two signatures of it that were equal in time differ in what a new signature takes over, and the
	// bytes of the packets decided.
	Weak bool `json:"weak,omitempty"`
	Tied bool `json:"tied,omitempty"`
}

// AdoptSubkey is a subkey of the key as the plan shows it. The adoption does not change it, does not make a
// signature on it and does not keep its secret.
type AdoptSubkey struct {
	Fingerprint string `json:"fingerprint"`
	Algorithm   string `json:"algorithm"`
	// Form is "public", "stub" or "with secret": what the exported file held of it.
	Form    string `json:"form"`
	Created string `json:"created"`
	// Revoked is true when a revocation of it counts, and Weak when its binding is made with SHA-1.
	Revoked bool `json:"revoked,omitempty"`
	Weak    bool `json:"weak,omitempty"`
}

// AdoptCounts are the counts of the plan: what stays as it is and what is left out of the certificate.
type AdoptCounts struct {
	// UserAttributes are the photographs that stay in the certificate and are not signed again, and
	// AttributesLeftOut those that are not in it.
	UserAttributes         int64 `json:"user_attributes"`
	AttributesLeftOut      int64 `json:"attributes_left_out"`
	SubkeysLeftOut         int64 `json:"subkeys_left_out"`
	UserIDsRevoked         int64 `json:"user_ids_revoked"`
	CertificationsByOthers int64 `json:"certifications_by_others"`
	DuplicatesDropped      int64 `json:"duplicates_dropped"`
	// UncountedClaims are the signatures that claim to be made by the key and that the reader did not count;
	// every one of them is older than the newest signature that counted, or the plan is refused (one as new as
	// that signature cannot be ordered against it).
	UncountedClaims int64 `json:"uncounted_claims"`
}

// AdoptPref is a carried preference subpacket: its type and its bytes in lower-case hexadecimal.
type AdoptPref struct {
	Type int64  `json:"type"`
	Data string `json:"data"`
}

// AdoptContent is what a self-signature or a direct-key signature says, as it will be written.
type AdoptContent struct {
	// End is the end of the key that it sets: the valid_until of the adoption.
	End string `json:"end"`
	// FlagsWritten says that the key flags are written, and KeyFlags is their first octet; FlagsTruncated says
	// that the source had more than one octet and the rest is lost.
	FlagsWritten   bool  `json:"flags_written"`
	KeyFlags       int64 `json:"key_flags"`
	FlagsTruncated bool  `json:"flags_truncated,omitempty"`
	// Prefs are the preference subpackets that it carries, in the order written, and Dropped are the types of
	// the subpackets of its source that it does not carry as they are.
	Prefs   []AdoptPref `json:"prefs,omitempty"`
	Dropped []int64     `json:"dropped,omitempty"`
	// SourceWeak and SourceTied say that the source signature is made with SHA-1, and that it was chosen by
	// the bytes of the packets.
	SourceWeak bool `json:"source_weak,omitempty"`
	SourceTied bool `json:"source_tied,omitempty"`
	// Primary says that it carries the primary user ID flag.
	Primary bool `json:"primary,omitempty"`
	// Template is the place k of the user ID that a new user ID takes its key flags and preferences from; it
	// is 0 for every other signature.
	Template int64 `json:"template,omitempty"`
}

// AdoptSignature is one signature of an adoption plan: its kind and subject, the key that signs, the digest of
// the exact bytes that the key signs, and everything that the signature says. The subject is the label of the
// key, or the label, a slash and user-id-k for a signature on a user ID.
type AdoptSignature struct {
	N       int64  `json:"n"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Key     string `json:"key"`
	// Reason is the reason of a revocation.
	Reason string `json:"reason,omitempty"`
	// SigType is the type of the OpenPGP signature: 19 (0x13), 31 (0x1F), 32 (0x20) or 48 (0x30).
	SigType   int64  `json:"sig_type"`
	TBSSHA256 string `json:"tbs_sha256"`
	// Content is what a self-signature or a direct-key signature says; a revocation has none.
	Content *AdoptContent `json:"content,omitempty"`
}

// userIDWord is the subject of a signature on the k-th user ID (from 1) of the key labelled label.
func userIDWord(label string, k int) string { return fmt.Sprintf("%s/user-id-%d", label, k) }

// adoptionWrites are the names of the files that a run writes, from the label, the fingerprint and the reasons:
// the key file and each revocation in the key directory, the root.json of the key, and the two files of the
// certificate in the first trust set.
func adoptionWrites(label, fp string, reasons []string) []string {
	out := []string{"key-dir/" + label + ".openpgp.key.age"}
	for _, r := range reasons {
		out = append(out, "key-dir/"+label+".revocation."+r+".pgp.age")
	}
	return append(out, "roots/"+label+"/root.json", trustSetName+"/"+fp+".pgp", trustSetName+"/"+fp+".asc")
}

// isPlainUserID reports whether a user ID is shown as it is: printable ASCII with no double quote, no backslash,
// no space at either end and no two spaces in a row. The words show a plain user ID between double quotes and
// every other one in the escape of [jsonset.EscapeExact], so that no user ID can close the quotes or write words
// of the program's own; the member text of the plan holds only a plain one, and escaped any other. The escape is
// the exact escape of [jsonset.EscapeExact] with a double quote and a backslash of the user ID written in their
// \x form too, so that an escaped user ID holds no double quote and no backslash that is not the start of an
// escape.
func isPlainUserID(s string) bool {
	if s == "" || !printableASCII(s) || strings.ContainsAny(s, `"\`) || s[0] == ' ' || s[len(s)-1] == ' ' {
		return false
	}
	return !strings.Contains(s, "  ")
}

// ShowUserID is how the words of a plan show a user ID: a plain one between double quotes, as it is, and any other in the canonical escape with a note that
// it is shown escaped, so that two different byte strings never look alike. status shows a user ID the same way, so that the plan and the status agree.
func ShowUserID(text string) string {
	if isPlainUserID(text) {
		return `"` + text + `"`
	}
	return escapeUserID(text) + " (shown escaped: it is not plain text)"
}

// UserIDDigestPrefix is the first eight characters of the SHA-256 of the exact bytes of a user ID, as the words of a plan show them.
func UserIDDigestPrefix(text string) string { return prefixOf(digestHex([]byte(text))) }

// escapeUserID is the escape of a user ID that is not plain: [jsonset.EscapeExact], with each double quote written
// \x22 and each backslash of the user ID (which that escape doubles) written \x5c. The result holds no double
// quote, and every backslash in it starts \u or \x; it is one to one, since \x22 and \x5c come from no other
// character of that escape.
func escapeUserID(s string) string {
	e := jsonset.EscapeExact(s)
	var b strings.Builder
	for i := 0; i < len(e); i++ {
		switch {
		case e[i] == '"':
			b.WriteString(`\x22`)
		case e[i] == '\\' && i+1 < len(e) && e[i+1] == '\\':
			b.WriteString(`\x5c`)
			i++
		case e[i] == '\\' && i+1 < len(e):
			b.WriteByte(e[i])
			b.WriteByte(e[i+1])
			i++
		default:
			b.WriteByte(e[i])
		}
	}
	return b.String()
}

// isEscapedUserID reports whether s has the form that [escapeUserID] gives: printable ASCII with no space and no
// double quote, at least one backslash (the escape of a user ID that is not plain always has one), and every
// backslash the start of \u or \x.
func isEscapedUserID(s string) bool {
	if !printableASCII(s) || isPlainUserID(s) || strings.ContainsAny(s, `" `) || !strings.Contains(s, `\`) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && (i+1 >= len(s) || (s[i+1] != 'u' && s[i+1] != 'x')) {
			return false
		}
	}
	return true
}

// printableASCII reports whether every byte of s is printable ASCII, the space included.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// digestHex is the SHA-256 of b in lower-case hexadecimal.
func digestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// plural writes a count with its noun, the singular for one: "1 signature", "3 signatures".
func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// agree is the first text for a count of one and the second for any other count: the verb or the pronoun that
// follows a count agrees with it ("1 signature that claims", "3 signatures that claim").
func agree(n int64, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// shownUserID is how a refusal names a user ID of the export: its number and its text between quotation marks when
// the text is plain, and its escape (see [escapeUserID]) with a word that says so for any other, so that no user ID
// can close the quotation marks or write words of the program's own.
func shownUserID(k int, text string) string {
	if isPlainUserID(text) {
		return fmt.Sprintf("user ID %d \"%s\"", k, text)
	}
	return fmt.Sprintf("user ID %d %s (shown escaped: it is not plain text)", k, escapeUserID(text))
}

// unescapeUserID is the inverse of [escapeUserID]: the bytes of the user ID that an escape stands for, and false
// for text that is no escape of any (a backslash that starts nothing, a short or bad number, a lone surrogate).
func unescapeUserID(e string) ([]byte, bool) {
	var out []byte
	hexv := func(h string) (rune, bool) {
		// At most four hexadecimal digits are ever given, so 16 bits hold every value, and the conversion to a rune cannot overflow.
		v, err := strconv.ParseUint(h, 16, 16)
		return rune(v), err == nil && len(h) > 0
	}
	for i := 0; i < len(e); i++ {
		if e[i] != '\\' {
			out = append(out, e[i])
			continue
		}
		if i+1 >= len(e) {
			return nil, false
		}
		switch e[i+1] {
		case 'x':
			if i+4 > len(e) {
				return nil, false
			}
			// Two hexadecimal digits are one byte: parsed with a size of 8 bits, the value cannot be more than a byte holds.
			b, err := strconv.ParseUint(e[i+2:i+4], 16, 8)
			if err != nil {
				return nil, false
			}
			out = append(out, byte(b))
			i += 3
		case 'u':
			if i+6 > len(e) {
				return nil, false
			}
			v, ok := hexv(e[i+2 : i+6])
			if !ok {
				return nil, false
			}
			i += 5
			if v >= 0xD800 && v < 0xDC00 {
				if i+7 > len(e) || e[i+1] != '\\' || e[i+2] != 'u' {
					return nil, false
				}
				lo, ok := hexv(e[i+3 : i+7])
				if !ok || lo < 0xDC00 || lo > 0xDFFF {
					return nil, false
				}
				v = 0x10000 + (v-0xD800)<<10 + (lo - 0xDC00)
				i += 6
			}
			out = utf8.AppendRune(out, v)
		default:
			return nil, false
		}
	}
	return out, true
}

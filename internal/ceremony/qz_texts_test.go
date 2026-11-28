package ceremony_test

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// No text that a person reads holds a name from the code: a limit by its constant (MaxForeign...), a package, a type or a
// function, a dot between names, a bracket. The scan runs over every refusal that these tests can produce, one for each
// reason, and over the failures of the reader of the plan and of the file.

var (
	qzAllowedTokens = regexp.MustCompile(`[A-Za-z0-9._-]+@[A-Za-z0-9.-]+|ritueel\.yaml|want/[a-z/]+\.yaml|user_ids\[\d+\]|keys\[\d+\]|\d{4}-\d\d-\d\dT[\d:]+Z|[0-9a-f]{8,64}|\b(OpenPGP|EdDSA|ECDSA|ECDH|ASCII|UTF-8|SHA-1|SHA-256|RFC)\b`)
	qzGoName        = regexp.MustCompile(`\bMax[A-Za-z]*|\b(Err[A-Z]\w*|openpgp|fsx|keydir|ForeignKey|ReadForeign\w*|TemplateUserID)\b|[a-z][A-Z]|[A-Za-z]\.[A-Za-z]|\[|\]|\bfunc\b|\bnil\b`)
)

// qzGoNames returns the parts of a text that look like a name from the code.
func qzGoNames(text string) []string {
	return qzGoName.FindAllString(qzAllowedTokens.ReplaceAllString(text, " "), -1)
}

func TestQzGoNamesFindsWhatItLooksFor(t *testing.T) {
	for _, bad := range []string{"more than MaxForeignUserIDs (32)", "openpgp: refused", "an ErrForeignKey", "call ReadForeignKey", "a.b", "x[1]", "fsx: invalid", "camelCase"} {
		if len(qzGoNames(bad)) == 0 {
			t.Errorf("%q is not found", bad)
		}
	}
	for _, good := range []string{"the limit for the number of user IDs (32)", "user_ids[1] of want/openpgp.yaml is a user ID", "made at 2026-11-26T12:00:00Z", "an OpenPGP program, EdDSA and ECDSA keys, SHA-1 and UTF-8", "digest 0a1b2c3d"} {
		if got := qzGoNames(good); len(got) != 0 {
			t.Errorf("%q gives %v", good, got)
		}
	}
}

// qzRefusalTexts makes a refusal or a failure for each reason that the plan has, and returns the texts by name.
func qzRefusalTexts(t *testing.T) map[string]string {
	t.Helper()
	texts := map[string]string{}
	put := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: no error", name)
			return
		}
		texts[name] = err.Error()
	}
	base := qzMake(t, qzBase())
	person := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr}
	day := 24 * time.Hour
	plan := func(name string, file []byte, w qzWant, at time.Time) {
		t.Helper()
		_, err := qzPlan(t, file, w, at)
		put(name, err)
	}
	planFP := func(name string, file []byte) {
		t.Helper()
		_, err := qzPlanAt(t, file, base.Fingerprint, qzWant{}, qzNow, qzNow)
		put(name, err)
	}
	planFP("import-refused: not a key", []byte("not a key at all, and not a packet"))
	planFP("import-refused: cut short", base.File[:len(base.File)-3])
	plan("import-refused: user ID too long", qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: strings.Repeat("A", 2049)})).File, qzWant{}, qzNow)
	over := qzBase()
	over.Photos = 200
	plan("import-refused: too many user attributes", qzMake(t, over).File, qzWant{}, qzNow)
	planFP("import-refused: file too large", bytes.Repeat([]byte{0x99}, 8<<20+1))
	planFP("import-refused: empty", nil)
	pub := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{person}, PublicOnly: true})
	_, errNS := qzPlanAt(t, pub.File, pub.Fingerprint, qzWant{}, qzNow, qzNow)
	put("primary-no-secret", errNS)
	other := exporttest.Make(t, exporttest.Spec{Variant: 1, Identities: []exporttest.Identity{person}, Subkeys: exporttest.EncryptionAndSigning})
	if _, err := qzPlanAt(t, other.File, base.Fingerprint, qzWant{}, qzNow, qzNow); true {
		put("import-key-differs", err)
	}
	rev := qzBase()
	rev.Revoked = true
	plan("key-revoked", qzMake(t, rev).File, qzWant{}, qzNow)
	unread := qzBase()
	unread.OtherKeyRevokes = true
	plan("revocation-unread: key", qzMake(t, unread).File, qzWant{}, qzNow)
	plan("revocation-unread: user ID", qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Old Name <old@example.org>", OtherRevokes: true})).File, qzWant{}, qzNow)
	late := func(at time.Time) []qzUID {
		return []qzUID{{Raw: qzPerson}, {Raw: "Late <l@example.org>", Hash: crypto.SHA224, At: at}}
	}
	plan("uncounted-newer: key", qzMake(t, qzBase(late(exporttest.Epoch.Add(day))...)).File, qzWant{}, qzNow)
	plan("uncounted-newer: key, equal", qzMake(t, qzBase(late(exporttest.Epoch)...)).File, qzWant{}, qzNow)
	clock := qzBase(late(qzNow)...)
	clock.SignedAt = qzNow.Add(time.Hour)
	plan("uncounted-newer: key, clock", qzMake(t, clock).File, qzWant{}, qzNow)
	plan("uncounted-newer: no time", qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Late <l@example.org>", Extra: qzNoTimeClaim(qzEntity(t, exporttest.P384, 0, exporttest.NoSubkey).PrimaryKey.KeyId)})).File, qzWant{}, qzNow)
	signedLater := exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, SignedOffset: 2 * time.Hour}
	perUser := exporttest.Identity{Name: "Alpha One", Email: "alpha@example.org", Uncounted: true, UncountedOffset: time.Hour}
	plan("uncounted-newer: user ID", exporttest.Make(t, aoSpec(perUser, signedLater)).File, qzWant{}, qzNow)
	direct := aoSpec(signedLater)
	direct.DirectKey, direct.DirectUncounted, direct.DirectUncountedOffset = true, true, time.Hour
	plan("uncounted-newer: direct key", exporttest.Make(t, direct).File, qzWant{}, qzNow)
	local := exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableNo}
	plan("uncounted-newer: added user ID", exporttest.Make(t, aoSpec(signedLater, local)).File, qzWant{Users: []qzWantedUser{{"Marked Person", "marked@example.org", false}}}, qzNow)
	_, errTB := qzPlanAt(t, base.File, "", qzWant{Until: "2025-01-01"}, exporttest.Epoch.Add(time.Hour), exporttest.Epoch.Add(-time.Hour))
	put("time-before-key", errTB)
	if _, err := qzPlanAt(t, base.File, "", qzWant{}, qzNow, qzNow.Add(-day)); true {
		put("expiry-bound: too far", err)
	}
	if _, err := qzPlanAt(t, base.File, "", qzWant{}, qzNow, time.Date(2029, 11, 26, 0, 0, 0, 0, time.UTC)); true {
		put("expiry-bound: not after now", err)
	}
	plan("user-id-not-live: retire nothing", base.File, qzWant{Users: []qzWantedUser{{"Nobody Here", "nobody@example.org", true}}}, qzNow)
	plan("user-id-not-live: revoked wanted", qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "Gone Name <gone@example.org>", Revoke: true})).File, qzWant{Users: []qzWantedUser{{"Gone Name", "gone@example.org", false}}}, qzNow)
	plan("user-id-not-live: person revoked", qzMake(t, qzBase(qzUID{Raw: qzPerson, Revoke: true}, qzUID{Raw: "Old Name <old@example.org>"})).File, qzWant{}, qzNow)
	many := func(n int) []qzUID {
		var ids []qzUID
		for i := 0; i < n; i++ {
			ids = append(ids, qzUID{Raw: fmt.Sprintf("Many %02d <m%02d@example.org>", i, i)})
		}
		return ids
	}
	plan("adoption-limit: user IDs", qzMake(t, qzBase(many(32)...)).File, qzWant{}, qzNow)
	plan("user-id-existing", qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "a\tb <x@example.org>"})).File, qzWant{}, qzNow)
	plan("user-id-existing: not UTF-8", qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: "a\xffb <x@example.org>"})).File, qzWant{}, qzNow)
	plan("user-id-local: user ID", exporttest.Make(t, aoSpec(person, exporttest.Identity{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableYes})).File, qzWant{}, qzNow)
	dl := qzBase()
	dl.DirectHashed = qzSubExportable
	plan("user-id-local: direct key", qzMake(t, dl).File, qzWant{}, qzNow)
	plan("template-ambiguous", qzMake(t, qzBase(qzUID{Raw: "Alpha One <alpha@example.org>"}, qzUID{Raw: "Beta Two <beta@example.org>", Encrypt: true})).File, qzWant{}, qzNow)
	plan("no-live-user-id", qzMake(t, qzBase(qzUID{Raw: "Old Name <old@example.org>"})).File, qzWant{Users: []qzWantedUser{{"Old Name", "old@example.org", true}}}, qzNow)
	// The reader of the plan, for edits of every kind.
	good := qzRich(t)[1]
	for name, edit := range map[string]func(m map[string]any){
		"reader: unknown member": func(m map[string]any) { m["qa_unknown"] = 1 },
		"reader: a wrong type":   func(m map[string]any) { m["adoption"] = "x" },
		"reader: no signatures":  func(m map[string]any) { m["signatures"] = []any{} },
		"reader: a bad escape": func(m map[string]any) {
			qzEditUser(m, func(u map[string]any) { delete(u, "text"); u["escaped"] = `a\x20b` })
		},
		"reader: a bad end": func(m map[string]any) { m["adoption"].(map[string]any)["end_before"] = "2020-01-01T00:00:00Z" },
		"reader: a negative count": func(m map[string]any) {
			m["adoption"].(map[string]any)["counts"].(map[string]any)["uncounted_claims"] = -1
		},
	} {
		m := pfDecode(t, good.JSON)
		edit(m)
		_, err := ceremony.ReadPlanOut(aoEncode(t, m))
		put(name, err)
	}
	// The file of the export, for faults of the file.
	dir := t.TempDir()
	bundle := filepath.Join(dir, "bundle")
	if err := os.Mkdir(bundle, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "a.gpg"), base.File, 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(outside, "big.gpg")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Truncate(fsx.MaxReadSize + 1)
	_ = f.Close()
	_ = os.Symlink(filepath.Join(outside, "a.gpg"), filepath.Join(outside, "link.gpg"))
	_ = os.Symlink(outside, filepath.Join(dir, "linkdir"))
	_ = os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, "linknone"))
	_ = os.Mkdir(filepath.Join(outside, "folder.gpg"), 0o700)
	if err := os.WriteFile(filepath.Join(bundle, "inside.gpg"), base.File, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"file: missing": filepath.Join(outside, "none.gpg"), "file: too large": big, "file: link": filepath.Join(outside, "link.gpg"), "file: folder": filepath.Join(outside, "folder.gpg"), "file: odd name": filepath.Join(outside, "a b.gpg"), "file: in the bundle": filepath.Join(bundle, "inside.gpg"), "file: no folder": filepath.Join(dir, "none", "a.gpg"), "file: parent is a file": filepath.Join(outside, "a.gpg", "b.gpg"), "file: folder is a link": filepath.Join(dir, "linkdir", "a.gpg"), "file: folder is a link to nothing": filepath.Join(dir, "linknone", "a.gpg")} {
		_, err := ceremony.ReadExportFile(path, bundle)
		put(name, err)
		var refused *ceremony.RefusedError
		_ = errors.As(err, &refused)
	}
	return texts
}

func qzEditUser(m map[string]any, f func(u map[string]any)) {
	for _, u := range m["adoption"].(map[string]any)["user_ids"].([]any) {
		um := u.(map[string]any)
		if _, ok := um["text"]; ok {
			f(um)
			return
		}
	}
}

func TestNoRefusalTextOfAnyReasonHoldsANameFromTheCode(t *testing.T) {
	texts := qzRefusalTexts(t)
	names := make([]string, 0, len(texts))
	for name := range texts {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) < 40 {
		t.Errorf("only %d refusals were made", len(names))
	}
	reasons := map[string]bool{}
	for _, name := range names {
		text := texts[name]
		reasons[strings.SplitN(name, ":", 2)[0]] = true
		if got := qzGoNames(text); len(got) != 0 {
			t.Errorf("%s: the text holds %q: %s", name, got, text)
		}
		if !pfPrintable(text) {
			t.Errorf("%s: the text is not printable ASCII: %+q", name, text)
		}
		reasons[strings.SplitN(name, ":", 2)[0]] = true
	}
	for _, r := range []string{ceremony.ReasonImportRefused, ceremony.ReasonPrimaryNoSecret, ceremony.ReasonImportKeyDiffers, ceremony.ReasonKeyRevoked, ceremony.ReasonRevocationUnread, ceremony.ReasonUncountedNewer, ceremony.ReasonTimeBeforeKey, ceremony.ReasonExpiryBound, ceremony.ReasonUserIDNotLive, ceremony.ReasonAdoptionLimit, ceremony.ReasonUserIDExisting, ceremony.ReasonUserIDLocal, ceremony.ReasonTemplateAmbiguous, ceremony.ReasonNoLiveUserID} {
		if !reasons[r] {
			t.Errorf("no text of the reason %s was scanned", r)
		}
	}
}

// What a person reads for a key with too many user attributes (photographs), pinned as it is.
func TestTheSentenceForTooManyUserAttributesIsPinned(t *testing.T) {
	s := qzBase()
	s.Photos = 200
	_, err := qzPlan(t, qzMake(t, s).File, qzWant{}, qzNow)
	aoWantRefusal(t, err, ceremony.ReasonImportRefused, "the exported file is refused (the file passes a limit of the reader: the file has more than 32 user attributes)")
}

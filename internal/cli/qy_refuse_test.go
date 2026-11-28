//go:build linux || darwin

package cli

import (
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// Every refusal of the plan of an adoption through the command: the exit code, the reason code, the words, and that
// nothing is written anywhere (the bundle folder, the key directory, the folder of the exported file and the
// folder that holds them all are listed before and after). Each refusal has a neighbour that is planned.

// qyIn is one run of apply --plan-only --import.
type qyIn struct {
	file  []byte
	fp    string    // the fingerprint that the root file wants; empty is the key of file
	until string    // the end in the root file; empty is 2029-11-20
	users string    // the entries of want/openpgp.yaml, each a line
	clock time.Time // empty is apClock
}

// qyOut is what a run did.
type qyOut struct {
	r               result
	before, after   []string
	bundle, keysDir string
}

func qyAttempt(t *testing.T, in qyIn) qyOut {
	t.Helper()
	fp := in.fp
	if fp == "" {
		fp = qyFingerprint(t, in.file)
	}
	until := in.until
	if until == "" {
		until = "2029-11-20"
	}
	root := strings.Replace(aiRootFmt, "%q", `"`+fp+`"`, 1)
	root = strings.Replace(root, `"2029-11-20"`, `"`+until+`"`, 1)
	files := map[string]string{"ritueel.yaml": aiSettings, "want/roots/openpgp.yaml": root}
	if in.users != "" {
		files["want/openpgp.yaml"] = "version: 1\nuser_ids:\n" + in.users
	}
	dir := apBundle(t, files)
	keys := apKeys(t)
	file := aiExport(t, "key.gpg", in.file)
	parent := filepath.Dir(dir)
	if filepath.Dir(filepath.Dir(keys)) != parent || filepath.Dir(filepath.Dir(file)) != parent {
		// The three folders are the temporary folders of one test, which share a parent.
		t.Fatalf("the folders of the run do not share a parent: %s %s %s", parent, keys, file)
	}
	clock := in.clock
	if clock.IsZero() {
		clock = apClock
	}
	before := crqSnapshot(t, parent)
	r := apPlanOnly(t, clock, dir, "--import", file, "--key-dir", keys, "--output", "json")
	return qyOut{r: r, before: before, after: crqSnapshot(t, parent), bundle: dir, keysDir: keys}
}

// qyWantRefused fails unless the run is the refusal with the code and the words, and wrote nothing.
func qyWantRefused(t *testing.T, o qyOut, code string, words ...string) {
	t.Helper()
	if o.r.code != ExitRefused {
		t.Fatalf("exit code %d, want %d: (%q, %q)", int(o.r.code), int(ExitRefused), o.r.stdout, o.r.stderr)
	}
	obj := apObject(t, o.r.stdout)
	reasons, _ := obj["reasons"].([]any)
	if obj["outcome"] != "refused" || len(reasons) != 1 || reasons[0] != code {
		t.Errorf("the object: %v, want the reason %s", obj, code)
	}
	for _, w := range append(words, "nothing was written") {
		if !strings.Contains(o.r.stderr, w) {
			t.Errorf("the words lack %q: %q", w, o.r.stderr)
		}
	}
	if !printable([]byte(strings.ReplaceAll(o.r.stderr, "\n", ""))) || !printable([]byte(strings.ReplaceAll(o.r.stdout, "\n", ""))) {
		t.Errorf("the output holds a byte that is not printable ASCII: %+q", o.r.stderr)
	}
	if got := qyGoNames(o.r.stderr); len(got) != 0 {
		t.Errorf("the words name something from the code %q: %s", got, o.r.stderr)
	}
	crqSame(t, "the refused run", o.before, o.after)
	if ents, err := os.ReadDir(o.keysDir); err != nil || len(ents) != 0 {
		t.Errorf("the key directory holds %d entries: %v", len(ents), err)
	}
}

// qyWantPlanned fails unless the run made the plan (exit code 0 and the plan folder).
func qyWantPlanned(t *testing.T, o qyOut) {
	t.Helper()
	if o.r.code != ExitOK {
		t.Fatalf("the neighbour: exit code %d: (%q, %q)", int(o.r.code), o.r.stdout, o.r.stderr)
	}
	if len(o.after) <= len(o.before) {
		t.Errorf("the neighbour wrote nothing")
	}
	if _, err := os.Stat(filepath.Join(o.bundle, "history")); err != nil {
		t.Errorf("no history folder: %v", err)
	}
}

func qyFingerprint(t *testing.T, file []byte) string {
	t.Helper()
	return qyKeyOf(t, file)
}

// qyDamaged flips one character in the body of an armoured key.
func qyDamaged(t *testing.T, armour []byte) []byte {
	t.Helper()
	out := append([]byte(nil), armour...)
	i := strings.Index(string(out), "\n\n") + 2 + 70 // in the second line of the body
	if out[i] == 'A' {
		out[i] = 'B'
	} else {
		out[i] = 'A'
	}
	return out
}

func TestEveryRefusalOfAnAdoptionIsTheReasonTheExitCodeAndNothingWritten(t *testing.T) {
	base := qyMake(t, qyBase())
	spec := func(mod func(*qySpec), ids ...qyUID) []byte {
		s := qyBase(ids...)
		if mod != nil {
			mod(&s)
		}
		return qyMake(t, s).File
	}
	otherKey := exporttest.Make(t, exporttest.Spec{Variant: 1, Identities: []exporttest.Identity{{Name: "Other Person", Email: "other@example.org"}}, Subkeys: exporttest.EncryptionAndSigning})
	public := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: qyName, Email: qyAddr}}, PublicOnly: true})
	late := func(d time.Duration) []qyUID {
		return []qyUID{{Raw: qyPerson}, {Raw: "Late <l@example.org>", Hash: crypto.SHA224, At: exporttest.Epoch.Add(d)}}
	}
	tick := func(d time.Duration) time.Time { return exporttest.Epoch.Add(d) }

	type tc struct {
		name  string
		bad   qyIn
		good  qyIn
		code  string
		words []string
	}
	cases := []tc{
		{"import-refused: not a key", qyIn{file: []byte("not a key"), fp: base.Fingerprint}, qyIn{file: base.File}, "import-refused", []string{"the exported file is refused", "packet header"}},
		{"import-refused: armour damaged", qyIn{file: qyDamaged(t, exporttest.Armour(t, base.File)), fp: base.Fingerprint}, qyIn{file: exporttest.Armour(t, base.File), fp: base.Fingerprint}, "import-refused", []string{"the exported file is refused"}},
		{"import-refused: cut short", qyIn{file: base.File[:len(base.File)-3], fp: base.Fingerprint}, qyIn{file: base.File}, "import-refused", []string{"cut short"}},
		{"import-refused: a user ID longer than the limit", qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: strings.Repeat("A", 2040) + " <x@example.org>"}), fp: base.Fingerprint}, qyIn{file: base.File}, "import-refused", []string{"2048"}},
		{"primary-no-secret", qyIn{file: public.File, fp: public.Fingerprint}, qyIn{file: base.File}, "primary-no-secret", []string{"does not hold the secret of the primary key"}},
		{"import-key-differs", qyIn{file: otherKey.File, fp: base.Fingerprint}, qyIn{file: base.File}, "import-key-differs", []string{strings.ToUpper(base.Fingerprint[:4])}},
		{"key-revoked", qyIn{file: spec(func(s *qySpec) { s.Revoked = true })}, qyIn{file: base.File}, "key-revoked", []string{"revoked by a revocation of its own"}},
		{"revocation-unread: the key", qyIn{file: spec(func(s *qySpec) { s.OtherKeyRevokes = true })}, qyIn{file: base.File}, "revocation-unread", []string{"on the key"}},
		{"revocation-unread: a user ID", qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Old Name <old@example.org>", OtherRevokes: true})}, qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Old Name <old@example.org>"})}, "revocation-unread", []string{"on a user ID"}},
		{"uncounted-newer: a claim newer than the newest counted", qyIn{file: spec(nil, late(24*time.Hour)...)}, qyIn{file: spec(nil, late(-time.Second)...)}, "uncounted-newer", []string{"is as new as, or newer than, the newest signature that ritueel counted"}},
		{"time-before-key: the clock is before the key", qyIn{file: base.File, until: "2025-01-01", clock: tick(-time.Hour)}, qyIn{file: base.File, until: "2025-01-01", clock: tick(time.Second)}, "time-before-key", []string{"check the clock of this machine"}},
		{"time-before-key: the clock is the newest signature", qyIn{file: base.File, until: "2025-01-01", clock: tick(0)}, qyIn{file: base.File, until: "2025-01-01", clock: tick(time.Second)}, "time-before-key", []string{"is not after the newest signature"}},
		{"user-id-not-live: a retire that matches nothing", qyIn{file: base.File, users: "  - {name: Nobody Here, address: nobody@example.org, retire: true}\n"}, qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Nobody Here <nobody@example.org>"}), users: "  - {name: Nobody Here, address: nobody@example.org, retire: true}\n"}, "user-id-not-live", []string{"retires a user ID that the key does not have"}},
		{"user-id-not-live: a retire that differs in case", qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Old Name <old@example.org>"}), users: "  - {name: old name, address: old@example.org, retire: true}\n"}, qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Old Name <old@example.org>"}), users: "  - {name: Old Name, address: old@example.org, retire: true}\n"}, "user-id-not-live", []string{"character for character"}},
		{"user-id-not-live: a wanted user ID that the key has revoked", qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Gone Name <gone@example.org>", Revoke: true}), users: "  - {name: Gone Name, address: gone@example.org}\n"}, qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Gone Name <gone@example.org>"}), users: "  - {name: Gone Name, address: gone@example.org}\n"}, "user-id-not-live", []string{"has revoked already"}},
		{"user-id-not-live: the person's own user ID is revoked", qyIn{file: spec(nil, qyUID{Raw: qyPerson, Revoke: true}, qyUID{Raw: "Old Name <old@example.org>"})}, qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "Old Name <old@example.org>"})}, "user-id-not-live", []string{"is revoked already"}},
		{"user-id-existing: a live user ID that cannot be signed again", qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "a\tb <x@example.org>"})}, qyIn{file: spec(nil, qyUID{Raw: qyPerson}, qyUID{Raw: "a b <x@example.org>"})}, "user-id-existing", []string{"cannot be signed again"}},
		{"no-live-user-id: the only user ID is retired and the person's is new", qyIn{file: spec(nil, qyUID{Raw: "Old Name <old@example.org>"}), users: "  - {name: Old Name, address: old@example.org, retire: true}\n"}, qyIn{file: spec(nil, qyUID{Raw: "Old Name <old@example.org>"}, qyUID{Raw: "Keep Name <keep@example.org>"}), users: "  - {name: Old Name, address: old@example.org, retire: true}\n"}, "no-live-user-id", []string{"after this plan no user ID of the key would be live"}},
		{"template-ambiguous", qyIn{file: spec(nil, qyUID{Raw: "Alpha One <alpha@example.org>"}, qyUID{Raw: "Beta Two <beta@example.org>", Encrypt: true})}, qyIn{file: spec(nil, qyUID{Raw: "Alpha One <alpha@example.org>"}, qyUID{Raw: "Beta Two <beta@example.org>"})}, "template-ambiguous", []string{"do not agree"}},
	}
	marked := func(m exporttest.ExportMark) []byte {
		return exporttest.Make(t, exporttest.Spec{Subkeys: exporttest.EncryptionAndSigning, Identities: []exporttest.Identity{{Name: qyName, Email: qyAddr}, {Name: "Marked Person", Email: "marked@example.org", Mark: m}}}).File
	}
	cases = append(cases, tc{"user-id-local: an exportable mark of value 1", qyIn{file: marked(exporttest.ExportableYes)}, qyIn{file: marked(exporttest.NoMark)}, "user-id-local", []string{"carries a mark about being exportable"}})
	// 32 user IDs are the most that the reader takes, so a 33rd that the plan adds is refused. The refusal is a limit of
	// the reader, and it has the reason adoption-refused today: TestTheCountOfUserIDsIsRefusedAsALimit proves it.
	many := func(n int) []qyUID {
		ids := []qyUID{{Raw: qyPerson}}
		for i := 1; i < n; i++ {
			ids = append(ids, qyUID{Raw: fmt.Sprintf("Many %02d <m%02d@example.org>", i, i)})
		}
		return ids
	}
	cases = append(cases, tc{"adoption-limit: a 33rd user ID", qyIn{file: spec(nil, many(32)...), users: "  - {name: Newer Name, address: newer@example.org}\n"}, qyIn{file: spec(nil, many(31)...), users: "  - {name: Newer Name, address: newer@example.org}\n"}, "adoption-limit", []string{"the key would have 33 user IDs after this plan"}})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var bad, good qyOut
			t.Run("refused", func(t *testing.T) {
				bad = qyAttempt(t, c.bad)
				qyWantRefused(t, bad, c.code, c.words...)
			})
			t.Run("neighbour", func(t *testing.T) {
				good = qyAttempt(t, c.good)
				qyWantPlanned(t, good)
			})
		})
	}
}

// The shown-not-refused cases: an expired key, sources of the end that disagree and older claims that were not
// counted are in the words and the plan is made.
func TestAnExpiredKeySourcesThatDisagreeAndOlderClaimsAreShownAndNotRefused(t *testing.T) {
	expired := qyBase()
	expired.EndsAfter = 100 * 24 * time.Hour
	disagree := qyBase()
	disagree.Direct, disagree.EndsAfter, disagree.DirectEndsAfter = true, 2000*24*time.Hour, 3000*24*time.Hour
	older := qyBase(qyUID{Raw: qyPerson}, qyUID{Raw: "Late <l@example.org>", Hash: crypto.SHA224, At: exporttest.Epoch.Add(-time.Second)})
	for name, tc := range map[string]struct {
		spec  qySpec
		words string
	}{
		"an expired key":               {expired, "so it is expired today; this plan gives it a new end"},
		"sources of the end disagree":  {disagree, "do not agree on when it ends"},
		"older claims that stay out":   {older, "and it is older than the newest signature that counted"},
		"an older claim, counted once": {older, "1 signature that claims to be made by this key was not counted"},
	} {
		t.Run(name, func(t *testing.T) {
			o := qyAttempt(t, qyIn{file: qyMake(t, tc.spec).File})
			qyWantPlanned(t, o)
			if !strings.Contains(o.r.stderr, tc.words) {
				t.Errorf("the words lack %q:\n%s", tc.words, o.r.stderr)
			}
		})
	}
}

// A file of more than 8 MiB is the refusal import-refused (exit code 3) at the command, as the plan makes it, with no
// name and no path in the words, and nothing is written.
func TestAFileThatIsTooLargeIsRefusedWithTheReasonImportRefused(t *testing.T) {
	base := qyMake(t, qyBase())
	o := qyAttempt(t, qyIn{file: append([]byte(strings.Repeat("x", 8<<20)), 'x'), fp: base.Fingerprint})
	qyWantRefused(t, o, "import-refused", "is longer than 8388608 bytes")
	if strings.Contains(o.r.stderr, "key.gpg") {
		t.Errorf("the words name the file: %q", o.r.stderr)
	}
}

// The parts of a text that look like a name from the code: a limit by its constant, a package, a type, a dot between
// names, a bracket. The names of the wanted files and the addresses of the tests are not names from the code.
var (
	qyAllowedTokens = regexp.MustCompile(`[A-Za-z0-9._-]+@[A-Za-z0-9.-]+|ritueel\.yaml|want/[a-z/]+\.yaml|user_ids\[\d+\]|keys\[\d+\]|\d{4}-\d\d-\d\dT[\d:]+Z|[0-9a-f]{8,64}|\b(OpenPGP|EdDSA|ECDSA|ECDH|ASCII|UTF-8|SHA-1|SHA-256|RFC)\b`)
	qyGoName        = regexp.MustCompile(`\bMax[A-Za-z]*|\b(Err[A-Z]\w*|openpgp|fsx|keydir|ForeignKey|ReadForeign\w*|TemplateUserID)\b|[a-z][A-Z]|[A-Za-z]\.[A-Za-z]|\[|\]|\bfunc\b|\bnil\b`)
)

func qyGoNames(text string) []string {
	return qyGoName.FindAllString(qyAllowedTokens.ReplaceAllString(text, " "), -1)
}

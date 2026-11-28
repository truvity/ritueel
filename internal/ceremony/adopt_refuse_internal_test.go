package ceremony

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/wanted"
)

// The refusals of the judgement of an exported key that need a view that no program writes: a revocation by
// another key, signatures that were not counted, a user ID that breaks the rule of the text. The exported fields of
// a ForeignKey are for reading, and a test sets them to the values that the reader gives for such a file.

var aiClock = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

func aiWanted(t testing.TB, fp string) adoptWanted {
	t.Helper()
	root, err := wanted.ParseRoot("openpgp", []byte(fmt.Sprintf("version: 1\nkind: openpgp\nencryption: false\nkeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: \"2029-11-26\"}\n", fp)))
	if err != nil {
		t.Fatal(err)
	}
	return adoptWanted{Person: wanted.Person{Name: "Quokka Tester", Address: "quokka@example.org"}, Key: root.Keys()[0], Root: root.File.Path}
}

func aiKey(t testing.TB) (*openpgp.ForeignKey, adoptWanted) {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, Subkeys: exporttest.EncryptionAndSigning})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fk.Wipe)
	return fk, aiWanted(t, k.Fingerprint)
}

// aiID is an identity of exporttest with a name and an address.
func aiID(name, addr string) exporttest.Identity { return exporttest.Identity{Name: name, Email: addr} }

// aiMake makes the key of the tests with the identities given, with the person's own among them unless it is left out.
func aiMake(t testing.TB, mod func(*exporttest.Spec), ids ...exporttest.Identity) *exporttest.Key {
	t.Helper()
	spec := exporttest.Spec{Identities: ids, Subkeys: exporttest.EncryptionAndSigning}
	if mod != nil {
		mod(&spec)
	}
	return exporttest.Make(t, spec)
}

// aiUsers is the wanted user IDs of want/openpgp.yaml of a text of its entries.
func aiUsers(t testing.TB, entries string) []wanted.UserID {
	t.Helper()
	u, err := wanted.ParseUserIDs([]byte("version: 1\nuser_ids:\n" + entries))
	if err != nil {
		t.Fatal(err)
	}
	return u.Entries()
}

// aiJudge reads the exported file and judges it at the time given, as MakeAdoptionPlan does.
func aiJudge(t testing.TB, file []byte, w adoptWanted, at time.Time) (*Adoption, []AdoptSignature, error) {
	t.Helper()
	fk, err := readExport(file)
	if err != nil {
		return nil, nil, err
	}
	defer fk.Wipe()
	return adoptionOf(w, fk, digestHex(file), at)
}

func aiRefusal(t testing.TB, err error, code string, words ...string) {
	t.Helper()
	var refused *RefusedError
	if !errors.As(err, &refused) || len(refused.Reasons) != 1 || refused.Reasons[0] != code {
		t.Fatalf("err = %v, want the refusal %s", err, code)
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("the refusal %s lacks %q: %v", code, w, err)
		}
	}
	if !strings.HasSuffix(err.Error(), "nothing was written") {
		t.Errorf("the refusal %s does not say that nothing was written: %v", code, err)
	}
	for i := 0; i < len(err.Error()); i++ {
		if c := err.Error()[i]; c < 0x20 || c > 0x7e {
			t.Errorf("the refusal %s is not printable ASCII: %+q", code, err.Error())
			break
		}
	}
}

func TestARevocationThatAnotherKeyMadeOrThatWasNotReadIsRefusedAtEveryLevel(t *testing.T) {
	for name, set := range map[string]func(*openpgp.ForeignKey){
		"on the key, by another key": func(k *openpgp.ForeignKey) { k.OtherKeyRevocations = 1 },
		"on the key, unreadable":     func(k *openpgp.ForeignKey) { k.UnreadableRevocations = 1 },
		"on a user ID, by another":   func(k *openpgp.ForeignKey) { k.UserIDs[0].OtherRevocations = 2 },
		"on a user ID, unreadable":   func(k *openpgp.ForeignKey) { k.UserIDs[0].UnreadableRevocations = 1 },
		"on a subkey, by another":    func(k *openpgp.ForeignKey) { k.Subkeys[0].OtherRevocations = 1 },
		"on a subkey, unreadable":    func(k *openpgp.ForeignKey) { k.Subkeys[1].UnreadableRevocations = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			fk, w := aiKey(t)
			set(fk)
			_, _, err := adoptionOf(w, fk, strings.Repeat("0", 64), aiClock)
			aiRefusal(t, err, ReasonRevocationUnread, "the key may be revoked although its certificate does not show it")
		})
	}
}

func TestClaimsThatWereNotCountedAreRefusedUnlessTheyAreOlderAndHaveATime(t *testing.T) {
	fk, w := aiKey(t)
	b := fk.SigningBasis()
	cases := map[string]struct {
		n     int
		at    time.Time
		words string // "" is accepted: shown, not refused
	}{
		"no time":                            {1, time.Time{}, "it carries no time that can be compared"},
		"newer than the newest that counted": {2, b.Newest.Add(time.Second), "is as new as, or newer than, the newest signature that ritueel counted"},
		"not before the ceremony time":       {1, aiClock, ""},
		"older, shown":                       {3, b.Newest.Add(-time.Second), ""},
		"the same second as the newest":      {1, b.Newest, "is as new as, or newer than, the newest signature that ritueel counted"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			fk.UncountedClaims, fk.UncountedClaimsNewest = tc.n, tc.at
			a, _, err := adoptionOf(w, fk, strings.Repeat("0", 64), aiClock)
			switch {
			case name == "not before the ceremony time":
				// It is newer than the newest that counted too, and that comes first; one at the clock but not newer
				// is impossible, since the newest is before the clock.
				aiRefusal(t, err, ReasonUncountedNewer)
			case tc.words != "":
				// Every branch says what is true of the file and what to do, and names no option of a program.
				aiRefusal(t, err, ReasonUncountedNewer, tc.words, "holds "+plural(int64(tc.n), "signature", "signatures")+" that "+agree(int64(tc.n), "claims", "claim")+" to be made by this key and that ritueel cannot count", "a signature that is marked local (not exportable)",
					"another OpenPGP program may count "+agree(int64(tc.n), "it", "them")+" above the new signatures", "export the key again without "+agree(int64(tc.n), "it", "them"), "make the plan again")
				if strings.Contains(err.Error(), "sign the user IDs again") {
					t.Errorf("the advice does not remove the signatures: %v", err)
				}
			case err != nil || a.Counts.UncountedClaims != int64(tc.n):
				t.Errorf("accepted claims: %v, %+v", err, a)
			}
		})
	}
}

func TestAWantedUserIDThatBreaksTheRuleOfTheTextIsRefused(t *testing.T) {
	fk, w := aiKey(t)
	w.Users = []wanted.UserID{{Name: "Bad<Name", Address: "bad@example.org"}}
	_, _, err := adoptionOf(w, fk, strings.Repeat("0", 64), aiClock)
	aiRefusal(t, err, ReasonUserIDText, "user_ids[1] of want/openpgp.yaml is a user ID that cannot be signed")
	if strings.Contains(err.Error(), "Bad") {
		t.Errorf("the refusal shows the user ID: %v", err)
	}
	fk, w = aiKey(t)
	w.Person.Name = "Name<"
	_, _, err = adoptionOf(w, fk, strings.Repeat("0", 64), aiClock)
	aiRefusal(t, err, ReasonUserIDText, "the person of ritueel.yaml")
}

func TestAPlanningLimitIsPassedOnWithItsOwnReason(t *testing.T) {
	err := planRefusal(fmt.Errorf("%w: the certificate would be longer than MaxForeignKeyBytes", openpgp.ErrAdoptionLimit), []idPlan{{action: actionKeep}})
	aiRefusal(t, err, ReasonAdoptionLimit, "longer than the limit for the size of a key file")
}

func TestADifferentFingerprintInTheViewAndInTheBasisIsNotTheWantedKey(t *testing.T) {
	fk, w := aiKey(t)
	fk.Primary.Fingerprint = strings.Repeat("a", 40)
	_, _, err := adoptionOf(w, fk, strings.Repeat("0", 64), aiClock)
	aiRefusal(t, err, ReasonImportKeyDiffers)
}

func TestAnExportedFileThatTheReaderRefusesIsRefusedWithTheReasonImportRefused(t *testing.T) {
	k := aiMake(t, nil, aiID("Quokka Tester", "quokka@example.org"))
	for name, file := range map[string][]byte{
		"garbage":   []byte("this is not a key"),
		"one byte":  {0x99},
		"cut short": k.File[:len(k.File)/2],
		"a message": []byte("-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----\n"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := readExport(file)
			aiRefusal(t, err, ReasonImportRefused)
		})
	}
}

func TestAPublicKeyIsRefusedForWantingItsSecret(t *testing.T) {
	k := aiMake(t, func(s *exporttest.Spec) { s.PublicOnly = true }, aiID("Quokka Tester", "quokka@example.org"))
	_, err := readExport(k.File)
	aiRefusal(t, err, ReasonPrimaryNoSecret, "does not hold the secret of the primary key")
}

func TestAKeyThatIsNotTheWantedKeyIsRefusedWithBothFingerprints(t *testing.T) {
	k := aiMake(t, nil, aiID("Quokka Tester", "quokka@example.org"))
	other := aiMake(t, func(s *exporttest.Spec) { s.Variant = 1 }, aiID("Other Person", "other@example.org"))
	_, _, err := aiJudge(t, k.File, aiWanted(t, other.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonImportKeyDiffers, groupedFingerprint(k.Fingerprint), groupedFingerprint(other.Fingerprint))
}

func TestARevokedKeyIsRefused(t *testing.T) {
	k := aiMake(t, func(s *exporttest.Spec) { s.Revoked = true }, aiID("Quokka Tester", "quokka@example.org"))
	_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonKeyRevoked)
}

func TestACeremonyTimeThatIsNotAfterTheKeyIsRefused(t *testing.T) {
	// The newest signature is a day after the clock: a signature dated after the ceremony time would outrank the new one.
	for name, tc := range map[string]struct {
		signed time.Time
		ok     bool
	}{
		"a day after the clock": {aiClock.Add(24 * time.Hour), false},
		"at the clock":          {aiClock, false},
		"a second before it":    {aiClock.Add(-time.Second), true},
	} {
		t.Run(name, func(t *testing.T) {
			k := aiMake(t, func(s *exporttest.Spec) { s.SignedAt = tc.signed }, aiID("Quokka Tester", "quokka@example.org"))
			_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
			if tc.ok {
				if err != nil {
					t.Errorf("one second after the newest signature: %v", err)
				}
				return
			}
			aiRefusal(t, err, ReasonTimeBeforeKey, "check the clock of this machine")
		})
	}
}

func TestAnEndThatTheClockMakesTooLateOrTooFarIsRefused(t *testing.T) {
	k := aiMake(t, nil, aiID("Quokka Tester", "quokka@example.org"))
	w := aiWanted(t, k.Fingerprint) // the end is 2029-11-26
	for name, tc := range map[string]struct {
		now   time.Time
		words string // "" is accepted
	}{
		"the day of the end":     {time.Date(2029, 11, 26, 0, 0, 0, 0, time.UTC), "not after now"},
		"after the end":          {time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), "not after now"},
		"more than 36 months":    {time.Date(2026, 11, 25, 23, 59, 59, 0, time.UTC), "more than 36 months"},
		"36 months, to a second": {time.Date(2026, 11, 26, 0, 0, 0, 0, time.UTC), ""},
	} {
		t.Run(name, func(t *testing.T) {
			a, _, err := aiJudge(t, k.File, w, tc.now)
			if tc.words == "" {
				if err != nil || a.ValidUntil != "2029-11-26T00:00:00Z" {
					t.Errorf("the last day that is not too far: %v", err)
				}
				return
			}
			aiRefusal(t, err, ReasonExpiryBound, tc.words)
		})
	}
}

func TestALiveUserIDThatCannotBeSignedAgainIsRefusedUnlessItIsRetired(t *testing.T) {
	// The user ID has a line break in it: a program writes it, and no person can read it as written.
	odd := aiID("Odd\nName", "odd@example.org")
	k := aiMake(t, nil, aiID("Quokka Tester", "quokka@example.org"), odd)
	_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	// The user ID is named by its number and its escape, which holds no line break.
	aiRefusal(t, err, ReasonUserIDExisting, `user ID 1 Odd\u000aName\x20<odd@example.org> (shown escaped: it is not plain text)`)
	if strings.Contains(err.Error(), "digest") || strings.Contains(err.Error(), "\n") {
		t.Errorf("the refusal names the user ID by its digest or shows a line break: %v", err)
	}
}

func TestARetirementThatMatchesNoLiveUserIDIsRefused(t *testing.T) {
	k := aiMake(t, nil, aiID("Quokka Tester", "quokka@example.org"))
	w := aiWanted(t, k.Fingerprint)
	w.Users = aiUsers(t, "  - {name: Gone Person, address: gone@example.org, retire: true}\n")
	_, _, err := aiJudge(t, k.File, w, aiClock)
	aiRefusal(t, err, ReasonUserIDNotLive, "user_ids[1] of want/openpgp.yaml retires a user ID that the key does not have")
}

func TestNothingThatStaysLiveToTakeAFlagFromIsRefused(t *testing.T) {
	// The key has one user ID, which is retired, and the person's own is new: no user ID would stay.
	k := aiMake(t, nil, aiID("Old Name", "old@example.org"))
	w := aiWanted(t, k.Fingerprint)
	w.Users = aiUsers(t, "  - {name: Old Name, address: old@example.org, retire: true}\n")
	_, _, err := aiJudge(t, k.File, w, aiClock)
	aiRefusal(t, err, ReasonNoLiveUserID, "after this plan no user ID of the key would be live", "retire every one of them", "keep one of the user IDs of the key (take its entry out of want/openpgp.yaml)", "export the key again")
	// The text of the planning, which names a parameter of the program, is not passed on.
	for _, bad := range []string{"TemplateUserID", "refused parameter", "Retiring", "Adding", "ResignWeak", "PrimaryUserID", "openpgp:"} {
		if strings.Contains(err.Error(), bad) {
			t.Errorf("the refusal holds %q: %v", bad, err)
		}
	}
}

func TestTheTemplateOfANewPrimaryUserIDIsTheFirstKeptOneOrARefusalThatNamesTheOnesThatDiffer(t *testing.T) {
	alpha, beta := aiID("Alpha One", "alpha@example.org"), aiID("Beta Two", "beta@example.org")
	agree := aiMake(t, nil, alpha, beta)
	a, sigs, err := aiJudge(t, agree.File, aiWanted(t, agree.Fingerprint), aiClock)
	if err != nil || len(a.UserIDs) != 3 || a.UserIDs[2].Action != actionAdd || !a.UserIDs[2].Primary || sigs[2].Content == nil || sigs[2].Content.Template != 1 {
		t.Fatalf("kept user IDs that agree: %v, %+v", err, a)
	}
	beta.Encrypt = true
	differ := aiMake(t, nil, alpha, beta)
	_, _, err = aiJudge(t, differ.File, aiWanted(t, differ.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonTemplateAmbiguous, "user ID 2 (digest "+digestPrefix(beta.Text())+")", "make them agree in your own OpenPGP program")
	if strings.Contains(err.Error(), "Beta") || strings.Contains(err.Error(), "beta@") {
		t.Errorf("the refusal shows a user ID: %v", err)
	}
	// With the person's own user ID on the key no template is needed: the user IDs that differ are kept as they are.
	with := aiMake(t, nil, alpha, beta, aiID("Quokka Tester", "quokka@example.org"))
	if _, _, err := aiJudge(t, with.File, aiWanted(t, with.Fingerprint), aiClock); err != nil {
		t.Errorf("the person has a user ID on the key: %v", err)
	}
}

func TestACountOverTheLimitOfTheReaderIsRefusedInPlainWordsBeforeThePlanning(t *testing.T) {
	// A key with the most user IDs that the reader takes cannot have one more.
	var ids []exporttest.Identity
	for i := range 32 {
		ids = append(ids, aiID(fmt.Sprintf("Person %02d", i), fmt.Sprintf("p%02d@example.org", i)))
	}
	k := aiMake(t, nil, ids...)
	_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonAdoptionLimit, "the key would have 33 user IDs after this plan (it has 32 and the wanted files add 1), and ritueel takes at most 32")
	if strings.Contains(err.Error(), "MaxForeign") {
		t.Errorf("a Go name in the refusal: %v", err)
	}
	// With the person's own user ID among the 32 nothing is added, and the plan is made.
	ids[0] = aiID("Quokka Tester", "quokka@example.org")
	k = aiMake(t, nil, ids...)
	if _, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock); err != nil {
		t.Errorf("32 user IDs with the person's own: %v", err)
	}
}

func TestAUserIDLongerThanTheReaderTakesIsRefusedInPlainWordsAndWhatElseTheFoundationRefusesIsPassedOn(t *testing.T) {
	long := aiID(strings.Repeat("L", 2100), "long@example.org")
	k := aiMake(t, nil, aiID("Quokka Tester", "quokka@example.org"), long)
	_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	var refused *RefusedError
	if !errors.As(err, &refused) || (refused.Reasons[0] != ReasonAdoptionLimit && refused.Reasons[0] != ReasonImportRefused) {
		t.Fatalf("err = %v", err)
	}
	// The reader refuses a user ID of this size itself, and its text names the limit in words.
	aiRefusal(t, err, ReasonImportRefused, "a user ID packet is longer than 2048 bytes")
	if strings.Contains(err.Error(), "MaxForeign") {
		t.Errorf("a Go name in the refusal: %v", err)
	}
	for name := range limitWords {
		if plainLimits("x "+name+" y") == "x "+name+" y" {
			t.Errorf("%s has no words", name)
		}
	}
	aiRefusal(t, planRefusal(errors.New("openpgp: refused parameter: a thing that no precheck knows"), []idPlan{{action: actionKeep}}), ReasonAdoptionRefused, "the signatures of the adoption cannot be planned")
}

func TestAWeakUserIDAndAnEndThatIsPastAreShownAndNotRefused(t *testing.T) {
	weak := aiID("Weak One", "weak@example.org")
	weak.Weak = true
	k := aiMake(t, func(s *exporttest.Spec) { s.EndsAfter = 720 * 24 * time.Hour }, aiID("Quokka Tester", "quokka@example.org"), weak)
	a, sigs, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	if err != nil || !a.UserIDs[1].Weak || a.UserIDs[0].Weak || !sigs[1].Content.SourceWeak || a.EndBefore != "2025-11-03T22:13:20Z" || !a.EndSourcesAgree {
		t.Errorf("%v, %+v", err, a)
	}
}

func TestAUserIDThatIsNotPlainIsInTheDocumentAsItsEscapeAndAPlainOneAsItIs(t *testing.T) {
	imitation := `Imit", digest 3f2a9c1d: retired: x; user ID 9: "x`
	for name, tc := range map[string]struct {
		id    exporttest.Identity
		plain bool
	}{
		"a plain one":             {aiID("Plain Name", "plain@example.org"), true},
		"one that imitates words": {aiID(imitation, "imit@example.org"), false},
		"a double quote":          {aiID(`Quo"te`, "q@example.org"), false},
		"a backslash":             {aiID(`Back\slash`, "b@example.org"), false},
		"a space at the end":      {aiID("Trailing ", ""), false},
		"a space at the start":    {aiID(" Leading", ""), false},
		"two spaces in a row":     {aiID("Two  Spaces", "t@example.org"), false},
		"a letter outside ASCII":  {aiID("Zo\u00eb Other", "zoe@example.org"), false},
	} {
		t.Run(name, func(t *testing.T) {
			k := aiMake(t, nil, aiID("Quokka Tester", "quokka@example.org"), tc.id)
			a, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
			if err != nil {
				t.Fatal(err)
			}
			var got *AdoptUserID
			for i := range a.UserIDs {
				if a.UserIDs[i].SHA256 == digestHex([]byte(tc.id.Text())) {
					got = &a.UserIDs[i]
				}
			}
			if got == nil {
				t.Fatalf("the user ID is not in the plan: %+v", a.UserIDs)
			}
			if tc.plain != (got.Text != "") || tc.plain == (got.Escaped != "") || (!tc.plain && !isEscapedUserID(got.Escaped)) {
				t.Errorf("text %q, escaped %q", got.Text, got.Escaped)
			}
			if !tc.plain && (got.Escaped != escapeUserID(tc.id.Text()) || strings.Contains(got.Escaped, `"`) || strings.Contains(got.Escaped, `\\`)) {
				t.Errorf("escaped %q", got.Escaped)
			}
			// A double quote and a backslash are in their \x form.
			if strings.Contains(tc.id.Text(), `"`) != strings.Contains(got.Escaped, `\x22`) || strings.Contains(tc.id.Text(), `\`) != strings.Contains(got.Escaped, `\x5c`) {
				t.Errorf("escaped %q", got.Escaped)
			}
			if !printableASCII(got.Text + got.Escaped) {
				t.Errorf("not printable ASCII: %+q", got.Text+got.Escaped)
			}
		})
	}
}

func TestTheDocumentSaysWhichUserIDCarriedThePrimaryMarkAndWhatEachSourceSaysOfTheEnd(t *testing.T) {
	first := aiID("First Person", "first@example.org")
	first.EndsAfter = 400 * 24 * time.Hour
	second := aiID("Second Person", "second@example.org")
	second.EndsAfter = 500 * 24 * time.Hour
	k := aiMake(t, nil, first, second)
	a, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	if err != nil {
		t.Fatal(err)
	}
	// The person is new and is the primary now; the first user ID of the key had the mark.
	var was []string
	for _, u := range a.UserIDs {
		if u.WasPrimary {
			was = append(was, u.Text)
		}
		if (u.Action == actionAdd) != (u.End == "") {
			t.Errorf("end of %q: %q", u.Text, u.End)
		}
	}
	if len(was) != 1 || was[0] != first.Text() || !a.UserIDs[2].Primary {
		t.Errorf("was primary %v, user IDs %+v", was, a.UserIDs)
	}
	if a.EndSourcesAgree || a.UserIDs[0].End == a.UserIDs[1].End || a.UserIDs[0].End != "2024-12-18T22:13:20Z" || a.EndBefore != a.UserIDs[0].End || a.DirectKey || a.DirectEnd != "" {
		t.Errorf("ends: %+v", a)
	}
}

func TestAUserIDWhoseSourceCarriesTheExportableMarkIsRefusedWhetherItIsKeptOrRetired(t *testing.T) {
	local := aiID("Local Person", "local@example.org")
	local.Mark = exporttest.ExportableYes
	person := aiID("Quokka Tester", "quokka@example.org")
	k := aiMake(t, nil, person, local)
	w := aiWanted(t, k.Fingerprint)
	for name, users := range map[string]string{"kept": "", "retired": "  - {name: Local Person, address: local@example.org, retire: true}\n"} {
		t.Run(name, func(t *testing.T) {
			if users != "" {
				w.Users = aiUsers(t, users)
			}
			_, _, err := aiJudge(t, k.File, w, aiClock)
			aiRefusal(t, err, ReasonUserIDLocal, "user ID 1 (digest "+digestPrefix(local.Text())+")", "carries a mark about being exportable",
				"ritueel would publish the user ID", "sign it again without the mark in your own OpenPGP program, or export the key without that user ID, and make the plan again")
			if strings.Contains(err.Error(), "Local") {
				t.Errorf("the refusal shows the user ID: %v", err)
			}
		})
	}
	// A key with no such mark is not refused for it.
	if _, _, err := aiJudge(t, aiMake(t, nil, person).File, aiWanted(t, aiMake(t, nil, person).Fingerprint), aiClock); err != nil {
		t.Errorf("a key with no mark: %v", err)
	}
}

func TestEveryUserIDWhoseSourceCarriedThePrimaryMarkSaysSo(t *testing.T) {
	first, second, third := aiID("First Person", "first@example.org"), aiID("Second Person", "second@example.org"), aiID("Third Person", "third@example.org")
	second.Primary = true
	k := aiMake(t, nil, first, second, third)
	a, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range a.UserIDs {
		want := u.Text == first.Text() || u.Text == second.Text()
		if u.WasPrimary != want {
			t.Errorf("%q: was primary %v, want %v", u.Text, u.WasPrimary, want)
		}
	}
}

func TestAClaimThatIsNotBeforeTheCeremonyTimeAlsoNamesAWrongClock(t *testing.T) {
	fk, w := aiKey(t)
	b := fk.SigningBasis()
	fk.UncountedClaims, fk.UncountedClaimsNewest = 1, b.Newest.Add(-time.Hour)
	_, _, err := adoptionOf(w, fk, strings.Repeat("0", 64), b.Newest.Add(-2*time.Hour))
	aiRefusal(t, err, ReasonUncountedNewer, "is not before the ceremony time", "a wrong clock of this machine can also cause", "check the clock first", "export the key again without it")
}

// aiNewest is a key whose newest counted signature is the person's own, two days after the signatures of the others,
// so that the key-wide comparison of an uncounted claim of a day later passes and only the comparison for the user
// ID or the direct-key signature can see it.
func aiNewest(t testing.TB, other exporttest.Identity, mod func(*exporttest.Spec)) *exporttest.Key {
	t.Helper()
	person := aiID("Quokka Tester", "quokka@example.org")
	person.SignedOffset = 48 * time.Hour
	return aiMake(t, mod, person, other)
}

func TestAnUncountedSignatureThatIsNewerThanTheSourceOfItsUserIDIsRefusedForTheUserIDWhetherKeptOrRetired(t *testing.T) {
	other := aiID("Other Person", "other@example.org")
	other.Uncounted, other.UncountedOffset = true, 24*time.Hour
	k := aiNewest(t, other, nil)
	for name, users := range map[string]string{"kept": "", "retired": "  - {name: Other Person, address: other@example.org, retire: true}\n"} {
		t.Run(name, func(t *testing.T) {
			w := aiWanted(t, k.Fingerprint)
			if users != "" {
				w.Users = aiUsers(t, users)
			}
			_, _, err := aiJudge(t, k.File, w, aiClock)
			aiRefusal(t, err, ReasonUncountedNewer, "user ID 1 (digest "+digestPrefix(other.Text())+") has 1 signature that claims to be made by this key and that ritueel cannot count", "and 1 of them carries no time or is as new as, or newer than,",
				"export the key again without it", "make the plan again")
			if strings.Contains(err.Error(), "Other Person") {
				t.Errorf("the refusal shows the user ID: %v", err)
			}
		})
	}
}

func TestAnUncountedSignatureThatIsOlderThanTheSourceIsShownForItsUserIDAndNotRefused(t *testing.T) {
	other := aiID("Other Person", "other@example.org")
	other.Uncounted, other.UncountedOffset = true, -24*time.Hour
	k := aiNewest(t, other, nil)
	a, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range a.UserIDs {
		if want := int64(0); u.Text == other.Text() {
			want = 1
			if u.Uncounted != want {
				t.Errorf("%q: uncounted %d", u.Text, u.Uncounted)
			}
		} else if u.Uncounted != want {
			t.Errorf("%q: uncounted %d", u.Text, u.Uncounted)
		}
	}
	if a.Counts.UncountedClaims != 1 {
		t.Errorf("counts: %+v", a.Counts)
	}
}

func TestAnUncountedDirectKeySignatureThatIsNotOlderThanItsSourceOrHasNoSourceIsRefused(t *testing.T) {
	other := aiID("Other Person", "other@example.org")
	for name, tc := range map[string]struct {
		mod   func(*exporttest.Spec)
		words string
	}{
		"newer than the source": {func(s *exporttest.Spec) {
			s.DirectKey, s.DirectUncounted, s.DirectUncountedOffset = true, true, 24*time.Hour
		}, "include 1 signature that ritueel cannot count"},
		"no counted source": {func(s *exporttest.Spec) { s.DirectUncounted = true }, "has none that it counted"},
	} {
		t.Run(name, func(t *testing.T) {
			k := aiNewest(t, other, tc.mod)
			_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
			aiRefusal(t, err, ReasonUncountedNewer, tc.words, "export the key again without it")
		})
	}
	// Older than the counted source: shown in the document, with the direct-key signature made again.
	k := aiNewest(t, other, func(s *exporttest.Spec) {
		s.DirectKey, s.DirectUncounted, s.DirectUncountedOffset = true, true, -24*time.Hour
	})
	a, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	if err != nil || !a.DirectKey || a.DirectUncounted != 1 {
		t.Errorf("an older direct-key claim: %v, %+v", err, a)
	}
}

func TestTheEscapeOfAUserIDHoldsNoSpaceAndAtLeastOneBackslash(t *testing.T) {
	for s, want := range map[string]bool{
		`Zo\u00eb\x20Other`: true,
		`a\x22b`:            true,
		"plain":             false, // plain text is no escape
		`has space\x20in`:   false,
		`a"b\x20c`:          false,
		`a\\b`:              false, // a backslash that starts no \u or \x
		"":                  false,
	} {
		if got := isEscapedUserID(s); got != want {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}

func TestAUserIDThatTheWantedFilesAddAndTheExportHoldsOnlyWithSignaturesThatCannotBeCountedIsRefused(t *testing.T) {
	// The person's own user ID has only a signature that carries the mark "exportable" with the value 0, which the
	// reader does not read; the key has another ordinary user ID, signed later so that no key-wide comparison sees it.
	person := aiID("Quokka Tester", "quokka@example.org")
	person.Mark = exporttest.ExportableNo
	other := aiID("Other Person", "other@example.org")
	other.SignedOffset = 48 * time.Hour
	k := aiMake(t, nil, person, other)
	_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonUncountedNewer, `the wanted files add the user ID "Quokka Tester <quokka@example.org>"`, "holds 1 signature for it that claims to be made by this key and that ritueel cannot count",
		"a hash that is not accepted, a subpacket that is not accepted, a signature that is marked local (not exportable)", "ritueel does not sign over it", "export the key again without it")
	// A further wanted user ID is judged the same way.
	good := aiID("Quokka Tester", "quokka@example.org")
	good.SignedOffset = 48 * time.Hour
	added := aiID("Added Person", "added@example.org")
	added.Mark = exporttest.ExportableNo
	k = aiMake(t, nil, good, other, added)
	w := aiWanted(t, k.Fingerprint)
	w.Users = aiUsers(t, "  - {name: Added Person, address: added@example.org}\n")
	_, _, err = aiJudge(t, k.File, w, aiClock)
	aiRefusal(t, err, ReasonUncountedNewer, `the wanted files add the user ID "Added Person <added@example.org>"`)
	// Passing neighbours: the person's own user ID is ordinary; and a user ID that the wanted files do not name stays out.
	ordinary := aiID("Quokka Tester", "quokka@example.org")
	ordinary.SignedOffset = 48 * time.Hour
	unnamed := aiID("Unnamed Person", "unnamed@example.org")
	unnamed.Mark = exporttest.ExportableNo
	k = aiMake(t, nil, ordinary, unnamed)
	a, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	if err != nil || len(a.UserIDs) != 1 || a.Counts.UncountedClaims != 1 {
		t.Errorf("a user ID that stays out: %v, %+v", err, a)
	}
}

func TestAClaimAsNewAsTheCountedSignatureOfItsUserIDOrOfTheDirectKeyIsRefused(t *testing.T) {
	other := aiID("Other Person", "other@example.org")
	other.Uncounted, other.UncountedOffset = true, 0 // the same second as the signature that counts
	k := aiNewest(t, other, nil)
	_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonUncountedNewer, "user ID 1 (digest "+digestPrefix(other.Text())+")", "as new as, or newer than,")
	plain := aiID("Other Person", "other@example.org")
	k = aiNewest(t, plain, func(s *exporttest.Spec) { s.DirectKey, s.DirectUncounted = true, true })
	_, _, err = aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonUncountedNewer, "include 1 signature that ritueel cannot count", "as new as, or newer than,")
}

func TestTheEscapeOfAUserIDGoesBackToItsBytesAndBadEscapesAreNone(t *testing.T) {
	for _, s := range []string{"Zo\u00eb Name", `a"b`, `a\b`, "  x  ", "line\nbreak", "bad\xffbyte", "emoji \U0001F600 x", "tab\there"} {
		e := escapeUserID(s)
		if got, ok := unescapeUserID(e); !ok || string(got) != s || strings.Contains(e, `"`) || strings.Contains(e, " ") {
			t.Errorf("%+q: escape %q, back %+q %v", s, e, got, ok)
		}
	}
	for _, e := range []string{`\`, `\q`, `\x1`, `\xzz`, `\u12`, `\ud83d`, `\ud83dx`, `\ud83d\u0041`} {
		if got, ok := unescapeUserID(e); ok {
			t.Errorf("%q was read as %+q", e, got)
		}
	}
}

var bracket = regexp.MustCompile(`\w\(s\) [a-z]`)

func TestNoTextOfAnAdoptionWritesAPluralInBrackets(t *testing.T) {
	for _, f := range []string{"adopt_facts.go", "adopt_words.go", "adopt_types.go", "adopt_read.go", "adopt_import.go", "adopt_plan.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bracket.Match(b) {
			t.Errorf("%s writes a plural in brackets", f)
		}
	}
	for n, want := range map[int64]string{0: "0 signatures", 1: "1 signature", 2: "2 signatures"} {
		if got := plural(n, "signature", "signatures"); got != want {
			t.Errorf("plural(%d) = %q", n, got)
		}
	}
}

func TestACountedRevocationOfAUserIDIsNoWordThatRitueelCanSignOver(t *testing.T) {
	// The person's own user ID has a valid revocation by the primary and, as its only certification, one that cannot be
	// counted; the key has another user ID, signed later so that no key-wide comparison sees the claim.
	person := aiID("Quokka Tester", "quokka@example.org")
	person.Mark, person.Revoke, person.RevokeOffset = exporttest.ExportableNo, true, time.Hour
	other := aiID("Other Person", "other@example.org")
	other.SignedOffset = 48 * time.Hour
	k := aiMake(t, nil, person, other)
	_, _, err := aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonUncountedNewer, `the wanted files add the user ID "Quokka Tester <quokka@example.org>"`, "holds 1 signature for it that claims to be made by this key")
	// A neighbour: with a counted certification as well the user ID is on the key, and is revoked, which is its own refusal.
	person.Mark = exporttest.NoMark
	k = aiMake(t, nil, person, other)
	_, _, err = aiJudge(t, k.File, aiWanted(t, k.Fingerprint), aiClock)
	aiRefusal(t, err, ReasonUserIDNotLive)
}

func TestTheLimitsOfTheReaderAreInWordsWhereverTheirNamesStandInAnErrorText(t *testing.T) {
	for in, want := range map[string]string{
		"the file has more than MaxForeignUserIDs (32) user attributes":      "the file has more than 32 user attributes",
		"the file has more than MaxForeignUserIDs (32) user IDs":             "the file has more than 32 user IDs",
		"a user ID packet is longer than MaxForeignUserIDBytes (2048 bytes)": "a user ID packet is longer than 2048 bytes",
		"it is longer than MaxAdoptedPacketBytes":                            "it is longer than the limit for the size of the secret key packet of an adopted key",
	} {
		if got := plainLimits(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	// Every name of a limit in a text of the reader, as the source of internal/openpgp has it, is written in words.
	fset := token.NewFileSet()
	ents, err := os.ReadDir("../openpgp")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, "../openpgp/"+e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING || !limitName.MatchString(lit.Value) {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			found++
			if got := plainLimits(strings.ReplaceAll(text, "%d", "7")); limitName.MatchString(got) {
				t.Errorf("%s: the name of a limit stays in %q", fset.Position(lit.Pos()), got)
			}
			return true
		})
	}
	if found < 15 {
		t.Errorf("only %d texts with the name of a limit were read", found)
	}
}

func TestNoCountIsFollowedByAVerbThatDoesNotAgreeWithIt(t *testing.T) {
	// The verb follows the count through agree, so that no text holds "that claim" for a count that may be one.
	fset := token.NewFileSet()
	for _, name := range []string{"adopt_facts.go", "adopt_words.go", "adopt_read.go", "adopt_import.go"} {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && (strings.Contains(lit.Value, "that claim ") || strings.Contains(lit.Value, " of them carry")) {
				t.Errorf("%s: %s", fset.Position(lit.Pos()), lit.Value)
			}
			return true
		})
	}
	text := strings.Join(uncountedWordsFor(1), "\n")
	if !strings.Contains(text, "1 signature that claims to be made by this key was not counted") || !strings.Contains(text, "it is older than") || !strings.Contains(text, "it stays out") {
		t.Errorf("the words for one: %s", text)
	}
}

// uncountedWordsFor are the lines of the words that say how many signatures were left out, for n of each kind.
func uncountedWordsFor(n int64) []string {
	p := &PlanOut{
		Name: "n", SHA256: strings.Repeat("b", 64),
		Adoption: &Adoption{
			Label: "A", Fingerprint: strings.Repeat("a", 40), ValidUntil: "2029-11-26T00:00:00Z", EndBefore: "never", EndSourcesAgree: true, DirectKey: true, DirectEnd: "never", DirectUncounted: n,
			Reasons: []string{"compromised", "superseded"}, UserIDs: []AdoptUserID{{Text: "x", SHA256: strings.Repeat("c", 64), Action: actionKeep, Primary: true, End: "never", Uncounted: n}},
			Counts: AdoptCounts{UncountedClaims: n},
		},
	}
	return p.Words()
}

func TestNoTextAPersonReadsStartsWithAPackageName(t *testing.T) {
	// A text that starts with the name of a package of this module and a colon is the text of that package passed on. The
	// texts of this file set are written for a person, so none starts that way, except the one prefix that is cut off.
	dirs, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range dirs {
		if d.IsDir() {
			names = append(names, regexp.QuoteMeta(d.Name()))
		}
	}
	start := regexp.MustCompile(`^"(` + strings.Join(names, "|") + `): `)
	fset := token.NewFileSet()
	for _, name := range []string{"adopt_facts.go", "adopt_words.go", "adopt_read.go", "adopt_import.go", "adopt_find.go", "adopt_plan.go"} {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && start.MatchString(lit.Value) && lit.Value != `"openpgp: "` {
				t.Errorf("%s: %s", fset.Position(lit.Pos()), lit.Value)
			}
			return true
		})
	}
	// And the text of a refusal of the key directory is never passed on with its prefix.
	if got := plainLimits(errText(errors.New("openpgp: a thing"))); got != "a thing" {
		t.Errorf("errText: %q", got)
	}
}

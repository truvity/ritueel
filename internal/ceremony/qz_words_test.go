package ceremony_test

import (
	"crypto"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The words against the document: the checker walks every member of the plan document (as plain JSON, so that a
// member that is added later is found) and looks in the words for the sentence that says it. A member that the
// checker has no rule for fails the test, and a member whose sentence is not there fails it too, unless the member
// is listed in qzNoSentence, the one named exemption (the program digest, which the plan of a test root omits too).

// qzLeaf is a member of the document that holds a value.
type qzLeaf struct {
	path   string         // with [] for an array
	idx    []int          // the places in the arrays, outermost first
	val    any            // string, json.Number, bool
	parent map[string]any // the object that holds it
}

// qzWalk lists the leaves of a document.
func qzWalk(v any, path string, idx []int, parent map[string]any, out *[]qzLeaf) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			next := k
			if path != "" {
				next = path + "." + k
			}
			qzWalk(x[k], next, idx, x, out)
		}
	case []any:
		for i, e := range x {
			qzWalk(e, path+"[]", append(append([]int(nil), idx...), i), parent, out)
		}
	default:
		*out = append(*out, qzLeaf{path: path, idx: idx, val: v, parent: parent})
	}
}

// qzClaim is a sentence that must be in the words: a line that starts with prefix and holds every part of has, or,
// with not, no line that does.
type qzClaim struct {
	prefix string
	has    []string
	not    bool
}

func (c qzClaim) String() string {
	return fmt.Sprintf("a line starting %q with %q", c.prefix, c.has)
}

func (c qzClaim) met(lines []string) bool {
	for _, l := range lines {
		if !strings.HasPrefix(l, c.prefix) {
			continue
		}
		all := true
		for _, h := range c.has {
			if !strings.Contains(l, h) {
				all = false
			}
		}
		if all {
			return !c.not
		}
	}
	return c.not
}

func qzStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

func qzInt(v any) int64 {
	n, _ := strconv.ParseInt(qzStr(v), 10, 64)
	return n
}

// qzNoSentence is the one member for which the words hold no sentence, by a ruling: the digest of the program that made
// the plan is in the plan digest only, as in the plan of a test root.
var qzNoSentence = map[string]string{
	"ritueel.sha256": "the digest of the program that made the plan is nowhere in the words (the plan of a test root omits it too)",
}

// qzExempt are the members that no sentence needs, each with the reason.
var qzExempt = map[string]string{
	"version": "the version of the format of the file",
	"command": "always apply for this plan, said by the name of the ceremony",
}

// qzRules returns what the words must say for a leaf, or false for a member that the checker does not know.
func qzRules(l qzLeaf, doc map[string]any) ([]qzClaim, bool) {
	s := qzStr(l.val)
	adopt := doc["adoption"].(map[string]any)
	fp := qzGrouped(qzStr(adopt["fingerprint"]))
	k := 0
	if len(l.idx) > 0 {
		k = l.idx[0] + 1
	}
	uid := fmt.Sprintf("user ID %d: ", k)
	sig := fmt.Sprintf("signature %d: ", k)
	sub := fmt.Sprintf("subkey %d: ", k)
	one := func(prefix string, has ...string) ([]qzClaim, bool) {
		return []qzClaim{{prefix: prefix, has: has}}, true
	}
	switch l.path {
	case "ceremony":
		return one("ceremony ", s)
	case "made_at", "ceremony_time":
		return one("ceremony ", "made at "+s)
	case "ritueel.version", "ritueel.os_arch":
		return one("ceremony ", s)
	case "ritueel.sha256":
		return one("", s)
	case "wanted[].path":
		return one("wanted file " + s)
	case "wanted[].sha256":
		return one("wanted file "+qzStr(l.parent["path"]), "digest "+s[:8])
	case "applies[].change":
		return one("adopts the OpenPGP key")
	case "applies[].object":
		return one("adopts the OpenPGP key", "the key "+s[strings.Index(s, "/")+1:]+" of the bundle")
	case "leaves_out[].object":
		return one("leaves out " + s + ": ")
	case "leaves_out[].reason":
		return one("leaves out "+qzStr(l.parent["object"])+": ", s)
	case "root.label":
		return one("adopts the OpenPGP key", "the key "+s+" of the bundle")
	case "root.store", "root.copyable":
		return one("the key file that ritueel keeps is encrypted, and it can be copied")
	case "root.openpgp":
		return one("adopts the OpenPGP key", qzGrouped(s))
	case "trust_sequence":
		return one("a run writes: ", "trust/"+s+"-*")
	case "adoption.label":
		return one("adopts the OpenPGP key", "the key "+s+" of the bundle")
	case "adoption.fingerprint":
		return one("adopts the OpenPGP key", "fingerprint "+qzGrouped(s))
	case "adoption.created":
		return one("adopts the OpenPGP key", "made "+s)
	case "adoption.algorithm":
		return one("adopts the OpenPGP key", s+", fingerprint")
	case "adoption.secret_protected":
		if s == "true" {
			return one("the secret in the exported file is protected by a passphrase")
		}
		return one("the secret in the exported file is not protected by a passphrase")
	case "adoption.export_sha256":
		return one("the exported file has the digest "+s[:8], "the plan holds all of it")
	case "adoption.certificate_sha256":
		return one("the public certificate that ritueel read from it has the digest " + s[:8])
	case "adoption.valid_until":
		return one("the new end of the key is "+s, "set by every signature")
	case "adoption.end_before":
		if s == "never" {
			return one("the key has no end today")
		}
		return one("the key ", s)
	case "adoption.end_sources_agree":
		return []qzClaim{{prefix: "the signatures of the key do not agree on when it ends", not: s == "true"}}, true
	case "adoption.direct_key":
		if s == "true" {
			return one("the key has a direct-key signature")
		}
		return one("the key has no direct-key signature, and none is made")
	case "adoption.reasons[]":
		return one("revocations of the whole key", s)
	case "adoption.writes[]":
		return one("a run writes: ", s)
	case "adoption.user_ids[].text":
		return one(uid, `"`+s+`"`)
	case "adoption.user_ids[].escaped":
		return one(uid, s, "shown escaped: it is not plain text")
	case "adoption.user_ids[].was_primary":
		if qzStr(l.parent["primary"]) == "true" {
			return one(fmt.Sprintf("the primary user ID is user ID %d", k))
		}
		return one(fmt.Sprintf("user ID %d carried the primary mark before", k), "it does not carry it after this plan")
	case "adoption.user_ids[].end":
		if qzStr(adopt["end_sources_agree"]) == "true" {
			if s == "never" {
				return one("the key has no end today")
			}
			return one("the key ", s)
		}
		if s == "never" {
			return one(uid + "its newest signature says that the key ends never")
		}
		return one(uid + "its newest signature says that the key ends on " + s)
	case "adoption.user_ids[].uncounted":
		return qzClaimsWords(uid, s), true
	case "adoption.direct_uncounted":
		return qzClaimsWords("the direct-key signature: ", s), true
	case "adoption.direct_end":
		if qzStr(adopt["end_sources_agree"]) == "true" {
			if s == "never" {
				return one("the key has no end today")
			}
			return one("the key ", s)
		}
		if s == "never" {
			return one("the direct-key signature says that the key ends never")
		}
		return one("the direct-key signature says that the key ends on " + s)
	case "adoption.user_ids[].sha256":
		return one(uid, "digest "+s[:8])
	case "adoption.user_ids[].action":
		switch s {
		case "keep":
			return one(uid, "kept and signed again")
		case "add":
			return one(uid, "new: added to the key and signed")
		case "retire":
			return one(uid, "retired: a revocation says that it is no longer valid")
		}
		return nil, false
	case "adoption.user_ids[].named":
		if s == "true" {
			return []qzClaim{{prefix: uid, has: []string{"not in the wanted files"}, not: true}}, true
		}
		return one(uid, "not in the wanted files, kept")
	case "adoption.user_ids[].primary":
		return one(fmt.Sprintf("the primary user ID is user ID %d", k), "the person of ritueel.yaml")
	case "adoption.user_ids[].weak":
		return one(uid+"its newest signature is made with SHA-1 only", "a weak hash")
	case "adoption.user_ids[].tied":
		return one(uid+"two of its signatures are equal in time", "arbitrary")
	case "adoption.subkeys[].fingerprint":
		return one(sub, qzGrouped(s))
	case "adoption.subkeys[].algorithm", "adoption.subkeys[].created":
		return one(sub, s)
	case "adoption.subkeys[].form":
		return one(sub, "the exported file holds it "+s)
	case "adoption.subkeys[].revoked":
		return one(sub, ", revoked")
	case "adoption.subkeys[].weak":
		return one(sub, "signed with SHA-1 only")
	case "adoption.counts.user_attributes":
		return qzCount(s, "photograph stays in the certificate", "photographs stay in the certificate")
	case "adoption.counts.attributes_left_out":
		return qzCount(s, "photograph is left out of the certificate", "photographs are left out of the certificate")
	case "adoption.counts.subkeys_left_out":
		return qzCount(s, "subkey of the exported file is left out", "subkeys of the exported file are left out")
	case "adoption.counts.user_ids_revoked":
		return qzCount(s, "user ID of the key is revoked already", "user IDs of the key are revoked already")
	case "adoption.counts.certifications_by_others":
		return qzCount(s, "certification that other people made", "certifications that other people made")
	case "adoption.counts.duplicates_dropped":
		return qzCount(s, "duplicate in the exported file is merged", "duplicates in the exported file are merged")
	case "adoption.counts.uncounted_claims":
		return qzCount(s, "signature that claims to be made by this key was not counted", "signatures that claim to be made by this key were not counted")
	case "signatures[].n":
		return one(sig)
	case "signatures[].kind":
		switch s {
		case "primary-self-signature":
			if qzInt(l.parent["sig_type"]) == 0x1f {
				return one(sig, "the direct-key signature")
			}
			return one(sig, "certifies ")
		case "user-id-revocation":
			return one(sig, "revokes user ID ")
		case "primary-revocation":
			return one(sig, "revokes the whole key")
		}
		return nil, false
	case "signatures[].subject":
		if i := strings.Index(s, "/user-id-"); i >= 0 {
			return one(sig, "user ID "+s[i+len("/user-id-"):])
		}
		switch qzInt(l.parent["sig_type"]) {
		case 0x1f:
			return one(sig, "the direct-key signature")
		case 0x20:
			return one(sig, "revokes the whole key")
		}
		return one(sig, "the key")
	case "signatures[].key":
		return one("adopts the OpenPGP key", fp)
	case "signatures[].reason":
		return one(sig, "reason "+s)
	case "signatures[].sig_type":
		switch qzInt(l.val) {
		case 0x13:
			return one(sig, "certifies user ID ")
		case 0x1f:
			return one(sig, "the direct-key signature")
		case 0x20:
			return one(sig, "revokes the whole key")
		case 0x30:
			return one(sig, "revokes user ID ")
		}
		return nil, false
	case "signatures[].tbs_sha256":
		return one(sig, "it signs bytes with the digest "+s[:8])
	}
	if rest, ok := strings.CutPrefix(l.path, "signatures[].content."); ok {
		switch rest {
		case "end":
			return one(sig, "end "+s)
		case "flags_written":
			if s == "true" {
				return one(sig, "key flags 0x")
			}
			return one(sig, "no key flags are written")
		case "key_flags":
			return one(sig, fmt.Sprintf("key flags 0x%02x", qzInt(l.val)))
		case "flags_truncated":
			return one(sig, "the source had more than one octet")
		case "prefs[].type":
			return one(sig, "carries ", qzSubWord(qzInt(l.val)))
		case "prefs[].data":
			return one(sig, qzSubWord(qzInt(l.parent["type"]))+" "+s)
		case "dropped[]":
			n := qzInt(l.val)
			if n == 16 {
				return one("every signature names its issuer twice", "that is no loss")
			}
			if clause, ok := qzLoss[n]; ok {
				return []qzClaim{{prefix: sig, has: []string{"does not carry", qzSubWord(n)}}, {prefix: sig + clause}}, true
			}
			return one(sig, "does not carry", qzSubWord(n))
		case "source_weak":
			return one(sig, "from a source made with SHA-1")
		case "source_tied":
			return one(sig, "the source was chosen by the bytes of the packets")
		case "primary":
			return one(sig, "with the primary mark")
		case "template":
			return one(sig, "taken from user ID "+s)
		}
	}
	return nil, false
}

// qzSubNames are the names of the types of signature subpackets of RFC 9580 that a plan can carry or drop; a type
// that is not here is shown by its number.
var qzSubNames = map[int64]string{
	3: "signature expiration time", 7: "revocable", 11: "preferred symmetric ciphers", 12: "revocation key (a designated revoker)", 20: "notation data",
	21: "preferred hash algorithms", 22: "preferred compression algorithms", 23: "key server preferences", 24: "preferred key server", 26: "policy URI",
	30: "features", 39: "preferred AEAD ciphersuites",
}

func qzSubWord(n int64) string {
	if name, ok := qzSubNames[n]; ok {
		return fmt.Sprintf("%s (%d)", name, n)
	}
	return strconv.FormatInt(n, 10)
}

// qzLoss is the end of the line that says what an old signature had that the new one does not.
var qzLoss = map[int64]string{
	3:  "the old signature had an end of its own (a signature expiration time); the new one does not; the old signature stays in the certificate",
	7:  "the old signature said that it cannot be revoked; the new one does not; the old signature stays in the certificate",
	12: "the old signature named a designated revoker, who may revoke the key; the new one does not; the old signature stays in the certificate",
	20: "the old signature carried a notation; the new one does not; the old signature stays in the certificate",
	24: "the old signature named a preferred key server; the new one does not; the old signature stays in the certificate",
	26: "the old signature carried a policy URI; the new one does not; the old signature stays in the certificate",
}

// qzCount is the claim of a count that is not zero: the number and the noun with its verb, in the singular for one and
// in the plural for any other.
func qzCount(s, one, many string) ([]qzClaim, bool) {
	switch s {
	case "0":
		return nil, true
	case "1":
		return []qzClaim{{has: []string{"1 " + one}}}, true
	}
	return []qzClaim{{has: []string{s + " " + many}}}, true
}

// qzClaimsWords are the words of a count of signatures that were not counted, for one user ID or the direct-key signature.
func qzClaimsWords(prefix, s string) []qzClaim {
	if s == "1" {
		return []qzClaim{{prefix: prefix, has: []string{"1 signature that claims to be made by this key was not counted"}}}
	}
	return []qzClaim{{prefix: prefix, has: []string{s + " signatures that claim to be made by this key were not counted"}}}
}

func qzGrouped(fp string) string {
	if len(fp) != 40 {
		return fp
	}
	return groupedFP(fp)
}

// qzSentences walks the document and returns the members that the checker has no rule for and the claims that the
// words do not meet, by member, for the members that are not exempt.
func qzSentences(t *testing.T, p *ceremony.PlanOut) (unknown []string, missing map[string]string, covered map[string]bool) {
	t.Helper()
	doc := qzDoc(t, p)
	var leaves []qzLeaf
	qzWalk(doc, "", nil, nil, &leaves)
	lines := p.Words()
	missing, covered = map[string]string{}, map[string]bool{}
	for _, l := range leaves {
		if _, ok := qzExempt[l.path]; ok {
			continue
		}
		claims, ok := qzRules(l, doc)
		if !ok {
			unknown = append(unknown, l.path)
			continue
		}
		covered[l.path] = true
		for _, c := range claims {
			if !c.met(lines) {
				missing[l.path] = fmt.Sprintf("%v=%s: %v", l.idx, qzStr(l.val), c)
			}
		}
	}
	return unknown, missing, covered
}

// qzRichPlans are two plans that between them hold every member that a plan can hold but a truncated key flags
// octet: one with a tie, a weak user ID, a weak direct-key signature, sources of the end that disagree, a
// revoked subkey, a photograph, duplicates, a certification of another key, an uncounted older claim, a subkey that
// is left out and a user ID that is revoked; and one with a retired, an added, a not named and an escaped user ID, a
// template, an expired key, a weak subkey is not possible so it is left out, further reasons and things that
// the plan leaves out.
var (
	qzRichOnce  sync.Once
	qzRichPlans []*ceremony.PlanOut
	qzRichErr   error
)

func qzRich(t *testing.T) []*ceremony.PlanOut {
	t.Helper()
	qzRichOnce.Do(func() {
		one := qzBase(qzUID{Raw: qzPerson, Tie: true, Dup: true, OtherCertifies: true}, qzUID{Raw: "Weak <w@example.org>", Weak: true}, qzUID{Raw: "Gone <g@example.org>", Revoke: true},
			qzUID{Raw: "Late <l@example.org>", Hash: crypto.SHA224, At: exporttest.Epoch})
		one.Direct, one.DirectWeak, one.DirectEndsAfter, one.EndsAfter = true, true, 2000*24*time.Hour, 3000*24*time.Hour
		one.RevokeSubkey, one.NakedSubkey, one.Photo = true, true, true
		two := qzBase(qzUID{Raw: "Old Name <old@example.org>"}, qzUID{Raw: "Zoë Other <zoe@example.org>"}, qzUID{Raw: "Plain Three <three@example.org>"})
		two.EndsAfter = 100 * 24 * time.Hour
		three := qzBase(qzUID{Raw: qzPerson, Hashed: qzSubSigExpires}, qzUID{Raw: "Two <two@example.org>", Hashed: qzSubNotRevocable}, qzUID{Raw: "Three <three@example.org>", Hashed: qzSubRevoker()},
			qzUID{Raw: "Four <four@example.org>", Hashed: qzSubNotation}, qzUID{Raw: "Five <five@example.org>", Hashed: qzSubKeyServer}, qzUID{Raw: "Six <six@example.org>", Hashed: qzSubPolicy},
			qzUID{Raw: "Seven <seven@example.org>", Hashed: qzSubUnknown})
		three.Direct, three.DirectTie = true, true
		for i, spec := range []qzSpec{one, two, three} {
			k := qzMake(t, spec)
			want := qzWant{}
			if i == 1 {
				want = qzWant{Reasons: []string{"retired", "no-reason"}, Users: []qzWantedUser{{"Old Name", "old@example.org", true}, {"Newer Name", "newer@example.org", false}}}
			}
			files := qzFiles(k.Fingerprint, want)
			if i == 1 {
				files["want/delegations/daily.yaml"] = pnSign
				files["want/cards/day-ana.yaml"] = pnCard
				files["want/roots/openpgp.yaml"] = strings.Replace(files["want/roots/openpgp.yaml"], "encryption: false", "encryption: true", 1)
			}
			f, _, err := aoFind(t, files)
			if err != nil {
				qzRichErr = err
				return
			}
			p, err := ceremony.MakeAdoptionPlan(f, k.File, qzEnv(qzNow))
			if err != nil {
				qzRichErr = err
				return
			}
			qzRichPlans = append(qzRichPlans, p)
		}
		// A plan with claims that were not counted, older, for a user ID and for the direct-key signature.
		per := aoSpec(exporttest.Identity{Name: aoPersonName, Email: aoPersonAddr, Uncounted: true, UncountedOffset: -time.Second, SignedOffset: time.Hour})
		per.DirectKey, per.DirectUncounted, per.DirectUncountedOffset = true, true, -time.Second
		k := exporttest.Make(t, per)
		f, _, err := aoFind(t, qzFiles(k.Fingerprint, qzWant{}))
		if err != nil {
			qzRichErr = err
			return
		}
		p, err := ceremony.MakeAdoptionPlan(f, k.File, qzEnv(qzNow))
		if err != nil {
			qzRichErr = err
			return
		}
		qzRichPlans = append(qzRichPlans, p)
	})
	if qzRichErr != nil {
		t.Fatalf("the rich plans: %v", qzRichErr)
	}
	return qzRichPlans
}

func TestEveryMemberOfThePlanHasASentenceInTheWords(t *testing.T) {
	var seen = map[string]bool{}
	for n, p := range qzRich(t) {
		unknown, missing, covered := qzSentences(t, p)
		for path := range covered {
			seen[path] = true
		}
		for _, u := range unknown {
			t.Errorf("plan %d: the member %s has no rule in the checker: a member was added to the document without a decision about its words", n+1, u)
		}
		for path, what := range missing {
			if _, known := qzNoSentence[path]; known {
				continue
			}
			t.Errorf("plan %d: the member %s has no sentence in the words: %s", n+1, path, what)
		}
	}
	// The two plans between them exercise every member that the checker knows, so that no rule goes untested.
	for _, path := range []string{
		"adoption.user_ids[].tied", "adoption.user_ids[].weak", "adoption.user_ids[].escaped", "adoption.user_ids[].named", "adoption.subkeys[].revoked",
		"adoption.counts.user_attributes", "adoption.counts.duplicates_dropped", "adoption.counts.uncounted_claims", "adoption.counts.subkeys_left_out",
		"adoption.counts.user_ids_revoked", "adoption.counts.certifications_by_others", "adoption.user_ids[].was_primary", "adoption.user_ids[].end", "adoption.direct_end", "adoption.user_ids[].uncounted", "adoption.direct_uncounted", "signatures[].content.source_weak", "signatures[].content.source_tied",
		"signatures[].content.template", "signatures[].content.dropped[]", "signatures[].reason", "leaves_out[].object", "signatures[].content.primary",
	} {
		if !seen[path] {
			t.Errorf("no plan of the rich set holds the member %s", path)
		}
	}
}

// The one member with no sentence is named and is still without one: the program digest is in the plan digest only, as
// in the plan of a test root. When a sentence is written for it the exemption must go, and a new member without a
// sentence is not exempt (the test above fails for it).
func TestTheOnlyMemberWithoutASentenceIsTheNamedExemption(t *testing.T) {
	if len(qzNoSentence) != 1 || qzNoSentence["ritueel.sha256"] == "" {
		t.Fatalf("the exemptions are %v, want ritueel.sha256 alone", qzNoSentence)
	}
	for n, p := range qzRich(t) {
		_, missing, _ := qzSentences(t, p)
		if _, miss := missing["ritueel.sha256"]; !miss {
			t.Errorf("plan %d: the program digest has a sentence now: remove the exemption", n+1)
		}
		for path := range missing {
			if path != "ritueel.sha256" {
				t.Errorf("plan %d: the member %s has no sentence", n+1, path)
			}
		}
	}
}

// The checker is held to the document: a sentence that is taken out of the words fails it.
func TestTheWordsCheckerFailsWhenASentenceIsTakenOut(t *testing.T) {
	plans := qzRich(t)
	p := plans[0]
	doc := qzDoc(t, p)
	var leaves []qzLeaf
	qzWalk(doc, "", nil, nil, &leaves)
	words := p.Words()
	// For every leaf that has a rule and a claim that the words meet, a copy of the words without the lines that
	// meet the claim must fail it: the claim is not vacuous. A claim that is "not" is skipped.
	checked := 0
	for _, l := range leaves {
		claims, ok := qzRules(l, doc)
		if !ok || len(claims) == 0 {
			continue
		}
		if _, no := qzNoSentence[l.path]; no {
			continue
		}
		for _, c := range claims {
			if c.not || !c.met(words) {
				continue
			}
			var rest []string
			for _, w := range words {
				if !(qzClaim{prefix: c.prefix, has: c.has}).met([]string{w}) {
					rest = append(rest, w)
				}
			}
			if c.met(rest) {
				t.Errorf("%s: the claim %v is met without its line", l.path, c)
			}
			checked++
		}
	}
	if checked < 100 {
		t.Errorf("only %d claims were held to the words", checked)
	}
}

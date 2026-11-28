package ceremony_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
)

// The strict reader of the plan of an adoption, held to a table that is made from the document and not written by
// hand: every member of a good document is edited, one at a time, in every way that a member can be wrong. A
// plan that the reader accepts after an edit must be the bytes that it was given and must have printable words.

// qzAddr is the place of a node of the document: names of members and places in arrays.
type qzAddress []any

// qzNodes lists the place of every node of a document, the document itself excluded.
func qzNodes(v any, at qzAddress, out *[]qzAddress) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			next := append(slices.Clone(at), k)
			*out = append(*out, next)
			qzNodes(e, next, out)
		}
	case []any:
		for i, e := range x {
			next := append(slices.Clone(at), i)
			*out = append(*out, next)
			qzNodes(e, next, out)
		}
	}
}

func (a qzAddress) String() string {
	var parts []string
	for _, p := range a {
		parts = append(parts, fmt.Sprint(p))
	}
	return strings.Join(parts, ".")
}

// qzAt returns the node at a place and the container that holds it.
func qzAt(root map[string]any, a qzAddress) (node, parent any) {
	var cur any = root
	for _, step := range a {
		parent = cur
		switch c := cur.(type) {
		case map[string]any:
			cur = c[step.(string)]
		case []any:
			cur = c[step.(int)]
		}
	}
	return cur, parent
}

func qzSet(root map[string]any, a qzAddress, v any) {
	_, parent := qzAt(root, a)
	switch c := parent.(type) {
	case map[string]any:
		c[a[len(a)-1].(string)] = v
	case []any:
		c[a[len(a)-1].(int)] = v
	}
}

func qzDelete(root map[string]any, a qzAddress) {
	_, parent := qzAt(root, a)
	if c, ok := parent.(map[string]any); ok {
		delete(c, a[len(a)-1].(string))
	}
}

// qzRefused fails unless the reader refuses the document with a printable error.
func qzRefused(t *testing.T, what string, b []byte) {
	t.Helper()
	p, err := ceremony.ReadPlanOut(b)
	if err == nil {
		t.Errorf("%s: a plan that is not the plan of an adoption was read (%s)", what, p.SHA256[:8])
		return
	}
	if !pfPrintable(err.Error()) {
		t.Errorf("%s: the refusal is not printable ASCII: %+q", what, err)
	}
}

// qzRoundTrips fails when the reader accepts bytes and does not give them back, or the words are not printable.
func qzRoundTrips(t testing.TB, what string, b []byte) (accepted bool) {
	t.Helper()
	p, err := ceremony.ReadPlanOut(b)
	if err != nil {
		return false
	}
	if !bytes.Equal(p.JSON, b) {
		t.Errorf("%s: an accepted plan is not given back as it was read", what)
	}
	for _, l := range p.Words() {
		if !pfPrintable(l) {
			t.Errorf("%s: a line of the words is not printable ASCII: %+q", what, l)
		}
	}
	if again, err := ceremony.ReadPlanOut(p.JSON); err != nil || again.SHA256 != p.SHA256 {
		t.Errorf("%s: an accepted plan is not read twice the same: %v", what, err)
	}
	return true
}

// The members that the writer leaves out when they are empty or false: deleting one is not a member that is missing.
var qzOmitted = map[string]bool{
	"text": true, "escaped": true, "named": true, "primary": true, "weak": true, "tied": true, "subkeys": true, "prefs": true, "dropped": true,
	"flags_truncated": true, "source_weak": true, "source_tied": true, "template": true, "reason": true, "content": true, "leaves_out": true, "revoked": true,
	"was_primary": true, "end": true, "direct_end": true, "uncounted": true, "direct_uncounted": true,
}

// qzGoodPlans are the plans that the battery edits: the two rich ones, and one of each shape of the foundation test
// whose document differs in kind.
func qzGoodPlans(t *testing.T) map[string]*ceremony.PlanOut {
	out := map[string]*ceremony.PlanOut{}
	for i, p := range qzRich(t) {
		out[fmt.Sprintf("rich %d", i+1)] = p
	}
	for _, sh := range qzShapes() {
		switch sh.name {
		case "the person's user ID alone", "retired, and another added", "a weak direct-key signature", "no subkey":
			out[sh.name] = qzMustPlan(t, qzMake(t, sh.spec()).File, sh.want, qzNow)
		}
	}
	return out
}

func TestTheReaderOfAnAdoptionPlanRefusesEveryEditOfEveryMemberOneAtATime(t *testing.T) {
	for name, good := range qzGoodPlans(t) {
		t.Run(name, func(t *testing.T) {
			base := pfDecode(t, good.JSON)
			var nodes []qzAddress
			qzNodes(base, nil, &nodes)
			var objects []qzAddress
			objects = append(objects, nil)
			count := 0
			for _, at := range nodes {
				node, _ := qzAt(base, at)
				// the edit is made on a fresh copy of the document
				edit := func(f func(m map[string]any)) []byte {
					m := pfDecode(t, good.JSON)
					f(m)
					return aoEncode(t, m)
				}
				if _, isObject := node.(map[string]any); isObject {
					objects = append(objects, at)
				}
				// A member of the wrong type: every other type, at every node.
				for tname, v := range map[string]any{"a string": "qa", "a number": json.Number("7"), "true": true, "a null": nil, "an object": map[string]any{}, "an array": []any{}} {
					if sameKind(node, v) {
						continue
					}
					qzRefused(t, at.String()+" as "+tname, edit(func(m map[string]any) { qzSet(m, at, v) }))
					count++
				}
				// A member that is missing: refused unless the writer leaves it out when it is empty.
				if _, isMember := at[len(at)-1].(string); isMember {
					if !qzOmitted[at[len(at)-1].(string)] {
						qzRefused(t, at.String()+" missing", edit(func(m map[string]any) { qzDelete(m, at) }))
						count++
					} else {
						qzRoundTrips(t, at.String()+" missing", edit(func(m map[string]any) { qzDelete(m, at) }))
					}
				}
				// An array that has an element less is not the plan, unless it is the list of the plan that may be empty.
				if arr, ok := node.([]any); ok && len(arr) > 0 {
					for i := range arr {
						bytesEdited := edit(func(m map[string]any) {
							a, _ := qzAt(m, at)
							qzSet(m, at, slices.Delete(slices.Clone(a.([]any)), i, i+1))
						})
						what := fmt.Sprintf("%s without element %d", at, i+1)
						if at.String() == "leaves_out" || at.String() == "wanted" || at.String() == "adoption.subkeys" || strings.Contains(at.String(), "prefs") || strings.Contains(at.String(), "dropped") {
							qzRoundTrips(t, what, bytesEdited)
							continue
						}
						qzRefused(t, what, bytesEdited)
						count++
					}
				}
				// A digest or fingerprint of the wrong length or in capitals.
				if s, ok := node.(string); ok && (isHex(s, 64) || isHex(s, 40)) {
					for tname, v := range map[string]string{"short": s[:len(s)-2], "long": s + "00", "capitals": strings.ToUpper(s), "not hexadecimal": s[:len(s)-1] + "g", "empty": ""} {
						if v == s {
							continue
						}
						qzRefused(t, at.String()+" "+tname, edit(func(m map[string]any) { qzSet(m, at, v) }))
						count++
					}
				}
				// A number that is negative, huge or not whole.
				if n, ok := node.(json.Number); ok {
					for tname, v := range map[string]string{"negative": "-1", "huge": "9223372036854775808", "a fraction": "1.5", "a float form": n.String() + ".0", "an exponent": n.String() + "e0", "a leading zero": "0" + n.String()} {
						if v == n.String() {
							continue
						}
						// Written by hand: the canonical writer would not write these forms, which is the point.
						raw := bytes.Clone(good.JSON)
						_ = raw
						qzRefused(t, at.String()+" as "+tname, qzReplaceNumber(t, good.JSON, at, v))
						count++
					}
				}
			}
			// The objects: a member that this version does not make, at every level.
			for _, at := range objects {
				m := pfDecode(t, good.JSON)
				node := any(m)
				if len(at) > 0 {
					node, _ = qzAt(m, at)
				}
				node.(map[string]any)["qa_unknown"] = json.Number("1")
				qzRefused(t, "an unknown member in ."+at.String(), aoEncode(t, m))
				count++
			}
			if count < 200 {
				t.Errorf("only %d edits were made", count)
			}
		})
	}
}

func sameKind(a, b any) bool {
	switch a.(type) {
	case map[string]any:
		_, ok := b.(map[string]any)
		return ok
	case []any:
		_, ok := b.([]any)
		return ok
	case string:
		_, ok := b.(string)
		return ok
	case json.Number:
		_, ok := b.(json.Number)
		return ok
	case bool:
		_, ok := b.(bool)
		return ok
	}
	return false
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// qzReplaceNumber writes the document with one number written as text that the canonical writer would not write.
func qzReplaceNumber(t testing.TB, canonical []byte, at qzAddress, text string) []byte {
	t.Helper()
	m := pfDecode(t, canonical)
	const marker = "QZNUMBERMARKER"
	qzSet(m, at, marker)
	b := aoEncode(t, m)
	return bytes.Replace(b, []byte(`"`+marker+`"`), []byte(text), 1)
}

// A member that is there twice is refused, with the same value and with another one.
func TestTheReaderOfAnAdoptionPlanRefusesAMemberThatIsThereTwice(t *testing.T) {
	member := regexp.MustCompile(`"([a-z_0-9]+)":("[^"]*"|-?[0-9]+|true|false)`)
	for name, good := range qzGoodPlans(t) {
		t.Run(name, func(t *testing.T) {
			text := string(good.JSON)
			count := 0
			for _, loc := range member.FindAllStringSubmatchIndex(text, -1) {
				pair := text[loc[0]:loc[1]]
				key, val := text[loc[2]:loc[3]], text[loc[4]:loc[5]]
				other := `"qa"`
				if strings.HasPrefix(val, `"`) {
					other = `"` + strings.Repeat("0", 8) + `"`
				}
				for _, dup := range []string{pair, `"` + key + `":` + other} {
					edited := text[:loc[1]] + "," + dup + text[loc[1]:]
					qzRefused(t, "a duplicate of "+key, []byte(edited))
					count++
				}
			}
			if count < 100 {
				t.Errorf("only %d duplicates were made", count)
			}
		})
	}
}

// Signatures removed, one at a time, and reordered; kinds and actions that do not exist; counts below zero.
func TestTheReaderOfAnAdoptionPlanRefusesSignaturesMissingReorderedAndWordsThatDoNotExist(t *testing.T) {
	for name, good := range qzGoodPlans(t) {
		t.Run(name, func(t *testing.T) {
			n := len(good.AdoptSignatures)
			edit := func(f func(m map[string]any)) []byte {
				m := pfDecode(t, good.JSON)
				f(m)
				return aoEncode(t, m)
			}
			sigs := func(m map[string]any) []any { return m["signatures"].([]any) }
			for i := 0; i < n; i++ {
				qzRefused(t, fmt.Sprintf("signature %d removed", i+1), edit(func(m map[string]any) { m["signatures"] = slices.Delete(slices.Clone(sigs(m)), i, i+1) }))
				// Renumbered, so that only the order and the content tell.
				qzRefused(t, fmt.Sprintf("signature %d removed and the rest renumbered", i+1), edit(func(m map[string]any) {
					s := slices.Delete(slices.Clone(sigs(m)), i, i+1)
					for j := range s {
						s[j].(map[string]any)["n"] = json.Number(fmt.Sprint(j + 1))
					}
					m["signatures"] = s
				}))
			}
			for i := 0; i+1 < n; i++ {
				qzRefused(t, fmt.Sprintf("signatures %d and %d swapped", i+1, i+2), edit(func(m map[string]any) {
					s := sigs(m)
					s[i], s[i+1] = s[i+1], s[i]
				}))
				qzRefused(t, fmt.Sprintf("signatures %d and %d swapped and renumbered", i+1, i+2), edit(func(m map[string]any) {
					s := sigs(m)
					s[i], s[i+1] = s[i+1], s[i]
					s[i].(map[string]any)["n"], s[i+1].(map[string]any)["n"] = json.Number(fmt.Sprint(i+1)), json.Number(fmt.Sprint(i+2))
				}))
			}
			qzRefused(t, "the signatures reversed", edit(func(m map[string]any) { slices.Reverse(sigs(m)) }))
			qzRefused(t, "a signature twice", edit(func(m map[string]any) { m["signatures"] = append(sigs(m), sigs(m)[0]) }))
			qzRefused(t, "no signature", edit(func(m map[string]any) { m["signatures"] = []any{} }))
			for i := 0; i < n; i++ {
				for _, kind := range []string{"revocation", "self-signature", "primary-self-signature ", "PRIMARY-REVOCATION", "", "x509-leaf"} {
					qzRefused(t, fmt.Sprintf("signature %d of the kind %q", i+1, kind), edit(func(m map[string]any) { sigs(m)[i].(map[string]any)["kind"] = kind }))
				}
			}
			users := func(m map[string]any) []any { return m["adoption"].(map[string]any)["user_ids"].([]any) }
			for i := range good.Adoption.UserIDs {
				for _, action := range []string{"drop", "KEEP", "", "keep ", "revoke", "resign"} {
					qzRefused(t, fmt.Sprintf("user ID %d with the action %q", i+1, action), edit(func(m map[string]any) { users(m)[i].(map[string]any)["action"] = action }))
				}
			}
			for _, count := range []string{"user_attributes", "attributes_left_out", "subkeys_left_out", "user_ids_revoked", "certifications_by_others", "duplicates_dropped", "uncounted_claims"} {
				qzRefused(t, "the count "+count+" below zero", edit(func(m map[string]any) {
					m["adoption"].(map[string]any)["counts"].(map[string]any)[count] = json.Number("-1")
				}))
			}
		})
	}
}

// A plan of a test root is never read as an adoption, and the other way round.
func TestAPlanOfATestRootIsNeverReadAsAnAdoptionAndTheOtherWayRound(t *testing.T) {
	x509 := pfPlan(t, pfFiles())
	if x509.Adopts() {
		t.Fatal("the plan of a test root adopts")
	}
	for name, good := range qzGoodPlans(t) {
		if !good.Adopts() {
			t.Errorf("%s: the plan of an adoption does not adopt", name)
		}
		// Every member that an adoption has, put into a plan of a test root, and every member that a test root has, put
		// into an adoption: each is refused.
		xm, am := pfDecode(t, x509.JSON), pfDecode(t, good.JSON)
		for _, k := range []string{"adoption", "signatures", "root"} {
			m := pfDecode(t, x509.JSON)
			m[k] = am[k]
			qzRefused(t, name+": a test root with the member "+k+" of an adoption", aoEncode(t, m))
		}
		for _, k := range []string{"births", "touches", "inputs", "requests", "base_sequence", "last_record_sha256", "signatures"} {
			if v, ok := xm[k]; ok {
				m := pfDecode(t, good.JSON)
				m[k] = v
				qzRefused(t, name+": an adoption with the member "+k+" of a test root", aoEncode(t, m))
			}
		}
		// The member adoption removed leaves a document that is not the plan of a test root either.
		m := pfDecode(t, good.JSON)
		delete(m, "adoption")
		qzRefused(t, name+": an adoption without the member adoption", aoEncode(t, m))
		// What a plan is read as, the two kinds are told apart by the member and by the change word of applies.
		if again, err := ceremony.ReadPlanOut(x509.JSON); err != nil || again.Adopts() || len(again.Births) == 0 {
			t.Errorf("the plan of a test root is not read as one: %v", err)
		}
	}
}

// FuzzReadPlanOutOfAnAdoptionSeeded is the fuzz target of the reader with the real plans and edited plans as its seeds
// (the seeds of the target of the implementer are empty objects): it never panics, a plan that it accepts is the
// bytes that it was given and is read twice the same, and the words of it are printable.
func FuzzReadPlanOutOfAnAdoptionSeeded(f *testing.F) {
	for _, p := range qzRichSeeds(f) {
		f.Add(p)
		f.Add(bytes.Replace(p, []byte(`"keep"`), []byte(`"add"`), 1))
		f.Add(bytes.Replace(p, []byte(`"signatures":[`), []byte(`"signatures":[null,`), 1))
		f.Add(bytes.Replace(p, []byte(`"n":1`), []byte(`"n":2`), 1))
		f.Add(bytes.Replace(p, []byte(`"adoption":{`), []byte(`"adoption":{"qa":1,`), 1))
		f.Add(p[:len(p)/2])
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		qzRoundTrips(t, "the fuzzed bytes", b)
	})
}

// qzRichSeeds are the plans of the rich set as bytes, made for a fuzz target (a *testing.F is a testing.TB).
func qzRichSeeds(tb testing.TB) [][]byte {
	var out [][]byte
	for _, sh := range qzShapes() {
		p, err := qzPlan(tb, qzMake(tb, sh.spec()).File, sh.want, qzNow)
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, p.JSON)
	}
	return out
}

// The rules that the reader holds to the facts: the plain rule of a user ID, the ends of the sources and the primary
// mark before.
func TestTheReaderHoldsThePlainRuleTheEndsAndThePrimaryMarkBeforeToTheirRules(t *testing.T) {
	odd := qzMustPlan(t, qzMake(t, qzBase(qzUID{Raw: qzPerson}, qzUID{Raw: `Quo"ted \ Name <x@example.org>`}, qzUID{Raw: "Trail <t@example.org> "}, qzUID{Raw: "Dbl  Space <d@example.org>"})).File, qzWant{}, qzNow)
	if a := odd.Adoption; a.UserIDs[0].Text != "" || a.UserIDs[1].Escaped == "" {
		// The order is by the text of the user ID; find them by digest below.
		_ = a
	}
	plain := qzRich(t)[1] // the person is new, one user ID is retired, one is not plain
	direct := qzRich(t)[0]
	edit := func(p *ceremony.PlanOut, f func(m, a map[string]any, users []any)) []byte {
		m := pfDecode(t, p.JSON)
		a := m["adoption"].(map[string]any)
		f(m, a, a["user_ids"].([]any))
		return aoEncode(t, m)
	}
	user := func(users []any, i int) map[string]any { return users[i].(map[string]any) }
	// Text that is not plain, with the digest of its bytes, is refused for the quote, the backslash, a space at an
	// end and two spaces in a row: each is moved from escaped to text.
	for i, u := range odd.Adoption.UserIDs {
		if u.Escaped == "" {
			continue
		}
		raw := map[string]string{`Quo"ted \ Name <x@example.org>`: "", "Trail <t@example.org> ": "", "Dbl  Space <d@example.org>": ""}
		for r := range raw {
			if ceremonyDigest(r) != u.SHA256 {
				continue
			}
			qzRefused(t, "the text of a user ID that is not plain: "+r, edit(odd, func(m, a map[string]any, users []any) {
				delete(user(users, i), "escaped")
				user(users, i)["text"] = r
			}))
			// The escape of a user ID that is plain is refused too, by the rule that it is not plain.
		}
	}
	// An escaped user ID holds no space, no raw quote and no backslash that does not start \u or \x.
	for i, u := range odd.Adoption.UserIDs {
		if u.Escaped == "" {
			continue
		}
		for name, esc := range map[string]string{"a space": u.Escaped + " x", "a raw quote": u.Escaped + `"`, "a backslash that starts nothing": u.Escaped + `\q`, "a backslash at the end": u.Escaped + `\`, "a control character": u.Escaped + "\x01", "a letter outside ASCII": u.Escaped + "\u00e9"} {
			if name == "a control character" || name == "a letter outside ASCII" {
				continue
			}
			qzRefused(t, "an escaped user ID with "+name, edit(odd, func(m, a map[string]any, users []any) { user(users, i)["escaped"] = esc }))
		}
		break
	}
	// A form that is not the writer's, with the digest of the bytes it stands for: a character written by its code.
	for i, u := range odd.Adoption.UserIDs {
		if u.Escaped == "" || !strings.Contains(u.Escaped, `\x20\x20`) {
			continue
		}
		qzRefused(t, "an escape that is not the writer's form", edit(odd, func(m, a map[string]any, users []any) {
			user(users, i)["escaped"] = strings.Replace(u.Escaped, `\x20\x20`, `\u0020\x20`, 1)
		}))
		break
	}
	// The ends.
	ends := map[string]func(p *ceremony.PlanOut) []byte{
		"end_before another than the earliest": func(p *ceremony.PlanOut) []byte {
			return edit(p, func(m, a map[string]any, users []any) { a["end_before"] = "2020-01-01T00:00:00Z" })
		},
		"end_sources_agree flipped": func(p *ceremony.PlanOut) []byte {
			return edit(p, func(m, a map[string]any, users []any) { a["end_sources_agree"] = !a["end_sources_agree"].(bool) })
		},
		"the end of a kept user ID changed": func(p *ceremony.PlanOut) []byte {
			return edit(p, func(m, a map[string]any, users []any) {
				for _, u := range users {
					if e, ok := u.(map[string]any)["end"].(string); ok && e != "never" {
						u.(map[string]any)["end"] = "2031-01-01T00:00:00Z"
						return
					}
				}
				for _, u := range users {
					if _, ok := u.(map[string]any)["end"]; ok {
						u.(map[string]any)["end"] = "2031-01-01T00:00:00Z"
						return
					}
				}
			})
		},
		"the end of a kept user ID removed": func(p *ceremony.PlanOut) []byte {
			return edit(p, func(m, a map[string]any, users []any) {
				for _, u := range users {
					if _, ok := u.(map[string]any)["end"]; ok {
						delete(u.(map[string]any), "end")
						return
					}
				}
			})
		},
		"an end that is not a time": func(p *ceremony.PlanOut) []byte {
			return edit(p, func(m, a map[string]any, users []any) {
				for _, u := range users {
					if _, ok := u.(map[string]any)["end"]; ok {
						u.(map[string]any)["end"] = "soon"
						return
					}
				}
			})
		},
		"an end on an added user ID": func(p *ceremony.PlanOut) []byte {
			return edit(p, func(m, a map[string]any, users []any) {
				for _, u := range users {
					if u.(map[string]any)["action"] == "add" {
						u.(map[string]any)["end"] = "never"
						return
					}
				}
				t.Fatal("no added user ID")
			})
		},
	}
	for name, f := range ends {
		qzRefused(t, name, f(plain))
	}
	for name, f := range map[string]func(m, a map[string]any, users []any){
		"direct_end changed": func(m, a map[string]any, users []any) { a["direct_end"] = "2031-01-01T00:00:00Z" },
		"direct_end removed": func(m, a map[string]any, users []any) { delete(a, "direct_end") },
	} {
		qzRefused(t, name, edit(direct, f))
	}
	qzRefused(t, "direct_end without a direct-key signature", edit(plain, func(m, a map[string]any, users []any) { a["direct_end"] = "never" }))
	// The mark before: two user IDs that carried it, one that was added.
	// Any number of user IDs can have carried the mark; the words say each that loses it.
	if !qzRoundTrips(t, "two user IDs carried the primary mark", edit(plain, func(m, a map[string]any, users []any) {
		for _, u := range users {
			if u.(map[string]any)["action"] != "add" {
				u.(map[string]any)["was_primary"] = true
			}
		}
	})) {
		t.Error("a plan in which two user IDs carried the primary mark is refused")
	}
	qzRefused(t, "an added user ID that was the primary", edit(plain, func(m, a map[string]any, users []any) {
		for _, u := range users {
			if u.(map[string]any)["action"] == "add" {
				u.(map[string]any)["was_primary"] = true
			}
		}
	}))
}

// The reader holds text to its digest, and holds escaped to nothing but "not plain and printable ASCII": a user ID
// that is plain can be moved to escaped, and an escape of other bytes than the digest says is read. The words then
// show a plain user ID as one that is "not plain text", or show other bytes than the digest is of.
func TestTheReaderHoldsAnEscapeToTheUserIDOfItsDigest(t *testing.T) {
	plain := qzRich(t)[1]
	for i, u := range plain.Adoption.UserIDs {
		if u.Text == "" {
			continue
		}
		edit := func(esc string) []byte {
			m := pfDecode(t, plain.JSON)
			users := m["adoption"].(map[string]any)["user_ids"].([]any)
			delete(users[i].(map[string]any), "text")
			users[i].(map[string]any)["escaped"] = esc
			return aoEncode(t, m)
		}
		qzRefused(t, "a plain user ID in escaped", edit(strings.ReplaceAll(strings.ReplaceAll(u.Text, `\`, `\\`), " ", `\x20`)))
		qzRefused(t, "an escape of other bytes than the digest is of", edit(`Other\x20Name\x20<other@example.org>`))
		return
	}
}

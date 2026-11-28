package ceremony_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/canonjson"
	"ritueel.id/ritueel/internal/ceremony"
)

// Every member of the saved plan of an adoption is edited, one at a time, in every way that the strict reader of a
// plan still accepts, and the verification must refuse the edited plan. The edits are made on the document of the
// plan: each member of each object is deleted, each element of each list is dropped, doubled or swapped, each string
// is changed (and each time moved by a second), each number is moved by one, each flag is turned. What the reader
// refuses is a plan of the wrong shape and is not the business of the verification; what the reader accepts and the
// verification passes is reported.

// qmNotChecked are the members of a saved plan that the verification does not hold to anything, as the comment of
// VerifyAdoptionPlan lists them: the digest of the program that made the plan and its version and system (the
// caller holds them against the program that runs).
var qmNotChecked = []string{"ritueel/os_arch", "ritueel/sha256", "ritueel/version"}

// qmStep is a step on the way to a member: the name of a member of an object, or the place in a list.
type qmStep struct {
	key   string
	idx   int
	isIdx bool
}

func qmPathText(p []qmStep) string {
	var parts []string
	for _, s := range p {
		if s.isIdx {
			parts = append(parts, strconv.Itoa(s.idx))
		} else {
			parts = append(parts, s.key)
		}
	}
	return strings.Join(parts, "/")
}

func qmDecode(t testing.TB, b []byte) any {
	t.Helper()
	var doc any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// qmEncode writes a document in the canonical form, with whole numbers.
func qmEncode(doc any) ([]byte, error) { return canonjson.Marshal(qmIntegers(doc)) }

func qmIntegers(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = qmIntegers(e)
		}
	case []any:
		for i, e := range x {
			x[i] = qmIntegers(e)
		}
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			panic(err)
		}
		return n
	}
	return v
}

// qmWalk calls fn for every member of every object and every element of every list, with the path to it.
func qmWalk(v any, path []qmStep, fn func(path []qmStep, v any)) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := append(slices.Clone(path), qmStep{key: k})
			fn(p, x[k])
			qmWalk(x[k], p, fn)
		}
	case []any:
		for i, e := range x {
			p := append(slices.Clone(path), qmStep{idx: i, isIdx: true})
			fn(p, e)
			qmWalk(e, p, fn)
		}
	}
}

// qmEdit replaces the node at path by fn of it and returns the document.
func qmEdit(root any, path []qmStep, fn func(node any) any) any {
	if len(path) == 0 {
		return fn(root)
	}
	s := path[0]
	switch x := root.(type) {
	case map[string]any:
		x[s.key] = qmEdit(x[s.key], path[1:], fn)
	case []any:
		x[s.idx] = qmEdit(x[s.idx], path[1:], fn)
	}
	return root
}

// qmEdits are the edits of the node at path, each a function of a fresh document.
func qmEdits(path []qmStep, node any) map[string]func(doc any) any {
	out := map[string]func(doc any) any{}
	parent, last := path[:len(path)-1], path[len(path)-1]
	if last.isIdx {
		out["drop"] = func(doc any) any {
			return qmEdit(doc, parent, func(n any) any { l := n.([]any); return slices.Delete(l, last.idx, last.idx+1) })
		}
		out["double"] = func(doc any) any {
			return qmEdit(doc, parent, func(n any) any {
				l := n.([]any)
				c := qmEdit(qmClone(l[last.idx]), nil, func(x any) any { return x })
				return slices.Insert(l, last.idx, c)
			})
		}
	} else {
		out["delete"] = func(doc any) any {
			return qmEdit(doc, parent, func(n any) any { delete(n.(map[string]any), last.key); return n })
		}
	}
	set := func(name string, v any) {
		out[name] = func(doc any) any { return qmEdit(doc, path, func(any) any { return v }) }
	}
	switch x := node.(type) {
	case string:
		set("change", qmChangeText(x))
		if at, err := time.Parse(time.RFC3339, x); err == nil {
			set("a second later", at.Add(time.Second).UTC().Format(time.RFC3339))
			set("a day earlier", at.Add(-24*time.Hour).UTC().Format(time.RFC3339))
		}
	case json.Number:
		n, _ := x.Int64()
		set("plus one", json.Number(strconv.FormatInt(n+1, 10)))
		if n > 0 {
			set("minus one", json.Number(strconv.FormatInt(n-1, 10)))
			set("zero", json.Number("0"))
		}
	case bool:
		set("turn", !x)
	case []any:
		if len(x) >= 2 {
			out["swap"] = func(doc any) any {
				return qmEdit(doc, path, func(n any) any { l := n.([]any); l[0], l[1] = l[1], l[0]; return l })
			}
		}
	}
	return out
}

func qmClone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = qmClone(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = qmClone(e)
		}
		return l
	}
	return v
}

// qmChangeText changes a text in the least way that keeps its look: a hexadecimal digit stays one.
func qmChangeText(s string) string {
	if s == "" {
		return "x"
	}
	b := []byte(s)
	i := len(b) - 1
	switch {
	case b[i] == '0':
		b[i] = '1'
	case b[i] == 'a':
		b[i] = 'b'
	case b[i] >= 'a' && b[i] < 'z' || b[i] >= '0' && b[i] < '9':
		b[i]++
	default:
		b[i] = 'a'
	}
	return string(b)
}

// qmOutcome is what one edit came to.
type qmOutcome struct {
	path, edit string
	err        error
}

// qmEditEveryMember edits every member of the plan of the fixture and returns the edits that the reader refused, the
// ones that changed nothing, the ones that the verification refused (with their errors), and the ones that it passed.
func qmEditEveryMember(t *testing.T, f *qmFix) (shape, same int, refused, passed []qmOutcome) {
	t.Helper()
	base := qmDecode(t, f.plan.JSON)
	now := f.plan.Time.Add(10 * time.Minute)
	copies := f.copies()
	qmWalk(base, nil, func(path []qmStep, node any) {
		edits := qmEdits(path, node)
		names := make([]string, 0, len(edits))
		for n := range edits {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			doc := edits[name](qmDecode(t, f.plan.JSON))
			b, err := qmEncode(doc)
			if err != nil {
				continue
			}
			p, err := ceremony.ReadPlanOut(b)
			if err != nil {
				shape++
				continue
			}
			if p.SHA256 == f.plan.SHA256 {
				same++
				continue
			}
			v, err := qmVA(f, p, f.export, copies, qmClock(now))
			if err == nil {
				v.Wipe()
				passed = append(passed, qmOutcome{qmPathText(path), name, nil})
				continue
			}
			refused = append(refused, qmOutcome{qmPathText(path), name, err})
		}
	})
	return shape, same, refused, passed
}

// qmWantNamed checks that the refusal of an edit has a reason that fits the member and, where the text names members,
// names the first-level member that differs.
func qmWantNamed(t *testing.T, o qmOutcome) {
	t.Helper()
	steps := strings.Split(o.path, "/")
	label := o.path + " (" + o.edit + ")"
	text := ""
	if o.err != nil {
		text = o.err.Error()
	}
	qmNoUserID(t, text)
	var codes []string
	var words []string
	switch steps[0] {
	case "wanted":
		codes = []string{ceremony.ReasonWantedChanged}
	case "adoption":
		switch {
		case len(steps) > 1 && steps[1] == "export_sha256":
			codes = []string{ceremony.ReasonExportChanged}
		case len(steps) > 1 && steps[1] == "certificate_sha256":
			codes, words = []string{ceremony.ReasonPlanDiffers}, []string{"the certificate that the reader assembles from the exported file", "SHA-256 differs"}
		case len(steps) > 1:
			codes, words = []string{ceremony.ReasonPlanDiffers}, []string{"member adoption", steps[1]}
		}
	case "signatures":
		if len(steps) > 2 {
			i, _ := strconv.Atoi(steps[1])
			codes, words = []string{ceremony.ReasonPlanDiffers}, []string{fmt.Sprintf("signature %d ", i+1), steps[2]}
		}
	}
	if len(codes) == 0 {
		var r *ceremony.RefusedError
		if !asRefused(o.err, &r) {
			t.Errorf("%s: the refusal is not a refusal with a reason: %v", label, o.err)
		}
		return
	}
	got := qmRefusalReason(o.err)
	if !slices.Contains(codes, got) {
		t.Errorf("%s: the reason is %q, want %v: %v", label, got, codes, o.err)
		return
	}
	for _, w := range words {
		if !strings.Contains(text, w) {
			t.Errorf("%s: the refusal does not name %q: %v", label, w, o.err)
		}
	}
}

// The verification is held to every member of the plan of every case.
func TestQmVerifyRefusesEveryMemberOfTheSavedPlanThatIsEdited(t *testing.T) {
	for _, c := range qmCases() {
		t.Run(c.name, func(t *testing.T) {
			f := qmBuild(t, c)
			shape, same, refused, passed := qmEditEveryMember(t, f)
			t.Logf("%s: %d edits refused by the reader of the plan, %d changed nothing, %d refused by the verification, %d passed it", c.name, shape, same, len(refused), len(passed))
			if len(refused) < 20 {
				t.Errorf("only %d edits reached the verification: the editing is not reaching the members", len(refused))
			}
			for _, o := range refused {
				qmWantNamed(t, o)
			}
			// the members whose edit passes are exactly those that the comment of VerifyAdoptionPlan says are not checked
			// there: the program that made the plan (the trust sequence is held by the reader, so no edit of it reaches
			// the verification). Any other member that passes is a fault.
			var got []string
			for _, o := range passed {
				if !slices.Contains(qmNotChecked, o.path) {
					t.Errorf("the verification passed the plan with the member %s edited (%s), and the comment says nothing of it", o.path, o.edit)
				}
				if !slices.Contains(got, o.path) {
					got = append(got, o.path)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, qmNotChecked) {
				t.Errorf("the members whose edit passes are %v, the comment of VerifyAdoptionPlan lists %v", got, qmNotChecked)
			}
		})
	}
}

func asRefused(err error, target **ceremony.RefusedError) bool { return errors.As(err, target) }

func qmRefusalReason(err error) string {
	var r *ceremony.RefusedError
	if !asRefused(err, &r) || len(r.Reasons) != 1 {
		return ""
	}
	return r.Reasons[0]
}

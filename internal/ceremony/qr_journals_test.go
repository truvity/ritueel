package ceremony_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
)

// The journals of an adoption over adoptions of every kind: every line changed at every place.

// qrReorder writes the members of a line in the reverse of their order, as JSON that says the same.
func qrReorder(t testing.TB, raw []byte) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	slices.Reverse(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kk, _ := json.Marshal(k)
		b.Write(kk)
		b.WriteByte(':')
		b.Write(m[k])
	}
	b.WriteByte('}')
	return b.Bytes()
}

func TestTheJournalsOfEveryKindOfAdoptionAreAcceptedWhenTheyAreWhatWasMade(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		r := qrStart(t, q)
		births, sigs := r.journals()
		if len(births.Lines) != 0 || len(sigs.Lines) != len(q.plan.AdoptSignatures) || len(births.Partial)+len(sigs.Partial) != 0 {
			t.Fatalf("the journals hold %d and %d lines", len(births.Lines), len(sigs.Lines))
		}
		if err := ceremony.CheckAdoptionJournals(q.plan, q.made, births, sigs); err != nil {
			t.Errorf("CheckAdoptionJournals: %v", err)
		}
		// the lines are in the order of the plan, and the key revocations are last
		kinds := make([]string, len(q.plan.AdoptSignatures))
		for i, s := range q.plan.AdoptSignatures {
			kinds[i] = s.Kind
		}
		if first := slices.Index(kinds, "primary-revocation"); first < 0 || slices.Contains(kinds[:first], "primary-revocation") || slices.ContainsFunc(kinds[first:], func(k string) bool { return k != "primary-revocation" }) {
			t.Errorf("the kinds of the plan: %v", kinds)
		}
	})
}

func TestTheJournalsOfEveryKindOfAdoptionAreRefusedForEveryLineChangedAtEveryPlace(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		r := qrStart(t, q)
		births, sigs := r.journals()
		n := len(sigs.Lines)
		other := qrOtherKey(t, q)
		sameKey := func() *qrAdoption {
			for i := range qrCfgs {
				if o := qrMade(t, i); o.cfg.name != q.cfg.name && o.plan.Adoption.Fingerprint == q.plan.Adoption.Fingerprint {
					return o
				}
			}
			return nil
		}()
		type k struct {
			births, sigs ceremony.JournalRead
			plan         *ceremony.PlanOut
			made         *ceremony.AdoptionMade
		}
		cases := map[string]k{}
		with := func(name string, edit func(l [][]byte) [][]byte) {
			cases[name] = k{births, ceremony.JournalRead{Lines: edit(slices.Clone(sigs.Lines))}, q.plan, q.made}
		}
		with("no line", func(l [][]byte) [][]byte { return nil })
		with("a line twice at the end", func(l [][]byte) [][]byte { return append(l, l[n-1]) })
		with("a line that is not there", func(l [][]byte) [][]byte { return append(l, nil) })
		with("every line twice", func(l [][]byte) [][]byte { return slices.Concat(l, l) })
		with("the lines in the reverse order", func(l [][]byte) [][]byte { slices.Reverse(l); return l })
		for i := 0; i < n; i++ {
			with(fmt.Sprintf("the line %d ", i+1)+"missing", func(l [][]byte) [][]byte { return slices.Delete(l, i, i+1) })
			with(fmt.Sprintf("the line %d ", i+1)+"twice", func(l [][]byte) [][]byte { return slices.Insert(l, i, l[i]) })
			with(fmt.Sprintf("the line %d ", i+1)+"in the place of its neighbour", func(l [][]byte) [][]byte {
				j := (i + 1) % n
				l[j] = l[i]
				return l
			})
			if i+1 < n {
				with(fmt.Sprintf("the lines %d and %d swapped", i+1, i+2), func(l [][]byte) [][]byte { l[i], l[i+1] = l[i+1], l[i]; return l })
			}
			with(fmt.Sprintf("the line %d ", i+1)+"with another digest", func(l [][]byte) [][]byte {
				l[i] = aaLine(t, l[i], func(x *files.SignatureLine) { x.SignatureSHA256 = strings.Repeat("e", 64) })
				return l
			})
			with(fmt.Sprintf("the line %d ", i+1)+"with the digest of the next line", func(l [][]byte) [][]byte {
				j := (i + 1) % n
				d := mustLine(t, sigs.Lines[j]).SignatureSHA256
				l[i] = aaLine(t, l[i], func(x *files.SignatureLine) { x.SignatureSHA256 = d })
				return l
			})
			with(fmt.Sprintf("the line %d ", i+1)+"with another key", func(l [][]byte) [][]byte {
				l[i] = aaLine(t, l[i], func(x *files.SignatureLine) { x.Key = other.plan.Adoption.Fingerprint })
				return l
			})
			with(fmt.Sprintf("the line %d ", i+1)+"with the number of the next", func(l [][]byte) [][]byte {
				l[i] = aaLine(t, l[i], func(x *files.SignatureLine) { x.N = int64(i + 2) })
				return l
			})
			with(fmt.Sprintf("the line %d ", i+1)+"with the number 0", func(l [][]byte) [][]byte {
				l[i] = bytes.Replace(l[i], []byte(fmt.Sprintf(`"n":%d`, i+1)), []byte(`"n":0`), 1)
				return l
			})
			for _, kind := range []string{files.KindPrimarySelfSignature, files.KindPrimaryRevocation} {
				if mustLine(t, sigs.Lines[i]).Kind == kind {
					continue
				}
				with(fmt.Sprintf("the line %d ", i+1)+"of the kind "+kind, func(l [][]byte) [][]byte {
					l[i] = aaLine(t, l[i], func(x *files.SignatureLine) { x.Kind = kind })
					return l
				})
			}
			with(fmt.Sprintf("the line %d ", i+1)+"with spaces in it", func(l [][]byte) [][]byte {
				l[i] = bytes.Replace(l[i], []byte(`":`), []byte(`": `), 1)
				return l
			})
			with(fmt.Sprintf("the line %d ", i+1)+"with its members in another order", func(l [][]byte) [][]byte {
				l[i] = qrReorder(t, l[i])
				return l
			})
			with(fmt.Sprintf("the line %d ", i+1)+"with a line feed", func(l [][]byte) [][]byte {
				l[i] = append(slices.Clone(l[i]), '\n')
				return l
			})
			with(fmt.Sprintf("the line %d ", i+1)+"with another time", func(l [][]byte) [][]byte {
				l[i] = aaLine(t, l[i], func(x *files.SignatureLine) { x.At = "2026-11-26T14:00:00Z" })
				return l
			})
		}
		// the made lines and the read lines are both changed in form: the reader refuses the form
		cases["spaces in a line and in the made line of it"] = k{births, ceremony.JournalRead{Lines: func() [][]byte {
			l := slices.Clone(sigs.Lines)
			l[0] = bytes.Replace(l[0], []byte(`":`), []byte(`": `), 1)
			return l
		}()}, q.plan, func() *ceremony.AdoptionMade {
			m := aaMadeWith(q.aaMadeOnce, func(m *ceremony.AdoptionMade) {})
			m.Journal.Lines[0] = bytes.Replace(m.Journal.Lines[0], []byte(`":`), []byte(`": `), 1)
			return m
		}()}
		// births
		birth, err := (&files.BirthLine{At: "2026-11-26T12:00:00Z", Label: "A", Purpose: "openpgp-primary", Store: "software", Place: "A.openpgp.key.age", PublicKeySHA256: strings.Repeat("a", 64)}).Canonical()
		if err != nil {
			t.Fatal(err)
		}
		cases["a birth line"] = k{ceremony.JournalRead{Lines: [][]byte{birth}}, sigs, q.plan, q.made}
		cases["two birth lines"] = k{ceremony.JournalRead{Lines: [][]byte{birth, birth}}, sigs, q.plan, q.made}
		cases["a signature line in the births"] = k{ceremony.JournalRead{Lines: sigs.Lines[:1]}, sigs, q.plan, q.made}
		// empty journals for a plan that signs, journals of another adoption
		cases["empty journals"] = k{ceremony.JournalRead{}, ceremony.JournalRead{}, q.plan, q.made}
		cases["the journals of another key"] = k{births, ceremony.JournalRead{Lines: other.made.Journal.Lines}, q.plan, q.made}
		cases["the plan and what was made of another key"] = k{births, sigs, other.plan, other.made}
		cases["the plan of another key"] = k{births, sigs, other.plan, q.made}
		cases["what was made of another key"] = k{births, sigs, q.plan, other.made}
		if sameKey != nil {
			cases["the journals of another adoption of the same key"] = k{births, ceremony.JournalRead{Lines: sameKey.made.Journal.Lines}, q.plan, q.made}
			cases["what was made by another adoption of the same key"] = k{births, sigs, q.plan, sameKey.made}
		}
		if len(cases) < 8*n {
			t.Fatalf("only %d cases for %d lines", len(cases), n)
		}
		for name, c := range cases {
			err := ceremony.CheckAdoptionJournals(c.plan, c.made, c.births, c.sigs)
			qrReadable(t, name, err)
		}
	})
}

func mustLine(t testing.TB, raw []byte) *files.SignatureLine {
	t.Helper()
	l, err := files.ReadSignatureLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// The three places that hold a signature line (the journal that was read, the lines that the make step wrote and the
// signatures that it returned) must agree with each other and with the plan: a line that the first two agree on and the
// third does not say is refused, and so is one that all three say and the plan does not.
func TestTheJournalsAreRefusedWhenTheThreePlacesOfALineDisagreeWithEachOtherOrThePlan(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		r := qrStart(t, q)
		births, sigs := r.journals()
		n := len(sigs.Lines)
		other := qrOtherKey(t, q).plan.Adoption.Fingerprint
		type field struct {
			name string
			edit func(i int) func(l *files.SignatureLine)
			made func(i int) func(m *ceremony.AdoptionMade)
		}
		kindOf := func(i int) string {
			if mustLine(t, sigs.Lines[i]).Kind == files.KindPrimaryRevocation {
				return files.KindPrimarySelfSignature
			}
			return files.KindPrimaryRevocation
		}
		fields := []field{
			{"the number", func(i int) func(l *files.SignatureLine) { return func(l *files.SignatureLine) { l.N = int64(i) + 7 } },
				func(i int) func(m *ceremony.AdoptionMade) {
					return func(m *ceremony.AdoptionMade) { m.Signatures[i].N = int64(i) + 7 }
				}},
			{"the kind", func(i int) func(l *files.SignatureLine) { return func(l *files.SignatureLine) { l.Kind = kindOf(i) } },
				func(i int) func(m *ceremony.AdoptionMade) {
					return func(m *ceremony.AdoptionMade) { m.Signatures[i].Kind = kindOf(i) }
				}},
			{"the key", func(i int) func(l *files.SignatureLine) { return func(l *files.SignatureLine) { l.Key = other } },
				func(i int) func(m *ceremony.AdoptionMade) {
					return func(m *ceremony.AdoptionMade) { m.Signatures[i].Key = other }
				}},
			{"the digest", func(i int) func(l *files.SignatureLine) {
				return func(l *files.SignatureLine) { l.SignatureSHA256 = strings.Repeat("e", 64) }
			}, nil},
		}
		for i := 0; i < n; i++ {
			for _, f := range fields {
				read := slices.Clone(sigs.Lines)
				read[i] = aaLine(t, read[i], f.edit(i))
				// the journal that was read and the lines that were written agree, and the signatures that were made do not
				twoAgree := aaMadeWith(q.aaMadeOnce, func(m *ceremony.AdoptionMade) { m.Journal.Lines[i] = read[i] })
				err := ceremony.CheckAdoptionJournals(q.plan, twoAgree, births, ceremony.JournalRead{Lines: read})
				qrReadable(t, fmt.Sprintf("line %d, %s: two places agree", i+1, f.name), err)
				if f.made == nil {
					continue
				}
				// all three agree: only the plan can refuse (the number, the kind and the key are the plan's to say)
				all := aaMadeWith(q.aaMadeOnce, func(m *ceremony.AdoptionMade) { m.Journal.Lines[i] = read[i]; f.made(i)(m) })
				err = ceremony.CheckAdoptionJournals(q.plan, all, births, ceremony.JournalRead{Lines: read})
				qrReadable(t, fmt.Sprintf("line %d, %s: all three agree", i+1, f.name), err)
			}
		}
		// the lines that the make step wrote are one more or one fewer than the journal that was read
		more := aaMadeWith(q.aaMadeOnce, func(m *ceremony.AdoptionMade) { m.Journal.Lines = append(m.Journal.Lines, m.Journal.Lines[n-1]) })
		qrReadable(t, "one line too many that was written", ceremony.CheckAdoptionJournals(q.plan, more, births, sigs))
		fewer := aaMadeWith(q.aaMadeOnce, func(m *ceremony.AdoptionMade) { m.Journal.Lines = m.Journal.Lines[:n-1] })
		qrReadable(t, "one line too few that was written", ceremony.CheckAdoptionJournals(q.plan, fewer, births, sigs))
	})
}

package ceremony_test

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// CheckStoredRevocations over the revocations that real adoptions made: a fake reader that keeps what the make step stored, and
// one run with the real store.

// qrRevReader is a reader of revocations by reason: a reason that is not in the map is a file that is not there; give, when it is
// set, answers instead of the map.
type qrRevReader struct {
	packets map[string][]byte
	give    func(reason string) ([]byte, error)
	asked   []string
}

func (r *qrRevReader) ReadRevocation(_ context.Context, _, reason string) ([]byte, error) {
	r.asked = append(r.asked, reason)
	if r.give != nil {
		return r.give(reason)
	}
	if p, ok := r.packets[reason]; ok {
		return append([]byte(nil), p...), nil
	}
	return nil, &fs.PathError{Op: "open", Path: "A.revocation." + reason + ".pgp.age", Err: fs.ErrNotExist}
}

func qrRootJSON(t testing.TB, q *qrAdoption) []byte {
	t.Helper()
	b, err := ceremonyBuild(q)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var qrAllReasons = []string{"compromised", "superseded", "retired", "no-reason"}

func TestTheStoredRevocationsOfEveryKindOfAdoptionAreHeldToItsRootJSON(t *testing.T) {
	qrEach(t, func(t *testing.T, q *qrAdoption) {
		ctx := context.Background()
		root := qrRootJSON(t, q)
		if len(q.revs) != len(q.plan.Adoption.Reasons) {
			t.Fatalf("the fake store holds %d packets for %d reasons", len(q.revs), len(q.plan.Adoption.Reasons))
		}
		rd := &qrRevReader{packets: q.revs}
		if err := ceremony.CheckStoredRevocations(ctx, rd, "A", root); err != nil {
			t.Fatalf("CheckStoredRevocations: %v", err)
		}
		// all four reasons are asked for, in the fixed order, and nothing else
		if strings.Join(rd.asked, ",") != strings.Join(qrAllReasons, ",") {
			t.Errorf("asked %v", rd.asked)
		}
		other := qrOtherKey(t, q)
		refuse := func(name string, rd *qrRevReader, root []byte, member string) {
			t.Helper()
			err := ceremony.CheckStoredRevocations(ctx, rd, "A", root)
			ae := qrRefusal(t, name, err)
			if ae != nil && member != "" && ae.Member != member {
				t.Errorf("%s: the member is %q, want %q: %v", name, ae.Member, member, err)
			}
		}
		for _, reason := range qrAllReasons {
			_, made := q.revs[reason]
			if made {
				// a reason that root.json lists is missing from the store
				p := maps.Clone(q.revs)
				delete(p, reason)
				refuse("missing "+reason, &qrRevReader{packets: p}, root, reason)
				// the packet of another key under the right name
				p = maps.Clone(q.revs)
				p[reason] = other.revs["compromised"]
				refuse("another key's packet for "+reason, &qrRevReader{packets: p}, root, reason)
				// a packet that is the revocation of this key for another reason, or a changed one
				p = maps.Clone(q.revs)
				p[reason] = append(append([]byte(nil), p[reason]...), 0)
				refuse("a changed packet for "+reason, &qrRevReader{packets: p}, root, reason)
				p = maps.Clone(q.revs)
				p[reason] = nil
				refuse("an empty packet for "+reason, &qrRevReader{packets: p}, root, reason)
				// a file that does not open: the fault is told apart from a file that is not there, and its cause is kept
				disk := errors.New("the disk is gone")
				rd := &qrRevReader{give: func(r string) ([]byte, error) {
					if r == reason {
						return nil, disk
					}
					return (&qrRevReader{packets: q.revs}).ReadRevocation(ctx, "A", r)
				}}
				err := ceremony.CheckStoredRevocations(ctx, rd, "A", root)
				if ae := qrRefusal(t, "a file of "+reason+" that does not open", err); ae != nil && (ae.Member != reason || !errors.Is(err, disk)) {
					t.Errorf("a file of %s that does not open: member %q, cause kept %t", reason, ae.Member, errors.Is(err, disk))
				}
				// a reader that panics
				rd = &qrRevReader{give: func(r string) ([]byte, error) {
					if r == reason {
						panic("the reader is broken")
					}
					return (&qrRevReader{packets: q.revs}).ReadRevocation(ctx, "A", r)
				}}
				refuse("a reader that panics on "+reason, rd, root, reason)
				continue
			}
			// a reason that the store holds and root.json does not list: the packet of another reason of this key
			p := maps.Clone(q.revs)
			p[reason] = q.revs["compromised"]
			refuse("an extra "+reason, &qrRevReader{packets: p}, root, reason)
			// a reason that root.json does not list and the store reads as an error that is no missing file
			rd := &qrRevReader{give: func(r string) ([]byte, error) {
				if r == reason {
					return nil, errors.New("the disk is gone")
				}
				return (&qrRevReader{packets: q.revs}).ReadRevocation(ctx, "A", r)
			}}
			refuse("an unlisted "+reason+" that does not open", rd, root, reason)
		}
		// two reasons whose files are swapped
		reasons := q.plan.Adoption.Reasons
		p := maps.Clone(q.revs)
		p[reasons[0]], p[reasons[1]] = p[reasons[1]], p[reasons[0]]
		refuse("two files swapped", &qrRevReader{packets: p}, root, reasons[0])
		// the root.json of another adoption, of another key, of another label, or no root.json
		refuse("the root.json of another key", &qrRevReader{packets: q.revs}, qrRootJSON(t, other), "")
		refuse("no root.json", &qrRevReader{packets: q.revs}, nil, "root.json")
		refuse("a root.json that is not canonical", &qrRevReader{packets: q.revs}, append(append([]byte(nil), root...), '\n'), "root.json")
		if err := ceremony.CheckStoredRevocations(ctx, &qrRevReader{packets: q.revs}, "B", root); err == nil {
			t.Error("the root.json of A was held for the key B")
		} else {
			qrReadable(t, "another label", err)
		}
		input := func(what string, err error) {
			t.Helper()
			if ae := qrRefusal(t, what, err); ae != nil && ae.Member != "input" {
				t.Errorf("%s: the member is %q, want the input: %v", what, ae.Member, err)
			}
		}
		for _, label := range []string{"", "a", "AB", "1", "A/"} {
			input("the label "+label, ceremony.CheckStoredRevocations(ctx, &qrRevReader{packets: q.revs}, label, root))
		}
		var nilReader *qrRevReader
		input("a nil reader", ceremony.CheckStoredRevocations(ctx, nilReader, "A", root))
		input("no reader", ceremony.CheckStoredRevocations(ctx, nil, "A", root))
		input("no context", ceremony.CheckStoredRevocations(nil, &qrRevReader{packets: q.revs}, "A", root)) //nolint:staticcheck // a nil context is the case
	})
}

// One run with the real store: the key and the revocations that a make step kept under a new passphrase are held to the root.json
// that is built from what was made, and each damage to the key directory is refused.
func TestTheStoredRevocationsOfARealStoreAreHeldToTheRootJSON(t *testing.T) {
	f := mgFixture(t, exporttest.P384, false)
	v := f.verify(t)
	bundle, keys := mgDirs(t)
	st := mgSessionStore(t, bundle, keys, &mgSource{})
	made, err := ceremony.MakeAdoption(context.Background(), ceremony.AdoptMakeIn{Env: mgEnv(), Store: st, Plan: v, Confirmed: f.plan.SHA256, Label: "A", Trace: newMgTrace()})
	if err != nil {
		t.Fatalf("MakeAdoption: %v", err)
	}
	arts, err := ceremony.BuildAdoptedArtifacts(f.plan, made)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	reopen := mgStore(t, bundle, keys, &mgSource{})
	if err := ceremony.CheckStoredRevocations(ctx, reopen, "A", arts.RootJSON); err != nil {
		t.Fatalf("the stored revocations: %v", err)
	}
	file := func(reason string) string { return filepath.Join(keys, "A.revocation."+reason+".pgp.age") }
	read := func(p string) []byte {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	restore := func(p string, b []byte) {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	comp, sup := read(file("compromised")), read(file("superseded"))
	expect := func(name, member string) {
		t.Helper()
		err := ceremony.CheckStoredRevocations(ctx, mgStore(t, bundle, keys, &mgSource{}), "A", arts.RootJSON)
		if ae := qrRefusal(t, name, err); ae != nil && ae.Member != member {
			t.Errorf("%s: the member is %q, want %q: %v", name, ae.Member, member, err)
		}
	}
	// a reason that root.json lists and the directory lacks
	if err := os.Remove(file("superseded")); err != nil {
		t.Fatal(err)
	}
	expect("a file missing", "superseded")
	restore(file("superseded"), sup)
	// two files swapped
	restore(file("compromised"), sup)
	restore(file("superseded"), comp)
	expect("two files swapped", "compromised")
	restore(file("compromised"), comp)
	restore(file("superseded"), sup)
	// a file for a reason that root.json does not list
	restore(file("retired"), sup)
	expect("an extra reason", "retired")
	if err := os.Remove(file("retired")); err != nil {
		t.Fatal(err)
	}
	// a file that does not open
	restore(file("superseded"), []byte("this is not an age file"))
	expect("a file that does not open", "superseded")
	restore(file("superseded"), sup)
	// the revocation of another key under the right name: the same fixture's key kept again is the same key, so the packet of
	// another adoption of it stands for it; its digest is not the one that root.json holds
	restore(file("superseded"), comp[:len(comp)-1])
	expect("a file that is cut short", "superseded")
	restore(file("superseded"), sup)
	if err := ceremony.CheckStoredRevocations(ctx, mgStore(t, bundle, keys, &mgSource{}), "A", arts.RootJSON); err != nil {
		t.Errorf("the restored key directory: %v", err)
	}
}

//go:build linux || darwin

package history

import (
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalset"
)

// personalSet makes the ceremony write the trust set of a personal bundle: the certificate of a made key and its armoured form
// in a folder that is named by the trust number and the digest, listed by the record, whose root names the key. Variant tells
// two keys apart.
func personalSet(t testing.TB, variant int, seq int64) func(*rec) {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{Variant: variant, Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	cert, fp := fk.Certificate(), fk.Primary.Fingerprint
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	return func(r *rec) {
		r.set = personalset.SetName(seq, files.Digest(cert))
		r.artifacts = map[string][]byte{"trust/" + r.set + "/" + fp + ".pgp": cert, "trust/" + r.set + "/" + fp + ".asc": armoured}
		r.record.TrustSequence = seq
		r.plan.TrustSequence = &seq
		r.record.Root = &files.PlanRoot{Label: "A", Store: "software", OpenPGP: fp, Copyable: true}
		r.refresh()
	}
}

// A personal bundle is clean: its sets have no root list and each is judged as a personal set.
func TestAPersonalBundleOfWholePersonalSetsIsClean(t *testing.T) {
	b := newBundle(t)
	b.apply(personalSet(t, 0, 1))
	wantFindings(t, b.run(), nil)
}

// A personal set stands only where its record names its key and no set has a root list.
func TestAPersonalSetStandsOnlyInAPersonalBundle(t *testing.T) {
	t.Run("the record names another fingerprint", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(personalSet(t, 0, 1), func(r *rec) {
			r.record.Root.OpenPGP = "0123456789abcdef0123456789abcdef01234567"
			r.refresh()
		})
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set}})
	})
	t.Run("the record names no root", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(personalSet(t, 0, 1), func(r *rec) {
			r.record.Root = nil
			r.refresh()
		})
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set}})
	})
	t.Run("a set with a root list and then a personal set", func(t *testing.T) {
		b := newBundle(t)
		b.apply(withSet(setN(1), keyList(1, kA)))
		r := b.apply(personalSet(t, 0, 2))
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set}})
	})
	t.Run("a personal set and then a set with a root list", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(personalSet(t, 0, 1))
		b.apply(withSet(setN(2), keyList(2, kA)))
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set}})
	})
}

// A listed set with neither a root list nor the two files of a personal set is a failure.
func TestAListedSetWithNeitherARootListNorThePersonalShapeIsAFailure(t *testing.T) {
	t.Run("a set of one file", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(func(r *rec) {
			r.artifacts = map[string][]byte{"trust/" + r.set + "/" + "0123456789abcdef0123456789abcdef01234567.pgp": []byte("x")}
			r.refresh()
		})
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set}})
	})
	t.Run("a set with a root list whose root list is gone from the folder and from the record", func(t *testing.T) {
		b := newBundle(t)
		r := b.apply(func(r *rec) {
			delete(r.artifacts, "trust/"+r.set+"/root-list.json")
			r.refresh()
		})
		wantFindings(t, b.run(), []wf{{PersonalSetInvalid, "trust/" + r.set}})
	})
}

package exporttest_test

import (
	"errors"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The files that the package makes are read by the reader of a foreign key as the Spec says.

func TestEachAlgorithmGivesAKeyThatTheReaderTakes(t *testing.T) {
	for name, tc := range map[string]struct {
		algo exporttest.Algorithm
		want string
	}{
		"p384":    {exporttest.P384, "ECDSA P-384"},
		"rsa4096": {exporttest.RSA4096, "RSA 4096"},
		"ed25519": {exporttest.Ed25519, "EdDSA Ed25519"},
	} {
		t.Run(name, func(t *testing.T) {
			k := exporttest.Make(t, exporttest.Spec{Algorithm: tc.algo, Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, Subkeys: exporttest.EncryptionAndSigning})
			fk, err := openpgp.ReadForeignKey(k.File)
			if err != nil {
				t.Fatal(err)
			}
			defer fk.Wipe()
			if fk.Primary.Algorithm.String() != tc.want || fk.Primary.Fingerprint != k.Fingerprint || !fk.Primary.Created.Equal(k.Created) || len(fk.Subkeys) != 2 {
				t.Errorf("primary %+v, subkeys %d", fk.Primary, len(fk.Subkeys))
			}
		})
	}
}

func TestTheUserIDsAreTheOnesThatWereAskedForWithTheirHashAndFlags(t *testing.T) {
	ids := []exporttest.Identity{
		{Name: "Quokka Tester", Email: "quokka@example.org"},
		{Name: "Zoë Other", Email: "zoe@example.org", Weak: true},
		{Name: "Third Person", Email: "third@example.org", Encrypt: true},
	}
	k := exporttest.Make(t, exporttest.Spec{Identities: ids})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	byText := map[string]openpgp.ForeignBasisUserID{}
	for _, u := range fk.SigningBasis().UserIDs {
		byText[u.Text] = u
	}
	if len(byText) != 3 || len(fk.Subkeys) != 0 {
		t.Fatalf("user IDs %d, subkeys %d", len(byText), len(fk.Subkeys))
	}
	for _, id := range ids {
		u, ok := byText[id.Text()]
		if !ok || u.Weak != id.Weak || (u.KeyFlags&0x04 != 0) != id.Encrypt {
			t.Errorf("%q: %+v", id.Text(), u)
		}
	}
	if !byText[ids[0].Text()].IsPrimary || byText[ids[1].Text()].IsPrimary {
		t.Error("the first user ID is the primary one")
	}
}

func TestTwoVariantsAreTwoKeysAndOneVariantIsOneKey(t *testing.T) {
	id := []exporttest.Identity{{Name: "A B", Email: "a@example.org"}}
	one := exporttest.Make(t, exporttest.Spec{Identities: id})
	same := exporttest.Make(t, exporttest.Spec{Identities: id})
	other := exporttest.Make(t, exporttest.Spec{Identities: id, Variant: 1})
	if one.Fingerprint != same.Fingerprint || one.Fingerprint == other.Fingerprint {
		t.Errorf("%s %s %s", one.Fingerprint, same.Fingerprint, other.Fingerprint)
	}
}

func TestTheProtectedTheRevokedTheArmouredAndThePublicKeyAreWhatTheyAre(t *testing.T) {
	id := []exporttest.Identity{{Name: "A B", Email: "a@example.org"}}
	prot, err := openpgp.ReadForeignKey(exporttest.Make(t, exporttest.Spec{Identities: id, Passphrase: "a long passphrase"}).File)
	if err != nil || prot.Primary.Secret != openpgp.SecretProtected {
		t.Fatalf("protected: %v", err)
	}
	prot.Wipe()
	rev, err := openpgp.ReadForeignKey(exporttest.Make(t, exporttest.Spec{Identities: id, Revoked: true}).File)
	if err != nil || !rev.Primary.Revoked {
		t.Fatalf("revoked: %v", err)
	}
	rev.Wipe()
	plain := exporttest.Make(t, exporttest.Spec{Identities: id})
	arm, err := openpgp.ReadForeignKey(exporttest.Armour(t, plain.File))
	if err != nil || arm.Primary.Fingerprint != plain.Fingerprint {
		t.Fatalf("armoured: %v", err)
	}
	arm.Wipe()
	_, err = openpgp.ReadForeignKey(exporttest.Make(t, exporttest.Spec{Identities: id, PublicOnly: true}).File)
	if !errors.Is(err, openpgp.ErrForeignNoSecret) {
		t.Errorf("a public key: %v", err)
	}
}

func TestASignedAtAndAnEndAreWrittenIntoTheSignatures(t *testing.T) {
	at := exporttest.Epoch.AddDate(0, 0, 10)
	k := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "A B", Email: "a@example.org"}}, SignedAt: at, EndsAfter: 24 * 3600 * 1e9 * 365})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	b := fk.SigningBasis()
	if !b.Newest.Equal(at) || !b.ExpiryEarliest.Equal(exporttest.Epoch.Add(365*24*3600*1e9)) {
		t.Errorf("newest %v, end %v", b.Newest, b.ExpiryEarliest)
	}
}

func TestAUserIDWithTheExportableMarkIsCountedAndDropsTypeFourAndOneWithTheValueZeroIsNotCounted(t *testing.T) {
	ids := []exporttest.Identity{
		{Name: "First Person", Email: "first@example.org"},
		{Name: "Marked Person", Email: "marked@example.org", Mark: exporttest.ExportableYes},
		{Name: "Third Person", Email: "third@example.org", Primary: true},
	}
	k := exporttest.Make(t, exporttest.Spec{Identities: ids})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	basis := fk.SigningBasis().UserIDs
	if fk.UncountedClaims != 0 || len(basis) != 3 {
		t.Fatalf("uncounted %d, user IDs in the basis %d: the signature of the marked one does not verify", fk.UncountedClaims, len(basis))
	}
	for _, u := range basis {
		if has := slices.Contains(u.Dropped, 4); has != (u.Text == ids[1].Text()) {
			t.Errorf("%q: dropped %v", u.Text, u.Dropped)
		}
		if want := u.Text != ids[1].Text(); u.Primary != want {
			t.Errorf("%q: primary mark %v, want %v", u.Text, u.Primary, want)
		}
	}
	// go-crypto refuses the value 0, so the reader cannot count such a signature: the user ID is not in the certificate.
	ids[1].Mark = exporttest.ExportableNo
	no, err := openpgp.ReadForeignKey(exporttest.Make(t, exporttest.Spec{Identities: ids}).File)
	if err != nil {
		t.Fatal(err)
	}
	defer no.Wipe()
	if no.UncountedClaims != 1 || len(no.SigningBasis().UserIDs) != 2 {
		t.Errorf("uncounted %d, user IDs %d", no.UncountedClaims, len(no.SigningBasis().UserIDs))
	}
}

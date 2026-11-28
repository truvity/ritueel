//go:build linux || darwin

package cli

import (
	"bytes"
	"crypto"
	"fmt"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The key maker of the refusal tests of the adoption: the same maker as the tests of package ceremony, whose
// helpers cannot be imported. Every name starts with qy.

// qyUID is a user ID of a made key.
type qyUID struct {
	// Raw is the exact bytes of the user ID packet.
	Raw string
	// Weak signs it with SHA-1, Encrypt adds the encryption flag, Revoke adds a revocation by the primary, and
	// Hash (when not zero) is the hash of the self-signature: SHA-224 makes a signature that the reader does not count.
	Weak, Encrypt, Revoke bool
	Hash                  crypto.Hash
	// At is the time of the signature of this user ID; zero is the time of the spec.
	At time.Time
	// NoPrimary leaves the primary mark off (the first user ID has it by default).
	NoPrimary bool
	// OtherRevokes adds a revocation of this user ID that the key with the variant 1 made.
	OtherRevokes bool
	// Tie adds a second self-signature, equal in time and in hash, that differs in the encryption flag: the reader
	// chooses between the two by the bytes of the packets. Dup writes the whole user ID twice. OtherCertifies adds
	// a certification by the key with the variant 1.
	Tie, Dup, OtherCertifies bool
	// Extra is a raw packet that is written after the signatures of this user ID.
	Extra []byte
}

// qySpec is the key to make.
type qySpec struct {
	Algo    exporttest.Algorithm
	Variant int
	UIDs    []qyUID
	// Direct adds a direct-key signature, signed with SHA-1 when DirectWeak.
	Direct, DirectWeak bool
	Subkeys            exporttest.Subkeys
	SignedAt           time.Time
	EndsAfter          time.Duration
	// OtherKeyRevokes adds a revocation of the primary that the key with the variant 1 made.
	OtherKeyRevokes bool
	// Revoked adds a revocation of the primary by itself.
	Revoked bool
	// DirectEndsAfter, when not zero, is the end that the direct-key signature says (EndsAfter is the end of the
	// user IDs): the sources of the end then disagree.
	DirectEndsAfter time.Duration
	// RevokeSubkey revokes the first subkey; NakedSubkey writes the last subkey with no binding; Photo adds a
	// photograph that the primary certified.
	RevokeSubkey, NakedSubkey, Photo bool
}

// qyKey is a made key: the exported file, the same key with a passphrase and what a test needs to know.
type qyKey struct {
	File        []byte
	Protected   []byte
	Fingerprint string
	Created     time.Time
	Subkeys     []string
}

func qyConfig(at time.Time, hash crypto.Hash, life time.Duration) *packet.Config {
	no := false
	return &packet.Config{
		NonDeterministicSignaturesViaNotation: &no,
		DefaultHash:                           hash,
		DefaultCipher:                         packet.CipherAES256,
		Time:                                  func() time.Time { return at },
		KeyLifetimeSecs:                       uint32(life / time.Second),
	}
}

// qyEntity reads the material of the key that exporttest makes for an algorithm and a variant, with one placeholder
// user ID and the subkeys asked for.
func qyEntity(t testing.TB, algo exporttest.Algorithm, variant int, sub exporttest.Subkeys) *pgp.Entity {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{Algorithm: algo, Variant: variant, Subkeys: sub, Identities: []exporttest.Identity{{Name: "Seed Person", Email: "seed@example.org"}}})
	ents, err := pgp.ReadKeyRing(bytes.NewReader(k.File))
	if err != nil || len(ents) != 1 {
		t.Fatalf("qy: read the material: %v", err)
	}
	return ents[0]
}

// qyMake writes the file of the key that the spec describes. The user IDs come in the file in the order given.
func qyMake(t testing.TB, s qySpec) *qyKey {
	t.Helper()
	if s.Algo == 0 {
		s.Algo = exporttest.P384
	}
	at := s.SignedAt
	if at.IsZero() {
		at = exporttest.Epoch
	}
	e := qyEntity(t, s.Algo, s.Variant, s.Subkeys)
	other := qyEntity(t, s.Algo, s.Variant+1, exporttest.NoSubkey)
	e.Identities = map[string]*pgp.Identity{}
	type item struct {
		uid  *packet.UserId
		sigs []*packet.Signature
	}
	var items []item
	var dups []bool
	var extras [][]byte
	for i, u := range s.UIDs {
		when := u.At
		if when.IsZero() {
			when = at
		}
		hash := u.Hash
		if hash == 0 {
			hash = crypto.SHA256
		}
		cfg := qyConfig(when, hash, s.EndsAfter)
		if err := e.AddUserId("Placeholder", fmt.Sprint(i), "p@example.org", cfg); err != nil {
			t.Fatalf("qy: add a user ID: %v", err)
		}
		holder := fmt.Sprintf("Placeholder (%d) <p@example.org>", i)
		ident := e.Identities[holder]
		if ident == nil {
			t.Fatalf("qy: the placeholder %q is not there", holder)
		}
		delete(e.Identities, holder)
		e.Identities[u.Raw] = ident
		ident.UserId.Id = u.Raw
		sig := ident.SelfSignature
		primary := i == 0 && !u.NoPrimary
		sig.IsPrimaryId = &primary
		sig.FlagEncryptCommunications = u.Encrypt
		if u.Weak {
			sig.Hash = crypto.SHA1
			cfg.DefaultHash = crypto.SHA1
		}
		if u.Hash != 0 {
			sig.Hash = u.Hash
		}
		if err := sig.SignUserId(u.Raw, e.PrimaryKey, e.PrivateKey, cfg); err != nil {
			t.Fatalf("qy: sign a user ID: %v", err)
		}
		it := item{uid: ident.UserId, sigs: []*packet.Signature{sig}}
		if u.Tie {
			twin := *sig
			twin.FlagEncryptCommunications = !sig.FlagEncryptCommunications
			if err := twin.SignUserId(u.Raw, e.PrimaryKey, e.PrivateKey, cfg); err != nil {
				t.Fatalf("qy: sign a user ID twice: %v", err)
			}
			it.sigs = append(it.sigs, &twin)
		}
		if u.OtherCertifies {
			cert := &packet.Signature{
				Version: 4, SigType: packet.SigTypeGenericCert, PubKeyAlgo: other.PrivateKey.PubKeyAlgo, Hash: crypto.SHA256,
				CreationTime: when, IssuerKeyId: &other.PrivateKey.KeyId, IssuerFingerprint: other.PrivateKey.Fingerprint,
			}
			if err := cert.SignUserId(u.Raw, e.PrimaryKey, other.PrivateKey, qyConfig(when, crypto.SHA256, 0)); err != nil {
				t.Fatalf("qy: certify a user ID: %v", err)
			}
			it.sigs = append(it.sigs, cert)
		}
		dups = append(dups, u.Dup)
		extras = append(extras, u.Extra)
		if u.Revoke || u.OtherRevokes {
			signer, pub := e.PrivateKey, e.PrimaryKey
			if u.OtherRevokes {
				signer = other.PrivateKey
			}
			rev := &packet.Signature{
				Version: 4, SigType: packet.SigTypeCertificationRevocation, PubKeyAlgo: signer.PubKeyAlgo, Hash: crypto.SHA256,
				CreationTime: when.Add(time.Second), IssuerKeyId: &signer.KeyId, IssuerFingerprint: signer.Fingerprint,
			}
			if err := rev.SignUserId(u.Raw, pub, signer, qyConfig(when.Add(time.Second), crypto.SHA256, 0)); err != nil {
				t.Fatalf("qy: revoke a user ID: %v", err)
			}
			it.sigs = append(it.sigs, rev)
		}
		items = append(items, it)
	}
	var direct *packet.Signature
	if s.Direct {
		hash := crypto.SHA256
		if s.DirectWeak {
			hash = crypto.SHA1
		}
		life := uint32(s.EndsAfter / time.Second)
		if s.DirectEndsAfter != 0 {
			life = uint32(s.DirectEndsAfter / time.Second)
		}
		direct = &packet.Signature{
			Version: 4, SigType: packet.SigTypeDirectSignature, PubKeyAlgo: e.PrimaryKey.PubKeyAlgo, Hash: hash,
			CreationTime: at, IssuerKeyId: &e.PrimaryKey.KeyId, IssuerFingerprint: e.PrimaryKey.Fingerprint,
			FlagsValid: true, FlagSign: true, FlagCertify: true, KeyLifetimeSecs: &life,
			PreferredSymmetric: []uint8{9, 8}, PreferredHash: []uint8{8, 10}, PreferredCompression: []uint8{0},
		}
		if err := direct.SignDirectKeyBinding(e.PrimaryKey, e.PrivateKey, qyConfig(at, hash, s.EndsAfter)); err != nil {
			t.Fatalf("qy: sign the direct key: %v", err)
		}
	}
	var revs []*packet.Signature
	for n, wanted := range []bool{s.Revoked, s.OtherKeyRevokes} {
		if !wanted {
			continue
		}
		signer := e.PrivateKey
		if n == 1 {
			signer = other.PrivateKey
		}
		rev := &packet.Signature{
			Version: 4, SigType: packet.SigTypeKeyRevocation, PubKeyAlgo: signer.PubKeyAlgo, Hash: crypto.SHA256,
			CreationTime: at.Add(time.Second), IssuerKeyId: &signer.KeyId, IssuerFingerprint: signer.Fingerprint,
		}
		if err := rev.RevokeKey(e.PrimaryKey, signer, qyConfig(at.Add(time.Second), crypto.SHA256, 0)); err != nil {
			t.Fatalf("qy: revoke the key: %v", err)
		}
		revs = append(revs, rev)
	}
	var subRev *packet.Signature
	if s.RevokeSubkey && len(e.Subkeys) > 0 {
		sk := e.Subkeys[0]
		subRev = &packet.Signature{
			Version: 4, SigType: packet.SigTypeSubkeyRevocation, PubKeyAlgo: e.PrivateKey.PubKeyAlgo, Hash: crypto.SHA256,
			CreationTime: at.Add(time.Second), IssuerKeyId: &e.PrivateKey.KeyId, IssuerFingerprint: e.PrivateKey.Fingerprint,
		}
		if err := subRev.RevokeSubkey(sk.PublicKey, e.PrivateKey, qyConfig(at.Add(time.Second), crypto.SHA256, 0)); err != nil {
			t.Fatalf("qy: revoke a subkey: %v", err)
		}
	}
	var photo *qyPhoto
	if s.Photo {
		photo = qyMakePhoto(t, e, at)
	}
	write := func() []byte {
		var b bytes.Buffer
		must := func(err error) {
			if err != nil {
				t.Fatalf("qy: write the file: %v", err)
			}
		}
		must(e.PrivateKey.Serialize(&b))
		for _, r := range revs {
			must(r.Serialize(&b))
		}
		if direct != nil {
			must(direct.Serialize(&b))
		}
		for i, it := range items {
			for n := 0; n < 1+qyBtoi(dups[i]); n++ {
				must(it.uid.Serialize(&b))
				for _, sg := range it.sigs {
					must(sg.Serialize(&b))
				}
				b.Write(extras[i])
			}
		}
		if photo != nil {
			b.Write(photo.packet)
			must(photo.sig.Serialize(&b))
		}
		for i, sk := range e.Subkeys {
			must(sk.PrivateKey.Serialize(&b))
			if s.RevokeSubkey && i == 0 {
				must(subRev.Serialize(&b))
			}
			if s.NakedSubkey && i == len(e.Subkeys)-1 {
				continue
			}
			must(sk.Sig.Serialize(&b))
		}
		return b.Bytes()
	}
	k := &qyKey{Fingerprint: fmt.Sprintf("%x", e.PrimaryKey.Fingerprint), Created: e.PrimaryKey.CreationTime.UTC()}
	for _, sk := range e.Subkeys {
		k.Subkeys = append(k.Subkeys, fmt.Sprintf("%x", sk.PublicKey.Fingerprint))
	}
	k.File = write()
	cfg := qyConfig(at, crypto.SHA256, 0)
	if err := e.PrivateKey.EncryptWithConfig([]byte("qy test passphrase"), cfg); err != nil {
		t.Fatalf("qy: protect: %v", err)
	}
	for i := range e.Subkeys {
		if err := e.Subkeys[i].PrivateKey.EncryptWithConfig([]byte("qy test passphrase"), cfg); err != nil {
			t.Fatalf("qy: protect a subkey: %v", err)
		}
	}
	k.Protected = write()
	return k
}

// qyKeyOf is the fingerprint of the primary of an exported file.
func qyKeyOf(t testing.TB, file []byte) string {
	t.Helper()
	pkt, err := packet.Read(bytes.NewReader(file))
	if err != nil {
		t.Fatalf("qy: read the first packet: %v", err)
	}
	pk, ok := pkt.(*packet.PrivateKey)
	if !ok {
		t.Fatalf("qy: the first packet is %T", pkt)
	}
	return fmt.Sprintf("%x", pk.Fingerprint)
}

// qyBase is a key with the person's own user ID and an encryption subkey and a signing subkey.
func qyBase(ids ...qyUID) qySpec {
	if len(ids) == 0 {
		ids = []qyUID{{Raw: qyPerson}}
	}
	return qySpec{UIDs: ids, Subkeys: exporttest.EncryptionAndSigning}
}

func qyBtoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// qyPhoto is a user attribute (a photograph) and the certification of it by the primary.
type qyPhoto struct {
	packet []byte
	sig    *packet.Signature
}

// qyMakePhoto makes a user attribute packet with one image subpacket (a header and a few bytes that begin like a
// JPEG) and the certification of it by the primary.
func qyMakePhoto(t testing.TB, e *pgp.Entity, at time.Time) *qyPhoto {
	t.Helper()
	img := append([]byte{0x10, 0x00, 0x01, 0x01}, make([]byte, 12)...)
	img = append(img, 0xff, 0xd8, 0xff, 0xe0, 0, 0, 0, 0)
	body := append([]byte{byte(len(img) + 1), 0x01}, img...)
	pkt := append([]byte{0xd1, byte(len(body))}, body...)
	sig := &packet.Signature{
		Version: 4, SigType: packet.SigTypePositiveCert, PubKeyAlgo: e.PrimaryKey.PubKeyAlgo, Hash: crypto.SHA256,
		CreationTime: at, IssuerKeyId: &e.PrimaryKey.KeyId, IssuerFingerprint: e.PrimaryKey.Fingerprint,
	}
	cfg := qyConfig(at, crypto.SHA256, 0)
	h, err := sig.PrepareSign(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.PrimaryKey.SerializeForHash(h); err != nil {
		t.Fatal(err)
	}
	n := len(body)
	h.Write([]byte{0xd1, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	h.Write(body)
	if err := sig.Sign(h, e.PrivateKey, cfg); err != nil {
		t.Fatal(err)
	}
	return &qyPhoto{packet: pkt, sig: sig}
}

// The person of the tests.
const (
	qyName   = "Quokka Tester"
	qyAddr   = "quokka@example.org"
	qyPerson = qyName + " <" + qyAddr + ">"
)

// qyArmour writes a binary key file as one armour block of a private key.
func qyArmour(t testing.TB, file []byte) []byte { return exporttest.Armour(t, file) }

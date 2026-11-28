package ceremony_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/buildinfo"
	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// The kit of the second set of tests of the plan of an adoption. Every helper starts with qz. The keys are made at
// run time: the material is the one that exporttest makes once for the test binary, and the user IDs, the
// signatures and the revocations are written here at packet level, so that a user ID can be any bytes and a file
// can hold what no ordinary program writes.

// qzUID is a user ID of a made key.
type qzUID struct {
	// Raw is the exact bytes of the user ID packet.
	Raw string
	// Weak signs it with SHA-1, Encrypt adds the encryption flag, Revoke adds a revocation by the primary, and
	// Hash (when not zero) is the hash of the self-signature: SHA-224 makes a signature that the reader does not count.
	Weak, Encrypt, Revoke bool
	Hash                  crypto.Hash
	// At is the time of the signature of this user ID; zero is the time of the spec.
	At time.Time
	// NoPrimary leaves the primary mark off (the first user ID has it by default); Primary puts it on.
	NoPrimary, Primary bool
	// OtherRevokes adds a revocation of this user ID that the key with the variant 1 made.
	OtherRevokes bool
	// Tie adds a second self-signature, equal in time and in hash, that differs in the encryption flag: the reader
	// chooses between the two by the bytes of the packets. Dup writes the whole user ID twice. OtherCertifies adds
	// a certification by the key with the variant 1.
	Tie, Dup, OtherCertifies bool
	// Extra is a raw packet that is written after the signatures of this user ID.
	Extra []byte
	// Sub changes the self-signature before it is signed: a subpacket that the plan does not carry.
	Sub func(*packet.Signature)
	// Hashed, when it is not empty, makes the self-signature by hand (P-384 only): the usual hashed subpackets and
	// these raw ones after them, so that a subpacket that go-crypto cannot write can be in the source.
	Hashed []byte
}

// qzSpec is the key to make.
type qzSpec struct {
	Algo    exporttest.Algorithm
	Variant int
	UIDs    []qzUID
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
	// DirectHashed, when not empty, makes the direct-key signature by hand (P-384 only) with these raw hashed subpackets
	// after the usual ones.
	DirectHashed []byte
	// DirectTie adds a second direct-key signature, equal in time, that differs in the encryption flag.
	DirectTie bool
	// RevokeSubkey revokes the first subkey; NakedSubkey writes the last subkey with no binding; Photo adds a
	// photograph that the primary certified.
	RevokeSubkey, NakedSubkey, Photo bool
	// Photos adds that many photographs that differ from each other, each certified by the primary.
	Photos int
}

// qzKey is a made key: the exported file, the same key with a passphrase and what a test needs to know.
type qzKey struct {
	File        []byte
	Protected   []byte
	Fingerprint string
	Created     time.Time
	Subkeys     []string
}

func qzConfig(at time.Time, hash crypto.Hash, life time.Duration) *packet.Config {
	no := false
	return &packet.Config{
		NonDeterministicSignaturesViaNotation: &no,
		DefaultHash:                           hash,
		DefaultCipher:                         packet.CipherAES256,
		Time:                                  func() time.Time { return at },
		KeyLifetimeSecs:                       uint32(life / time.Second),
	}
}

// qzEntity reads the material of the key that exporttest makes for an algorithm and a variant, with one placeholder
// user ID and the subkeys asked for.
func qzEntity(t testing.TB, algo exporttest.Algorithm, variant int, sub exporttest.Subkeys) *pgp.Entity {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{Algorithm: algo, Variant: variant, Subkeys: sub, Identities: []exporttest.Identity{{Name: "Seed Person", Email: "seed@example.org"}}})
	ents, err := pgp.ReadKeyRing(bytes.NewReader(k.File))
	if err != nil || len(ents) != 1 {
		t.Fatalf("qz: read the material: %v", err)
	}
	return ents[0]
}

// qzMake writes the file of the key that the spec describes. The user IDs come in the file in the order given.
func qzMake(t testing.TB, s qzSpec) *qzKey {
	t.Helper()
	if s.Algo == 0 {
		s.Algo = exporttest.P384
	}
	at := s.SignedAt
	if at.IsZero() {
		at = exporttest.Epoch
	}
	e := qzEntity(t, s.Algo, s.Variant, s.Subkeys)
	other := qzEntity(t, s.Algo, s.Variant+1, exporttest.NoSubkey)
	e.Identities = map[string]*pgp.Identity{}
	type item struct {
		uid  *packet.UserId
		sigs []*packet.Signature
		raw  []byte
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
		cfg := qzConfig(when, hash, s.EndsAfter)
		if err := e.AddUserId("Placeholder", fmt.Sprint(i), "p@example.org", cfg); err != nil {
			t.Fatalf("qz: add a user ID: %v", err)
		}
		holder := fmt.Sprintf("Placeholder (%d) <p@example.org>", i)
		ident := e.Identities[holder]
		if ident == nil {
			t.Fatalf("qz: the placeholder %q is not there", holder)
		}
		delete(e.Identities, holder)
		e.Identities[u.Raw] = ident
		ident.UserId.Id = u.Raw
		sig := ident.SelfSignature
		primary := (i == 0 && !u.NoPrimary) || u.Primary
		sig.IsPrimaryId = &primary
		sig.FlagEncryptCommunications = u.Encrypt
		if u.Weak {
			sig.Hash = crypto.SHA1
			cfg.DefaultHash = crypto.SHA1
		}
		if u.Hash != 0 {
			sig.Hash = u.Hash
		}
		if u.Sub != nil {
			u.Sub(sig)
		}
		if err := sig.SignUserId(u.Raw, e.PrimaryKey, e.PrivateKey, cfg); err != nil {
			t.Fatalf("qz: sign a user ID: %v", err)
		}
		it := item{uid: ident.UserId, sigs: []*packet.Signature{sig}}
		if len(u.Hashed) > 0 {
			it.sigs = nil
			it.raw = qzRawSelfSig(t, e, u.Raw, when, primary, u.Hashed)
		}
		if u.Tie {
			twin := *sig
			twin.FlagEncryptCommunications = !sig.FlagEncryptCommunications
			if err := twin.SignUserId(u.Raw, e.PrimaryKey, e.PrivateKey, cfg); err != nil {
				t.Fatalf("qz: sign a user ID twice: %v", err)
			}
			it.sigs = append(it.sigs, &twin)
		}
		if u.OtherCertifies {
			cert := &packet.Signature{
				Version: 4, SigType: packet.SigTypeGenericCert, PubKeyAlgo: other.PrivateKey.PubKeyAlgo, Hash: crypto.SHA256,
				CreationTime: when, IssuerKeyId: &other.PrivateKey.KeyId, IssuerFingerprint: other.PrivateKey.Fingerprint,
			}
			if err := cert.SignUserId(u.Raw, e.PrimaryKey, other.PrivateKey, qzConfig(when, crypto.SHA256, 0)); err != nil {
				t.Fatalf("qz: certify a user ID: %v", err)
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
			if err := rev.SignUserId(u.Raw, pub, signer, qzConfig(when.Add(time.Second), crypto.SHA256, 0)); err != nil {
				t.Fatalf("qz: revoke a user ID: %v", err)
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
		if err := direct.SignDirectKeyBinding(e.PrimaryKey, e.PrivateKey, qzConfig(at, hash, s.EndsAfter)); err != nil {
			t.Fatalf("qz: sign the direct key: %v", err)
		}
	}
	var rawDirect []byte
	if len(s.DirectHashed) > 0 {
		rawDirect = qzRawSig(t, e, "", 0x1f, at, false, s.DirectHashed)
		direct = nil
	}
	var twin *packet.Signature
	if direct != nil && s.DirectTie {
		c := *direct
		c.FlagEncryptCommunications = true
		if err := c.SignDirectKeyBinding(e.PrimaryKey, e.PrivateKey, qzConfig(at, direct.Hash, s.EndsAfter)); err != nil {
			t.Fatalf("qz: sign the direct key twice: %v", err)
		}
		twin = &c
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
		if err := rev.RevokeKey(e.PrimaryKey, signer, qzConfig(at.Add(time.Second), crypto.SHA256, 0)); err != nil {
			t.Fatalf("qz: revoke the key: %v", err)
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
		if err := subRev.RevokeSubkey(sk.PublicKey, e.PrivateKey, qzConfig(at.Add(time.Second), crypto.SHA256, 0)); err != nil {
			t.Fatalf("qz: revoke a subkey: %v", err)
		}
	}
	var photos []*qzPhoto
	if s.Photo {
		photos = append(photos, qzMakePhoto(t, e, at, 0))
	}
	for i := 0; i < s.Photos; i++ {
		photos = append(photos, qzMakePhoto(t, e, at, i+1))
	}
	write := func() []byte {
		var b bytes.Buffer
		must := func(err error) {
			if err != nil {
				t.Fatalf("qz: write the file: %v", err)
			}
		}
		must(e.PrivateKey.Serialize(&b))
		for _, r := range revs {
			must(r.Serialize(&b))
		}
		if direct != nil {
			must(direct.Serialize(&b))
		}
		if twin != nil {
			must(twin.Serialize(&b))
		}
		b.Write(rawDirect)
		for i, it := range items {
			for n := 0; n < 1+qzBtoi(dups[i]); n++ {
				must(it.uid.Serialize(&b))
				for _, sg := range it.sigs {
					must(sg.Serialize(&b))
				}
				b.Write(it.raw)
				b.Write(extras[i])
			}
		}
		for _, ph := range photos {
			b.Write(ph.packet)
			must(ph.sig.Serialize(&b))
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
	k := &qzKey{Fingerprint: fmt.Sprintf("%x", e.PrimaryKey.Fingerprint), Created: e.PrimaryKey.CreationTime.UTC()}
	for _, sk := range e.Subkeys {
		k.Subkeys = append(k.Subkeys, fmt.Sprintf("%x", sk.PublicKey.Fingerprint))
	}
	k.File = write()
	cfg := qzConfig(at, crypto.SHA256, 0)
	if err := e.PrivateKey.EncryptWithConfig([]byte("qz test passphrase"), cfg); err != nil {
		t.Fatalf("qz: protect: %v", err)
	}
	for i := range e.Subkeys {
		if err := e.Subkeys[i].PrivateKey.EncryptWithConfig([]byte("qz test passphrase"), cfg); err != nil {
			t.Fatalf("qz: protect a subkey: %v", err)
		}
	}
	k.Protected = write()
	return k
}

// The person of the tests and the clock.
const (
	qzName   = "Quokka Tester"
	qzAddr   = "quokka@example.org"
	qzPerson = qzName + " <" + qzAddr + ">"
)

// qzNow is the ceremony time of the tests: well after the signatures of the keys.
var qzNow = time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

var qzProgram = buildinfo.Program{Version: "v0.0.0-test", OSArch: "linux/amd64", SHA256: strings.Repeat("cd", 32)}

// qzEnv is the Env with the clock given.
func qzEnv(at time.Time) ceremony.Env {
	return ceremony.Env{Now: func() time.Time { return at }, Self: func() (buildinfo.Program, error) { return qzProgram, nil }}
}

// qzWant is what the wanted files say, as text: the end, the reasons beyond the two that are always made, and the
// entries of want/openpgp.yaml.
type qzWant struct {
	Until   string
	Reasons []string
	Users   []qzWantedUser
	Person  string // "" is the person of the tests
}

type qzWantedUser struct {
	Name, Addr string
	Retire     bool
}

// qzFiles is the file set of a personal bundle.
func qzFiles(fp string, w qzWant) map[string]string {
	until := w.Until
	if until == "" {
		until = aoUntil
	}
	person := w.Person
	if person == "" {
		person = qzName + "\n  address: " + qzAddr
	}
	settings := strings.Replace(aoSettings, "name: Quokka Tester\n  address: quokka@example.org", "name: "+person, 1)
	reasons := ""
	if len(w.Reasons) > 0 {
		reasons = "revocation_reasons: [" + strings.Join(w.Reasons, ", ") + "]\n"
	}
	files := map[string]string{
		"ritueel.yaml":            settings,
		"want/roots/openpgp.yaml": fmt.Sprintf("version: 1\nkind: openpgp\nencryption: false\n%skeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: %q}\n", reasons, fp, until),
	}
	if len(w.Users) > 0 {
		var sb strings.Builder
		sb.WriteString("version: 1\nuser_ids:\n")
		for _, u := range w.Users {
			fmt.Fprintf(&sb, "  - {name: %s, address: %s", u.Name, u.Addr)
			if u.Retire {
				sb.WriteString(", retire: true")
			}
			sb.WriteString("}\n")
		}
		files["want/openpgp.yaml"] = sb.String()
	}
	return files
}

// qzPlan makes the plan at the time given and returns the plan and the error.
func qzPlan(t testing.TB, file []byte, w qzWant, at time.Time) (*ceremony.PlanOut, error) {
	t.Helper()
	k := qzKeyOf(t, file)
	return ceremony.MakeAdoptionPlan(aoMustFind(t, qzFiles(k, w)), file, qzEnv(at))
}

// qzKeyOf is the fingerprint of the primary of an exported file.
func qzKeyOf(t testing.TB, file []byte) string {
	t.Helper()
	pkt, err := packet.Read(bytes.NewReader(file))
	if err != nil {
		t.Fatalf("qz: read the first packet: %v", err)
	}
	pk, ok := pkt.(*packet.PrivateKey)
	if !ok {
		t.Fatalf("qz: the first packet is %T", pkt)
	}
	return fmt.Sprintf("%x", pk.Fingerprint)
}

// qzMustPlan makes the plan and fails when it is refused.
func qzMustPlan(t testing.TB, file []byte, w qzWant, at time.Time) *ceremony.PlanOut {
	t.Helper()
	p, err := qzPlan(t, file, w, at)
	if err != nil {
		t.Fatalf("qz: the plan is refused: %v", err)
	}
	return p
}

// qzDoc is the plan document as plain JSON values.
func qzDoc(t testing.TB, p *ceremony.PlanOut) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(p.JSON))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("qz: the plan is not JSON: %v", err)
	}
	return m
}

// qzBase is a key with the person's own user ID and an encryption subkey and a signing subkey.
func qzBase(ids ...qzUID) qzSpec {
	if len(ids) == 0 {
		ids = []qzUID{{Raw: qzPerson}}
	}
	return qzSpec{UIDs: ids, Subkeys: exporttest.EncryptionAndSigning}
}

func qzBtoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// qzPhoto is a user attribute (a photograph) and the certification of it by the primary.
type qzPhoto struct {
	packet []byte
	sig    *packet.Signature
}

// qzMakePhoto makes a user attribute packet with one image subpacket (a header and a few bytes that begin like a
// JPEG) and the certification of it by the primary.
func qzMakePhoto(t testing.TB, e *pgp.Entity, at time.Time, salt int) *qzPhoto {
	t.Helper()
	img := append([]byte{0x10, 0x00, 0x01, 0x01}, make([]byte, 12)...)
	img = append(img, 0xff, 0xd8, 0xff, 0xe0, byte(salt>>8), byte(salt), 0, 0)
	body := append([]byte{byte(len(img) + 1), 0x01}, img...)
	pkt := append([]byte{0xd1, byte(len(body))}, body...)
	sig := &packet.Signature{
		Version: 4, SigType: packet.SigTypePositiveCert, PubKeyAlgo: e.PrimaryKey.PubKeyAlgo, Hash: crypto.SHA256,
		CreationTime: at, IssuerKeyId: &e.PrimaryKey.KeyId, IssuerFingerprint: e.PrimaryKey.Fingerprint,
	}
	cfg := qzConfig(at, crypto.SHA256, 0)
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
	return &qzPhoto{packet: pkt, sig: sig}
}

// qzNoTimeClaim is a signature packet that claims to be made by the key with the given key ID and has no time: its
// hashed area is empty, so that the reader cannot read it as a signature of a time.
func qzNoTimeClaim(keyID uint64) []byte {
	body := []byte{4, 0x13, 19, 8, 0, 0, 0, 10, 9, 16}
	for i := 7; i >= 0; i-- {
		body = append(body, byte(keyID>>(8*uint(i))))
	}
	body = append(body, 0, 0, 0, 1, 1, 0, 1, 1)
	return append([]byte{0xc2, byte(len(body))}, body...)
}

// Subpackets that go-crypto does not write, as raw hashed subpackets, for qzUID.Hashed.
// qzSubExportable is the subpacket "exportable certification" with the value 1; qzSubLocal with the value 0.
var (
	qzSubExportable = []byte{2, 4, 1}
	qzSubLocal      = []byte{2, 4, 0}
)

var (
	qzSubNotRevocable = []byte{2, 7, 0}
	qzSubKeyServer    = append([]byte{byte(1 + len("https://keys.example.org")), 24}, "https://keys.example.org"...)
	qzSubPolicy       = append([]byte{byte(1 + len("https://example.org/policy")), 26}, "https://example.org/policy"...)
	qzSubSigExpires   = []byte{5, 3, 0, 0x01, 0x51, 0x80}
	qzSubNotation     = []byte{14, 20, 0x80, 0, 0, 0, 0, 4, 0, 1, 'a', 'b', 'c', 'd', 'e'}
	qzSubUnknown      = []byte{3, 100, 1, 2}
)

// qzSubRevoker is a designated revoker subpacket: class, algorithm and a made-up 20-byte fingerprint.
func qzSubRevoker() []byte {
	b := []byte{23, 12, 0x80, 19}
	return append(b, bytes.Repeat([]byte{0xab}, 20)...)
}

// qzRawSelfSig writes a certification of a user ID by the primary (P-384, SHA-256) with the usual hashed subpackets
// and the raw ones given.
func qzRawSelfSig(t testing.TB, e *pgp.Entity, id string, at time.Time, primary bool, hashed []byte) []byte {
	return qzRawSig(t, e, id, 0x13, at, primary, hashed)
}

// qzRawSig is qzRawSelfSig for a signature of the type given: 0x13 over a user ID, or 0x1f over the key alone.
func qzRawSig(t testing.TB, e *pgp.Entity, id string, typ byte, at time.Time, primary bool, hashed []byte) []byte {
	t.Helper()
	be32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	area := append([]byte{5, 2}, be32(uint32(at.Unix()))...)
	area = append(area, 2, 27, 3)
	pm := byte(0)
	if primary {
		pm = 1
	}
	area = append(area, 2, 25, pm)
	area = append(area, 3, 11, 9, 4)
	area = append(area, 3, 21, 8, 10)
	area = append(area, 2, 22, 0)
	area = append(area, 2, 30, 1)
	area = append(area, 22, 33, 4)
	area = append(area, e.PrimaryKey.Fingerprint...)
	area = append(area, 9, 16)
	area = binary.BigEndian.AppendUint64(area, e.PrimaryKey.KeyId)
	area = append(area, hashed...)
	head := []byte{4, typ, byte(e.PrimaryKey.PubKeyAlgo), 8, byte(len(area) >> 8), byte(len(area))}
	h := sha256.New()
	if err := e.PrimaryKey.SerializeForHash(h); err != nil {
		t.Fatal(err)
	}
	if typ != 0x1f {
		h.Write([]byte{0xb4})
		h.Write(be32(uint32(len(id))))
		h.Write([]byte(id))
	}
	h.Write(head)
	h.Write(area)
	h.Write([]byte{4, 0xff})
	h.Write(be32(uint32(len(head) + len(area))))
	sum := h.Sum(nil)
	priv, ok := e.PrivateKey.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("qz: a signature by hand needs a P-384 key, not %T", e.PrivateKey.PrivateKey)
	}
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum)
	if err != nil {
		t.Fatal(err)
	}
	mpi := func(v *big.Int) []byte {
		b := v.Bytes()
		out := binary.BigEndian.AppendUint16(nil, uint16(v.BitLen()))
		return append(out, b...)
	}
	unhashed := []byte{9, 16}
	unhashed = append(unhashed, binary.BigEndian.AppendUint64(nil, e.PrimaryKey.KeyId)...)
	body := append([]byte(nil), head[:4]...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(area)))
	body = append(body, area...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(unhashed)))
	body = append(body, unhashed...)
	body = append(body, sum[0], sum[1])
	body = append(body, mpi(r)...)
	body = append(body, mpi(s)...)
	pkt := []byte{0xc2, 0xff}
	pkt = binary.BigEndian.AppendUint32(pkt, uint32(len(body)))
	return append(pkt, body...)
}

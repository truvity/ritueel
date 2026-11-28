package openpgp_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // a version 4 fingerprint and a weak self-signature are SHA-1
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// The kit of the second set of tests of the signatures of an adoption. It makes the files of keys of many
// shapes (several user IDs, signatures made with SHA-1, direct-key signatures, preferences, a user attribute)
// from the template of the kit, with its own writer of signatures and its own builder of the bytes that a
// version 4 signature hashes. Neither is the code under test. The names start with qa.

// The hash identifiers of a signature.
const (
	adqSHA1   = 2
	adqSHA256 = 8
	adqSHA384 = 9
	adqSHA512 = 10
)

func adqHashFor(id byte) (func() hash.Hash, crypto.Hash) {
	switch id {
	case adqSHA1:
		return sha1.New, crypto.SHA1 //nolint:gosec // see the import
	case adqSHA384:
		return sha512.New384, crypto.SHA384
	case adqSHA512:
		return sha512.New, crypto.SHA512
	}
	return sha256.New, crypto.SHA256
}

// adqPrefix is what a signature hashes first for a key: 0x99, a two-octet length and the body of the packet.
func adqPrefix(body []byte) []byte {
	return append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...)
}

// adqPubBody is the body of the public key packet of the primary of a kit's key.
func adqPubBody(t testing.TB, b *fkBase) []byte { return b.pubBody(t) }

// adqTBS is the sequence of bytes that a version 4 signature hashes, made from the body of the primary's
// public key packet, what the signature covers, and the body of the signature: the key prefix; for a user ID
// the octet 0xB4, four octets of length and the text; for a user attribute 0xD1 and the same; for a subkey its
// prefix; then the fields of the signature up to the end of its hashed area; then the trailer 0x04 0xFF and the
// four-octet length of those fields.
func adqTBS(t testing.TB, key []byte, kind string, target, sig []byte) []byte {
	t.Helper()
	if len(sig) < 6 || sig[0] != 4 {
		t.Fatal("not a version 4 signature body")
	}
	n := 6 + int(binary.BigEndian.Uint16(sig[4:6]))
	out := adqPrefix(key)
	switch kind {
	case "key":
	case "user", "attr":
		first := byte(0xB4)
		if kind == "attr" {
			first = 0xD1
		}
		out = append(out, first)
		out = binary.BigEndian.AppendUint32(out, uint32(len(target)))
		out = append(out, target...)
	case "sub":
		out = append(out, adqPrefix(target)...)
	default:
		t.Fatalf("no kind %q", kind)
	}
	out = append(out, sig[:n]...)
	out = append(out, 4, 0xFF)
	return binary.BigEndian.AppendUint32(out, uint32(n))
}

// adqMPIs reads the signature values that follow the left sixteen bits of a version 4 signature body.
func adqMPIs(t testing.TB, sig []byte) [][]byte {
	t.Helper()
	hl := int(binary.BigEndian.Uint16(sig[4:6]))
	ul := int(binary.BigEndian.Uint16(sig[6+hl : 8+hl]))
	rest := sig[8+hl+ul+2:]
	var out [][]byte
	for len(rest) > 0 {
		if len(rest) < 2 {
			t.Fatal("a truncated number")
		}
		n := (int(rest[0])<<8 | int(rest[1]) + 7) / 8
		if len(rest) < 2+n {
			t.Fatal("a truncated number")
		}
		out = append(out, rest[2:2+n])
		rest = rest[2+n:]
	}
	return out
}

// adqSigned writes a version 4 signature body by the kit's primary over the covered bytes, with the areas as
// given. It hashes with the function named by hashID.
func adqSigned(t testing.TB, b *fkBase, kind string, typ byte, hashed, unhashed []byte, hashID byte, target []byte) []byte {
	t.Helper()
	fields := append([]byte{4, typ, byte(b.want.ID), hashID, byte(len(hashed) >> 8), byte(len(hashed))}, hashed...)
	head := append(bytes.Clone(fields), byte(len(unhashed)>>8), byte(len(unhashed)))
	head = append(head, unhashed...)
	tbs := adqTBS(t, adqPubBody(t, b), kind, target, head)
	newHash, h := adqHashFor(hashID)
	hh := newHash()
	hh.Write(tbs)
	digest := hh.Sum(nil)
	signer := fkStdSigner(t, b)
	var vals []byte
	switch b.name {
	case "rsa4096":
		s, err := signer.Sign(rand.Reader, digest, h)
		if err != nil {
			t.Fatal(err)
		}
		vals = fkMPI(s)
	case "ed25519":
		s, err := signer.Sign(rand.Reader, digest, crypto.Hash(0))
		if err != nil {
			t.Fatal(err)
		}
		vals = append(fkMPI(s[:32]), fkMPI(s[32:])...)
	default:
		der, err := signer.Sign(rand.Reader, digest, h)
		if err != nil {
			t.Fatal(err)
		}
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(der, &rs); err != nil {
			t.Fatal(err)
		}
		vals = append(fkMPI(rs.R.Bytes()), fkMPI(rs.S.Bytes())...)
	}
	head = append(head, digest[:2]...)
	return append(head, vals...)
}

// adqSig is a signature that a kit's key is made with.
type adqSig struct {
	typ byte // 0x13, 0x1F or 0x30 by the place; 0 takes the default of the place
	// at is the creation time in seconds after fkEpoch.
	at int
	// hash is the hash identifier: 0 is SHA-256.
	hash byte
	// extra are whole subpackets, written between the creation time and the issuer fingerprint.
	extra [][]byte
}

// adqUID is a user ID of a kit's key with the signatures that follow it.
type adqUID struct {
	text string
	sigs []adqSig
}

// adqSpec is a kit's key: the signatures of the key (direct-key), the user IDs, the number of user attributes
// (each with one self-signature) and whether the subkeys of the template are kept.
type adqSpec struct {
	direct []adqSig
	users  []adqUID
	attrs  int
	// attrSizes are the sizes of the images of the attributes, by place; an attribute with none is small.
	attrSizes []int
	noSubs    bool
}

// Subpackets of the kit. Each returns a whole subpacket.
func adqFlags(v byte) []byte             { return fkSubpacket(27, false, v) }
func adqPrimaryFlag() []byte             { return fkSubpacket(25, false, 1) }
func adqKeyLife(secs uint32) []byte      { return fkSubpacket(9, true, fkU32(secs)...) }
func adqPref(typ byte, d ...byte) []byte { return fkSubpacket(typ, false, d...) }
func adqSigLife(secs uint32) []byte      { return fkSubpacket(3, false, fkU32(secs)...) }
func adqReason(code byte, text string) []byte {
	return fkSubpacket(29, false, append([]byte{code}, text...)...)
}

// adqHashedArea is the hashed area of a signature of the kit: the creation time, the extra subpackets, the
// issuer fingerprint.
func adqHashedArea(b *fkBase, at int, extra [][]byte) []byte {
	out := fkSubpacket(2, false, fkU32(uint32(fkEpoch.Unix())+uint32(at))...)
	for _, e := range extra {
		out = append(out, e...)
	}
	return append(out, fkSubpacket(33, false, append([]byte{4}, b.ent.PrimaryKey.Fingerprint...)...)...)
}

func (s adqSig) packet(t testing.TB, b *fkBase, kind string, def byte, target []byte) fkPacket {
	typ := s.typ
	if typ == 0 {
		typ = def
	}
	h := s.hash
	if h == 0 {
		// a key on P-384 has its signatures made with SHA-384, as the programs want them
		if h = adqSHA256; b.name == "p384" {
			h = adqSHA384
		}
	}
	un := fkSubpacket(16, false, b.ent.PrimaryKey.Fingerprint[12:]...)
	return fkPacket{2, adqSigned(t, b, kind, typ, adqHashedArea(b, s.at, s.extra), un, h, target)}
}

// adqFile writes the file of a kit's key: the secret primary of the template, the direct-key signatures, then
// each user ID with its signatures, the user attributes, and the subkeys of the template.
func adqFile(t testing.TB, b *fkBase, s adqSpec) []byte {
	t.Helper()
	tpl := fkSplit(t, b.plain)
	ps := []fkPacket{tpl[0]}
	for _, d := range s.direct {
		ps = append(ps, d.packet(t, b, "key", 0x1F, nil))
	}
	for _, u := range s.users {
		ps = append(ps, fkPacket{13, []byte(u.text)})
		for _, sg := range u.sigs {
			ps = append(ps, sg.packet(t, b, "user", 0x13, []byte(u.text)))
		}
	}
	for i := 0; i < s.attrs; i++ {
		n := 20 + i
		if i < len(s.attrSizes) {
			n = s.attrSizes[i]
		}
		a := adqAttribute(n, i+1)
		ps = append(ps, a, adqSig{at: 100 + i}.packet(t, b, "attr", 0x13, a.Body))
	}
	if !s.noSubs {
		ps = append(ps, tpl[3:]...)
	}
	return fkJoin(ps...)
}

// adqKey is a kit's key read, with the issuer of its primary.
func adqKey(t testing.TB, b *fkBase, s adqSpec) *adKey {
	t.Helper()
	file := adqFile(t, b, s)
	k := fkRead(t, file)
	sec, err := k.OpenSecret(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sec.Wipe)
	a, err := openpgp.NewAdoptedIssuer(k, sec.Signer())
	if err != nil {
		t.Fatal(err)
	}
	return &adKey{b: b, k: k, a: a, file: file}
}

// adqUsers are the texts of the user IDs of the key of the kit that the tests use, with one more word.
const (
	adqA = "Alpha Tester <alpha@example.org>"
	adqB = "Bravo Tester <bravo@example.org>"
	adqC = "Charlie Tester <charlie@example.org>"
	adqN = "Delta Tester <delta@example.org>" // the text of a new user ID: Name "Delta Tester", Address "delta@example.org"
)

var adqNew = openpgp.NewIdentity{Name: "Delta Tester", Address: "delta@example.org"}

// adqPlain is a self-signature with the usual flags and no preferences at time at.
func adqPlain(at int) adqSig { return adqSig{at: at, extra: [][]byte{adqFlags(0x03)}} }

// adqRich is a self-signature with flags, the primary flag, an end, and preferences of every carried type.
func adqRich(at int, primary bool) adqSig { return adqRichLife(at, primary, 1000) }

// adqRichLife is adqRich with an end of the key of life seconds after its creation.
func adqRichLife(at int, primary bool, life uint32) adqSig {
	x := [][]byte{adqFlags(0x23), adqKeyLife(life),
		adqPref(11, 9, 8, 7), adqPref(21, 8, 10), adqPref(22, 2, 1, 0), adqPref(23, 0x80), adqPref(30, 1), adqPref(39, 9, 2, 7, 1)}
	if primary {
		x = slices.Insert(x, 2, adqPrimaryFlag())
	}
	return adqSig{at: at, extra: x}
}

// adqCtx is the ceremony time of the tests, after every signature that the kit makes, and adqParams the
// parameters of an adoption of the three-user-ID key of the second kit.
var adqTime = fkEpoch.Add(7 * 24 * time.Hour)

// adqBase is the adoption of the kit's key: all user IDs are kept, the first is the primary, nothing is added.
func adqBase(users ...string) openpgp.AdoptionParams {
	return openpgp.AdoptionParams{
		CeremonyTime:  adqTime,
		ExpiresAt:     adqTime.AddDate(1, 6, 0),
		PrimaryUserID: users[0],
	}
}

// adqParse is a parsed version 4 signature packet.
type adqParse struct {
	typ, algo, hash    byte
	hashed, unhashed   []byte
	hashedSP, unhashSP []fkSP
	body               []byte
}

// adqParseSig reads one whole signature packet.
func adqParseSig(t testing.TB, pkt []byte) adqParse {
	t.Helper()
	ps := fkSplit(t, pkt)
	if len(ps) != 1 || ps[0].Tag != 2 {
		t.Fatal("not one signature packet")
	}
	body := ps[0].Body
	typ, hashed, unhashed, ok := fkSigAreasOf(body)
	if !ok {
		t.Fatal("the signature does not read")
	}
	hs, ok1 := fkReadSubpackets(hashed)
	us, ok2 := fkReadSubpackets(unhashed)
	if !ok1 || !ok2 {
		t.Fatal("the subpackets do not read")
	}
	return adqParse{typ: typ, algo: body[2], hash: body[3], hashed: hashed, unhashed: unhashed, hashedSP: hs, unhashSP: us, body: body}
}

// sub returns the first subpacket of a type and whether there is one.
func (p adqParse) sub(typ byte) (fkSP, bool) {
	for _, s := range p.hashedSP {
		if s.typ == typ {
			return s, true
		}
	}
	return fkSP{}, false
}

// hashedTypes are the types of the hashed subpackets in order.
func (p adqParse) hashedTypes() []byte {
	var out []byte
	for _, s := range p.hashedSP {
		out = append(out, s.typ)
	}
	return out
}

// adqCertPieces holds the parts of a certificate that a digest needs: the body of the primary and the bodies of
// the subkeys by fingerprint.
type adqCertPieces struct {
	key  []byte
	subs map[string][]byte
}

func adqPieces(t testing.TB, cert []byte) adqCertPieces {
	t.Helper()
	ps := fkSplit(t, cert)
	out := adqCertPieces{key: ps[0].Body, subs: map[string][]byte{}}
	for _, p := range ps {
		if p.Tag == 14 {
			sum := sha1.Sum(adqPrefix(p.Body)) //nolint:gosec // a fingerprint
			out.subs[hex.EncodeToString(sum[:])] = p.Body
		}
	}
	return out
}

// adqDigestOf is the SHA-256 of the bytes that the finished signature hashed, made by adqTBS from the packet
// and the certificate that it covers: the kind of the signature says what it covers.
func adqDigestOf(t testing.TB, pc adqCertPieces, ps openpgp.PlannedSignature, sigPacket []byte) ([sha256.Size]byte, []byte) {
	t.Helper()
	p := adqParseSig(t, sigPacket)
	var tbs []byte
	switch ps.Kind {
	case openpgp.PlannedSelfSignature, openpgp.PlannedUserIDRevocation:
		tbs = adqTBS(t, pc.key, "user", []byte(ps.Subject), p.body)
	case openpgp.PlannedDirectKey, openpgp.PlannedKeyRevocation:
		tbs = adqTBS(t, pc.key, "key", nil, p.body)
	case openpgp.PlannedSubkeyRevocation:
		sub, ok := pc.subs[ps.Subject]
		if !ok {
			t.Fatal("the subkey is not in the certificate")
		}
		tbs = adqTBS(t, pc.key, "sub", sub, p.body)
	}
	return sha256.Sum256(tbs), tbs
}

// adqSHA384Verifies tells whether the finished signature verifies with the standard library over SHA-384 of
// the bytes tbs.
func adqSHA384Verifies(t testing.TB, b *fkBase, tbs, sigPacket []byte) bool {
	t.Helper()
	p := adqParseSig(t, sigPacket)
	if p.hash != 9 {
		t.Errorf("the hash identifier is %d, want 9 (SHA-384)", p.hash)
	}
	digest := sha512.Sum384(tbs)
	vals := adqMPIs(t, p.body)
	switch pk := fkStdSigner(t, b).Public().(type) {
	case *rsa.PublicKey:
		if len(vals) != 1 || len(vals[0]) > pk.Size() {
			return false
		}
		// the number is written without its leading zero octets, the standard library wants the full width
		full := make([]byte, pk.Size())
		copy(full[len(full)-len(vals[0]):], vals[0])
		return rsa.VerifyPKCS1v15(pk, crypto.SHA384, digest[:], full) == nil
	case *ecdsa.PublicKey:
		return len(vals) == 2 && ecdsa.Verify(pk, digest[:], new(big.Int).SetBytes(vals[0]), new(big.Int).SetBytes(vals[1]))
	case ed25519.PublicKey:
		raw := make([]byte, 64)
		if len(vals) != 2 {
			return false
		}
		copy(raw[32-len(vals[0]):32], vals[0])
		copy(raw[64-len(vals[1]):], vals[1])
		return ed25519.Verify(pk, digest[:], raw)
	}
	return false
}

// adqPlanAll plans, extends, and returns the plan and the finished packets, with the digests recomputed by the
// kit: it fails the test when ExtendAdopted fails.
func adqExtend(t testing.TB, ak *adKey, p openpgp.AdoptionParams) (*openpgp.AdoptionPlan, *openpgp.Extension) {
	t.Helper()
	plan, err := openpgp.PlanAdoption(ak.k, p)
	if err != nil {
		t.Fatalf("PlanAdoption: %v", err)
	}
	return plan, adExtend(t, ak, p)
}

// adqRefusedParams checks that planning and extending both refuse the parameters with an ErrParams, return
// nothing, and name no user ID by its text.
func adqRefusedParams(t testing.TB, what string, ak *adKey, p openpgp.AdoptionParams, texts ...string) {
	t.Helper()
	plan, err := openpgp.PlanAdoption(ak.k, p)
	ext, eerr := openpgp.ExtendAdopted(rand.Reader, ak.a, p)
	for _, e := range []error{err, eerr} {
		if !errors.Is(e, openpgp.ErrParams) {
			t.Errorf("%s: the error is %v, want an ErrParams", what, e)
			continue
		}
		for _, x := range texts {
			for _, word := range strings.FieldsFunc(x, func(r rune) bool { return r == ' ' || r == '<' || r == '>' || r == '@' }) {
				if strings.Contains(e.Error(), word) && len(word) > 3 && word != "example.org" {
					t.Errorf("%s: the error holds %q of a user ID: %v", what, word, e)
				}
			}
		}
	}
	if plan != nil || ext != nil {
		t.Errorf("%s: a plan or an extension is returned with the error", what)
	}
}

// adqSeconds is a time that many seconds after the epoch of the kit.
func adqSeconds(n int) time.Time { return fkEpoch.Add(time.Duration(n) * time.Second) }

// adqAttribute is a user attribute packet with one image subpacket of n zero bytes, whose length is written in the
// five-octet form, so that it can be as large as a packet may be.
func adqAttribute(n, seed int) fkPacket {
	l := n + 1
	body := []byte{0xFF, byte(l >> 24), byte(l >> 16), byte(l >> 8), byte(l), 1}
	img := make([]byte, n)
	for i := 0; i < 8 && i < n; i++ {
		img[i] = byte(seed >> (8 * i))
	}
	return fkPacket{17, append(body, img...)}
}

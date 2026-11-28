package ceremony_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	pgpecdsa "github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/verifier"
)

// What the kept key signed: every signature of a run is found again in the certificate or in a revocation file, read
// by a reader of this file (a splitter of packets and a parser of signatures written here from RFC 9580) and by
// go-crypto, verified with the standard library over the bytes that the plan says are signed, and held to what the
// plan says it carries.

// qmPkt is one packet of a stream: its tag, its body and its bytes whole.
type qmPkt struct {
	tag  int
	body []byte
	raw  []byte
}

// qmSplit splits a stream of packets, in the new and the old format of the header.
func qmSplit(t testing.TB, b []byte) []qmPkt {
	t.Helper()
	var out []qmPkt
	for i := 0; i < len(b); {
		h := b[i]
		if h&0x80 == 0 {
			t.Fatalf("a packet header at %d is not one", i)
		}
		var tag, n, hl int
		if h&0x40 != 0 {
			tag = int(h & 0x3f)
			switch l := int(b[i+1]); {
			case l < 192:
				n, hl = l, 2
			case l < 224:
				n, hl = (l-192)<<8+int(b[i+2])+192, 3
			case l == 255:
				n, hl = int(binary.BigEndian.Uint32(b[i+2:])), 6
			default:
				t.Fatalf("a partial length at %d", i)
			}
		} else {
			tag = int(h>>2) & 0xf
			switch h & 3 {
			case 0:
				n, hl = int(b[i+1]), 2
			case 1:
				n, hl = int(binary.BigEndian.Uint16(b[i+1:])), 3
			case 2:
				n, hl = int(binary.BigEndian.Uint32(b[i+1:])), 5
			default:
				t.Fatalf("an indeterminate length at %d", i)
			}
		}
		if i+hl+n > len(b) {
			t.Fatalf("a packet at %d runs past the end", i)
		}
		out = append(out, qmPkt{tag: tag, body: b[i+hl : i+hl+n], raw: b[i : i+hl+n]})
		i += hl + n
	}
	return out
}

// qmSig is a version 4 signature as it stands in a packet.
type qmSig struct {
	typ, algo, hash byte
	prefix          []byte // version, type, algorithm, hash, the length of the hashed area, the hashed area
	hashed          map[int][]byte
	order           []int // the types of the subpackets of the hashed area, in order
	unhashed        map[int][]byte
	mpis            [][]byte
}

func qmMPIs(t testing.TB, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(b) > 0 {
		bits := int(binary.BigEndian.Uint16(b))
		n := (bits + 7) / 8
		if len(b) < 2+n {
			t.Fatal("an MPI runs past the end")
		}
		out = append(out, b[2:2+n])
		b = b[2+n:]
	}
	return out
}

func qmSubpackets(t testing.TB, area []byte) (map[int][]byte, []int) {
	t.Helper()
	m, order := map[int][]byte{}, []int(nil)
	for len(area) > 0 {
		var n, hl int
		switch l := int(area[0]); {
		case l < 192:
			n, hl = l, 1
		case l < 255:
			n, hl = (l-192)<<8+int(area[1])+192, 2
		default:
			n, hl = int(binary.BigEndian.Uint32(area[1:])), 5
		}
		typ := int(area[hl] & 0x7f)
		if _, dup := m[typ]; dup {
			t.Fatalf("a subpacket of the type %d twice", typ)
		}
		m[typ] = area[hl+1 : hl+n]
		order = append(order, typ)
		area = area[hl+n:]
	}
	return m, order
}

func qmParseSig(t testing.TB, body []byte) *qmSig {
	t.Helper()
	if len(body) < 10 || body[0] != 4 {
		t.Fatal("not a version 4 signature")
	}
	hl := int(binary.BigEndian.Uint16(body[4:]))
	s := &qmSig{typ: body[1], algo: body[2], hash: body[3], prefix: body[:6+hl]}
	s.hashed, s.order = qmSubpackets(t, body[6:6+hl])
	ul := int(binary.BigEndian.Uint16(body[6+hl:]))
	s.unhashed, _ = qmSubpackets(t, body[8+hl:8+hl+ul])
	s.mpis = qmMPIs(t, body[8+hl+ul+2:])
	return s
}

// qmTBS is what a signature of the type hashes: the key, the user ID for a certification, and the signature's own
// fixed fields and hashed area, with the trailer.
func qmTBS(s *qmSig, pubBody []byte, uid string) []byte {
	var b bytes.Buffer
	b.WriteByte(0x99)
	b.Write(binary.BigEndian.AppendUint16(nil, uint16(len(pubBody))))
	b.Write(pubBody)
	if s.typ >= 0x10 && s.typ <= 0x13 || s.typ == 0x30 {
		b.WriteByte(0xb4)
		b.Write(binary.BigEndian.AppendUint32(nil, uint32(len(uid))))
		b.WriteString(uid)
	}
	b.Write(s.prefix)
	b.Write([]byte{4, 0xff})
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(len(s.prefix))))
	return b.Bytes()
}

// qmVerifyStd verifies the signature over the SHA-384 of tbs with the standard library.
func qmVerifyStd(t testing.TB, pub crypto.PublicKey, s *qmSig, tbs []byte) bool {
	t.Helper()
	d := sha512.Sum384(tbs)
	switch k := pub.(type) {
	case *pgpecdsa.PublicKey:
		point := append([]byte{4}, append(k.X.FillBytes(make([]byte, 48)), k.Y.FillBytes(make([]byte, 48))...)...)
		kk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), point)
		if err != nil || len(s.mpis) != 2 {
			return false
		}
		return ecdsa.Verify(kk, d[:], new(big.Int).SetBytes(s.mpis[0]), new(big.Int).SetBytes(s.mpis[1]))
	case *rsa.PublicKey:
		if len(s.mpis) != 1 || len(s.mpis[0]) > k.Size() {
			return false
		}
		// the number is written without its leading zero octets (about one signature in 256 has one), and the
		// standard library wants the signature as wide as the modulus; a number wider than that stays a failure
		full := make([]byte, k.Size())
		copy(full[len(full)-len(s.mpis[0]):], s.mpis[0])
		return rsa.VerifyPKCS1v15(k, crypto.SHA384, d[:], full) == nil
	case *eddsa.PublicKey:
		x := k.X
		if len(x) > 32 {
			x = x[len(x)-32:]
		}
		pad := func(b []byte) []byte { return append(make([]byte, 32-len(b)), b...) }
		return len(s.mpis) == 2 && ed25519.Verify(ed25519.PublicKey(x), d[:], append(pad(s.mpis[0]), pad(s.mpis[1])...))
	}
	t.Fatalf("a public key of the type %T", pub)
	return false
}

// qmFound is a signature packet that the run made, with the user ID that it stands after in the certificate.
type qmFound struct {
	raw []byte
	sig *qmSig
	uid string
}

// qmCollect finds the signature packets of a run: those of the certificate, each with the user ID that it follows, and
// the key revocations that stand in the revocation files.
func qmCollect(t testing.TB, r *qmRun) map[string]qmFound {
	t.Helper()
	out := map[string]qmFound{}
	uid := ""
	var afterKey bool
	for _, p := range qmSplit(t, r.made.Certificate) {
		switch p.tag {
		case 6:
			afterKey = true
			uid = ""
		case 13:
			uid = string(p.body)
		case 14:
			uid = ""
		case 2:
			if afterKey {
				out[qmDigest(p.raw)] = qmFound{raw: p.raw, sig: qmParseSig(t, p.body), uid: uid}
			}
		}
	}
	for _, rev := range r.made.Revocations {
		b, err := os.ReadFile(filepath.Join(r.w.keys, "A.revocation."+rev.Reason+".pgp.age"))
		if err != nil {
			t.Fatal(err)
		}
		ps := qmSplit(t, b)
		if len(ps) != 1 || ps[0].tag != 2 {
			t.Fatalf("the revocation file %s is not one signature packet", rev.Reason)
		}
		out[qmDigest(b)] = qmFound{raw: b, sig: qmParseSig(t, ps[0].body)}
	}
	return out
}

var qmReasonCodes = map[string]byte{"compromised": 2, "superseded": 1, "retired": 3, "no-reason": 0, "no-longer-valid": 32}

// qmHoldSignature holds one signature of the run to the entry of the plan.
func qmHoldSignature(t *testing.T, f *qmFix, pubBody []byte, pub crypto.PublicKey, found qmFound, planned ceremony.AdoptSignature) {
	t.Helper()
	a := f.plan.Adoption
	label := planned.Kind + " of " + planned.Subject
	s := found.sig
	if int64(s.typ) != planned.SigType || s.hash != 9 {
		t.Errorf("%s: type %d, hash %d, want type %d and SHA-384", label, s.typ, s.hash, planned.SigType)
	}
	// the user ID that it stands after is the one that the plan names
	if k, ok := strings.CutPrefix(planned.Subject, "A/user-id-"); ok {
		n := int(k[0] - '0')
		want := a.UserIDs[n-1].Text
		if found.uid != want {
			t.Errorf("%s: the signature stands after another user ID than the plan's", label)
		}
	}
	// what is signed is the bytes whose digest the plan lists, and the signature verifies with the key over them
	tbs := qmTBS(s, pubBody, found.uid)
	if got := sha256.Sum256(tbs); hex.EncodeToString(got[:]) != planned.TBSSHA256 {
		t.Errorf("%s: the bytes that the signature covers are not the bytes of the plan", label)
	}
	if !qmVerifyStd(t, pub, s, tbs) {
		t.Errorf("%s: the signature does not verify with the standard library", label)
	}
	// the subpackets
	created := time.Unix(int64(binary.BigEndian.Uint32(s.hashed[2])), 0).UTC()
	if !created.Equal(f.plan.Time) {
		t.Errorf("%s: made at %s, the plan says %s", label, created, f.plan.Time)
	}
	if !bytes.Equal(s.hashed[33], append([]byte{4}, mustHex(t, a.Fingerprint)...)) || !bytes.Equal(s.unhashed[16], mustHex(t, a.Fingerprint)[12:]) {
		t.Errorf("%s: the issuer is not the key", label)
	}
	c := planned.Content
	if c == nil {
		if planned.Reason != "" {
			code, ok := qmReasonCodes[planned.Reason]
			r := s.hashed[29]
			if !ok || len(r) == 0 || r[0] != code {
				t.Errorf("%s: the reason is not %s", label, planned.Reason)
			}
			if planned.Kind == "primary-revocation" && string(r[1:]) != planned.Reason {
				t.Errorf("%s: the text of the reason is %q", label, r[1:])
			}
		}
		for _, typ := range []int{9, 27, 25, 11, 21, 22, 23, 30, 39} {
			if _, has := s.hashed[typ]; has {
				t.Errorf("%s: a revocation carries the subpacket %d", label, typ)
			}
		}
		return
	}
	end, _ := time.Parse(time.RFC3339, c.End)
	made, _ := time.Parse(time.RFC3339, a.Created)
	if got := binary.BigEndian.Uint32(s.hashed[9]); int64(got) != int64(end.Sub(made)/time.Second) {
		t.Errorf("%s: the key expires %d seconds after its creation, the plan says %d", label, got, end.Sub(made)/time.Second)
	}
	if fl, has := s.hashed[27]; has != c.FlagsWritten || (has && int64(fl[0]) != c.KeyFlags) {
		t.Errorf("%s: the key flags are %x (%v), the plan says %d (written %v)", label, fl, has, c.KeyFlags, c.FlagsWritten)
	}
	for _, p := range c.Prefs {
		if got := s.hashed[int(p.Type)]; hex.EncodeToString(got) != p.Data {
			t.Errorf("%s: the preference %d is %x, the plan says %s", label, p.Type, got, p.Data)
		}
	}
	for _, typ := range []int{11, 21, 22, 23, 30, 39} {
		if _, has := s.hashed[typ]; has && !slices.ContainsFunc(c.Prefs, func(p ceremony.AdoptPref) bool { return int(p.Type) == typ }) {
			t.Errorf("%s: a preference of the type %d that the plan does not list", label, typ)
		}
	}
	for _, typ := range c.Dropped {
		if _, has := s.hashed[int(typ)]; has {
			t.Errorf("%s: the subpacket %d is there and the plan drops it", label, typ)
		}
	}
	if pr := s.hashed[25]; (len(pr) == 1 && pr[0] == 1) != c.Primary {
		t.Errorf("%s: the primary mark is %x, the plan says %v", label, pr, c.Primary)
	}
	if _, has := s.hashed[4]; has {
		t.Errorf("%s: an exportable certification subpacket is there", label)
	}
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The signatures of every case are found, verified with the standard library over the planned bytes, and hold what
// the plan says; the certificate read by go-crypto holds the old, the added and the retired user IDs and the subkeys
// as they were.
func TestQmEverySignatureThatWasMadeVerifiesAndSaysWhatThePlanSays(t *testing.T) {
	for _, c := range qmCases() {
		t.Run(c.name, func(t *testing.T) {
			f := qmBuild(t, c)
			r := qmDo(t, f, t.Context(), nil)
			if r.err != nil {
				t.Fatalf("MakeAdoption: %v", r.err)
			}
			cert := qmSplit(t, r.made.Certificate)
			pk, err := packet.Read(bytes.NewReader(cert[0].raw))
			if err != nil {
				t.Fatal(err)
			}
			pub := pk.(*packet.PublicKey).PublicKey
			found := qmCollect(t, r)
			for i, planned := range f.plan.AdoptSignatures {
				fnd, ok := found[r.made.Signatures[i].SignatureSHA256]
				if !ok {
					t.Errorf("signature %d (%s of %s) is not in the certificate or in a revocation file", i+1, planned.Kind, planned.Subject)
					continue
				}
				qmHoldSignature(t, f, cert[0].body, pub, fnd, planned)
			}
			qmSecondReaderHoldsTheCertificate(t, r)
		})
	}
}

// qmSecondReaderHoldsTheCertificate reads the certificate with go-crypto and holds it to the plan: the user IDs, the
// retired ones revoked, the end of the key, and the subkeys with the packets that they had in the export.
func qmSecondReaderHoldsTheCertificate(t *testing.T, r *qmRun) {
	t.Helper()
	f := r.f
	a := f.plan.Adoption
	ents, err := pgp.ReadKeyRing(bytes.NewReader(r.made.Certificate))
	if err != nil || len(ents) != 1 {
		t.Fatalf("go-crypto reads %d keys: %v", len(ents), err)
	}
	e := ents[0]
	if hex.EncodeToString(e.PrimaryKey.Fingerprint) != a.Fingerprint || len(e.Revocations) != 0 {
		t.Error("the fingerprint, or a revocation of the whole key is in the certificate")
	}
	for _, u := range a.UserIDs {
		id := e.Identities[u.Text]
		if id == nil {
			t.Errorf("the user ID %s of the plan (%s) is not in the certificate", u.SHA256[:8], u.Action)
			continue
		}
		switch u.Action {
		case "retire":
			if len(id.Revocations) != 1 || id.Revocations[0].RevocationReason == nil || *id.Revocations[0].RevocationReason != 32 {
				t.Errorf("the retired user ID %s is not revoked as no longer valid", u.SHA256[:8])
			}
		default:
			if id.SelfSignature == nil || len(id.Revocations) != 0 || id.SelfSignature.IsPrimaryId != nil && *id.SelfSignature.IsPrimaryId != u.Primary {
				t.Errorf("the live user ID %s: its self-signature, revocations or primary mark", u.SHA256[:8])
			}
			if id.SelfSignature != nil && (id.SelfSignature.KeyLifetimeSecs == nil || !e.PrimaryKey.CreationTime.Add(time.Duration(*id.SelfSignature.KeyLifetimeSecs)*time.Second).Equal(aoUntilTime())) {
				t.Errorf("the live user ID %s does not end the key at the end of the plan", u.SHA256[:8])
			}
		}
	}
	if len(e.Identities) != len(a.UserIDs) {
		t.Errorf("the certificate holds %d user IDs and the plan lists %d", len(e.Identities), len(a.UserIDs))
	}
	for _, old := range f.key.UserIDs {
		if e.Identities[old] == nil {
			t.Error("a user ID that the key had is not in the certificate")
		}
	}
	// the subkeys are as they were: the packets after each subkey in the export (its binding signatures) are those of
	// the certificate, byte for byte, and the subkeys are the same ones
	if len(e.Subkeys) != len(f.key.SubkeyFingerprints) {
		t.Errorf("%d subkeys, the export has %d", len(e.Subkeys), len(f.key.SubkeyFingerprints))
	}
	for i, s := range e.Subkeys {
		if hex.EncodeToString(s.PublicKey.Fingerprint) != f.key.SubkeyFingerprints[i] {
			t.Errorf("subkey %d is not the subkey of the export", i+1)
		}
	}
	want := qmSubkeyBindings(t, f.export)
	got := qmSubkeyBindings(t, r.made.Certificate)
	if len(want) != len(got) {
		t.Fatalf("the subkeys: %d in the export, %d in the certificate", len(want), len(got))
	}
	for i := range want {
		if !slices.EqualFunc(want[i], got[i], bytes.Equal) {
			t.Errorf("the binding signatures of the subkey %d are not those of the export (the hashed area and the values)", i+1)
		}
	}
}

// qmSubkeyBindings lists, for each subkey packet of a stream, the signatures that follow it as what a signature commits
// to: its fixed fields and hashed area, and its values. The unhashed area is not part of that: the reader of a key
// builds its own (the issuer key ID) and carries nothing over from the file.
func qmSubkeyBindings(t testing.TB, b []byte) [][][]byte {
	t.Helper()
	var out [][][]byte
	in := false
	for _, p := range qmSplit(t, b) {
		switch p.tag {
		case 7, 14:
			out, in = append(out, nil), true
		case 2:
			if in {
				sg := qmParseSig(t, p.body)
				out[len(out)-1] = append(out[len(out)-1], slices.Concat(sg.prefix, slices.Concat(sg.mpis...)))
			}
		default:
			in = false
		}
	}
	return out
}

// qmDetached makes a detached signature (type 0x00, version 4, SHA-384) at a time over msg with the signer of the kept
// key. The packet is written here by hand (RFC 9580, section 5.2), since go-crypto signs only through its own types.
func qmDetached(t testing.TB, signer crypto.Signer, fingerprint string, at time.Time, msg []byte) []byte {
	t.Helper()
	fp := mustHex(t, fingerprint)
	var algo byte
	switch signer.Public().(type) {
	case *rsa.PublicKey:
		algo = 1
	case *ecdsa.PublicKey:
		algo = 19
	default:
		t.Fatalf("a public key of the type %T", signer.Public())
	}
	sub := func(typ byte, data ...byte) []byte { return append([]byte{byte(len(data) + 1), typ}, data...) }
	hashed := append(sub(2, binary.BigEndian.AppendUint32(nil, uint32(at.Unix()))...), sub(33, append([]byte{4}, fp...)...)...)
	unhashed := sub(16, fp[12:]...)
	head := append([]byte{4, 0x00, algo, 9}, binary.BigEndian.AppendUint16(nil, uint16(len(hashed)))...)
	head = append(head, hashed...)
	h := sha512.New384()
	h.Write(msg)
	h.Write(head)
	h.Write([]byte{4, 0xff})
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(head))))
	digest := h.Sum(nil)
	raw, err := signer.Sign(nil, digest, crypto.SHA384)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	mpi := func(b []byte) []byte {
		b = bytes.TrimLeft(b, "\x00")
		bits := 0
		if len(b) > 0 {
			bits = (len(b)-1)*8 + bitsOf(b[0])
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(bits)), b...)
	}
	var values []byte
	if algo == 1 {
		values = mpi(raw)
	} else {
		var rs struct{ R, S *big.Int }
		if _, err := asn1.Unmarshal(raw, &rs); err != nil {
			t.Fatal(err)
		}
		values = append(mpi(rs.R.Bytes()), mpi(rs.S.Bytes())...)
	}
	body := slices.Concat(head, binary.BigEndian.AppendUint16(nil, uint16(len(unhashed))), unhashed, digest[:2], values)
	n := len(body)
	if n < 192 {
		return append([]byte{0xc2, byte(n)}, body...)
	}
	return append([]byte{0xc2, byte((n-192)>>8) + 192, byte(n - 192)}, body...)
}

// What sqv says, which did not build the packets: a signature of the KEPT key made before the new end is good with
// the new certificate, and a signature made after the new end is not; the same signature checked at a time after the
// end is refused too. The kept key is opened again for it (the key that the run opened is closed). gpgv has no option
// for a time, and its verdict would depend on the date of the machine: it is asked for a signature that was made now of
// the ceremony and that the new certificate must accept, and nothing else.
func TestQmSqvAcceptsASignatureOfTheKeptKeyBeforeTheNewEndAndRefusesOneAfter(t *testing.T) {
	f := qmDefault(t)
	r := qmDo(t, f, t.Context(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	key, err := r.st.real.OpenAdopted(context.Background(), "A", qmExpect(t, f))
	if err != nil {
		t.Fatalf("the kept key does not open: %v", err)
	}
	defer func() { _ = key.Close() }()
	msg := []byte("a message of the holder\n")
	end := aoUntilTime()
	cases := map[string]struct {
		signedAt, checkedAt time.Time
		ok                  bool
	}{
		"signed an hour after the ceremony, checked a day before the end": {f.plan.Time.Add(time.Hour), end.Add(-24 * time.Hour), true},
		"signed a second before the end, checked then":                    {end.Add(-time.Second), end.Add(-time.Second), true},
		"signed an hour after the end":                                    {end.Add(time.Hour), end.Add(2 * time.Hour), false},
		"signed at the end":                                               {end, end.Add(time.Hour), false},
		"signed before the ceremony, checked after":                       {f.plan.Time.Add(-time.Hour), f.plan.Time.Add(time.Hour), true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sig := qmDetached(t, key, f.key.Fingerprint, c.signedAt, msg)
			err := verifier.SQVVerify(t, r.made.Certificate, sig, msg, f.key.Fingerprint, c.checkedAt)
			if (err == nil) != c.ok {
				t.Errorf("sqv: %v, want acceptance %v", err, c.ok)
			}
		})
	}
}

// gpgv has no option for a time: it reads the date of the machine, which is the one thing that a test of this package
// must not depend on. A signature of the kept key that was made an hour after the ceremony is accepted with the new
// certificate by any machine whose date is between that hour and the new end of the key; the test says so and is
// skipped on a machine whose date is elsewhere, and where gpgv is missing.
func TestQmGpgvAcceptsASignatureOfTheKeptKeyWithTheNewCertificate(t *testing.T) {
	verifier.Require(t, "gpgv")
	f := qmDefault(t)
	signedAt := f.plan.Time.Add(time.Hour)
	if now := time.Now(); now.Before(signedAt) || !now.Before(aoUntilTime()) {
		t.Skipf("the date of this machine, %s, is not between the signature and the new end of the key, and gpgv has no option for another time", now.Format("2006-01-02"))
	}
	r := qmDo(t, f, t.Context(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	key, err := r.st.real.OpenAdopted(context.Background(), "A", qmExpect(t, f))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = key.Close() }()
	msg := []byte("a message of the holder\n")
	sig := qmDetached(t, key, f.key.Fingerprint, signedAt, msg)
	if err := verifier.GPGVVerify(t, r.made.Certificate, sig, msg, f.key.Fingerprint); err != nil {
		t.Errorf("gpgv refuses a signature of the kept key with the new certificate: %v", err)
	}
	other := append(bytes.Clone(msg), '!')
	if err := verifier.GPGVVerify(t, r.made.Certificate, sig, other, f.key.Fingerprint); err == nil {
		t.Error("gpgv accepts the signature over another message")
	}
}

func bitsOf(b byte) int {
	n := 0
	for ; b != 0; b >>= 1 {
		n++
	}
	return n
}

// qmRecorder is a signer that records what it is asked to sign.
type qmRecorder struct {
	inner   crypto.Signer
	mu      sync.Mutex
	digests [][]byte
}

func (r *qmRecorder) Public() crypto.PublicKey { return r.inner.Public() }

func (r *qmRecorder) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.mu.Lock()
	r.digests = append(r.digests, bytes.Clone(digest))
	r.mu.Unlock()
	return r.inner.Sign(rnd, digest, opts)
}

// The make step signs through the library with the issuer of the kept key; the seam of the store gives the step a
// concrete key type, so no test can put a recorder around the key that MakeAdoption uses. The same calls in the same
// order (the issuer, the signatures of the plan, then each key revocation) are made here with a recorder around the
// kept key: the signer is asked once for each planned signature and for nothing else, and each recorded digest is the
// SHA-384 of the bytes whose SHA-256 the plan lists.
func TestQmTheKeptKeyIsAskedOnceForEachPlannedSignatureAndForNothingElse(t *testing.T) {
	f := qmDefault(t)
	r := qmDo(t, f, t.Context(), nil)
	if r.err != nil {
		t.Fatal(r.err)
	}
	key, err := r.st.real.OpenAdopted(context.Background(), "A", qmExpect(t, f))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = key.Close() }()
	rec := &qmRecorder{inner: key}
	fk, err := openpgp.ReadForeignKey(f.export)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	issuer, err := openpgp.NewAdoptedIssuer(fk, rec)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.digests) != 0 {
		t.Errorf("the signer was asked %d times by making an issuer", len(rec.digests))
	}
	params := openpgp.AdoptionParams{
		CeremonyTime:  f.plan.Time,
		ExpiresAt:     aoUntilTime(),
		Adding:        []openpgp.NewIdentity{{Name: "Newer Name", Address: "newer@example.org"}},
		Retiring:      []string{"Old Name <old@example.org>"},
		PrimaryUserID: aoPerson,
		Reasons:       []openpgp.Reason{openpgp.Compromised, openpgp.Superseded},
	}
	ext, err := openpgp.ExtendAdopted(nil, issuer, params)
	if err != nil {
		t.Fatal(err)
	}
	planned := ext.Plan().Signatures
	adds := ext.Additions()
	var revs []*openpgp.KeyRevocation
	for _, p := range planned {
		if p.Kind == openpgp.PlannedKeyRevocation {
			rev, err := openpgp.RevokeAdoptedKey(nil, issuer, p)
			if err != nil {
				t.Fatal(err)
			}
			revs = append(revs, rev)
		}
	}
	if len(rec.digests) != len(f.plan.AdoptSignatures) || len(planned) != len(f.plan.AdoptSignatures) {
		t.Fatalf("the signer was asked %d times for %d planned signatures", len(rec.digests), len(f.plan.AdoptSignatures))
	}
	pubBody, err := openpgp.PrimaryPublicBody(fk.Certificate())
	if err != nil {
		t.Fatal(err)
	}
	var sigs [][]byte
	for _, a := range adds {
		sigs = append(sigs, a.Signature())
	}
	for _, rv := range revs {
		sigs = append(sigs, rv.Signature())
	}
	for i, s := range f.plan.AdoptSignatures {
		if hex.EncodeToString(planned[i].TBSSHA256[:]) != s.TBSSHA256 {
			t.Errorf("planned signature %d: the digest is not the digest of the plan", i+1)
		}
		ps := qmSplit(t, sigs[i])
		parsed := qmParseSig(t, ps[0].body)
		uid := ""
		if k, ok := strings.CutPrefix(s.Subject, "A/user-id-"); ok {
			uid = f.plan.Adoption.UserIDs[int(k[0]-'0')-1].Text
		}
		tbs := qmTBS(parsed, pubBody, uid)
		want := sha512.Sum384(tbs)
		if got := sha256.Sum256(tbs); hex.EncodeToString(got[:]) != s.TBSSHA256 || !bytes.Equal(rec.digests[i], want[:]) {
			t.Errorf("the signer was asked for a digest that is not the SHA-384 of the bytes of signature %d of the plan", i+1)
		}
	}
}

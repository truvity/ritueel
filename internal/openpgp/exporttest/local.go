package exporttest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	gecdsa "github.com/ProtonMail/go-crypto/openpgp/ecdsa"
)

// go-crypto cannot write the subpacket "exportable certification" (type 4), so a user ID that carries it is made
// here: the self-signature of the user ID is written whole, with that subpacket in its signed
// part, signed by the primary (ECDSA on P-384 only), and put in the place of the one that go-crypto wrote.

// localSignature is the packet of a version 4 self-signature (type 0x13) of the user ID text by the primary of e,
// with SHA-384 (hash number 9), whose hashed area holds the creation time, the key flags certify and sign, the primary mark when
// primary is true, the subpacket of type 4 with the value 1 when exportable is true and 0 when it is not and the issuer fingerprint.
func localSignature(t testing.TB, e *pgp.Entity, text string, at time.Time, primary bool, mark ExportMark) []byte {
	return builtSignature(t, e, 0x13, text, at, primary, mark)
}

// builtSignature writes the packet of a signature of the type given (a self-signature 0x13 or the revocation 0x30 of
// the user ID text, or the direct-key signature 0x1F on the key alone) as localSignature does, with the mark: NoMark
// writes no subpacket of type 4. A revocation carries the reason "no longer valid" and no mark.
func builtSignature(t testing.TB, e *pgp.Entity, typ byte, text string, at time.Time, primary bool, mark ExportMark) []byte {
	t.Helper()
	priv, ok := e.PrivateKey.PrivateKey.(*gecdsa.PrivateKey)
	if !ok {
		t.Fatal("exporttest: a user ID that is not exportable is made for ECDSA keys only")
	}
	var created [4]byte
	binary.BigEndian.PutUint32(created[:], uint32(at.Unix()))
	hashed := append([]byte{5, 2}, created[:]...) // signature creation time
	if typ == 0x30 {
		hashed = append(hashed, 2, 29, 32) // reason for revocation: user ID no longer valid
	} else {
		hashed = append(hashed, 2, 27, 0x03) // key flags: certify, sign
		if primary {
			hashed = append(hashed, 2, 25, 1) // primary user ID
		}
		switch mark { // exportable certification
		case ExportableYes:
			hashed = append(hashed, 2, 4, 1)
		case ExportableNo:
			hashed = append(hashed, 2, 4, 0)
		}
	}
	hashed = append(append(hashed, 22, 33, 4), e.PrimaryKey.Fingerprint...) // issuer fingerprint
	fields := append([]byte{4, typ, 19, 9, byte(len(hashed) >> 8), byte(len(hashed))}, hashed...)
	unhashed := append([]byte{9, 16}, e.PrimaryKey.Fingerprint[12:]...) // issuer key ID

	var key bytes.Buffer
	if err := e.PrimaryKey.Serialize(&key); err != nil {
		t.Fatal(err)
	}
	body := key.Bytes()[2:] // the header of a public key packet of this size is two octets
	h := sha512.New384()
	h.Write([]byte{0x99, byte(len(body) >> 8), byte(len(body))})
	h.Write(body)
	if typ == 0x13 || typ == 0x30 {
		n := len(text)
		h.Write([]byte{0xB4, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
		h.Write([]byte(text))
	}
	h.Write(fields)
	h.Write([]byte{4, 0xFF, 0, 0, byte(len(fields) >> 8), byte(len(fields))})
	sum := h.Sum(nil)
	r, sv, err := gecdsa.Sign(rand.Reader, priv, sum)
	if err != nil {
		t.Fatal(err)
	}
	mpi := func(v *big.Int) []byte {
		b := v.Bytes()
		bits := v.BitLen()
		return append([]byte{byte(bits >> 8), byte(bits)}, b...)
	}
	out := append(bytes.Clone(fields), byte(len(unhashed)>>8), byte(len(unhashed)))
	out = append(out, unhashed...)
	out = append(out, sum[0], sum[1])
	out = append(append(out, mpi(r)...), mpi(sv)...)
	return packetOf(2, out)
}

// packetOf writes a packet of the new format with the tag and the body.
func packetOf(tag byte, body []byte) []byte {
	n := len(body)
	switch {
	case n < 192:
		return append([]byte{0xC0 | tag, byte(n)}, body...)
	case n < 8384:
		n -= 192
		return append([]byte{0xC0 | tag, byte(n>>8) + 192, byte(n)}, body...)
	}
	return append([]byte{0xC0 | tag, 255, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

// splitPackets cuts a file of packets of the new format into whole packets, header included, each with its tag.
func splitPackets(t testing.TB, file []byte) (tags []byte, packets [][]byte) {
	t.Helper()
	for len(file) > 0 {
		h := file[0]
		if h&0xC0 != 0xC0 || len(file) < 2 {
			t.Fatal("exporttest: a packet is not of the new format")
		}
		var hdr, n int
		switch b := int(file[1]); {
		case b < 192:
			hdr, n = 2, b
		case b < 224:
			hdr, n = 3, (b-192)<<8+int(file[2])+192
		case b == 255:
			hdr, n = 6, int(binary.BigEndian.Uint32(file[2:6]))
		default:
			t.Fatal("exporttest: a packet has a partial length")
		}
		if hdr+n > len(file) {
			t.Fatal("exporttest: a packet is cut short")
		}
		tags = append(tags, h&0x3F)
		packets = append(packets, file[:hdr+n])
		file = file[hdr+n:]
	}
	return tags, packets
}

// patches are the changes that [patched] makes to a file: for a user ID, by its text, the signature that goes in
// the place of the first one that follows it, and signatures that go after it; and the signatures that go right
// after the primary key packet.
type patches struct {
	replace map[string][]byte
	after   map[string][][]byte
	direct  [][]byte
}

// patched applies the patches to the packets of the file.
func patched(t testing.TB, file []byte, p patches) []byte {
	t.Helper()
	tags, packets := splitPackets(t, file)
	var out []byte
	for i := 0; i < len(packets); i++ {
		out = append(out, packets[i]...)
		if (tags[i] == 5 || tags[i] == 6) && i == 0 {
			for _, d := range p.direct {
				out = append(out, d...)
			}
		}
		if tags[i] != 13 {
			continue
		}
		sig, replaced := p.replace[string(userIDBody(packets[i]))]
		if i+1 >= len(packets) || tags[i+1] != 2 {
			t.Fatal("exporttest: no signature follows the user ID")
		}
		if replaced {
			out = append(out, sig...)
		} else {
			out = append(out, packets[i+1]...)
		}
		for _, extra := range p.after[string(userIDBody(packets[i]))] {
			out = append(out, extra...)
		}
		i++
	}
	return out
}

// userIDBody is the text of a user ID packet.
func userIDBody(p []byte) []byte {
	switch {
	case p[1] < 192:
		return p[2:]
	case p[1] < 224:
		return p[3:]
	}
	return p[6:]
}

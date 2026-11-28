package ceremony_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"testing"
)

// An OpenPGP number is written without its leading zero octets, so about one RSA signature in 256 is a number that is
// one octet shorter than the modulus. The standard library wants a signature of the width of the modulus, so the helper
// that verifies the signatures of a run has to pad the number first. This test makes the case instead of waiting for it:
// it signs with a throwaway key until a signature has a zero first octet.

// qmRSAPadMaxTries bounds the search for a signature with a zero first octet (one in 256 has it).
const qmRSAPadMaxTries = 5000

// qmRSANumber writes a number the way the adoption writer does: without leading zero octets, after its length in bits.
func qmRSANumber(b []byte) []byte {
	b = bytes.TrimLeft(b, "\x00")
	bits := 0
	if len(b) > 0 {
		bits = (len(b)-1)*8 + bitsOf(b[0])
	}
	return append(binary.BigEndian.AppendUint16(nil, uint16(bits)), b...)
}

// qmRSASigned signs the SHA-384 of tbs with the key, as the kept key does.
func qmRSASigned(t testing.TB, key *rsa.PrivateKey, tbs []byte) []byte {
	t.Helper()
	d := sha512.Sum384(tbs)
	sig, err := key.Sign(rand.Reader, d[:], crypto.SHA384)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if len(sig) != key.Size() {
		t.Fatalf("the signer gave %d octets, want the %d of the modulus", len(sig), key.Size())
	}
	return sig
}

func TestQmVerifyStdTakesAnRSASignatureWhoseNumberLostItsLeadingZeroOctet(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var shortTbs, shortSig []byte
	var zeros, made int
	for i := 0; i < qmRSAPadMaxTries && zeros < 3; i++ {
		tbs := fmt.Appendf(nil, "the bytes that the signature %d is over", i)
		sig := qmRSASigned(t, key, tbs)
		made++
		if sig[0] != 0 {
			// a signature of the full width goes through the helper as it always did
			s := &qmSig{algo: 1, mpis: qmMPIs(t, qmRSANumber(sig))}
			if len(s.mpis) != 1 || len(s.mpis[0]) != key.Size() || !qmVerifyStd(t, &key.PublicKey, s, tbs) {
				t.Fatalf("a signature of the full width is not taken (signature %d)", i)
			}
			continue
		}
		zeros++
		if shortSig == nil {
			shortTbs, shortSig = tbs, sig
		}
	}
	t.Logf("%d signatures made, %d with a zero first octet", made, zeros)
	if shortSig == nil {
		t.Fatalf("no signature with a zero first octet in %d signatures of a 2048-bit key (about one in 256 has it)", qmRSAPadMaxTries)
	}

	// the number as the file has it, read back by the reader that the tests use
	s := &qmSig{algo: 1, mpis: qmMPIs(t, qmRSANumber(shortSig))}
	if len(s.mpis) != 1 || len(s.mpis[0]) >= key.Size() || !bytes.Equal(s.mpis[0], bytes.TrimLeft(shortSig, "\x00")) {
		t.Fatalf("the number that is read back has %d octets, want fewer than the %d of the modulus", len(s.mpis[0]), key.Size())
	}

	// the old way, the number as it stands, is refused by the standard library: the case is the one that was failing
	d := sha512.Sum384(shortTbs)
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA384, d[:], s.mpis[0]); err == nil {
		t.Fatal("the standard library takes a signature that is shorter than the modulus, so this test proves nothing")
	}
	// the same signature, as wide as the modulus, is good: the signature is not the fault
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA384, d[:], shortSig); err != nil {
		t.Fatalf("the signature does not verify as it was made: %v", err)
	}

	// the helper takes the number
	if !qmVerifyStd(t, &key.PublicKey, s, shortTbs) {
		t.Error("the signature with a zero first octet is refused by the helper")
	}
	// and still refuses what is not right: other bytes, a number that is wider than the modulus, two numbers, none
	if qmVerifyStd(t, &key.PublicKey, s, append(bytes.Clone(shortTbs), 'x')) {
		t.Error("the helper takes the signature over other bytes")
	}
	wider := &qmSig{algo: 1, mpis: [][]byte{append([]byte{1}, shortSig...)}}
	if qmVerifyStd(t, &key.PublicKey, wider, shortTbs) {
		t.Error("the helper takes a number that is wider than the modulus")
	}
	if qmVerifyStd(t, &key.PublicKey, &qmSig{algo: 1, mpis: [][]byte{s.mpis[0], s.mpis[0]}}, shortTbs) {
		t.Error("the helper takes two numbers for an RSA signature")
	}
	if qmVerifyStd(t, &key.PublicKey, &qmSig{algo: 1}, shortTbs) {
		t.Error("the helper takes an RSA signature without a number")
	}
	flipped := bytes.Clone(s.mpis[0])
	flipped[len(flipped)-1] ^= 1
	if qmVerifyStd(t, &key.PublicKey, &qmSig{algo: 1, mpis: [][]byte{flipped}}, shortTbs) {
		t.Error("the helper takes a number with a changed bit")
	}
}

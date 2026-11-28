package openpgp

import (
	"bytes"
	"testing"
)

// The reader of the package reads an armour block of a private key, and no block of another type. A block of
// a public key that ArmourPublicKey writes has the same body, so that with its two framing lines changed to a
// private key block the reader reads it back to the same bytes: the lines, the groups of four, the padding and
// the CRC-24 line are what it asks for.
func TestOwnArmourReaderReadsTheBodyThatArmourPublicKeyWrites(t *testing.T) {
	for _, n := range []int{1, 2, 3, 47, 48, 49, 200, 1001} {
		in := append(wrap(tagPublicKey, bytes.Repeat([]byte{7}, n)), wrap(tagUserID, []byte("x"))...)
		text, err := ArmourPublicKey(in)
		if err != nil {
			t.Fatal(err)
		}
		private := bytes.ReplaceAll(text, []byte("PUBLIC KEY BLOCK"), []byte("PRIVATE KEY BLOCK"))
		got, err := readForeignArmour(private)
		if err != nil || !bytes.Equal(got, in) {
			t.Errorf("%d bytes: the reader gives %v", n, err)
		}
	}
}

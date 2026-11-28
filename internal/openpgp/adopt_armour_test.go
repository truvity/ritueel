package openpgp_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"ritueel.id/ritueel/internal/openpgp"
)

func TestArmourPublicKeyIsReadBackToTheSameBytes(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		cert := fkRead(t, b.plain).Certificate()
		text, err := openpgp.ArmourPublicKey(cert)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(text), "\n"), "\n")
		if lines[0] != "-----BEGIN PGP PUBLIC KEY BLOCK-----" || lines[1] != "" || lines[len(lines)-1] != "-----END PGP PUBLIC KEY BLOCK-----" ||
			!strings.HasPrefix(lines[len(lines)-2], "=") || len(lines[len(lines)-2]) != 5 || !strings.HasSuffix(string(text), "\n") {
			t.Fatalf("the frame of the block is wrong: %q ... %q", lines[:2], lines[len(lines)-3:])
		}
		var b64 strings.Builder
		for i, l := range lines[2 : len(lines)-2] {
			if len(l) > 64 || (len(l) < 64 && i != len(lines)-5) || strings.Contains(l, ":") {
				t.Fatalf("line %d has %d characters", i, len(l))
			}
			b64.WriteString(l)
		}
		raw, err := base64.StdEncoding.DecodeString(b64.String())
		if err != nil || !bytes.Equal(raw, cert) {
			t.Errorf("the base64 lines do not decode to the packets: %v", err)
		}
		sum := crc24(cert)
		if want := base64.StdEncoding.EncodeToString([]byte{byte(sum >> 16), byte(sum >> 8), byte(sum)}); lines[len(lines)-2] != "="+want {
			t.Errorf("the CRC-24 line is %q, want =%s", lines[len(lines)-2], want)
		}
		blk, err := armor.Decode(bytes.NewReader(text))
		if err != nil || blk.Type != "PGP PUBLIC KEY BLOCK" || len(blk.Header) != 0 {
			t.Fatalf("go-crypto armour: %v", err)
		}
		if got := mustRead(t, blk.Body); !bytes.Equal(got, cert) {
			t.Error("go-crypto reads other bytes")
		}
		ents, err := pgp.ReadArmoredKeyRing(bytes.NewReader(text))
		if err != nil || len(ents) != 1 {
			t.Errorf("go-crypto does not read the key: %v", err)
		}
	})
}

func mustRead(t testing.TB, r interface{ Read([]byte) (int, error) }) []byte {
	t.Helper()
	var buf bytes.Buffer
	chunk := make([]byte, 4096)
	for {
		n, err := r.Read(chunk)
		buf.Write(chunk[:n])
		if err != nil {
			break
		}
	}
	return buf.Bytes()
}

func TestArmourPublicKeyRefusesWhatIsNotAPublicCertificate(t *testing.T) {
	b := fkNamed(t, "p384")
	for what, in := range map[string][]byte{
		"nothing":           nil,
		"a secret key":      b.plain,
		"text":              []byte("not packets"),
		"a cut certificate": fkRead(t, b.plain).Certificate()[:50],
	} {
		if out, err := openpgp.ArmourPublicKey(in); !errors.Is(err, openpgp.ErrParams) || out != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}

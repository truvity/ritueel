package ceremony

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// The check of one revocation file of a copy of the key directory: a revocation of the key by its primary, with the reason of
// its name and the digest that root.json records.

var rrAt = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

// rrKey makes a key and its revocation of a reason, and returns the public key packet and the revocation packet.
func rrKey(t *testing.T, code packet.ReasonForRevocation, word string) (*packet.PublicKey, []byte) {
	t.Helper()
	cfg := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, DefaultHash: crypto.SHA384, Time: func() time.Time { return rrAt }}
	e, err := pgp.NewEntity("Quokka Tester", "", "quokka@example.org", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RevokeKey(code, word, cfg); err != nil {
		t.Fatal(err)
	}
	var cert, sig bytes.Buffer
	if err := e.PrimaryKey.Serialize(&cert); err != nil {
		t.Fatal(err)
	}
	if err := e.Revocations[0].Serialize(&sig); err != nil {
		t.Fatal(err)
	}
	pk, err := libraryKey(cert.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return pk, sig.Bytes()
}

func rrDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestARevocationOfTheKeyWithTheReasonOfItsNameAndItsDigestHasNoFault(t *testing.T) {
	for code, word := range map[packet.ReasonForRevocation]string{packet.KeyCompromised: "compromised", packet.KeySuperseded: "superseded", packet.KeyRetired: "retired", packet.NoReason: "no-reason"} {
		pk, sig := rrKey(t, code, word)
		if got := revocationFault("the file", pk, sig, word, rrDigest(sig)); got != "" {
			t.Errorf("%s: %q", word, got)
		}
	}
}

func TestARevocationThatIsNotTheOneOfTheCertificateIsSaidInPlainWords(t *testing.T) {
	pk, sig := rrKey(t, packet.KeyCompromised, "compromised")
	_, otherSig := rrKey(t, packet.KeyCompromised, "compromised") // another key: the key is made again
	flipped := bytes.Clone(sig)
	flipped[len(flipped)-3] ^= 0x01
	for name, c := range map[string]struct {
		pkt    []byte
		reason string
		digest string
		want   string
	}{
		"the digest of another file":               {sig, "compromised", rrDigest(otherSig), "the file is not the revocation whose digest the bundle holds"},
		"the reason of another name":               {sig, "superseded", rrDigest(sig), "the file does not carry the reason that its name says"},
		"a revocation that another key made":       {otherSig, "compromised", rrDigest(otherSig), "the file is not a revocation of this key that its primary signed"},
		"a signature that was changed":             {flipped, "compromised", rrDigest(flipped), "the file is not a revocation of this key that its primary signed"},
		"two packets":                              {append(bytes.Clone(sig), sig...), "compromised", rrDigest(append(bytes.Clone(sig), sig...)), "the file is not one signature packet"},
		"bytes that are no packet":                 {[]byte("not a packet"), "compromised", rrDigest([]byte("not a packet")), "the file is not one signature packet"},
		"a reason that a revocation does not have": {sig, "expired", rrDigest(sig), "the file is for a reason that a revocation does not have"},
	} {
		got := revocationFault("the file", pk, c.pkt, c.reason, c.digest)
		if got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		if strings.Contains(got, "ceremony") || strings.Contains(got, "openpgp:") {
			t.Errorf("%s: the words show a package: %q", name, got)
		}
	}
}

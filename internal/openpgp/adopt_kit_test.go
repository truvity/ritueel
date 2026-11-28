package openpgp_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
)

// The kit of the tests of the plan and of the signatures of an adoption: a key of a template with a second
// user ID, the issuer of its primary, and the parameters of an adoption with one kept user ID, one added, one
// retired and two reasons.

const (
	adSecond = "Second Person <second@example.org>"
	adThird  = "Third Person <third@example.org>"
)

// adKey is a template with a second user ID, read, with the issuer of its primary.
type adKey struct {
	b    *fkBase
	k    *openpgp.ForeignKey
	a    *openpgp.AdoptedIssuer
	file []byte
}

// adOpts are the shapes of a key of the tests: with a direct-key signature (of the foundation's own test
// helper: creation time and issuer only), and what the key flags of the user IDs are: as go-crypto writes them
// (adFlagsAsMade), an explicit octet 0 (adFlagsZero) or no key flags subpacket at all (adFlagsNone).
type adOpts struct {
	direct bool
	flags  int
	// extra adds a third live user ID whose self-signature already has the end that adParams sets.
	extra bool
}

const (
	adFlagsAsMade = iota
	adFlagsZero
	adFlagsNone
)

// adMake makes the file of the template with the user ID adSecond added, as go-crypto writes it.
func adMake(t testing.TB, b *fkBase) *adKey { return adMakeWith(t, b, adOpts{}) }

// adMakeWith is adMake with the shape given.
func adMakeWith(t testing.TB, b *fkBase, o adOpts) *adKey {
	t.Helper()
	e := b.entity(t)
	if err := e.AddUserId("Second Person", "", "second@example.org", b.cfg); err != nil {
		t.Fatal(err)
	}
	if o.extra {
		if err := e.AddUserId("Extra Person", "", "extra@example.org", b.cfg); err != nil {
			t.Fatal(err)
		}
		life := uint32(adParams().ExpiresAt.Sub(fkEpoch) / time.Second)
		id := e.Identities["Extra Person <extra@example.org>"]
		id.SelfSignature.KeyLifetimeSecs = &life
		if err := id.SelfSignature.SignUserId(id.UserId.Id, e.PrimaryKey, e.PrivateKey, b.cfg); err != nil {
			t.Fatal(err)
		}
	}
	if o.flags != adFlagsAsMade {
		for _, id := range e.Identities {
			sig := id.SelfSignature
			sig.FlagsValid = o.flags == adFlagsZero
			sig.FlagCertify, sig.FlagSign, sig.FlagEncryptCommunications, sig.FlagEncryptStorage = false, false, false, false
			if err := sig.SignUserId(id.UserId.Id, e.PrimaryKey, e.PrivateKey, b.cfg); err != nil {
				t.Fatal(err)
			}
		}
	}
	var buf bytes.Buffer
	if err := e.SerializePrivateWithoutSigning(&buf, b.cfg); err != nil {
		t.Fatal(err)
	}
	file := buf.Bytes()
	if o.direct {
		k0 := fkRead(t, file)
		sec, err := k0.OpenSecret(nil)
		if err != nil {
			t.Fatal(err)
		}
		a0, err := openpgp.NewAdoptedIssuer(k0, sec.Signer())
		if err != nil {
			t.Fatal(err)
		}
		dks, err := openpgp.DirectKeySignatureFor(rand.Reader, a0, fkEpoch.Add(time.Hour))
		sec.Wipe()
		if err != nil {
			t.Fatal(err)
		}
		ps := fkSplit(t, file)
		file = slices.Concat(fkJoin(ps[0]), dks, fkJoin(ps[1:]...))
	}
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

// adTime is the ceremony time of the tests, two days after every signature of the kit.
var adTime = fkEpoch.Add(48 * time.Hour)

// adParams is an adoption of the key: the first user ID is kept, the second is retired, one is added and made
// primary, and two reasons are asked for.
func adParams() openpgp.AdoptionParams { return adParamsAt(adTime) }

// adParamsAt is adParams at another ceremony time, with the end two years after it.
func adParamsAt(ct time.Time) openpgp.AdoptionParams {
	return openpgp.AdoptionParams{
		CeremonyTime:   ct,
		ExpiresAt:      ct.AddDate(2, 0, 0),
		Adding:         []openpgp.NewIdentity{{Name: "Third Person", Address: "third@example.org"}},
		Retiring:       []string{adSecond},
		PrimaryUserID:  adThird,
		TemplateUserID: fkUser,
		Reasons:        []openpgp.Reason{openpgp.Compromised, openpgp.Superseded},
	}
}

// adExtend makes the extension of the key with the parameters, with the system's randomness.
func adExtend(t testing.TB, ak *adKey, p openpgp.AdoptionParams) *openpgp.Extension {
	t.Helper()
	ext, err := openpgp.ExtendAdopted(rand.Reader, ak.a, p)
	if err != nil {
		t.Fatalf("ExtendAdopted: %v", err)
	}
	return ext
}

// adDigest is the SHA-256 of what a finished signature hashed, made apart from the code under test: the data
// that the caller gives, the fields of the packet up to the end of its hashed area and the trailer.
func adDigest(t testing.TB, sig []byte, data ...[]byte) [sha256.Size]byte {
	t.Helper()
	ps := fkSplit(t, sig)
	if len(ps) != 1 || ps[0].Tag != 2 {
		t.Fatal("not one signature packet")
	}
	body := ps[0].Body
	fields := body[:6+(int(body[4])<<8|int(body[5]))]
	trailer := []byte{4, 0xFF, byte(len(fields) >> 24), byte(len(fields) >> 16), byte(len(fields) >> 8), byte(len(fields))}
	h := sha256.New()
	for _, d := range data {
		h.Write(d)
	}
	h.Write(fields)
	h.Write(trailer)
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// adKeyData is what a signature of the key covers first: 0x99, the length and the body of the primary.
func adKeyData(t testing.TB, ak *adKey) []byte {
	t.Helper()
	body := fkSplit(t, ak.k.Certificate())[0].Body
	return append([]byte{0x99, byte(len(body) >> 8), byte(len(body))}, body...)
}

// adUserData is what a signature of a user ID covers first.
func adUserData(t testing.TB, ak *adKey, text string) []byte {
	t.Helper()
	n := len(text)
	return append(append(adKeyData(t, ak), 0xB4, byte(n>>24), byte(n>>16), byte(n>>8), byte(n)), text...)
}

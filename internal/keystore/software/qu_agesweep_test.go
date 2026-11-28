package software

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// Every byte of a sealed file, one by one. The check of a copy of the key directory (ritueel check restore) holds each sealed file to "no changed file passes";
// it opens three at the work factor of the store, so the command-level tests keep one row for each class of byte, and the sweep of every byte is made here, at
// the lowest work factor that is read. A changed byte, a cut at any length and a byte added are each refused, and no key or revocation comes out of them.

// qpDamage is the error of a read that must be refused: the passphrase did not open the file, or the file is not of the form that the store keeps.
func qpDamage(t *testing.T, what string, got any, err error) {
	t.Helper()
	switch {
	case err == nil:
		t.Errorf("%s: the damaged file was read", what)
	case !errors.Is(err, ErrWrongPassphrase) && !errors.Is(err, ErrKeyFile):
		t.Errorf("%s: the error is %v", what, err)
	case Code(err) != "key-file" && Code(err) != "passphrase-wrong":
		t.Errorf("%s: the code is %q", what, Code(err))
	case strings.Contains(err.Error(), testPass):
		t.Errorf("%s: the error holds the passphrase", what)
	}
	if got != nil {
		t.Errorf("%s: something came out of a damaged file", what)
	}
}

// qpDamages calls f for every damage of a file: each byte changed in its lowest bit and in all its bits, every cut that leaves a shorter file, and a
// byte added at the end.
func qpDamages(file []byte, f func(what string, damaged []byte)) {
	for i := range file {
		for _, x := range []byte{0x01, 0xff} {
			d := bytes.Clone(file)
			d[i] ^= x
			f(fmt.Sprintf("byte %d of %d changed by %#02x", i, len(file), x), d)
		}
	}
	for n := range file {
		f(fmt.Sprintf("cut to %d of %d bytes", n, len(file)), bytes.Clone(file[:n]))
	}
	for _, b := range []byte{0, '\n', 'A'} {
		f(fmt.Sprintf("byte %#02x added", b), append(bytes.Clone(file), b))
	}
}

func TestQuEveryChangeOfTheKeyFileOfAnAdoptedKeyIsRefused(t *testing.T) {
	lowWork(t)
	saved := adSavedOf(t, "ed25519")
	s, keys := adStoreWith(t, saved, "A", newPassSource(testPass))
	if k, err := s.OpenAdopted(bg(), "A", expectOf(saved.fk)); err != nil {
		t.Fatalf("the file as it is: %v", err)
	} else {
		_ = k.Close()
	}
	n := 0
	qpDamages(saved.file, func(what string, damaged []byte) {
		writeKeyFile(t, keys, "A.openpgp.key.age", damaged)
		k, err := s.OpenAdopted(bg(), "A", expectOf(saved.fk))
		var got any
		if k != nil {
			got = k
			_ = k.Close()
		}
		qpDamage(t, what, got, err)
		n++
	})
	if n < 3*len(saved.file) {
		t.Errorf("%d damages for a file of %d bytes", n, len(saved.file))
	}
}

func TestQuEveryChangeOfARevocationFileIsRefused(t *testing.T) {
	lowWork(t)
	s, _, keys := openPassStore(t, newPassSource(testPass))
	k := mustGenerate(t)
	sig := revocationFor(t, k, openpgp.Compromised)
	if err := s.SaveRevocation("A", "compromised", sig); err != nil {
		t.Fatal(err)
	}
	file := readKeyFile(t, keys, "A.revocation.compromised.pgp.age")
	if got, err := s.ReadRevocation(bg(), "A", "compromised"); err != nil || !bytes.Equal(got, sig) {
		t.Fatalf("the file as it is: %v", err)
	}
	n := 0
	qpDamages(file, func(what string, damaged []byte) {
		writeKeyFile(t, keys, "A.revocation.compromised.pgp.age", damaged)
		got, err := s.ReadRevocation(bg(), "A", "compromised")
		var any any
		if got != nil {
			any = got
		}
		qpDamage(t, what, any, err)
		n++
	})
	if n < 3*len(file) {
		t.Errorf("%d damages for a file of %d bytes", n, len(file))
	}
}

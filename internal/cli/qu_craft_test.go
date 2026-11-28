//go:build linux

package cli

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"ritueel.id/ritueel/internal/keystore/software"
)

// quDecrypt opens a key file of the store with the passphrase and returns what it holds.
func quDecrypt(t *testing.T, file []byte, pass string) []byte {
	t.Helper()
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(file), id)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// quEncrypt writes a key file of the store: the payload under the passphrase, with the work factor that the store writes.
func quEncrypt(t *testing.T, pass string, payload []byte) []byte {
	t.Helper()
	rcp, err := age.NewScryptRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	rcp.SetWorkFactor(software.WriteWorkFactor)
	var out bytes.Buffer
	w, err := age.Encrypt(&out, rcp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// quChecksum is the sum of the bytes of the secret numbers of a secret key packet, modulo 65536.
func quChecksum(b []byte) uint16 {
	var s uint16
	for _, c := range b {
		s += uint16(c)
	}
	return s
}

// B, a key file that is made by hand: the secret key packet of the adopted key with its secret number changed by one and the checksum
// mended, with a byte after the packet, and with the secret protected inside, each written as a key file of the store under the
// passphrase. Each is a key file that opens, and none is the adopted key: the step 5 fails.
func quFalsePassCraftedKeyFiles(t *testing.T, fx *quFixtures) {
	payload := quDecrypt(t, quRead(t, filepath.Join(fx.main.keys, quKeyFile)), adNewPass)
	if len(payload) < 20 {
		t.Fatalf("the payload is %d bytes", len(payload))
	}
	wrongScalar := bytes.Clone(payload)
	// the packet ends with the secret number (an MPI) and two bytes of checksum; the checksum covers the number
	end := len(wrongScalar) - 2
	wrongScalar[end-1] ^= 1
	sum := quChecksum(wrongScalar[len(wrongScalar)-2-48-2 : end])
	wrongScalar[end], wrongScalar[end+1] = byte(sum>>8), byte(sum)
	specs := []quSpec{
		{name: "a secret number that is not the secret of the public part, with the checksum mended", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quEncrypt(t, adNewPass, wrongScalar))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "a secret number changed and the checksum not", edit: func(t *testing.T, c *quCase) {
			p := bytes.Clone(payload)
			p[len(p)-3] ^= 1
			quPlace(t, c, quKeyFile, quEncrypt(t, adNewPass, p))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "a byte after the packet", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quEncrypt(t, adNewPass, append(bytes.Clone(payload), 0)))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "the packet cut by a byte", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quEncrypt(t, adNewPass, payload[:len(payload)-1]))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "the packet twice", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quEncrypt(t, adNewPass, append(bytes.Clone(payload), payload...)))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: quFormWords},
		{name: "the creation time of the packet changed, so that it is the packet of another key", edit: func(t *testing.T, c *quCase) {
			p := bytes.Clone(payload)
			p[5] ^= 1 // a byte of the creation time, after the header and the version
			quPlace(t, c, quKeyFile, quEncrypt(t, adNewPass, p))
		}, res: quFail(5), codes: "[key-file]", step: 5, words: "holds another key than the adopted one"},
		{name: "the payload of the key file, written again as it was: a control that passes", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, quKeyFile, quEncrypt(t, adNewPass, payload))
		}, res: quAllOK, codes: quNoCodes},
	}
	for _, s := range specs {
		t.Run(s.name, func(t *testing.T) {
			c := fx.main.clone(t)
			s.edit(t, c)
			r := c.json(adNewPass)
			if s.name == "the payload of the key file, written again as it was: a control that passes" {
				r.want(t, ExitOK, quAllOK, quNoCodes)
				return
			}
			if r.res.code == ExitOK {
				t.Fatalf("a key file that is not the adopted key passed")
			}
			r.want(t, ExitRefused, s.res, s.codes)
			if !strings.Contains(r.reasons[4], s.words) {
				t.Errorf("the step 5 says %q, want %q", r.reasons[4], s.words)
			}
			quWords(t, c, s.name, append(r.reasons[:], r.res.stderr)...)
		})
	}
}

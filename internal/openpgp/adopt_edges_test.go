package openpgp_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/openpgp"
)

// adqCountingSigner counts the calls that a signer gets.
type adqCountingSigner struct {
	crypto.Signer
	n int
}

func (c *adqCountingSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	c.n++
	return c.Signer.Sign(r, d, o)
}

// The signer is asked once for each signature that is made, and for none that is not.
func TestAdoptionAsksTheSignerOncePerSignature(t *testing.T) {
	fkEachBase(t, func(t *testing.T, b *fkBase) {
		spec, _ := adqRichSpec()
		k := fkRead(t, adqFile(t, b, spec))
		cs := &adqCountingSigner{Signer: fkStdSigner(t, b)}
		a, err := openpgp.NewAdoptedIssuer(k, cs)
		if err != nil {
			t.Fatal(err)
		}
		p := adqBase(adqA, adqB, adqC)
		p.Adding = []openpgp.NewIdentity{adqNew}
		p.TemplateUserID = adqA
		p.Reasons = []openpgp.Reason{openpgp.Superseded, openpgp.Retired}
		bad := p
		bad.Retiring = []string{adqN}
		if _, err := openpgp.ExtendAdopted(rand.Reader, a, bad); err == nil || cs.n != 0 {
			t.Fatalf("a refused plan asked the signer %d times (%v)", cs.n, err)
		}
		if _, err := openpgp.PlanAdoption(k, p); err != nil || cs.n != 0 {
			t.Fatalf("planning asked the signer %d times (%v)", cs.n, err)
		}
		ext, err := openpgp.ExtendAdopted(rand.Reader, a, p)
		if err != nil {
			t.Fatal(err)
		}
		if want := len(ext.Additions()); cs.n != want {
			t.Errorf("the signer was asked %d times for %d additions", cs.n, want)
		}
		cs.n = 0
		for _, s := range ext.Plan().Signatures {
			if s.Kind == openpgp.PlannedKeyRevocation {
				if _, err := openpgp.RevokeAdoptedKey(rand.Reader, a, s); err != nil {
					t.Fatal(err)
				}
			}
		}
		if cs.n != 2 {
			t.Errorf("the signer was asked %d times for two key revocations", cs.n)
		}
		cs.n = 0
		bent := ext.Plan().Signatures[len(ext.Plan().Signatures)-1]
		bent.TBSSHA256[0] ^= 1
		if _, err := openpgp.RevokeAdoptedKey(rand.Reader, a, bent); err == nil || cs.n != 0 {
			t.Errorf("an entry that is refused asked the signer %d times (%v)", cs.n, err)
		}
	})
}

// The place of a user ID in an entry is its place among the user IDs of the snapshot, by their text bytes, whether
// they are kept, retired or revoked; every other entry has -1.
func TestAdoptionPlannedEntriesGiveTheirPlaceInTheSnapshot(t *testing.T) {
	spec, _ := adqRichSpec()
	spec.users = append(spec.users, adqUID{adqR, []adqSig{adqPlain(11), {typ: 0x30, at: 40, extra: [][]byte{adqReason(32, "no longer valid")}}}})
	ak := adqKey(t, fkNamed(t, "ed25519"), spec)
	p := adqBase(adqA, adqB, adqC)
	p.Retiring = []string{adqB}
	p.Adding = []openpgp.NewIdentity{adqNew}
	p.TemplateUserID = adqA
	p.Reasons = []openpgp.Reason{openpgp.Retired}
	plan, err := openpgp.PlanAdoption(ak.k, p)
	if err != nil {
		t.Fatal(err)
	}
	place := map[string]int{}
	for i, u := range ak.k.SigningBasis().UserIDs {
		place[u.Text] = i
	}
	for _, s := range plan.Signatures {
		want := -1
		if (s.Kind == openpgp.PlannedSelfSignature && !s.NewUserID) || s.Kind == openpgp.PlannedUserIDRevocation {
			want = place[s.Subject]
		}
		if s.Index != want {
			t.Errorf("%v: the place is %d, want %d", s.Kind, s.Index, want)
		}
	}
	if place[adqA] != 0 || place[adqR] != 3 {
		t.Errorf("the places of the kit are %v", place)
	}
}

// A plan that is made is a plan that can be signed and merged: a user ID that has the most signatures that the
// reader takes gets no plan and the signer is never asked; one below the limit is planned, signed and merged.
func TestAdoptionPlanRefusesWhatTheMergeCannotTake(t *testing.T) {
	b := fkNamed(t, "ed25519")
	keyWith := func(n int) (*adKey, *adqCountingSigner) {
		var sigs []adqSig
		for i := 0; i < n; i++ {
			sigs = append(sigs, adqSig{at: 10 + i, extra: [][]byte{adqFlags(3)}})
		}
		k := fkRead(t, adqFile(t, b, adqSpec{users: []adqUID{{adqA, sigs}}}))
		cs := &adqCountingSigner{Signer: fkStdSigner(t, b)}
		a, err := openpgp.NewAdoptedIssuer(k, cs)
		if err != nil {
			t.Fatal(err)
		}
		return &adKey{b: b, k: k, a: a}, cs
	}
	p := adqBase(adqA)
	p.CeremonyTime = adqSeconds(10 + 5000)
	p.ExpiresAt = p.CeremonyTime.AddDate(1, 0, 0)
	full, cs := keyWith(openpgp.MaxForeignSignatures)
	if plan, err := openpgp.PlanAdoption(full.k, p); !errors.Is(err, openpgp.ErrAdoptionLimit) || !errors.Is(err, openpgp.ErrParams) || plan != nil {
		t.Errorf("a user ID with the most signatures: %v", err)
	}
	if ext, err := openpgp.ExtendAdopted(rand.Reader, full.a, p); !errors.Is(err, openpgp.ErrAdoptionLimit) || ext != nil || cs.n != 0 {
		t.Errorf("ExtendAdopted: %v, the signer was asked %d times", err, cs.n)
	}
	last, _ := keyWith(openpgp.MaxForeignSignatures - 1)
	ext, err := openpgp.ExtendAdopted(rand.Reader, last.a, p)
	if err != nil {
		t.Fatalf("one below the limit: %v", err)
	}
	if _, err := openpgp.MergeAdoptionExport(last.k, ext); err != nil {
		t.Errorf("planned and signed, then the merge refuses: %v", err)
	}
}

// A name with a space at either end is refused, so that the text is the name, a space and the address.
func TestAdoptionNewNameWithASpaceAtAnEndIsRefused(t *testing.T) {
	ak := adqKey(t, fkNamed(t, "ed25519"), adqSpec{users: []adqUID{{adqA, []adqSig{adqPlain(10)}}}})
	for _, n := range []string{"Name ", " Name", "  ", " Name "} {
		p := adqBase(adqA)
		p.Adding = []openpgp.NewIdentity{{Name: n, Address: "n@example.org"}}
		if plan, err := openpgp.PlanAdoption(ak.k, p); !errors.Is(err, openpgp.ErrParams) || plan != nil {
			t.Errorf("the name %q: %v", n, err)
		}
	}
	p := adqBase(adqA)
	p.Adding = []openpgp.NewIdentity{{Name: "Na me", Address: "n@example.org"}}
	plan, err := openpgp.PlanAdoption(ak.k, p)
	if err != nil || plan.Signatures[1].Subject != "Na me <n@example.org>" {
		t.Errorf("a name with a space inside: %v", err)
	}
}

// Armour of a public key: what is not a public certificate is refused whole, and the text is the text of the
// standard for every length of body, with the checksum of the bytes.
func TestAdoptionArmourOfEveryLengthAndTheRefusals(t *testing.T) {
	cert := fkRead(t, fkNamed(t, "ed25519").plain).Certificate()
	ps := fkSplit(t, cert)
	// lengths of a body that make the base64 text end a line exactly, just before and just after
	for n := 0; n <= 200; n++ {
		in := cert
		if n > 0 {
			in = append(bytes.Clone(cert), fkJoin(fkPacket{13, bytes.Repeat([]byte{'x'}, n)})...)
		}
		out, err := openpgp.ArmourPublicKey(in)
		if err != nil {
			t.Fatalf("%d extra bytes: %v", n, err)
		}
		lines := strings.Split(string(out), "\n")
		// head, blank, body lines, crc, end, and the empty string after the last line feed
		if len(lines) < 6 || lines[1] != "" || lines[len(lines)-1] != "" || !strings.HasPrefix(lines[len(lines)-3], "=") {
			t.Fatalf("%d extra bytes: the shape of the block is wrong", n)
		}
		body := lines[2 : len(lines)-3]
		for i, l := range body {
			if len(l) > 64 || len(l) == 0 || (len(l) < 64 && i != len(body)-1) {
				t.Fatalf("%d extra bytes: line %d has %d characters", n, i, len(l))
			}
		}
		raw, err := base64.StdEncoding.DecodeString(strings.Join(body, ""))
		if err != nil || !bytes.Equal(raw, in) {
			t.Fatalf("%d extra bytes: the body does not decode to the packets", n)
		}
		sum := crc24(in)
		if lines[len(lines)-3] != "="+base64.StdEncoding.EncodeToString([]byte{byte(sum >> 16), byte(sum >> 8), byte(sum)}) {
			t.Fatalf("%d extra bytes: the CRC-24 line is wrong", n)
		}
	}
	trust := fkPacket{12, []byte{1, 2}}
	marker := fkPacket{10, []byte("PGP")}
	for what, in := range map[string][]byte{
		"a trust packet after the key":                  fkJoin(append([]fkPacket{ps[0], trust}, ps[1:]...)...),
		"a marker packet first":                         fkJoin(append([]fkPacket{marker}, ps...)...),
		"a user ID first":                               fkJoin(append([]fkPacket{ps[1], ps[0]}, ps[2:]...)...),
		"a signature first":                             fkJoin(append([]fkPacket{ps[2], ps[0]}, ps[1:]...)...),
		"the certificate and a byte more":               append(bytes.Clone(cert), 0),
		"the certificate and a header with no body":     append(bytes.Clone(cert), 0xCD),
		"a length form that is not the shortest":        adqLongForm(t, ps),
		"a secret key packet":                           fkJoin(fkPacket{5, ps[0].Body}),
		"a secret subkey packet":                        fkJoin(append(append([]fkPacket(nil), ps...), fkPacket{7, ps[0].Body})...),
		"the first byte not a packet header":            append([]byte{0x00}, cert[1:]...),
		"an old format header":                          append(oldHeader(6, ps[0].Body), fkJoin(ps[1:]...)...),
		"a partial length":                              append([]byte{0xC6, 0xE0}, cert[2:]...),
		"a packet whose length passes the end of bytes": cert[:len(cert)-1],
	} {
		if len(in) == 0 {
			continue
		}
		if out, err := openpgp.ArmourPublicKey(in); !errors.Is(err, openpgp.ErrParams) || out != nil {
			t.Errorf("%s: %v (bytes returned: %v)", what, err, out != nil)
		}
	}
}

// adqLongForm writes the first packet with the five-octet length form, which is not the shortest.
func adqLongForm(t testing.TB, ps []fkPacket) []byte {
	t.Helper()
	n := len(ps[0].Body)
	head := []byte{0xC0 | 6, 0xFF, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	return append(append(head, ps[0].Body...), fkJoin(ps[1:]...)...)
}

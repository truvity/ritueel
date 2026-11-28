package ceremony

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"time"

	pgp "github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/openpgp"
)

// This file is the last step of the make step of an adoption, the certificate, and the checks that the steps use.
// Everything here is judged by code that did not sign: go-crypto verifies each signature and each revocation, and
// the certificate is read as a later ceremony reads it, by the reader of internal/openpgp, and again by go-crypto
// as a keyring and as an armour block (record 0005, rule 12).

// libraryKey reads the public key of the primary, which is the first packet of a certificate, as go-crypto reads it.
func libraryKey(cert []byte) (*packet.PublicKey, error) {
	p, err := packet.Read(bytes.NewReader(cert))
	if err != nil {
		return nil, err
	}
	pk, ok := p.(*packet.PublicKey)
	if !ok {
		return nil, ownf("the first packet is not a public key")
	}
	return pk, nil
}

// verifyWithLibrary has go-crypto verify one signature packet by the primary pk, as the entry of the plan says it:
// the one packet, the type, the creation time, SHA-384, the issuer, the reason of a revocation and the signature
// itself over what the type covers.
func verifyWithLibrary(pk *packet.PublicKey, pkt []byte, want openpgp.PlannedSignature) error {
	r := bytes.NewReader(pkt)
	p, err := packet.Read(r)
	if err != nil {
		return ownf("the bytes are not one signature packet")
	}
	sig, ok := p.(*packet.Signature)
	if !ok || r.Len() != 0 {
		return ownf("the bytes are not one signature packet")
	}
	var verr error
	switch want.Kind {
	case openpgp.PlannedSelfSignature, openpgp.PlannedUserIDRevocation:
		verr = pk.VerifyUserIdSignature(want.Subject, pk, sig)
	case openpgp.PlannedDirectKey:
		verr = pk.VerifyDirectKeySignature(sig)
	case openpgp.PlannedKeyRevocation:
		verr = pk.VerifyRevocationSignature(sig)
	default:
		return ownf("the signature is of a kind that an adoption does not make")
	}
	if verr != nil {
		return fmt.Errorf("the library refuses it: %w", verr)
	}
	if byte(sig.SigType) != want.Type || sig.Hash != crypto.SHA384 || !sig.CreationTime.Equal(want.Created) || !bytes.Equal(sig.IssuerFingerprint, pk.Fingerprint) {
		return ownf("its type, hash, time or issuer is not what the plan says")
	}
	if want.HasReason && (sig.RevocationReason == nil || byte(*sig.RevocationReason) != want.Reason.Code || sig.RevocationReasonText != want.Reason.Text) {
		return ownf("its reason is not what the plan says")
	}
	return nil
}

// certificate is step e: the certificate is merged, read back and compared with the plan.
func (m *adoptMaker) certificate(ctx context.Context) (*AdoptionMade, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var cert []byte
	if err := guardMake("merge", func() (e error) { cert, e = openpgp.MergeAdoptionExport(m.v.fk, m.ext); return e }); err != nil {
		return nil, ownErr(err, "the certificate was not merged")
	}
	sum := sha256.Sum256(cert)
	rk, err := readBackCertificateJustMade(cert)
	if err != nil {
		return nil, err
	}
	if err := m.compareCertificate(rk); err != nil {
		return nil, err
	}
	if err := m.libraryReads(cert); err != nil {
		return nil, err
	}
	armoured, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		return nil, ownErr(err, "the armoured form was not made")
	}
	if err := armourReadsBack(armoured, cert); err != nil {
		return nil, err
	}
	a := m.v.plan.Adoption
	return &AdoptionMade{
		Label: m.in.Label, Fingerprint: a.Fingerprint,
		Certificate: cert, Armoured: armoured, CertificateSHA256: hex.EncodeToString(sum[:]),
		Signatures: slices.Clone(m.made), Revocations: slices.Clone(m.revs),
		Journal: m.tap.signatures.read(), Record: m.v.root,
		Checked: []string{CheckedAdoptedKeyFile, CheckedAdoptionSignatures, CheckedAdoptionRevocations, CheckedAdoptedCertificate},
	}, nil
}

// readBackCertificateJustMade reads a certificate that THIS process made a moment ago with the reader that a later
// ceremony uses, against the SHA-256 of those same bytes. That digest comes from the bytes themselves and so proves
// nothing about completeness or freshness: what the read proves is only that every packet in the certificate is one
// that the primary signed and that the reader would write in this form. That nothing is MISSING (a user ID that
// should be live, a revocation, a newer signature) is proved by [adoptMaker.compareCertificate], which holds the result to
// the plan. This helper is for the certificate just made and for no other: a kept certificate, read at a later
// ceremony, must always get its digest from the newest record of the bundle's history ([openpgp.HeldDigest]), never
// from its own bytes.
func readBackCertificateJustMade(cert []byte) (*openpgp.ForeignKey, error) {
	sum := sha256.Sum256(cert)
	held, err := openpgp.ParseHeldDigest(hex.EncodeToString(sum[:]))
	if err != nil {
		return nil, ownErr(err, "the digest of the certificate is refused")
	}
	var rk *openpgp.ForeignKey
	if err := guardMake("reader", func() (e error) { rk, e = openpgp.ReadForeignCertificate(cert, held); return e }); err != nil {
		return nil, ownErr(err, "the certificate does not read back as a later ceremony reads it")
	}
	return rk, nil
}

// compareCertificate holds the certificate that the reader read back to the plan: the fingerprint and the creation
// time, the end of the key, the live and the retired user IDs, the primary one, and the subkeys, which stay as they
// were. It names what differs and shows no user ID.
func (m *adoptMaker) compareCertificate(rk *openpgp.ForeignKey) error {
	p, a, built := m.v.plan, m.v.plan.Adoption, m.v.built
	bad := func(what string) error {
		return ownf("the certificate that was made is not what the plan says: %s", what)
	}
	end := built.params.ExpiresAt
	if rk.Primary.Fingerprint != a.Fingerprint || !rk.Primary.Created.Equal(m.v.created) || rk.Primary.Revoked {
		return bad("the fingerprint, the creation time or the revocation of the key")
	}
	b := rk.SigningBasis()
	if b.Revoked || !b.ExpiryAny || !b.ExpiryAgree || !b.ExpiryEarliest.Equal(end) {
		return bad("the end of the key, or the sources of it do not agree")
	}
	if b.DirectHave != a.DirectKey || (b.DirectHave && (!b.DirectEnd.Equal(end) || b.DirectWeak)) {
		return bad("the direct-key signature")
	}
	live, retired := map[string]bool{}, map[string]bool{}
	primary := ""
	for _, u := range a.UserIDs {
		if u.Action == actionRetire {
			retired[u.SHA256] = true
		} else {
			live[u.SHA256] = true
		}
		if u.Primary {
			primary = u.SHA256
		}
	}
	nLive, nRetired := 0, 0
	for _, u := range b.UserIDs {
		d := digestHex([]byte(u.Text))
		if u.Revoked {
			nRetired++
			continue
		}
		nLive++
		if !live[d] || u.Weak || !u.Signed.Equal(p.Time) || !u.KeyExpires.Equal(end) || u.IsPrimary != (d == primary) {
			return bad("a live user ID, its signature, its end or the primary mark")
		}
	}
	if nLive != len(live) || nRetired != len(retired)+int(a.Counts.UserIDsRevoked) || b.PrimaryFlagged != 1 {
		return bad("the number of live or retired user IDs, or of primary marks")
	}
	for _, u := range b.UserIDs {
		if retired[digestHex([]byte(u.Text))] && !u.Revoked {
			return bad("a user ID that the plan retires is not revoked")
		}
	}
	return sameSubkeys(m.v.fk, rk, a)
}

// sameSubkeys holds the subkeys of the new certificate to those of the export that it was made from: the same
// ones, found by their fingerprints, with the same bindings, ends and revocations, and the number and the
// fingerprints that the plan lists.
func sameSubkeys(old, now *openpgp.ForeignKey, a *Adoption) error {
	bad := func() error {
		return ownf("the certificate that was made is not what the plan says: the subkeys are not as they were")
	}
	before := map[string]openpgp.ForeignSubkey{}
	for _, s := range old.Subkeys {
		if s.InCertificate {
			before[s.Fingerprint] = s
		}
	}
	if len(before) != len(now.Subkeys) || len(before) != len(a.Subkeys) {
		return bad()
	}
	for _, p := range a.Subkeys {
		if _, ok := before[p.Fingerprint]; !ok {
			return bad()
		}
	}
	for _, n := range now.Subkeys {
		s, ok := before[n.Fingerprint]
		if !ok || !n.InCertificate || n.Algorithm.String() != s.Algorithm.String() || n.Bound != s.Bound || n.WeakHash != s.WeakHash ||
			!n.BoundAt.Equal(s.BoundAt) || n.Flags != s.Flags || !n.Expires.Equal(s.Expires) || n.Revoked != s.Revoked {
			return bad()
		}
	}
	for _, p := range a.Subkeys {
		if before[p.Fingerprint].Revoked != p.Revoked {
			return bad()
		}
	}
	return nil
}

// libraryReads has go-crypto read the certificate as a keyring: one entity, the fingerprint, a self-signature of
// each live user ID that ends the key when the plan says, and a revocation on each user ID that the plan retires.
func (m *adoptMaker) libraryReads(cert []byte) error {
	bad := func(what string) error {
		return ownf("the library does not read the certificate as the plan says: %s", what)
	}
	ents, err := pgp.ReadKeyRing(bytes.NewReader(cert))
	if err != nil || len(ents) != 1 {
		return bad("it is not one key")
	}
	e := ents[0]
	a := m.v.plan.Adoption
	if hex.EncodeToString(e.PrimaryKey.Fingerprint) != a.Fingerprint {
		return bad("the fingerprint")
	}
	state := map[string]string{}
	for _, u := range a.UserIDs {
		state[u.SHA256] = u.Action
	}
	end := m.v.built.params.ExpiresAt
	live := 0
	for name, id := range e.Identities {
		switch state[digestHex([]byte(name))] {
		case actionKeep, actionAdd:
			s := id.SelfSignature
			if s == nil || s.KeyLifetimeSecs == nil || len(id.Revocations) != 0 ||
				!e.PrimaryKey.CreationTime.Add(time.Duration(*s.KeyLifetimeSecs)*time.Second).Equal(end) {
				return bad("a live user ID or the end of the key")
			}
			live++
		case actionRetire:
			if len(id.Revocations) == 0 {
				return bad("a retired user ID is not revoked")
			}
		}
	}
	want := 0
	for _, u := range a.UserIDs {
		if u.Action != actionRetire {
			want++
		}
	}
	if live != want {
		return bad("the number of live user IDs")
	}
	return nil
}

// armourReadsBack reads the armoured form as go-crypto reads it and holds its packets to the certificate, byte for byte.
// That reader checks no checksum, skips text before the block and ignores what follows it, so it says that the packets
// are the certificate's and nothing about the file; a file that is written to disk is held to the exact bytes of the
// armour writer by [CheckAdoptedSet].
func armourReadsBack(armoured, cert []byte) error {
	blk, err := armor.Decode(bytes.NewReader(armoured))
	if err != nil || blk.Type != "PGP PUBLIC KEY BLOCK" {
		return ownf("the armoured form is not read as a public key block")
	}
	body, err := io.ReadAll(blk.Body)
	if err != nil || !bytes.Equal(body, cert) {
		return ownf("the armoured form does not hold the packets of the certificate")
	}
	return nil
}

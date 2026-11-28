package ceremony

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/openpgp"
)

// revocationFault judges one revocation file of a copy of the key directory, as the restore check does, and says in plain words
// what is wrong with it, or "" when nothing is. packet is what the file holds, wantDigest the digest that root.json records
// for the reason, and the reason is the one that the name of the file says. The judgment is: the digest is the recorded one,
// the packet carries the reason of its name, and it is one revocation signature of the primary pk, which the library verifies
// as the make step of an adoption does ([verifyWithLibrary]).
func revocationFault(what string, pk *packet.PublicKey, pkt []byte, reason, wantDigest string) string {
	sum := sha256.Sum256(pkt)
	if hex.EncodeToString(sum[:]) != wantDigest {
		return what + " is not the revocation whose digest the bundle holds"
	}
	if err := checkRevocationOfKey(pk, pkt, reason); err != nil {
		return what + " " + err.Error()
	}
	return ""
}

// checkRevocationOfKey holds a signature packet to being exactly one revocation of the primary pk, made by pk, with the
// reason that the name of its file says. The creation time is not known to the caller, so it is taken from the packet and the
// rest is held to what a revocation of this kind is: the library verifies the signature over the key, and the type, the hash,
// the issuer and the reason are checked by [verifyWithLibrary].
func checkRevocationOfKey(pk *packet.PublicKey, pkt []byte, reasonWord string) error {
	r := bytes.NewReader(pkt)
	p, err := packet.Read(r)
	if err != nil {
		return ownf("is not one signature packet")
	}
	sig, ok := p.(*packet.Signature)
	if !ok || r.Len() != 0 {
		return ownf("is not one signature packet")
	}
	reason, ok := reasonOf(reasonWord)
	if !ok {
		return ownf("is for a reason that a revocation does not have")
	}
	if sig.SigType != packet.SigTypeKeyRevocation {
		return ownf("is not a revocation of the key")
	}
	if sig.RevocationReason == nil || byte(*sig.RevocationReason) != reason.Code || sig.RevocationReasonText != reason.Text {
		return ownf("does not carry the reason that its name says")
	}
	want := openpgp.PlannedSignature{Kind: openpgp.PlannedKeyRevocation, Type: byte(packet.SigTypeKeyRevocation), Created: sig.CreationTime, Reason: reason, HasReason: true}
	if err := verifyWithLibrary(pk, pkt, want); err != nil {
		return ownf("is not a revocation of this key that its primary signed")
	}
	return nil
}

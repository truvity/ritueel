package personalstate

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// certificateOf makes the certificate of a key whose user ID signature says that the key ends after life, or never when life is 0,
// and returns it with its digest, as the record would hold it.
func certificateOf(t *testing.T, life time.Duration) (cert []byte, digest string, k *exporttest.Key) {
	t.Helper()
	k = exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}, EndsAfter: life})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	cert = fk.Certificate()
	sum := sha256.Sum256(cert)
	return cert, hex.EncodeToString(sum[:]), k
}

// A certificate that states no end gives a state with no end, and not an end in the year 1; one that states an end gives it.
func TestACertificateThatStatesNoEndGivesNoEnd(t *testing.T) {
	const year = 365 * 24 * time.Hour
	for name, c := range map[string]struct {
		life   time.Duration
		hasEnd bool
	}{"no end": {0, false}, "an end": {year, true}} {
		t.Run(name, func(t *testing.T) {
			cert, digest, k := certificateOf(t, c.life)
			st := &State{Fingerprint: k.Fingerprint, Created: k.Created}
			if err := st.readCertificate(cert, digest); err != nil {
				t.Fatalf("readCertificate: %v", err)
			}
			if st.HasEnd != c.hasEnd {
				t.Errorf("HasEnd %v, End %v", st.HasEnd, st.End)
			}
			if !c.hasEnd && !st.End.IsZero() {
				t.Errorf("End %v for a certificate with no end", st.End)
			}
			if c.hasEnd && !st.End.Equal(k.Created.Add(year)) {
				t.Errorf("End %v", st.End)
			}
		})
	}
}

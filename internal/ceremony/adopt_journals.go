package ceremony

import (
	"bytes"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// CheckAdoptionJournals judges the two journals of an adoption as they were read back from their files, against what
// [MakeAdoption] returned and the plan that was run. Both journals hold whole lines. The journal of births is empty:
// no key is born in an adoption. The journal of signatures holds exactly the made signatures, in order and nothing
// more: for each, the number, the kind and the subject of the entry of the plan, the fingerprint of the key and the
// digest of the signature, and the lines are those that the make step wrote, byte for byte. The error is an
// [*ArtifactError].
func CheckAdoptionJournals(p *PlanOut, made *AdoptionMade, births, signatures JournalRead) error {
	const art = "journals"
	bad := func(member, format string, args ...any) error { return artifactErr(art, member, format, args...) }
	if !p.Adopts() || p.SHA256 == "" || made == nil {
		return bad("plan", "is not the plan of an adoption, or nothing was made")
	}
	if len(births.Partial) != 0 || len(signatures.Partial) != 0 {
		return bad("journal", "ends in a half line")
	}
	if len(births.Lines) != 0 {
		return bad("births.jsonl", "holds %d lines, and an adoption gives birth to no key", len(births.Lines))
	}
	n := len(p.AdoptSignatures)
	if len(made.Signatures) != n || len(signatures.Lines) != n || len(made.Journal.Lines) != n {
		return bad("signatures.jsonl", "does not hold one line for each of the %d signatures that were made", n)
	}
	for i, raw := range signatures.Lines {
		l, err := files.ReadSignatureLine(raw)
		if err != nil {
			return artifactCause(art, "signatures.jsonl", err, "the line %d is not a line of the form that ritueel writes", i+1)
		}
		s, m := p.AdoptSignatures[i], made.Signatures[i]
		if m.N != int64(i)+1 || m.N != s.N || m.Kind != s.Kind || m.Subject != s.Subject || m.Key != p.Adoption.Fingerprint {
			return bad("signatures.jsonl", "the signature %d that was made is not the one that the plan lists at that place", i+1)
		}
		if l.N != m.N || l.Kind != m.Kind || l.Key != m.Key || l.SignatureSHA256 != m.SignatureSHA256 || !isPin(m.SignatureSHA256) {
			return bad("signatures.jsonl", "the line %d is not the signature that was made", i+1)
		}
		if !bytes.Equal(raw, made.Journal.Lines[i]) {
			return bad("signatures.jsonl", "the line %d is not the line that was written", i+1)
		}
	}
	return nil
}

package openpgp

// The functions below are visible to the tests of the package that stand outside it. They change an
// extension in the ways that a caller of the package cannot (its fields are unexported), so that the merge of
// an adoption can be shown to refuse a dropped, swapped or foreign addition.

// ExtensionWithout returns a copy of the extension with the addition at place i dropped.
func ExtensionWithout(e *Extension, i int) *Extension {
	c := *e
	c.additions = append(append([]Addition(nil), e.additions[:i]...), e.additions[i+1:]...)
	return &c
}

// ExtensionSwapped returns a copy of the extension with the additions at places i and j exchanged.
func ExtensionSwapped(e *Extension, i, j int) *Extension {
	c := *e
	c.additions = append([]Addition(nil), e.additions...)
	c.additions[i], c.additions[j] = c.additions[j], c.additions[i]
	return &c
}

// ExtensionReplaced returns a copy of the extension with the addition at place i replaced by a.
func ExtensionReplaced(e *Extension, i int, a Addition) *Extension {
	c := *e
	c.additions = append([]Addition(nil), e.additions...)
	c.additions[i] = a
	return &c
}

// MergeLoose merges single additions into a kept certificate, with no plan: the merge that later ceremonies
// will get a plan-bound form of. It is for the tests of the places, the checks and the refusals of the merge.
func MergeLoose(cert []byte, digest HeldDigest, adds ...Addition) ([]byte, error) {
	k, err := ReadForeignCertificate(cert, digest)
	if err != nil {
		return nil, err
	}
	return mergeInto(k, adds, nil)
}

// MergeLooseExport is MergeLoose for the certificate that the export wrote.
func MergeLooseExport(k *ForeignKey, adds ...Addition) ([]byte, error) {
	r, err := readExportCertificate(k)
	if err != nil {
		return nil, err
	}
	return mergeInto(r, adds, nil)
}

// ExtensionAppended returns a copy of the extension with the addition a put at its end.
func ExtensionAppended(e *Extension, a Addition) *Extension {
	c := *e
	c.additions = append(append([]Addition(nil), e.additions...), a)
	return &c
}

// ExtensionSizeBounds returns, for each addition of the extension, the bound that the planning used for the
// size of its packet: the packets of a new user ID counted with its user ID packet.
func ExtensionSizeBounds(e *Extension) []int {
	var out []int
	for _, st := range e.plan.steps {
		if st.Kind == PlannedKeyRevocation || st.Kind == PlannedSubkeyRevocation {
			continue
		}
		n := sigPacketBound(st.spec, e.plan.algo)
		if st.NewUserID {
			n += len(header(tagUserID, len(st.text))) + len(st.text)
		}
		out = append(out, n)
	}
	return out
}

// SnapshotCounts returns the counts that the snapshot keeps for the limits of the reader: the signatures of the key
// itself, the packets and the bytes of the certificate, the signatures of each user ID and of each subkey.
func SnapshotCounts(k *ForeignKey) (keySigs, packets, size int, users, subkeys []int) {
	for _, u := range k.snap.users {
		users = append(users, u.sigs)
	}
	for _, s := range k.snap.subkeys {
		subkeys = append(subkeys, s.sigs)
	}
	return k.snap.keySigs, k.snap.packets, k.snap.size, users, subkeys
}

// SnapshotHashed is the charge against the hashing budget that the snapshot of the key holds.
func SnapshotHashed(k *ForeignKey) int64 { return k.snap.hashed }

// SetSnapshotHashed sets that charge, to put a key near the budget without hashing half a gigabyte.
func SetSnapshotHashed(k *ForeignKey, n int64) { k.snap.hashed = n }

// PlannedHashCharge is what the planning adds to the charge for the signatures that are merged.
func PlannedHashCharge(p *AdoptionPlan) int64 {
	var n int64
	for _, st := range p.steps {
		if st.Kind != PlannedKeyRevocation && st.Kind != PlannedSubkeyRevocation {
			n += 2 * int64(len(st.tbs))
		}
	}
	return n
}

// ReaderHashCharge is what the reader itself charged against the budget when it read the certificate.
func ReaderHashCharge(cert []byte) (int64, error) {
	w, err := walkForeign(cert, true)
	if err != nil {
		return 0, err
	}
	v, err := newForeignVerifier(w)
	if err != nil {
		return 0, err
	}
	out := &fkOutput{}
	v.keyLevel(w, out)
	v.components(w, out)
	v.subkeys(w, out)
	return v.hashed, v.err
}

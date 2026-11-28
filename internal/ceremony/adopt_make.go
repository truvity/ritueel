package ceremony

// confirmsPlan holds a confirmation to the digest of the plan as the run of a plan does: the whole digest exactly, or the
// first [typedLength] characters of it in either case, which a person types.
func confirmsPlan(confirmed, digest string) bool {
	if len(confirmed) == len(digest) {
		return confirmed == digest
	}
	return typedMatches(confirmed, digest)
}

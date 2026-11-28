package ceremony

// VerifiedWiped says whether the verified plan was wiped.
func VerifiedWiped(v *VerifiedAdoption) bool { return v.fk.Wiped() }

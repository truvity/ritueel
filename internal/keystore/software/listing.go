package software

import (
	"slices"
	"strings"
)

// RevocationFile is one revocation file of the key directory, by what its name says.
type RevocationFile struct {
	// Label is the label of the key, one upper-case letter.
	Label string
	// Reason is one of the four reasons of a revocation.
	Reason string
	// Encrypted is true for the name of a file of the passphrase mode, and false for the name of a file of a test root.
	Encrypted bool
}

// RevocationFiles lists the revocation files that the key directory holds, by their names and nothing else: a name that is
// not the name of a revocation file of either mode is not listed, and no file is opened. The list is in the order of the
// names. It is for a check of a copy of the key directory, which must tell a file that nothing lists from one that is
// listed. It changes nothing, and works in a folder that cannot be written.
func (s *Store) RevocationFiles() ([]RevocationFile, error) {
	if s == nil {
		return nil, refuse(ErrParams, "the store was not made by Open")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.begin(); err != nil {
		return nil, err
	}
	names, err := s.keyFileNames()
	if err != nil {
		return nil, err
	}
	var out []RevocationFile
	for name, mode := range names {
		for _, r := range reasons {
			if name == fileName(mode, name[:1], FileRevocation, r.Text) {
				out = append(out, RevocationFile{Label: name[:1], Reason: r.Text, Encrypted: mode == ModePassphrase})
			}
		}
	}
	slices.SortFunc(out, func(a, b RevocationFile) int {
		if c := strings.Compare(a.Label, b.Label); c != 0 {
			return c
		}
		if c := strings.Compare(a.Reason, b.Reason); c != 0 {
			return c
		}
		if a.Encrypted != b.Encrypted {
			if a.Encrypted {
				return -1
			}
			return 1
		}
		return 0
	})
	return out, nil
}

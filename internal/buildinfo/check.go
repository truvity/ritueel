package buildinfo

import (
	"errors"
	"strings"
)

// MaxVersionBytes is the most bytes of the version of a program in a plan or a report.
const MaxVersionBytes = 128

// Check judges the member ritueel of a plan or of a report: a version of plain characters, a system and architecture as
// "<system>/<architecture>" of lower-case letters and digits, and a SHA-256 digest of 64 lower-case hexadecimal characters. It is
// the one rule for the member in every file that holds it.
func (p Program) Check() error {
	if p.Version == "" || len(p.Version) > MaxVersionBytes {
		return errors.New("the version is empty or too long")
	}
	for i := 0; i < len(p.Version); i++ {
		c := p.Version[i]
		plain := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == '_' || c == '+'
		if !plain {
			return errors.New("the version has a character beyond letters, digits and . - _ +")
		}
	}
	system, arch, ok := strings.Cut(p.OSArch, "/")
	if !ok || !lowerWord(system) || !lowerWord(arch) {
		return errors.New("os_arch is not <system>/<architecture>")
	}
	if !isDigest(p.SHA256) {
		return errors.New("sha256 is not a SHA-256 digest")
	}
	return nil
}

// lowerWord reports whether s is 1 to 32 lower-case letters and digits.
func lowerWord(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// isDigest reports whether s is 64 lower-case hexadecimal characters.
func isDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

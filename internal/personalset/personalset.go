package personalset

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/strictjson"
)

// The extensions of the two files of a personal set.
const (
	CertificateExt = ".pgp"
	ArmouredExt    = ".asc"
)

// maxArmoured is the most bytes of the armoured form of the largest certificate that the reader takes: base64 with a line feed
// after each 64 characters, and the head, the checksum and the end lines.
const maxArmoured = (openpgp.MaxForeignKeyBytes/3+1)*4 + (openpgp.MaxForeignKeyBytes/48 + 1) + 256

// Error is a personal set that is not what it must be: where (a file of the set, or "" for the folder) and what is wrong, in
// plain words. A fault that is not a refusal (the disk, the context) is returned as it is and is not an Error. The cause,
// when there is one, is reachable with errors.Is and errors.As and is not part of the text.
type Error struct {
	// Member is the name of the file at fault, or "" when the fault is the folder or the set as a whole.
	Member string
	// Reason says what is wrong.
	Reason string
	err    error
}

// Error says where and what.
func (e *Error) Error() string {
	if e.Member == "" {
		return "personal trust set: " + e.Reason
	}
	return "personal trust set: " + e.Member + ": " + e.Reason
}

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.err }

func refuse(member string, cause error, reason string) *Error {
	return &Error{Member: member, Reason: reason, err: cause}
}

// SetName is the name of the folder of the set with the trust number sequence and the certificate with the digest: the number,
// a hyphen and the first eight characters of the digest. It is the spelling of internal/trustset.SetName, which a test of
// that package holds this one to; "" is returned for a number outside 1 to 2^53-1 (the range that the trust set's own SetName takes)
// or a digest that is not 64 lower-case hexadecimal digits.
func SetName(sequence int64, certSHA256 string) string {
	if sequence < 1 || sequence > strictjson.MaxSafeInt || !isLowerHex(certSHA256, 64) {
		return ""
	}
	return strconv.FormatInt(sequence, 10) + "-" + certSHA256[:8]
}

// SetNumber is the trust number of a set that is spelled as [SetName] spells it: the number in plain decimal digits (1 to 2^53-1, no sign and no leading
// zero), a hyphen and eight lower-case hexadecimal digits, and nothing else. ok is false for any other name.
func SetNumber(name string) (number int64, ok bool) {
	digits, tail, found := strings.Cut(name, "-")
	if !found || !isLowerHex(tail, 8) || digits == "" || len(digits) > 16 || digits[0] == '0' {
		return 0, false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n < 1 || n > strictjson.MaxSafeInt {
		return 0, false
	}
	return n, true
}

// Shape says whether the entries of a folder are the two files of a personal set by name: exactly two, <fingerprint>.asc and
// <fingerprint>.pgp, with one fingerprint of 40 lower-case hexadecimal digits. It returns the fingerprint. It looks at names
// and nothing else: the kind of each entry and the bytes are judged by [Check].
func Shape(ents []fs.DirEntry) (fingerprint string, ok bool) {
	if len(ents) != 2 {
		return "", false
	}
	a, p := ents[0].Name(), ents[1].Name()
	if len(a) != 44 || len(p) != 44 || a[:40] != p[:40] || a[40:] != ArmouredExt || p[40:] != CertificateExt || !isLowerHex(a[:40], 40) {
		return "", false
	}
	return a[:40], true
}

// PersonalNames says whether the entries of a folder are named as files of a personal set are, whole or not: at least one entry, and each is <fingerprint>.asc or
// <fingerprint>.pgp with a fingerprint of 40 lower-case hexadecimal digits. It looks at names and nothing else. A set that a stopped run of a change left (a closed
// set) may hold one file only, and a reader that is asked for a root list tells such a set from a company set by this.
func PersonalNames(ents []fs.DirEntry) bool {
	if len(ents) == 0 {
		return false
	}
	for _, e := range ents {
		n := e.Name()
		if len(n) != 44 || !isLowerHex(n[:40], 40) || (n[40:] != ArmouredExt && n[40:] != CertificateExt) {
			return false
		}
	}
	return true
}

// Check judges the personal set that stands in the folder dir of the bundle that fsys reads, whose last element must be
// [SetName] of the trust number sequence and certSHA256, the digest that the caller holds for the certificate. It returns the
// fingerprint that the set holds. It reads only, and judges in this order: the digest and the name of the folder; the entries
// (exactly the two files, each a plain file and no link or folder); their sizes, before a byte is read; the certificate read
// with [openpgp.ReadForeignCertificate] against certSHA256, which has the fingerprint of the names; and the armoured form,
// which equals what [openpgp.ArmourPublicKey] writes for it. A refusal is an [*Error].
func Check(fsys fsx.FS, dir string, sequence int64, certSHA256 string) (fingerprint string, err error) {
	ents, err := fsx.ReadDir(fsys, dir)
	if err != nil {
		if fileRefusal(err) {
			return "", refuse("", err, "the folder "+fileWords(err))
		}
		return "", err
	}
	return Judge(dir, ents, func(name string) ([]byte, error) { return fsx.ReadFile(fsys, dir+"/"+name) }, sequence, certSHA256)
}

// Judge is [Check] for a caller that has listed the folder and reads the files itself, so that it can count what it reads: ents
// are the entries of the folder dir, and read gives the bytes of one file of it by its name, with the errors of package fsx for
// a file that is not there, a link, a file that is not plain or one that is too large.
func Judge(dir string, ents []fs.DirEntry, read func(name string) ([]byte, error), sequence int64, certSHA256 string) (fingerprint string, err error) {
	held, err := openpgp.ParseHeldDigest(certSHA256)
	if err != nil || sequence < 1 {
		return "", refuse("", err, "the digest of the certificate or the trust number is not in its form")
	}
	if path.Base(dir) != SetName(sequence, certSHA256) {
		return "", refuse("", nil, "the name of the folder is not the trust number and the first eight characters of the digest of the certificate")
	}
	fp, ok := Shape(ents)
	if !ok {
		return "", refuse("", nil, "the folder does not hold exactly one .asc and one .pgp file with the same fingerprint, and nothing else")
	}
	pgp, asc := fp+CertificateExt, fp+ArmouredExt
	for i, name := range []string{asc, pgp} {
		e := ents[i]
		switch {
		case e.Type()&fs.ModeSymlink != 0:
			return "", refuse(name, nil, "is a link, which is not followed")
		case !e.Type().IsRegular():
			return "", refuse(name, nil, "is not a plain file")
		}
		limit := int64(openpgp.MaxForeignKeyBytes)
		if name == asc {
			limit = maxArmoured
		}
		if info, ierr := e.Info(); ierr != nil {
			return "", ierr
		} else if info.Size() > limit {
			return "", refuse(name, nil, "is longer than a certificate may be")
		}
	}
	cert, err := readFile(read, pgp)
	if err != nil {
		return "", err
	}
	armoured, err := readFile(read, asc)
	if err != nil {
		return "", err
	}
	key, err := openpgp.ReadForeignCertificate(cert, held)
	if err != nil {
		switch {
		case errors.Is(err, openpgp.ErrAdoptedCertificate):
			return "", refuse(pgp, err, "is not the certificate that the record holds")
		case errors.Is(err, openpgp.ErrForeignLimit):
			return "", refuse(pgp, err, "is longer than a certificate may be")
		}
		return "", refuse(pgp, err, "is not a certificate of the form that ritueel writes")
	}
	if key.Primary.Fingerprint != fp {
		return "", refuse(pgp, nil, "is the certificate of another key than the one in the names")
	}
	want, err := openpgp.ArmourPublicKey(cert)
	if err != nil {
		return "", refuse(asc, err, "cannot be made from the certificate")
	}
	if !bytes.Equal(armoured, want) {
		return "", refuse(asc, nil, "is not exactly the armoured form of the certificate")
	}
	return fp, nil
}

func readFile(read func(name string) ([]byte, error), name string) ([]byte, error) {
	b, err := read(name)
	if err != nil {
		if fileRefusal(err) {
			return nil, refuse(name, err, fileWords(err))
		}
		return nil, err
	}
	return b, nil
}

// fileRefusal says that the error of a read is about the file and not about the disk.
func fileRefusal(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fsx.ErrLink) || errors.Is(err, fsx.ErrNotRegular) ||
		errors.Is(err, fsx.ErrTooLarge) || errors.Is(err, fsx.ErrTooMany)
}

// fileWords says in plain words why a file or a folder could not be read.
func fileWords(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "is not there"
	case errors.Is(err, fsx.ErrLink):
		return "is a link, which is not followed"
	case errors.Is(err, fsx.ErrNotRegular):
		return "is not a plain file"
	}
	return "is too large to be read"
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

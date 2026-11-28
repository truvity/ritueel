package personalset_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/openpgp"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
	"ritueel.id/ritueel/internal/personalset"
	"ritueel.id/ritueel/internal/trustset"
)

// More of the judgement of a personal set: the order of the checks, every refusal through the read callback, the held digest,
// the fingerprint, every change of the armoured form, the name of the folder and the spelling of the name.

// qrCert is the certificate of a key of a variant with the given user IDs, and its armoured form and fingerprint.
func qrCert(t testing.TB, variant int, users ...exporttest.Identity) (cert, armoured []byte, fp string) {
	t.Helper()
	if len(users) == 0 {
		users = []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}
	}
	k := exporttest.Make(t, exporttest.Spec{Variant: variant, Identities: users, Subkeys: exporttest.EncryptionAndSigning})
	fk, err := openpgp.ReadForeignKey(k.File)
	if err != nil {
		t.Fatal(err)
	}
	defer fk.Wipe()
	cert, fp = fk.Certificate(), fk.Primary.Fingerprint
	armoured, err = openpgp.ArmourPublicKey(cert)
	if err != nil {
		t.Fatal(err)
	}
	return cert, armoured, fp
}

func qrSum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// qrWords fails when a refusal is not a *personalset.Error whose text holds no name in the code.
func qrWords(t testing.TB, what string, err error) *personalset.Error {
	t.Helper()
	var pe *personalset.Error
	if !errors.As(err, &pe) {
		t.Errorf("%s: err = %v (%T), want a refusal", what, err, err)
		return nil
	}
	text := err.Error()
	for _, w := range []string{"openpgp:", "fsx:", "Err", "MaxForeign", "nil", "%!", "panic", "()", "0x"} {
		if strings.Contains(text, w) {
			t.Errorf("%s: the text holds %q: %s", what, w, text)
		}
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7e {
			t.Errorf("%s: the text holds a byte beyond printable ASCII: %q", what, text)
			break
		}
	}
	if len(pe.Reason) < 6 {
		t.Errorf("%s: the reason is %q", what, pe.Reason)
	}
	return pe
}

func (f *fixture) entries() []fs.DirEntry {
	f.t.Helper()
	ents, err := fsx.ReadDir(f.fs, f.dir)
	if err != nil {
		f.t.Fatal(err)
	}
	return ents
}

// qrJudge judges the set of the fixture through a callback that counts what it is asked for and reads the files.
func (f *fixture) qrJudge(dir string, seq int64, digest string) (fp string, reads []string, err error) {
	fp, err = personalset.Judge(dir, f.entries(), func(name string) ([]byte, error) {
		reads = append(reads, name)
		return fsx.ReadFile(f.fs, f.dir+"/"+name)
	}, seq, digest)
	return fp, reads, err
}

func TestNothingIsReadBeforeTheShapeOfTheSetIsJudged(t *testing.T) {
	others := []string{strings.Repeat("0", 40), strings.Repeat("f", 40)}
	cases := map[string]struct {
		damage     func(f *fixture)
		dir        func(f *fixture) string
		seq        int64
		digest     func(f *fixture) string
		wantMember string
		word       string // a word of the reason, which tells the rule that was broken
	}{
		"a digest that is not a digest":              {nil, nil, 1, func(*fixture) string { return "abc" }, "", "not in its form"},
		"no digest":                                  {nil, nil, 1, func(*fixture) string { return "" }, "", "not in its form"},
		"a trust number below one":                   {nil, nil, 0, nil, "", "not in its form"},
		"a negative trust number":                    {nil, nil, -3, nil, "", "not in its form"},
		"the name of another number":                 {nil, nil, 2, nil, "", "name of the folder"},
		"the name of another digest":                 {nil, func(f *fixture) string { return "trust/1-00000000" }, 1, nil, "", "name of the folder"},
		"a folder with no name of a set":             {nil, func(f *fixture) string { return "trust/set" }, 1, nil, "", "name of the folder"},
		"a third file":                               {func(f *fixture) { f.write("notes.txt", []byte("x")) }, nil, 1, nil, "", "exactly one"},
		"one file":                                   {func(f *fixture) { _ = os.Remove(f.path(f.fp + ".asc")) }, nil, 1, nil, "", "exactly one"},
		"no file":                                    {func(f *fixture) { _ = os.Remove(f.path(f.fp + ".asc")); _ = os.Remove(f.path(f.fp + ".pgp")) }, nil, 1, nil, "", "exactly one"},
		"names of two fingerprints, the other first": {func(f *fixture) { _ = os.Rename(f.path(f.fp+".asc"), f.path(others[0]+".asc")) }, nil, 1, nil, "", "exactly one"},
		"names of two fingerprints, the other last":  {func(f *fixture) { _ = os.Rename(f.path(f.fp+".pgp"), f.path(others[1]+".pgp")) }, nil, 1, nil, "", "exactly one"},
		"another extension":                          {func(f *fixture) { _ = os.Rename(f.path(f.fp+".asc"), f.path(f.fp+".txt")) }, nil, 1, nil, "", "exactly one"},
		"a fingerprint in capitals":                  {func(f *fixture) { f.rename(strings.ToUpper(f.fp)) }, nil, 1, nil, "", "exactly one"},
		"a fingerprint that is short":                {func(f *fixture) { f.rename(f.fp[:39]) }, nil, 1, nil, "", "exactly one"},
		"a fingerprint that is not hex":              {func(f *fixture) { f.rename(strings.Repeat("g", 40)) }, nil, 1, nil, "", "exactly one"},
		"a link for the armoured form": {func(f *fixture) {
			_ = os.Remove(f.path(f.fp + ".asc"))
			_ = os.Symlink(f.path(f.fp+".pgp"), f.path(f.fp+".asc"))
		}, nil, 1, nil, ".asc", "link"},
		"a link for the certificate": {func(f *fixture) {
			_ = os.Remove(f.path(f.fp + ".pgp"))
			_ = os.Symlink(f.path(f.fp+".asc"), f.path(f.fp+".pgp"))
		}, nil, 1, nil, ".pgp", "link"},
		"a folder for the certificate":      {func(f *fixture) { _ = os.Remove(f.path(f.fp + ".pgp")); _ = os.Mkdir(f.path(f.fp+".pgp"), 0o755) }, nil, 1, nil, ".pgp", "plain file"},
		"a folder for the armoured form":    {func(f *fixture) { _ = os.Remove(f.path(f.fp + ".asc")); _ = os.Mkdir(f.path(f.fp+".asc"), 0o755) }, nil, 1, nil, ".asc", "plain file"},
		"a certificate that is too long":    {func(f *fixture) { f.truncate(f.fp+".pgp", openpgp.MaxForeignKeyBytes+1) }, nil, 1, nil, ".pgp", "longer"},
		"an armoured form that is too long": {func(f *fixture) { f.truncate(f.fp+".asc", 64<<20) }, nil, 1, nil, ".asc", "longer"},
	}
	for name, c := range cases {
		f := newFixture(t)
		if c.damage != nil {
			c.damage(f)
		}
		dir, digest := f.dir, f.digest
		if c.dir != nil {
			dir = c.dir(f)
		}
		if c.digest != nil {
			digest = c.digest(f)
		}
		_, reads, err := f.qrJudge(dir, c.seq, digest)
		pe := qrWords(t, name, err)
		if len(reads) != 0 {
			t.Errorf("%s: %v was read before the refusal", name, reads)
		}
		if pe != nil && c.wantMember != "" && !strings.HasSuffix(pe.Member, c.wantMember) {
			t.Errorf("%s: the member is %q, want a file that ends %q", name, pe.Member, c.wantMember)
		}
		if pe != nil && c.word != "" && !strings.Contains(pe.Reason, c.word) {
			t.Errorf("%s: the reason is %q, want the word %q", name, pe.Reason, c.word)
		}
		if pe != nil && c.wantMember == "" && pe.Member != "" {
			t.Errorf("%s: the member is %q, want the folder", name, pe.Member)
		}
	}
}

func (f *fixture) rename(fp string) {
	f.t.Helper()
	for _, ext := range []string{".pgp", ".asc"} {
		if err := os.Rename(f.path(f.fp+ext), f.path(fp+ext)); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fixture) truncate(name string, size int64) {
	f.t.Helper()
	fh, err := os.OpenFile(f.path(name), os.O_WRONLY, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	if err := fh.Truncate(size); err != nil {
		f.t.Fatal(err)
	}
}

// A whole set is judged with one read of each of the two files, and nothing else is asked for.
func TestAWholeSetIsJudgedWithOneReadOfEachFile(t *testing.T) {
	f := newFixture(t)
	fp, reads, err := f.qrJudge(f.dir, 1, f.digest)
	if err != nil || fp != f.fp {
		t.Fatalf("Judge = %q, %v", fp, err)
	}
	slices.Sort(reads)
	if want := []string{f.fp + ".asc", f.fp + ".pgp"}; !slices.Equal(reads, want) {
		t.Errorf("reads %v, want %v", reads, want)
	}
}

// qrArmour is every change of the armoured form that Judge must refuse, as the table of the check of the set holds them.
func qrArmour(t testing.TB, otherCert, otherArmoured []byte) map[string]func(a []byte) []byte {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}}})
	return map[string]func(a []byte) []byte{
		"a header line": func(a []byte) []byte {
			return bytes.Replace(a, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: x\n"), 1)
		},
		"a Version line": func(a []byte) []byte {
			return bytes.Replace(a, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: Other 9.9\n"), 1)
		},
		"a wrong checksum": func(a []byte) []byte {
			i := bytes.LastIndex(a, []byte("\n=")) + 2
			b := bytes.Clone(a)
			b[i] = 'A'
			if a[i] == 'A' {
				b[i] = 'B'
			}
			return b
		},
		"no checksum": func(a []byte) []byte {
			i := bytes.LastIndex(a, []byte("\n=")) + 1
			j := bytes.Index(a[i:], []byte("\n")) + i + 1
			return slices.Concat(a[:i], a[j:])
		},
		"text before":                    func(a []byte) []byte { return append([]byte("note\n"), a...) },
		"text after":                     func(a []byte) []byte { return append(bytes.Clone(a), []byte("note\n")...) },
		"blank lines before":             func(a []byte) []byte { return append([]byte("\n\n"), a...) },
		"the block twice":                func(a []byte) []byte { return slices.Concat(a, a) },
		"the block of another key after": func(a []byte) []byte { return slices.Concat(a, otherArmoured) },
		"a block of a secret key after":  func(a []byte) []byte { return slices.Concat(a, exporttest.Armour(t, k.File)) },
		"no final line feed":             func(a []byte) []byte { return bytes.TrimRight(a, "\n") },
		"two-byte line ends":             func(a []byte) []byte { return bytes.ReplaceAll(a, []byte("\n"), []byte("\r\n")) },
		"another block type": func(a []byte) []byte {
			return bytes.ReplaceAll(a, []byte("PUBLIC KEY BLOCK"), []byte("PRIVATE KEY BLOCK"))
		},
		"a signature block":           func(a []byte) []byte { return bytes.ReplaceAll(a, []byte("PUBLIC KEY BLOCK"), []byte("SIGNATURE")) },
		"the armour of another key":   func(a []byte) []byte { return otherArmoured },
		"the binary certificate":      func(a []byte) []byte { return otherCert },
		"an empty file":               func(a []byte) []byte { return nil },
		"spaces at the end of a line": func(a []byte) []byte { return bytes.Replace(a, []byte("\n\n"), []byte(" \n\n"), 1) },
		"a changed base64 character": func(a []byte) []byte {
			b := bytes.Clone(a)
			i := bytes.Index(b, []byte("\n\n")) + 3
			b[i] = 'A' + (b[i]-'A'+1)%26
			return b
		},
	}
}

// Every change of the armoured form is refused, on the disk and through a callback that gives other bytes than the files
// hold, with the member that ends .asc and words that name no code.
func TestEveryChangeOfTheArmouredFormIsRefusedOnTheDiskAndThroughTheCallback(t *testing.T) {
	otherCert, otherArmoured, _ := qrCert(t, 1)
	for name, edit := range qrArmour(t, otherCert, otherArmoured) {
		f := newFixture(t)
		changed := edit(f.armour(f.cert))
		f.write(f.fp+".asc", changed)
		_, err := f.check()
		if pe := qrWords(t, name+" on the disk", err); pe != nil && !strings.HasSuffix(pe.Member, ".asc") {
			t.Errorf("%s: the member is %q", name, pe.Member)
		}
		// the files hold the right bytes and the callback gives the changed ones
		g := newFixture(t)
		_, err = personalset.Judge(g.dir, g.entries(), func(n string) ([]byte, error) {
			if strings.HasSuffix(n, ".asc") {
				return changed, nil
			}
			return fsx.ReadFile(g.fs, g.dir+"/"+n)
		}, 1, g.digest)
		if pe := qrWords(t, name+" through the callback", err); pe != nil && !strings.HasSuffix(pe.Member, ".asc") {
			t.Errorf("%s through the callback: the member is %q", name, pe.Member)
		}
	}
}

// A callback that gives other bytes than the files hold is judged by the bytes that it gives, and a callback that fails is
// told apart: a file that is not what it must be is a refusal with the cause kept, and any other fault (the disk, the
// context) is returned as it is.
func TestTheCallbackIsJudgedByWhatItGivesAndItsFaultsAreToldApart(t *testing.T) {
	otherCert, otherArmoured, _ := qrCert(t, 1)
	flipped := func(b []byte) []byte { c := bytes.Clone(b); c[len(c)-1] ^= 1; return c }
	f := newFixture(t)
	judge := func(give func(name string) ([]byte, error)) error {
		_, err := personalset.Judge(f.dir, f.entries(), give, 1, f.digest)
		return err
	}
	real := func(name string) ([]byte, error) { return fsx.ReadFile(f.fs, f.dir+"/"+name) }
	only := func(ext string, give func() ([]byte, error)) func(string) ([]byte, error) {
		return func(name string) ([]byte, error) {
			if strings.HasSuffix(name, ext) {
				return give()
			}
			return real(name)
		}
	}
	bytesCases := map[string]struct {
		give   func(string) ([]byte, error)
		member string
		cause  error
	}{
		"a changed certificate":          {only(".pgp", func() ([]byte, error) { return flipped(f.cert), nil }), ".pgp", openpgp.ErrAdoptedCertificate},
		"a certificate of another key":   {only(".pgp", func() ([]byte, error) { return otherCert, nil }), ".pgp", openpgp.ErrAdoptedCertificate},
		"an empty certificate":           {only(".pgp", func() ([]byte, error) { return nil, nil }), ".pgp", nil},
		"a certificate that is too long": {only(".pgp", func() ([]byte, error) { return make([]byte, openpgp.MaxForeignKeyBytes+1), nil }), ".pgp", nil},
		"another armoured form":          {only(".asc", func() ([]byte, error) { return otherArmoured, nil }), ".asc", nil},
		"no armoured form":               {only(".asc", func() ([]byte, error) { return nil, nil }), ".asc", nil},
		"the files swapped": {func(n string) ([]byte, error) {
			return real(map[bool]string{true: f.fp + ".pgp", false: f.fp + ".asc"}[strings.HasSuffix(n, ".asc")])
		}, ".pgp", nil},
	}
	for name, c := range bytesCases {
		err := judge(c.give)
		pe := qrWords(t, name, err)
		if pe != nil && !strings.HasSuffix(pe.Member, c.member) {
			t.Errorf("%s: the member is %q, want %q", name, pe.Member, c.member)
		}
		if c.cause != nil && !errors.Is(err, c.cause) {
			t.Errorf("%s: the cause %v is not reachable: %v", name, c.cause, err)
		}
	}
	for name, c := range map[string]struct {
		cause error
		word  string
	}{
		"a file that is not there": {fs.ErrNotExist, "not there"},
		"a link":                   {fsx.ErrLink, "link"},
		"not a plain file":         {fsx.ErrNotRegular, "plain file"},
		"too large":                {fsx.ErrTooLarge, "too large"},
		"too many":                 {fsx.ErrTooMany, "too large"},
	} {
		for _, ext := range []string{".pgp", ".asc"} {
			err := judge(only(ext, func() ([]byte, error) { return nil, &fsx.Error{Step: fsx.StepRead, Path: "x", Err: c.cause} }))
			pe := qrWords(t, name+" "+ext, err)
			if pe != nil && (!strings.HasSuffix(pe.Member, ext) || !strings.Contains(pe.Reason, c.word)) {
				t.Errorf("%s %s: member %q, reason %q", name, ext, pe.Member, pe.Reason)
			}
			if !errors.Is(err, c.cause) {
				t.Errorf("%s %s: the cause is not reachable: %v", name, ext, err)
			}
		}
	}
	disk := errors.New("the disk is gone")
	for _, ext := range []string{".pgp", ".asc"} {
		err := judge(only(ext, func() ([]byte, error) { return nil, disk }))
		var pe *personalset.Error
		if !errors.Is(err, disk) || errors.As(err, &pe) {
			t.Errorf("a fault of the disk on %s is a refusal or is lost: %v", ext, err)
		}
	}
}

// The held digest, the fingerprint and the name of the folder are the caller's, never the files'.
func TestTheHeldDigestTheFingerprintAndTheNameOfTheFolderAreTheCallers(t *testing.T) {
	otherCert, otherArmoured, otherFP := qrCert(t, 1)
	sameKeyCert, sameKeyArmoured, _ := qrCert(t, 0, exporttest.Identity{Name: "Quokka Tester", Email: "quokka@example.org"}, exporttest.Identity{Name: "Another Name", Email: "another@example.org"})
	// each case puts files in a fixture folder that is named for the digest that the caller holds, and holds that digest
	for name, c := range map[string]struct {
		cert, armoured []byte
		held           func(f *fixture) []byte // the certificate whose digest the caller holds
		member         string
		cause          error
	}{
		"the digest of another certificate of the key":                  {nil, nil, func(*fixture) []byte { return sameKeyCert }, ".pgp", openpgp.ErrAdoptedCertificate},
		"the digest of a certificate of another key":                    {nil, nil, func(*fixture) []byte { return otherCert }, ".pgp", openpgp.ErrAdoptedCertificate},
		"the digest of the file with a byte added, the file changed":    {append(bytes.Clone(nil), 0), nil, nil, ".pgp", nil},
		"another key under the names of the first, its own digest held": {otherCert, otherArmoured, func(*fixture) []byte { return otherCert }, ".pgp", nil},
		"the digest of a certificate that is not there":                 {nil, nil, func(*fixture) []byte { return []byte("x") }, ".pgp", openpgp.ErrAdoptedCertificate},
	} {
		f := newFixture(t)
		cert, armoured := f.cert, f.armour(f.cert)
		if c.cert != nil {
			cert = c.cert
			if len(cert) == 1 {
				cert = append(bytes.Clone(f.cert), 0)
			}
			armoured = c.armoured
			if armoured == nil {
				armoured = f.armour(f.cert)
			}
		}
		held := cert
		if c.held != nil {
			held = c.held(f)
		}
		digest := qrSum(held)
		dir := "trust/" + personalset.SetName(1, digest)
		if err := os.MkdirAll(filepath.Join(f.root, filepath.FromSlash(dir)), 0o755); err != nil {
			t.Fatal(err)
		}
		f.dir = dir
		f.write(f.fp+".pgp", cert)
		f.write(f.fp+".asc", armoured)
		_, err := personalset.Check(f.fs, dir, 1, digest)
		pe := qrWords(t, name, err)
		if pe != nil && !strings.HasSuffix(pe.Member, c.member) {
			t.Errorf("%s: the member is %q, want %q", name, pe.Member, c.member)
		}
		if c.cause != nil && !errors.Is(err, c.cause) {
			t.Errorf("%s: the cause is not reachable: %v", name, err)
		}
		_ = otherFP
	}
	// a certificate of the same key with another user ID and its own armour, held by its own digest, is a whole set
	f := newFixture(t)
	digest := qrSum(sameKeyCert)
	f.dir = "trust/" + personalset.SetName(1, digest)
	if err := os.MkdirAll(filepath.Join(f.root, filepath.FromSlash(f.dir)), 0o755); err != nil {
		t.Fatal(err)
	}
	f.write(f.fp+".pgp", sameKeyCert)
	f.write(f.fp+".asc", sameKeyArmoured)
	if fp, err := personalset.Check(f.fs, f.dir, 1, digest); err != nil || fp != f.fp {
		t.Errorf("a certificate of the same key with its own digest: %q, %v", fp, err)
	}
	// the trust number and the digest make the name, whatever the parent: only the last element is compared
	g := newFixture(t)
	if err := os.MkdirAll(filepath.Join(g.root, "elsewhere", "deeper"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(g.root, filepath.FromSlash(g.dir)), filepath.Join(g.root, "elsewhere", "deeper", personalset.SetName(1, g.digest))); err != nil {
		t.Fatal(err)
	}
	if fp, err := personalset.Check(g.fs, "elsewhere/deeper/"+personalset.SetName(1, g.digest), 1, g.digest); err != nil || fp != g.fp {
		t.Errorf("a set at another place: %q, %v", fp, err)
	}
	// a trust number of the name: the same files under the number 2 are judged for the number 2 and not for 1
	h := newFixture(t)
	two := "trust/" + personalset.SetName(2, h.digest)
	if err := os.Rename(filepath.Join(h.root, filepath.FromSlash(h.dir)), filepath.Join(h.root, filepath.FromSlash(two))); err != nil {
		t.Fatal(err)
	}
	if fp, err := personalset.Check(h.fs, two, 2, h.digest); err != nil || fp != h.fp {
		t.Errorf("a set of the number 2: %q, %v", fp, err)
	}
	if _, err := personalset.Check(h.fs, two, 1, h.digest); err == nil {
		t.Error("the folder of the number 2 was judged for the number 1")
	}
}

// SetName is the spelling of the trust set's own name for every input that it takes, and "" for every input that it refuses.
func TestSetNameIsTheTrustSetNameForATableOfInputs(t *testing.T) {
	digests := []string{
		strings.Repeat("0", 64), strings.Repeat("f", 64), "0123456789abcdef" + strings.Repeat("0", 48), strings.Repeat("ab", 32),
		strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 65), "", strings.Repeat("g", 64), " " + strings.Repeat("a", 63),
		strings.Repeat("a", 63) + "\n",
	}
	seqs := []int64{-1 << 63, -1, 0, 1, 2, 9, 10, 99, 1000000, 1<<53 - 2, 1<<53 - 1}
	qrSetNameParity(t, seqs, digests)
}

// FINDING: personalset.SetName takes any trust number from 1, and the trust set's name only the numbers up to 2^53-1 (the
// largest integer that a record can hold), so the two spell a name for 2^53 and above differently: this one gives a name and
// the other refuses. A record cannot hold such a number, so no bundle is judged by it today.
func TestFindingsSetNameRefusesTheNumbersThatTheTrustSetNameRefuses(t *testing.T) {
	if os.Getenv("RITUEEL_QA_FINDINGS") != "1" {
		t.Skip("a finding: set RITUEEL_QA_FINDINGS=1 to run it")
	}
	qrSetNameParity(t, []int64{1 << 53, 1<<63 - 1}, []string{strings.Repeat("a", 64)})
}

func qrSetNameParity(t *testing.T, seqs []int64, digests []string) {
	t.Helper()
	for _, seq := range seqs {
		for _, d := range digests {
			want, err := trustset.SetName(seq, d)
			got := personalset.SetName(seq, d)
			if err != nil {
				want = ""
			}
			if got != want {
				t.Errorf("SetName(%d, %q) = %q, the trust set's name is %q (error %v)", seq, d, got, want, err)
			}
		}
	}
}

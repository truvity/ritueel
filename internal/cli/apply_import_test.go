//go:build linux || darwin

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/openpgp/exporttest"
)

// "apply --plan-only --import FILE" on a personal bundle: it reads the public facts of the exported key, shows the
// plan of the adoption, writes the plan folder and nothing else. The names of this file start with ai.

const (
	aiSettings = "version: 1\nkind: personal\nperson:\n  name: Quokka Tester\n  address: quokka@example.org\npolicy:\n  stores: [openpgp-card]\n  min_firmware: 5.7.0\n  pin_policy: [once]\n  require_name_constraints: true\n  validity_months: 13\n"
	aiRootFmt  = "version: 1\nkind: openpgp\nencryption: false\nkeys:\n  - {label: A, role: adopted, fingerprint: %q, valid_until: \"2029-11-20\"}\n"
)

// aiKey makes a key with the person's own user ID and a further one, and the bundle that adopts it.
func aiKey(t testing.TB) (*exporttest.Key, string) {
	t.Helper()
	k := exporttest.Make(t, exporttest.Spec{
		Identities: []exporttest.Identity{{Name: "Quokka Tester", Email: "quokka@example.org"}, {Name: "Zoë Other", Email: "zoe@example.org"}},
		Subkeys:    exporttest.EncryptionAndSigning,
	})
	dir := apBundle(t, map[string]string{
		"ritueel.yaml":            aiSettings,
		"want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1),
	})
	return k, dir
}

// aiExport writes the file of a key in a folder of its own and returns its path.
func aiExport(t testing.TB, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// printable reports whether every byte of b is printable ASCII.
func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func aiAdded(t testing.TB, before, after map[string]fs.FileMode) []string {
	t.Helper()
	var added []string
	for name := range after {
		if _, ok := before[name]; !ok {
			added = append(added, name)
		}
	}
	slices.Sort(added)
	return added
}

func TestApplyPlanOnlyWithTheKeyWritesThePlanFolderAndNothingElse(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "my-secret-key.gpg", k.File)
	keys := apKeys(t)
	before := entriesOf(t, dir)
	r := apPlanOnly(t, apClock, dir, "--import", file, "--key-dir", keys)
	if r.code != ExitOK {
		t.Fatalf("exit code %d; stderr %q", r.code, r.stderr)
	}
	name := apName
	want := []string{
		"history/", "history/" + name + "/", "history/" + name + "/plan.json", "history/" + name + "/wanted/", "history/" + name + "/wanted/ritueel.yaml",
		"history/" + name + "/wanted/want/", "history/" + name + "/wanted/want/roots/", "history/" + name + "/wanted/want/roots/openpgp.yaml",
	}
	if added := aiAdded(t, before, entriesOf(t, dir)); !slices.Equal(added, want) {
		t.Errorf("the command added\n%s\nwant\n%s", strings.Join(added, "\n"), strings.Join(want, "\n"))
	}
	for _, n := range []string{"roots", "trust", "history/" + name + "/attempt.json", "history/" + name + "/record.json", "history/" + name + "/births.jsonl"} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(n))); err == nil {
			t.Errorf("%s was written", n)
		}
	}
	if ents, err := os.ReadDir(keys); err != nil || len(ents) != 0 {
		t.Errorf("the key directory holds %d entries: %v", len(ents), err)
	}
	if got, err := os.ReadFile(file); err != nil || !bytes.Equal(got, k.File) {
		t.Error("the exported file was changed")
	}
	// The words are on standard error, the path and the digest on standard output.
	planPath := "history/" + name + "/plan.json"
	if !strings.HasPrefix(r.stdout, "plan "+planPath+"\ndigest ") || !strings.Contains(r.stderr, "adopts the OpenPGP key that you already have, as the key A of the bundle: ECDSA P-384") ||
		!strings.Contains(r.stderr, "the primary user ID is user ID 1") || !strings.Contains(r.stderr, "plan digest ") {
		t.Errorf("stdout %q\nstderr %q", r.stdout, r.stderr)
	}
	// The plan on the disk is read by the reader of a run, and its digest is the digest of the exported file.
	planBytes, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(planPath)))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ceremony.ReadPlanOut(planBytes)
	if err != nil || !plan.Adopts() {
		t.Fatalf("the plan on the disk: %v", err)
	}
	sum := sha256.Sum256(k.File)
	if plan.Adoption.ExportSHA256 != hex.EncodeToString(sum[:]) || plan.Adoption.Fingerprint != k.Fingerprint {
		t.Errorf("the plan holds the digest %s of the export, want %x", plan.Adoption.ExportSHA256, sum)
	}
	// The history of the bundle is whole with the plan folder in it.
	if c := apRun(t, apClock, "--dir", dir, "check", "history"); c.code != ExitOK {
		t.Errorf("check history: (%d, %q, %q)", int(c.code), c.stdout, c.stderr)
	}
}

func TestNothingOfTheExportButItsDigestIsInAnyWrittenFileAndItsNameIsNowhere(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "very-private-name.asc", exporttest.Armour(t, k.File))
	before := entriesOf(t, dir)
	r := apPlanOnly(t, apClock, dir, "--import", file)
	if r.code != ExitOK {
		t.Fatalf("exit code %d; stderr %q", r.code, r.stderr)
	}
	export, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	secret := k.File
	for _, p := range aiAdded(t, before, entriesOf(t, dir)) {
		if strings.HasSuffix(p, "/") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, bad := range []string{"very-private-name", filepath.Dir(file), "PRIVATE KEY"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s holds %q", p, bad)
			}
		}
		// No window of 16 bytes of the binary file that is not plain text (a user ID is public and is in the
		// plan), and no window of 24 characters of the armour, is in what was written.
		for i := 0; i+16 <= len(secret); i += 4 {
			if w := secret[i : i+16]; !printable(w) && bytes.Contains(data, w) {
				t.Errorf("%s holds 16 bytes of the exported file, at %d", p, i)
				break
			}
		}
		for i := 0; i+24 <= len(export); i += 12 {
			if w := export[i : i+24]; !bytes.ContainsAny(w, "\n -:") && bytes.Contains(data, w) {
				t.Errorf("%s holds 24 characters of the armour, at %d", p, i)
				break
			}
		}
	}
	for _, out := range []string{r.stdout, r.stderr} {
		if strings.Contains(out, "very-private-name") || strings.Contains(out, "PRIVATE KEY") {
			t.Errorf("the output names the file: %q", out)
		}
	}
}

func TestApplyPlanOnlyWithTheKeyInJSON(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "key.gpg", k.File)
	r := apPlanOnly(t, apClock, dir, "--import", file, "--output", "json")
	if r.code != ExitOK {
		t.Fatalf("exit code %d; stderr %q", r.code, r.stderr)
	}
	obj := apObject(t, r.stdout)
	plan, _ := obj["plan"].(map[string]any)
	if obj["ceremony"] != apName || plan["path"] != "history/"+apName+"/plan.json" || len(obj) > 8 {
		t.Errorf("the object: %v", obj)
	}
	if !strings.Contains(r.stderr, "adopts the OpenPGP key") {
		t.Errorf("the words are not on standard error: %q", r.stderr)
	}
}

func TestApplyOnAnAdoptionIsAUsageErrorWithoutTheKeyOrWithItTwiceOrWithABundleThatAdoptsNone(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "key.gpg", k.File)
	company := apBundle(t, apFiles())
	for name, tc := range map[string]struct {
		dir   string
		extra []string
		words string
	}{
		"no key file":                 {dir, nil, "needs --import FILE"},
		"the flag twice":              {dir, []string{"--import", file, "--import", file}, "--import is given once"},
		"a bundle that adopts no key": {company, []string{"--import", file}, "this bundle adopts no key"},
	} {
		t.Run(name, func(t *testing.T) {
			before := crqSnapshot(t, tc.dir)
			r := apPlanOnly(t, apClock, tc.dir, tc.extra...)
			if r.code != ExitUsage || !strings.Contains(r.stderr, tc.words) {
				t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			crqSame(t, "apply", before, crqSnapshot(t, tc.dir))
		})
	}
}

func TestApplyWithTheKeyOfAnotherPersonIsRefusedWithTheReasonAndWritesNothing(t *testing.T) {
	k, dir := aiKey(t)
	other := exporttest.Make(t, exporttest.Spec{Variant: 1, Identities: []exporttest.Identity{{Name: "Other Person", Email: "other@example.org"}}})
	file := aiExport(t, "other.gpg", other.File)
	before := crqSnapshot(t, dir)
	r := apPlanOnly(t, apClock, dir, "--import", file, "--output", "json")
	if r.code != ExitRefused {
		t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	obj := apObject(t, r.stdout)
	if obj["outcome"] != "refused" || !strings.Contains(r.stdout, `"import-key-differs"`) || !strings.Contains(r.stderr, strings.ToUpper(k.Fingerprint[:4])) {
		t.Errorf("the object: %v\n%s", obj, r.stderr)
	}
	crqSame(t, "apply", before, crqSnapshot(t, dir))
}

func TestApplyWithAFileThatCannotBeReadIsAFailureAndWritesNothing(t *testing.T) {
	k, dir := aiKey(t)
	good := aiExport(t, "key.gpg", k.File)
	link := filepath.Join(t.TempDir(), "link.gpg")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"a file that is not there": filepath.Join(t.TempDir(), "none.gpg"),
		"a link":                   link,
		"a folder":                 t.TempDir(),
		"a missing folder":         filepath.Join(t.TempDir(), "no-folder", "key.gpg"),
		"a name that fsx refuses":  aiExport(t, "my key.gpg", k.File),
		"an empty file":            aiExport(t, "empty.gpg", nil),
	} {
		t.Run(name, func(t *testing.T) {
			before := crqSnapshot(t, dir)
			r := apPlanOnly(t, apClock, dir, "--import", path)
			if r.code == ExitOK || r.code == ExitUsage && name != "an empty file" {
				t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
			}
			if strings.Contains(r.stderr, "keydir") || strings.Contains(r.stderr, "key directory") {
				t.Errorf("the text names the key directory: %q", r.stderr)
			}
			// No text names the path or the name of the file.
			if strings.Contains(r.stderr, filepath.Dir(path)) || strings.Contains(r.stderr, filepath.Base(path)) {
				t.Errorf("the text names the file: %q", r.stderr)
			}
			crqSame(t, "apply", before, crqSnapshot(t, dir))
		})
	}
}

func TestApplyOfASavedPlanOfAnAdoptionWithNoTerminalAndNoDescriptorIsAUsageErrorBeforeAnythingIsRead(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "key.gpg", k.File)
	if r := apPlanOnly(t, apClock, dir, "--import", file); r.code != ExitOK {
		t.Fatalf("the plan: (%d, %q)", int(r.code), r.stderr)
	}
	keys := apKeys(t)
	before := crqSnapshot(t, dir)
	r := apRun(t, apClock, "--dir", dir, "apply", "history/"+apName+"/plan.json", "--key-dir", keys, "--import", file)
	if r.code != ExitUsage || !strings.Contains(r.stderr, "standard input is not a terminal: run it at a terminal, or give the passphrases with --passphrase-fd N") {
		t.Errorf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	crqSame(t, "apply", before, crqSnapshot(t, dir))
	if ents, err := os.ReadDir(keys); err != nil || len(ents) != 0 {
		t.Errorf("the key directory holds %d entries: %v", len(ents), err)
	}
}

func TestApplyWithAKeyFileInsideTheBundleIsRefusedAndWritesNothing(t *testing.T) {
	k, dir := aiKey(t)
	inside := aiExportIn(t, filepath.Join(dir, "keys-here"), "key.gpg", k.File)
	before := crqSnapshot(t, dir)
	r := apPlanOnly(t, apClock, dir, "--import", inside, "--output", "json")
	if r.code != ExitRefused || !strings.Contains(r.stdout, `"import-in-bundle"`) || !strings.Contains(r.stderr, "move it out of the bundle") {
		t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	if strings.Contains(r.stderr, "key.gpg") || strings.Contains(r.stderr, dir) {
		t.Errorf("the text names the file: %q", r.stderr)
	}
	crqSame(t, "apply", before, crqSnapshot(t, dir))
}

// aiExportIn writes the file of a key in the folder given, which it makes, and returns its path.
func aiExportIn(t testing.TB, folder, name string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(folder, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApplyWithAFileOverTheLimitIsTheRefusalImportRefusedAndNamesNoFile(t *testing.T) {
	_, dir := aiKey(t)
	file := aiExport(t, "huge-private-name.gpg", make([]byte, 8<<20+1))
	before := crqSnapshot(t, dir)
	r := apPlanOnly(t, apClock, dir, "--import", file, "--output", "json")
	if r.code != ExitRefused || !strings.Contains(r.stdout, `"import-refused"`) || !strings.Contains(r.stderr, "is longer than 8388608 bytes") {
		t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
	}
	if strings.Contains(r.stderr+r.stdout, "huge-private-name") || strings.Contains(r.stderr+r.stdout, filepath.Dir(file)) {
		t.Errorf("a text names the file: %q %q", r.stdout, r.stderr)
	}
	crqSame(t, "apply", before, crqSnapshot(t, dir))
}

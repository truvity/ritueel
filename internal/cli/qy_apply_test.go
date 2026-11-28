//go:build linux || darwin

package cli

import (
	"bytes"

	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// "apply --plan-only --import FILE" as a person meets it: what is written, what of the export is in it, the two kinds
// of export, the usage errors, the names of files and the commands that must not run the plan.

func qyBundleFor(t *testing.T, k *qyKey) string {
	t.Helper()
	return apBundle(t, map[string]string{"ritueel.yaml": aiSettings, "want/roots/openpgp.yaml": strings.Replace(aiRootFmt, "%q", `"`+k.Fingerprint+`"`, 1)})
}

// qySecret is the secret scalar of the primary of an exported file.
func qySecret(t *testing.T, file []byte) []byte {
	t.Helper()
	pkt, err := packet.Read(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	pk, ok := pkt.(*packet.PrivateKey)
	if !ok || pk.Encrypted {
		t.Fatalf("the first packet is %T (encrypted %v)", pkt, ok && pk.Encrypted)
	}
	d, ok := pk.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("the secret is %T", pk.PrivateKey)
	}
	return d.D.Bytes()
}

// qyWritten returns every file that the run added to the bundle, with its text.
func qyWritten(t *testing.T, dir string, before map[string]fs.FileMode) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, p := range aiAdded(t, before, entriesOf(t, dir)) {
		if strings.HasSuffix(p, "/") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil {
			t.Fatal(err)
		}
		out[p] = b
	}
	return out
}

func TestNoFileOfThePlanFolderHoldsTheSecretTheNameOrThePlaceOfTheExportInAnyForm(t *testing.T) {
	k := qyMake(t, qyBase(qyUID{Raw: qyPerson}, qyUID{Raw: "Zoë Other <zoe@example.org>"}))
	secret := qySecret(t, k.File)
	for name, export := range map[string][]byte{"unprotected binary": k.File, "unprotected armour": exportArmour(t, k.File), "protected binary": k.Protected} {
		t.Run(name, func(t *testing.T) {
			dir := qyBundleFor(t, k)
			path := aiExport(t, "very-private-name.key", export)
			before := entriesOf(t, dir)
			keys := apKeys(t)
			r := apPlanOnly(t, apClock, dir, "--import", path, "--key-dir", keys)
			if r.code != ExitOK {
				t.Fatalf("(%d, %q)", int(r.code), r.stderr)
			}
			written := qyWritten(t, dir, before)
			if len(written) != 3 {
				t.Errorf("the run wrote %d files, want the plan and two copies of wanted files", len(written))
			}
			texts := map[string][]byte{"standard output": []byte(r.stdout), "standard error": []byte(r.stderr)}
			for p, b := range written {
				texts[p] = b
			}
			windows := qyWindows(secret, export)
			for where, text := range texts {
				for _, bad := range []string{"very-private-name", filepath.Dir(path), "PRIVATE KEY", "qz test passphrase", "qy test passphrase"} {
					if bytes.Contains(text, []byte(bad)) {
						t.Errorf("%s holds %q", where, bad)
					}
				}
				for _, w := range windows {
					if bytes.Contains(text, w) {
						t.Errorf("%s holds a window of the secret or of the file: %x", where, w[:min(len(w), 8)])
						break
					}
				}
			}
			// What is in the plan of the export is its digest, which is the SHA-256 of the whole file.
			sum := sha256.Sum256(export)
			plan := written["history/"+apName+"/plan.json"]
			if !bytes.Contains(plan, []byte(hex.EncodeToString(sum[:]))) {
				t.Error("the plan does not hold the digest of the export")
			}
		})
	}
}

func exportArmour(t *testing.T, file []byte) []byte {
	t.Helper()
	return qyArmour(t, file)
}

// An unprotected and a protected export of the same key give the same plan apart from the one fact and the digest of
// the file.
func TestAnUnprotectedAndAProtectedExportGiveTheSamePlanApartFromTheOneFact(t *testing.T) {
	k := qyMake(t, qyBase(qyUID{Raw: qyPerson}, qyUID{Raw: "Old Name <old@example.org>"}))
	read := func(export []byte) (map[string]any, []string, string) {
		dir := qyBundleFor(t, k)
		path := aiExport(t, "key.gpg", export)
		before := entriesOf(t, dir)
		r := apPlanOnly(t, apClock, dir, "--import", path)
		if r.code != ExitOK {
			t.Fatalf("(%d, %q)", int(r.code), r.stderr)
		}
		b := qyWritten(t, dir, before)["history/"+apName+"/plan.json"]
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		return doc, strings.Split(strings.TrimSuffix(r.stderr, "\n"), "\n"), r.stdout
	}
	plain, plainWords, plainOut := qyRead(read, k.File)
	prot, protWords, protOut := qyRead(read, k.Protected)
	a, b := plain["adoption"].(map[string]any), prot["adoption"].(map[string]any)
	if a["secret_protected"] != false || b["secret_protected"] != true {
		t.Errorf("secret_protected: %v and %v", a["secret_protected"], b["secret_protected"])
	}
	if a["export_sha256"] == b["export_sha256"] {
		t.Error("the two exports have the same digest")
	}
	for _, m := range []string{"secret_protected", "export_sha256"} {
		delete(a, m)
		delete(b, m)
	}
	if !reflect.DeepEqual(plain, prot) {
		t.Errorf("the plans differ in more than the one fact and the digest of the file:\n%v\n%v", plain, prot)
	}
	// The words differ in the three lines that say it: the secret, the digest of the file and the plan digest.
	if len(plainWords) != len(protWords) {
		t.Fatalf("the words have %d and %d lines", len(plainWords), len(protWords))
	}
	var differ []string
	for i := range plainWords {
		if plainWords[i] != protWords[i] {
			differ = append(differ, plainWords[i][:min(40, len(plainWords[i]))])
		}
	}
	want := []string{"the secret in the exported file is no", "the exported file has the digest ", "plan digest "}
	if len(differ) != 3 || !strings.HasPrefix(differ[0], want[0][:30]) || !strings.HasPrefix(differ[1], want[1]) || !strings.HasPrefix(differ[2], want[2]) {
		t.Errorf("the lines that differ: %q", differ)
	}
	if plainOut == protOut {
		t.Error("the digest of the plan is the same for two files that differ")
	}
}

func qyRead(read func([]byte) (map[string]any, []string, string), export []byte) (map[string]any, []string, string) {
	return read(export)
}

func TestTheUsageErrorsOfImportWriteNothing(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "key.gpg", k.File)
	company := apBundle(t, apFiles())
	keys := apKeys(t)
	// A saved plan of a test root, made in the company bundle.
	if r := apPlanOnly(t, apClock, company); r.code != ExitOK {
		t.Fatalf("the plan of a test root: %q", r.stderr)
	}
	// A saved plan of an adoption.
	if r := apPlanOnly(t, apClock, dir, "--import", file); r.code != ExitOK {
		t.Fatalf("the plan of an adoption: %q", r.stderr)
	}
	for name, tc := range map[string]struct {
		dir   string
		args  []string
		code  ExitCode
		words string
	}{
		"a saved plan that is not an adoption with --import": {company, []string{"apply", "history/" + apName + "/plan.json", "--key-dir", keys, "--import", file}, ExitUsage, "this bundle adopts no key"},
		"--plan-only with a saved plan and --import":         {dir, []string{"apply", "--plan-only", "--import", file, "history/" + apName + "/plan.json"}, ExitUsage, "does not take a saved plan"},
		"--plan-only with --confirm and --import":            {dir, []string{"apply", "--plan-only", "--import", file, "--confirm", strings.Repeat("0", 64)}, ExitUsage, "does not take --confirm"},
		"--import given three times":                         {dir, []string{"apply", "--plan-only", "--import", file, "--import", file, "--import", file}, ExitUsage, "--import is given once"},
		"--import with no value":                             {dir, []string{"apply", "--plan-only", "--import"}, ExitUsage, ""},
		"--import with an empty value":                       {dir, []string{"apply", "--plan-only", "--import", ""}, ExitFailure, ""},
	} {
		t.Run(name, func(t *testing.T) {
			before := crqSnapshot(t, tc.dir)
			keysBefore := crqSnapshot(t, keys)
			r := apRun(t, apClock, append([]string{"--dir", tc.dir}, tc.args...)...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.words) {
				t.Errorf("(%d, %q, %q), want exit code %d and %q", int(r.code), r.stdout, r.stderr, int(tc.code), tc.words)
			}
			crqSame(t, "the command", before, crqSnapshot(t, tc.dir))
			crqSame(t, "the key directory", keysBefore, crqSnapshot(t, keys))
		})
	}
}

// apply without --plan-only and apply PLAN of an adoption are usage errors while the file or the passphrases are missing:
// they write nothing, read nothing of the exported file and do not say that anything was applied.
func TestApplyOfAnAdoptionWithoutItsFileOrItsPassphrasesIsAUsageErrorAndDoesNotSayThatAnythingWasApplied(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "key.gpg", k.File)
	if r := apPlanOnly(t, apClock, dir, "--import", file); r.code != ExitOK {
		t.Fatalf("the plan: %q", r.stderr)
	}
	keys := apKeys(t)
	plan := "history/" + apName + "/plan.json"
	for name, args := range map[string][]string{
		"apply with a key directory":               {"apply", "--key-dir", keys},
		"apply with the key and a key directory":   {"apply", "--key-dir", keys, "--import", file},
		"apply the saved plan":                     {"apply", plan, "--key-dir", keys},
		"apply the saved plan with a confirmation": {"apply", plan, "--key-dir", keys, "--confirm", strings.Repeat("0", 64)},
	} {
		for _, output := range []string{"text", "json"} {
			t.Run(name+"/"+output, func(t *testing.T) {
				before, keysBefore := crqSnapshot(t, dir), crqSnapshot(t, keys)
				a := append([]string{"--dir", dir}, args...)
				if output == "json" {
					a = append([]string{"--output", "json"}, a...)
				}
				r := apRun(t, apClock, a...)
				if r.code != ExitUsage {
					t.Fatalf("(%d, %q, %q)", int(r.code), r.stdout, r.stderr)
				}
				out := r.stdout + r.stderr
				for _, bad := range []string{"applied", "recorded", "keys were made", "signed the", "the ceremony " + apName + " is"} {
					if strings.Contains(out, bad) {
						t.Errorf("the output says %q: %q", bad, out)
					}
				}
				if output == "json" && r.stdout != "" {
					obj := apObject(t, r.stdout)
					if obj["outcome"] == "done" {
						t.Errorf("the object says done: %v", obj)
					}
				}
				crqSame(t, "the command", before, crqSnapshot(t, dir))
				crqSame(t, "the key directory", keysBefore, crqSnapshot(t, keys))
			})
		}
	}
}

// A name that the path rule refuses is a failure with fixed words: it says what the rule is, and it holds neither the
// name nor the folder of the file.
func TestAnExportWithANameThatThePathRuleRefusesIsAFailureThatSaysTheRuleAndNotTheName(t *testing.T) {
	k, dir := aiKey(t)
	for name, file := range map[string]string{"a space": "qaspacezz my key.gpg", "a tab": "qatabzz\tkey.gpg", "a letter outside ASCII": "qaaccentzz caf\u00e9.gpg", "a comma": "qacommazz,key.gpg"} {
		t.Run(name, func(t *testing.T) {
			before := crqSnapshot(t, dir)
			path := aiExport(t, file, k.File)
			r := apPlanOnly(t, apClock, dir, "--import", path)
			if r.code != ExitFailure || !strings.Contains(r.stderr, "--import: the exported file cannot be read (its name must be ASCII letters, digits, dots, hyphens and underscores, at most 255 bytes, and it must be a regular file)") {
				t.Errorf("(%d, %q)", int(r.code), r.stderr)
			}
			for _, bad := range []string{"qaspacezz", "qatabzz", "qaaccentzz", "qacommazz", "fsx", "U+00", filepath.Dir(path)} {
				if strings.Contains(r.stderr+r.stdout, bad) {
					t.Errorf("the output holds %q: %q", bad, r.stderr)
				}
			}
			crqSame(t, "the command", before, crqSnapshot(t, dir))
		})
	}
	// A folder with a space in its name is no trouble: the rule holds the name of the file only.
	spaced := filepath.Join(t.TempDir(), "my folder")
	if err := os.Mkdir(spaced, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spaced, "key.gpg"), k.File, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := apPlanOnly(t, apClock, dir, "--import", filepath.Join(spaced, "key.gpg")); r.code != ExitOK {
		t.Errorf("a folder with a space: (%d, %q)", int(r.code), r.stderr)
	}
}

// The JSON form of the command: standard output holds one object with the members that the page lists, the plan
// digest in it is the digest of the plan file, and the words are on standard error.
func TestTheJSONOfPlanOnlyWithTheKeyHasTheMembersOfThePageAndTheDigestOfThePlanFile(t *testing.T) {
	k, dir := aiKey(t)
	file := aiExport(t, "key.gpg", k.File)
	before := entriesOf(t, dir)
	r := apPlanOnly(t, apClock, dir, "--import", file, "--output", "json")
	if r.code != ExitOK {
		t.Fatalf("(%d, %q)", int(r.code), r.stderr)
	}
	obj := apObject(t, r.stdout)
	var keys []string
	for key := range obj {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if want := []string{"ceremony", "command", "exit_code", "outcome", "output", "plan", "warnings"}; !slices.Equal(keys, want) {
		t.Errorf("the members: %v, want %v", keys, want)
	}
	plan := obj["plan"].(map[string]any)
	planFile := qyWritten(t, dir, before)["history/"+apName+"/plan.json"]
	sum := sha256.Sum256(planFile)
	if plan["sha256"] != hex.EncodeToString(sum[:]) || plan["prefix"] != hex.EncodeToString(sum[:])[:8] || plan["path"] != "history/"+apName+"/plan.json" {
		t.Errorf("the plan: %v, the digest of the file is %x", plan, sum)
	}
	if !strings.HasSuffix(strings.TrimSuffix(r.stderr, "\n"), "plan digest "+plan["sha256"].(string)) {
		t.Errorf("the words do not end with the plan digest: %q", r.stderr[max(0, len(r.stderr)-100):])
	}
}

// qyWindows are the windows of the secret in the forms that it may be written in: 16 bytes raw, in hex in both cases,
// 24 characters of its base64 at each of the three alignments, and 16 bytes of the file that are not text.
func qyWindows(secret, export []byte) [][]byte {
	var windows [][]byte
	for i := 0; i+16 <= len(secret); i += 4 {
		w := secret[i : i+16]
		windows = append(windows, w, []byte(hex.EncodeToString(w)), []byte(strings.ToUpper(hex.EncodeToString(w))))
	}
	for off := 0; off < 3; off++ {
		enc := base64.StdEncoding.EncodeToString(secret[off:])
		urlEnc := base64.RawURLEncoding.EncodeToString(secret[off:])
		for i := 0; i+24 <= len(enc); i += 6 {
			windows = append(windows, []byte(enc[i:i+24]))
		}
		for i := 0; i+24 <= len(urlEnc); i += 6 {
			windows = append(windows, []byte(urlEnc[i:i+24]))
		}
	}
	for i := 0; i+16 <= len(export); i += 4 {
		if w := export[i : i+16]; !printable(w) {
			windows = append(windows, w)
		}
	}
	return windows
}

// The search is not vacuous: each form of the secret is found where it is put, and the file itself holds its secret.
func TestTheSearchForTheSecretFindsItInEveryFormItIsPutIn(t *testing.T) {
	k := qyMake(t, qyBase())
	secret := qySecret(t, k.File)
	if !bytes.Contains(k.File, secret[:16]) {
		t.Fatal("the unprotected file does not hold the secret that the search looks for")
	}
	forms := map[string][]byte{
		"raw":         append([]byte("x"), secret...),
		"hex":         []byte("secret=" + hex.EncodeToString(secret)),
		"upper hex":   []byte(strings.ToUpper(hex.EncodeToString(secret))),
		"base64":      []byte(base64.StdEncoding.EncodeToString(secret)),
		"base64 at 1": []byte(base64.StdEncoding.EncodeToString(secret[1:])),
		"base64 at 2": []byte(base64.StdEncoding.EncodeToString(secret[2:])),
		"url base64":  []byte(base64.RawURLEncoding.EncodeToString(secret)),
	}
	for name, text := range forms {
		found := false
		for _, w := range qyWindows(secret, nil) {
			if bytes.Contains(text, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("the search does not find the secret as %s", name)
		}
	}
}

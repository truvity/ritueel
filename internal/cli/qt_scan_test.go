//go:build linux

package cli

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The search for secrets is not vacuous: each thing it looks for is found where it is put, in the output, on a screen, in a file of the
// bundle, in a name of the key directory, and in a file of the key directory.
func TestTheSearchForTheSecretsFindsEachThingInEachPlaceItIsPut(t *testing.T) {
	rig := qtNewRig(t, true)
	secret := qtSecret(t, rig.plain.File)
	things := map[string]string{
		"the passphrase of the export":  qtExportPass,
		"the new passphrase":            qtNewPass,
		"the name of the export":        qtExportName,
		"the folder of the export":      rig.folder,
		"the path of the export":        rig.file,
		"the secret raw":                string(secret[8:40]),
		"the secret in hex":             hex.EncodeToString(secret[8:40]),
		"the secret in capital hex":     strings.ToUpper(hex.EncodeToString(secret[8:40])),
		"the secret in base64":          base64.StdEncoding.EncodeToString(secret),
		"the secret in base64 after 1":  base64.StdEncoding.EncodeToString(secret[1:]),
		"the secret in base64 after 2":  base64.StdEncoding.EncodeToString(secret[2:]),
		"a window of the export":        string(rig.key.File[40:72]),
		"a window of the secret in hex": hex.EncodeToString(secret[20:36]),
	}
	for name, thing := range things {
		if name == "a window of the export" && printable([]byte(thing)) {
			continue
		}
		for place, put := range map[string]func(){
			"standard output": func() {},
			"a file of the bundle": func() {
				if err := os.WriteFile(filepath.Join(rig.bundle, "qt-stray.txt"), []byte("x "+thing+" x"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			"a file of the key directory": func() {
				if err := os.WriteFile(filepath.Join(rig.keys, "qt-stray"), []byte(thing), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		} {
			put()
			rec := &qtRecorder{TB: t}
			res := result{}
			if place == "standard output" {
				res.stdout = "line " + thing + "\n"
			}
			rig.scan(rec, res)
			if len(rec.errs) == 0 {
				t.Errorf("%s is not found in %s", name, place)
			}
			_ = os.Remove(filepath.Join(rig.bundle, "qt-stray.txt"))
			_ = os.Remove(filepath.Join(rig.keys, "qt-stray"))
		}
	}
	// A name in the key directory.
	for _, n := range []string{qtExportName, "qt-private-export"} {
		if err := os.WriteFile(filepath.Join(rig.keys, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		rec := &qtRecorder{TB: t}
		rig.scan(rec, result{})
		if len(rec.errs) == 0 {
			t.Errorf("the name %s in the key directory is not found", n)
		}
		_ = os.Remove(filepath.Join(rig.keys, n))
	}
	// Nothing is found where nothing is put.
	rec := &qtRecorder{TB: t}
	rig.scan(rec, result{stdout: "history: 1 ceremony records, end 12345678\n"})
	if len(rec.errs) != 0 {
		t.Errorf("a clean place is not clean: %v", rec.errs)
	}
}

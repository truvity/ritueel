//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// quRewriteMap changes the members of the root.json of the adopted key, as a JSON object, writes it back, and writes into the record
// the digest of the new bytes, so that the record agrees with the file. The bytes are what a program that sorts the keys writes,
// and no check of ritueel is made on them, so a member that ritueel never writes can be put in.
func quRewriteMap(t *testing.T, bundle string, edit func(m map[string]any)) {
	t.Helper()
	p := filepath.Join(bundle, "roots", "A", "root.json")
	var m map[string]any
	if err := json.Unmarshal(quRead(t, p), &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, p, b)
	quListedDigest(t, bundle, "roots/A/root.json", b)
}

// quListedDigest writes into the record the digest of b for the artifact at the path.
func quListedDigest(t *testing.T, bundle, path string, b []byte) {
	t.Helper()
	rp := quRecordPath(t, bundle)
	rec, err := files.ReadRecord(quRead(t, rp))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i, a := range rec.Artifacts {
		if a.Path == path {
			rec.Artifacts[i].SHA256, found = files.Digest(b), true
		}
	}
	if !found {
		t.Fatalf("the record lists no %s", path)
	}
	rb, err := rec.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	quWrite(t, rp, rb)
}

// B, the bundle. A copy whole and right is held to a bundle that is not the one it was made for or that was changed: each member of
// root.json, the certificate and the armoured file of the trust set, a second record, an open attempt and the bundle of another
// adoption. None passes.
func quFalsePassBundle(t *testing.T, fx *quFixtures) {
	step7 := quRes(quPassed, quNotRun, quNotRun, quNotRun, quNotRun, quNotRun, quFailed)
	history := quRes(quFailed, quNotRun, quNotRun, quNotRun, quNotRun, quNotRun, quNotRun)
	rootEdit := func(edit func(m map[string]any)) func(*testing.T, *quCase) {
		return func(t *testing.T, c *quCase) { quRewriteMap(t, c.bundle, edit) }
	}
	form := "the root file of the adopted key is not of the form that ritueel writes"
	named := "the root file is not the one of the adopted key that the record names"
	specs := []quSpec{
		{name: "root.json: the version", edit: rootEdit(func(m map[string]any) { m["version"] = 2 }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the label", edit: rootEdit(func(m map[string]any) { m["label"] = "B" }), res: step7, codes: "[not-run trust-set]", step: 7, words: named},
		{name: "root.json: the label in lower case", edit: rootEdit(func(m map[string]any) { m["label"] = "a" }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the store", edit: rootEdit(func(m map[string]any) { m["store"] = "piv" }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the test mark", edit: rootEdit(func(m map[string]any) { m["test"] = true }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the adoption mark false", edit: rootEdit(func(m map[string]any) { m["adopted"] = false }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the adoption mark left out", edit: rootEdit(func(m map[string]any) { delete(m, "adopted") }), res: step7, codes: "[not-run trust-set]", step: 7, words: named},
		{name: "root.json: the creation time of the key", edit: rootEdit(func(m map[string]any) { m["openpgp_created"] = "2023-11-14T22:13:21Z" }), res: step7, codes: "[not-run trust-set]", step: 7, words: "the certificate is not of the key that the root file names"},
		{name: "root.json: the creation time not a time", edit: rootEdit(func(m map[string]any) { m["openpgp_created"] = "yesterday" }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the fingerprint", edit: rootEdit(func(m map[string]any) { m["openpgp_fingerprint"] = strings.Repeat("a", 40) }), res: step7, codes: "[not-run trust-set]", step: 7, words: named},
		{name: "root.json: a pin of an X.509 key", edit: rootEdit(func(m map[string]any) { m["x509_spki_sha256"] = strings.Repeat("c", 64) }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: a removal authorisation", edit: rootEdit(func(m map[string]any) { m["removal_sha256"] = strings.Repeat("c", 64) }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: a member that ritueel does not write", edit: rootEdit(func(m map[string]any) { m["note"] = "x" }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the digest of a revocation", edit: rootEdit(func(m map[string]any) { m["revocations"].(map[string]any)["compromised"] = strings.Repeat("b", 64) }), res: step7, codes: "[not-run trust-set]", step: 7, words: "lists other revocations than the record does"},
		{name: "root.json: a revocation reason added", edit: rootEdit(func(m map[string]any) { m["revocations"].(map[string]any)["retired"] = strings.Repeat("b", 64) }), res: step7, codes: "[not-run trust-set]", step: 7, words: "lists other revocations than the record does"},
		{name: "root.json: a revocation reason left out", edit: rootEdit(func(m map[string]any) { delete(m["revocations"].(map[string]any), "superseded") }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: the revocations left out", edit: rootEdit(func(m map[string]any) { delete(m, "revocations") }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: a digest that is not one", edit: rootEdit(func(m map[string]any) { m["revocations"].(map[string]any)["compromised"] = "xyz" }), res: step7, codes: "[not-run trust-set]", step: 7, words: form},
		{name: "root.json: changed and the record not changed to match", edit: func(t *testing.T, c *quCase) {
			p := filepath.Join(c.bundle, "roots", "A", "root.json")
			quWrite(t, p, quFlip(quRead(t, p), 20))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "root.json: left out", edit: func(t *testing.T, c *quCase) {
			if err := os.Remove(filepath.Join(c.bundle, "roots", "A", "root.json")); err != nil {
				t.Fatal(err)
			}
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the certificate changed in one bit", edit: func(t *testing.T, c *quCase) {
			p, _ := quTrust(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the armoured file changed in one bit", edit: func(t *testing.T, c *quCase) {
			_, p := quTrust(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 300))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a file added to the trust set", edit: func(t *testing.T, c *quCase) {
			p, _ := quTrust(t, c.bundle)
			quWrite(t, filepath.Join(filepath.Dir(p), "extra.txt"), []byte("x"))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a byte of the record changed", edit: func(t *testing.T, c *quCase) {
			p := quRecordPath(t, c.bundle)
			quWrite(t, p, quFlip(quRead(t, p), 100))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a byte of the transcript changed", edit: func(t *testing.T, c *quCase) {
			p := filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "transcript.txt")
			quWrite(t, p, quFlip(quRead(t, p), 100))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the record names another fingerprint", edit: func(t *testing.T, c *quCase) {
			rp := quRecordPath(t, c.bundle)
			rec, err := files.ReadRecord(quRead(t, rp))
			if err != nil {
				t.Fatal(err)
			}
			rec.Root.OpenPGP = strings.Repeat("a", 40)
			rb, err := rec.Canonical()
			if err != nil {
				t.Fatal(err)
			}
			quWrite(t, rp, rb)
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "the history left out", edit: func(t *testing.T, c *quCase) {
			if err := os.RemoveAll(filepath.Join(c.bundle, "history")); err != nil {
				t.Fatal(err)
			}
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "a second record that is a copy with a folder of its own, not chained", edit: func(t *testing.T, c *quCase) {
			src := filepath.Dir(quRecordPath(t, c.bundle))
			rcCopyTree(t, src, filepath.Join(c.bundle, "history", "20261121T100000Z-apply"))
		}, res: history, codes: "[history not-run]", step: 1, words: "the history is not clean"},
		{name: "two attempts that no record settles", edit: func(t *testing.T, c *quCase) {
			b := quRead(t, filepath.Join(filepath.Dir(quRecordPath(t, c.bundle)), "attempt.json"))
			for _, n := range []string{"20261121T000000Z-apply", "20261122T000000Z-apply"} {
				if err := os.MkdirAll(filepath.Join(c.bundle, "history", n), 0o755); err != nil {
					t.Fatal(err)
				}
				quWrite(t, filepath.Join(c.bundle, "history", n, "attempt.json"), b)
			}
		}, res: quRes(quPassed, quNotRun, quNotRun, quFailed, quPassed, quPassed, quPassed), codes: "[attempt-open]", step: 4, words: "2 ceremony attempts are open: no record settles them"},
		{name: "the bundle of another adoption", edit: func(t *testing.T, c *quCase) {
			if err := os.RemoveAll(c.bundle); err != nil {
				t.Fatal(err)
			}
			rcCopyTree(t, fx.other.bundle, c.bundle)
		}, res: quRes(quPassed, quNotRun, quNotRun, quPassed, quFailed, quFailed, quPassed), codes: "[key-file revocation-file]", step: 5, words: "the key file holds another key than the adopted one"},
		{name: "the bundle of another adoption of the same key", edit: func(t *testing.T, c *quCase) {
			if err := os.RemoveAll(c.bundle); err != nil {
				t.Fatal(err)
			}
			rcCopyTree(t, fx.same.bundle, c.bundle)
		}, res: quFail(6), codes: "[revocation-file]", step: 6, words: "is not the revocation whose digest the bundle holds"},
	}
	quHold(t, fx.main, specs)

	// What is not held, pinned so that a change of it is seen: the creation time of root.json, which no step reads, and the files that
	// the record does not list, which the history does not look at.
	t.Run("what the check does not look at passes", func(t *testing.T) {
		for name, edit := range map[string]func(t *testing.T, c *quCase){
			"the creation time of root.json, with the record changed to match": rootEdit(func(m map[string]any) { m["created_at"] = "2026-11-21T10:00:00Z" }),
			"a file at the top of the bundle":                                  func(t *testing.T, c *quCase) { quWrite(t, filepath.Join(c.bundle, "extra.txt"), []byte("x")) },
			"a file in the folder of the trust sets":                           func(t *testing.T, c *quCase) { quWrite(t, filepath.Join(c.bundle, "trust", "extra.txt"), []byte("x")) },
			"the wanted files left out": func(t *testing.T, c *quCase) {
				if err := os.RemoveAll(filepath.Join(c.bundle, "want")); err != nil {
					t.Fatal(err)
				}
			},
		} {
			c := fx.main.clone(t)
			edit(t, c)
			if r := c.json(adNewPass); r.res.code != ExitOK || r.results != quAllOK {
				t.Errorf("%s: (%d) %v %q", name, int(r.res.code), r.results, r.reasons)
			}
		}
	})
	_ = fmt.Sprint
}

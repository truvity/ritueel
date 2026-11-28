//go:build linux

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"ritueel.id/ritueel/internal/ceremony/files"
)

// quRecorded sets, in the root.json and in the record of the copy of the bundle, the digest that each reason has, so that the
// bundle and the record agree with each other about the revocations and only the files of the key directory can disagree.
func quRecorded(t *testing.T, c *quCase, digests map[string]string) {
	t.Helper()
	ok := quRewrite(t, c.bundle, func(r *files.RootJSON) {
		for reason, d := range digests {
			r.Revocations[reason] = d
		}
	}, func(rec *files.Record) {
		for i := range rec.Revocations {
			if d, has := digests[rec.Revocations[i].Reason]; has && rec.Revocations[i].Label == "A" {
				rec.Revocations[i].SHA256 = d
			}
		}
	})
	if !ok {
		t.Fatal("the bundle cannot be written with these digests")
	}
}

// quDigestsOf are the digests that the root.json of an adoption lists.
func quDigestsOf(t *testing.T, fx *quFx) map[string]string {
	t.Helper()
	root, err := files.ReadRootJSON(quRead(t, filepath.Join(fx.bundle, "roots", "A", "root.json")))
	if err != nil {
		t.Fatal(err)
	}
	return root.Revocations
}

// B, the revocation files. Each of the two files that root.json lists is held to being present, opening under the passphrase of the
// key file, the recorded digest, the reason of its name and a verification against the primary of the certificate, and the copy
// holds no revocation file that root.json does not list.
func quFalsePassRevocations(t *testing.T, fx *quFixtures) {
	both := quFail(6)
	revFail := func(reason, words string) string { return "the revocation file for " + reason + " " + words }
	specs := []quSpec{}
	for _, reason := range []string{"compromised", "superseded"} {
		name := "A.revocation." + reason + ".pgp.age"
		specs = append(specs,
			quSpec{name: reason + ": removed", edit: func(t *testing.T, c *quCase) {
				if err := os.Remove(filepath.Join(c.keys, name)); err != nil {
					t.Fatal(err)
				}
			}, res: both, codes: "[revocation-file]", step: 6, words: revFail(reason, "is not in the copy")},
			quSpec{name: reason + ": a copy of the key file under its name", edit: func(t *testing.T, c *quCase) {
				quPlace(t, c, name, quRead(t, filepath.Join(c.keys, quKeyFile)))
			}, res: both, codes: "[revocation-file]", step: 6, words: revFail(reason, quFormWords)},
			quSpec{name: reason + ": the revocation of another key under its name", edit: func(t *testing.T, c *quCase) {
				quPlace(t, c, name, quRead(t, filepath.Join(fx.other.keys, name)))
			}, res: both, codes: "[revocation-file]", step: 6, words: revFail(reason, "is not the revocation whose digest the bundle holds")},
			quSpec{name: reason + ": the revocation of the same key adopted again, under the same passphrase", edit: func(t *testing.T, c *quCase) {
				// the same key and the same reason, signed again: the signature is not the recorded one
				quPlace(t, c, name, quRead(t, filepath.Join(fx.same.keys, name)))
			}, pass: quPass2, code: ExitBackend, codes: "[wrong-passphrase]"},
			quSpec{name: reason + ": a link to the right file elsewhere", edit: func(t *testing.T, c *quCase) {
				elsewhere := filepath.Join(t.TempDir(), "elsewhere")
				quWrite(t, elsewhere, quRead(t, filepath.Join(c.keys, name)))
				quLink(t, elsewhere, filepath.Join(c.keys, name))
			}, res: both, codes: "[revocation-file]", step: 6, words: revFail(reason, quFormWords)},
		)
		// Each of the two files is held to the kinds that are decided before a byte is opened (a folder, an empty file, one over the largest size): the
		// second file of the list is not assumed to be treated as the first. The cuts differ in what is read: the first file is cut at four places, the
		// second at the middle of the header and at its last byte, and every cut and every byte are held at the key store.
		specs = append(specs,
			quSpec{name: reason + ": a folder", edit: func(t *testing.T, c *quCase) { quFolder(t, filepath.Join(c.keys, name)) },
				res: both, codes: "[revocation-file]", step: 6, words: revFail(reason, quFormWords)},
			quSpec{name: reason + ": empty", edit: func(t *testing.T, c *quCase) { quPlace(t, c, name, nil) },
				res: both, codes: "[revocation-file]", step: 6, words: revFail(reason, quFormWords)},
			quSpec{name: reason + ": over the largest size", edit: func(t *testing.T, c *quCase) { quPlace(t, c, name, make([]byte, 64<<10+1)) },
				res: both, codes: "[revocation-file]", step: 6, words: revFail(reason, quFormWords)},
		)
		cuts := []int{20, len(quRead(t, filepath.Join(fx.main.keys, name))) - 1}
		if reason == "compromised" {
			cuts = []int{1, 20, 100, len(quRead(t, filepath.Join(fx.main.keys, name))) - 1}
		}
		orig := quRead(t, filepath.Join(fx.main.keys, name))
		for _, n := range cuts {
			specs = append(specs, quSpec{name: fmt.Sprintf("%s: cut to %d of %d bytes", reason, n, len(orig)),
				edit: func(t *testing.T, c *quCase) { quPlace(t, c, name, orig[:n]) },
				res:  both, codes: "[revocation-file]", step: 6, words: revFail(reason, quFormWords)})
		}
	}
	specs = append(specs,
		quSpec{name: "the two files swapped", edit: func(t *testing.T, c *quCase) {
			a, b := quRead(t, filepath.Join(c.keys, quRevComp)), quRead(t, filepath.Join(c.keys, quRevSupe))
			quPlace(t, c, quRevComp, b)
			quPlace(t, c, quRevSupe, a)
		}, res: both, codes: "[revocation-file]", step: 6,
			words: "the revocation file for compromised is not the revocation whose digest the bundle holds; the revocation file for superseded is not the revocation whose digest the bundle holds"},
		quSpec{name: "an extra file under a reason that root.json does not list, of the right key", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, "A.revocation.no-reason.pgp.age", quRead(t, filepath.Join(c.keys, quRevSupe)))
		}, res: both, codes: "[revocation-file]", step: 6, words: "the copy holds a revocation file for no-reason that root.json does not list"},
		quSpec{name: "an extra file of another label", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, "B.revocation.superseded.pgp.age", quRead(t, filepath.Join(c.keys, quRevSupe)))
		}, res: both, codes: "[revocation-file]", step: 6, words: "the copy holds a revocation file for superseded that root.json does not list"},
		quSpec{name: "an extra file of the form of a test root", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, "A.revocation.retired.asc", []byte("-----BEGIN PGP SIGNATURE-----\n"))
		}, res: both, codes: "[revocation-file]", step: 6, words: "the copy holds a revocation file for retired that root.json does not list"},
		quSpec{name: "a listed file also in the form of a test root", edit: func(t *testing.T, c *quCase) {
			quPlace(t, c, "A.revocation.compromised.asc", []byte("-----BEGIN PGP SIGNATURE-----\n"))
		}, res: both, codes: "[revocation-file]", step: 6, words: "the copy holds a revocation file for compromised that root.json does not list"},
		// The bundle agrees with the files that are put: the digest is the recorded one, and only the verification and the reason can say.
		quSpec{name: "the revocations of another key, with their digests in the bundle: the primary did not sign them", edit: func(t *testing.T, c *quCase) {
			quRecorded(t, c, quDigestsOf(t, fx.other))
			quPlace(t, c, quRevComp, quRead(t, filepath.Join(fx.other.keys, quRevComp)))
			quPlace(t, c, quRevSupe, quRead(t, filepath.Join(fx.other.keys, quRevSupe)))
		}, res: both, codes: "[revocation-file]", step: 6,
			words: "the revocation file for compromised is not a revocation of this key that its primary signed; the revocation file for superseded is not a revocation of this key that its primary signed"},
		quSpec{name: "the two files swapped, with their digests swapped in the bundle: the reason is not the one of the name", edit: func(t *testing.T, c *quCase) {
			d := quDigestsOf(t, fx.main)
			quRecorded(t, c, map[string]string{"compromised": d["superseded"], "superseded": d["compromised"]})
			a, b := quRead(t, filepath.Join(c.keys, quRevComp)), quRead(t, filepath.Join(c.keys, quRevSupe))
			quPlace(t, c, quRevComp, b)
			quPlace(t, c, quRevSupe, a)
		}, res: both, codes: "[revocation-file]", step: 6,
			words: "the revocation file for compromised does not carry the reason that its name says; the revocation file for superseded does not carry the reason that its name says"},
	)
	quHold(t, fx.main, specs)

	// A key that has four revocation files: each of the two that the others add is held as the first two are.
	manyFail := quFail(6)
	var more []quSpec
	for _, reason := range []string{"retired", "no-reason"} {
		name := "A.revocation." + reason + ".pgp.age"
		more = append(more,
			quSpec{name: "four files: " + reason + " removed", edit: func(t *testing.T, c *quCase) {
				if err := os.Remove(filepath.Join(c.keys, name)); err != nil {
					t.Fatal(err)
				}
			}, res: manyFail, codes: "[revocation-file]", step: 6, words: revFail(reason, "is not in the copy")},
			quSpec{name: "four files: " + reason + " is a copy of the file of compromised", edit: func(t *testing.T, c *quCase) {
				quPlace(t, c, name, quRead(t, filepath.Join(c.keys, quRevComp)))
			}, res: manyFail, codes: "[revocation-file]", step: 6, words: revFail(reason, "is not the revocation whose digest the bundle holds")},
		)
	}
	quHold(t, fx.many, more)

	// One bit changed in each class of byte of each file: the file does not open (the step 6 fails with the words of the form or of the passphrase
	// that opened the others) or is damaged; it never passes. The sweep of every byte is made at the key store (TestQuEveryChangeOfARevocationFileIsRefused
	// in internal/keystore/software).
	for _, name := range []string{quRevComp, quRevSupe} {
		orig := quRead(t, filepath.Join(fx.main.keys, name))
		for _, cl := range quSealedClasses(t, orig) {
			// the second file is the same code on the next file of the list: the classes of the header, the middle of the body and the payload are held on the first
			if name == quRevSupe && !slices.Contains([]string{"the salt", "the MAC", "the last byte, the tag of the last chunk"}, cl.name) {
				continue
			}
			t.Run(fmt.Sprintf("%s: one bit changed in %s", name, cl.name), func(t *testing.T) {
				c := fx.main.clone(t)
				quPlace(t, c, name, quFlip(orig, cl.at))
				r := c.json(adNewPass)
				r.want(t, ExitRefused, both, "[revocation-file]")
				quWords(t, c, "flip", append(r.reasons[:], r.res.stderr)...)
			})
		}
	}
}

//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"

	"ritueel.id/ritueel/internal/testrepo"
)

// Whole runs of an adoption through the command, with the real key store: the saved form with a descriptor and the direct form at a
// terminal, for an export that is protected and for one that is not. Each run is held to what it wrote.

func qtRead(t testing.TB, root, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// qtDecrypt opens an age file of the key directory with a passphrase.
func qtDecrypt(p, pass string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(f, id)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// The result of an X.509 apply is what it was: the object of a run is the object that the recorded bundle (made before the adoption was
// built) says it would be, byte for byte once the numbers that come from random keys are masked (the digests, the pins, the prefix and the
// name of the trust set), and a root of it has no member of an adopted key.
func TestTheJSONOfAnX509ApplyIsByteForByteWhatTheRecordedBundleSays(t *testing.T) {
	recorded := testrepo.Path(t, "testdata", "recorded-bundles", "first-apply-x509-test-root")
	var rec struct {
		Ceremony   string `json:"ceremony"`
		Trust      int    `json:"trust_sequence"`
		Artifacts  []struct{ Path string }
		Signatures []struct {
			Kind     string
			Subject  string
			NotAfter string `json:"not_after"`
		}
	}
	const recordedName = "20261120T100000Z-apply"
	if err := json.Unmarshal(qtRead(t, recorded, "history/"+recordedName+"/record.json"), &rec); err != nil {
		t.Fatal(err)
	}
	var arts, roots []string
	for _, a := range rec.Artifacts {
		arts = append(arts, fmt.Sprintf(`{"path":%q,"sha256":"<D>"}`, qtMaskSet(a.Path)))
	}
	for _, s := range rec.Signatures {
		if s.Kind == "root-certificate" {
			roots = append(roots, fmt.Sprintf(`{"label":%q,"store":"software","test":true,"x509_spki_sha256":"<D>","not_after":%q}`, s.Subject, s.NotAfter))
		}
	}
	want := fmt.Sprintf(`{"output":1,"command":"apply","exit_code":0,"outcome":"done","warnings":[],"ceremony":%q,"plan":{"path":"history/%s/plan.json","sha256":"<D>","prefix":"<P>"},"record":{"path":"history/%s/record.json","sha256":"<D>"},"artifacts":[%s],"trust_sequence":%d,"roots":[%s]}`+"\n",
		recordedName, recordedName, recordedName, strings.Join(arts, ","), rec.Trust, strings.Join(roots, ","))
	for _, form := range []string{"saved", "direct"} {
		dir, keys := arBundle(t)
		var r result
		if form == "saved" {
			r, _, _ = akApply(t, dir, keys)
		} else {
			// The plan of the first apply of a test root holds what no one can know before (its digest differs from run to run), so a person
			// types the first eight characters of the digest that the run shows.
			p := qtNewPty(t)
			call := qtNewCall()
			call.Stdin, call.StdinIsTerminal = p.slave, true
			finish := p.person(t, call.Stderr, qtStep{ask: qtAskConfirm, do: func() {
				if m := regexp.MustCompile(`plan digest ([0-9a-f]{64})`).FindStringSubmatch(call.Stderr.String()); m != nil {
					_, _ = p.master.WriteString(m[1][:8] + "\n")
				}
			}})
			r = qtDo(t, call, "--dir", dir, "--output", "json", "apply", "--key-dir", keys)
			finish()
		}
		if r.code != ExitOK {
			t.Fatalf("%s: exit %d: %s", form, int(r.code), r.stderr)
		}
		got := regexp.MustCompile(`"prefix":"[0-9a-f]{8}"`).ReplaceAllString(qtMaskSet(regexp.MustCompile(`[0-9a-f]{64}`).ReplaceAllString(r.stdout, "<D>")), `"prefix":"<P>"`)
		if got != want {
			t.Errorf("%s: the object is\n%s\nwant\n%s", form, got, want)
		}
	}
}

// qtMaskSet hides the digest in the name of a trust set.
func qtMaskSet(s string) string {
	return regexp.MustCompile(`/1-[0-9a-f]{8}/`).ReplaceAllString(s, "/1-<S>/")
}

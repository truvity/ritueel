//go:build linux

package software

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The limit of a key file is judged on the open file before a byte is read, and before a passphrase is asked.
func TestAKeyFileOverTheLimitIsRefusedBeforeItIsReadAndBeforeAPassphraseIsAsked(t *testing.T) {
	src := newPassSource(testPass)
	st, _, keys := openPassStore(t, src)
	long := filepath.Join(keys, "A.openpgp.key.age")
	f, err := os.Create(long)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(6 << 20); err != nil { // sparse: below the limit of the file layer, far above the limit of the store
		t.Fatal(err)
	}
	_ = f.Close()
	before := rchar(t)
	_, err = st.OpenOpenPGP(bg(), "A")
	read := rchar(t) - before
	if !errors.Is(err, ErrKeyFile) || !strings.Contains(err.Error(), "the key file is longer than 65536 bytes") {
		t.Fatalf("OpenOpenPGP: %v", err)
	}
	if read > MaxKeyFileSize {
		t.Errorf("%d bytes were read for a file that the limit refuses", read)
	}
	if len(src.asked) != 0 {
		t.Errorf("a passphrase was asked for a file that is refused by its size: %v", src.asked)
	}
	if _, err := st.ReadRevocation(bg(), "A", "compromised"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a revocation file that is not there: %v", err)
	}
	if st.Decrypted() {
		t.Error("the store says that it decrypted a file")
	}
}

func rchar(t testing.TB) int64 {
	t.Helper()
	b, err := os.ReadFile("/proc/self/io")
	if err != nil {
		t.Skipf("no /proc/self/io: %v", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "rchar: "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Skip("no rchar in /proc/self/io")
	return 0
}

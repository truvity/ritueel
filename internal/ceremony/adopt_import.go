package ceremony

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/keydir"
)

// ReasonImportInBundle is the reason code of an exported key file that lies inside the bundle folder, or inside
// the work tree of the repository that holds it: a secret key file does not belong in a folder that is kept.
const ReasonImportInBundle = "import-in-bundle"

// ReadExportFile reads the exported secret key file at path, for the plan of an adoption, once: the folder that
// holds it is judged against bundleDir by the judgement of the key directory (links resolved), and the file is
// refused when it lies in the bundle or in the work tree of the repository that holds the bundle; then it is read
// by [fsx.ReadFileOnce], which allocates one buffer of the size the open file has, so that no earlier copy of an
// unprotected secret is left behind. The caller clears the bytes when it has no more use for them. No text of an
// error holds the path or the name of the file: it says "the exported file" and the cause.
func ReadExportFile(path, bundleDir string) ([]byte, error) {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	if fi, serr := os.Stat(dir); (serr == nil && !fi.IsDir()) || errors.Is(serr, syscall.ENOTDIR) {
		return nil, errors.New("the folder of the exported file is not a folder")
	}
	place, err := keydir.Where(dir, bundleDir)
	var refusal *keydir.Refusal
	switch {
	case errors.As(err, &refusal):
		return nil, errors.New(folderFault(refusal.Reason))
	case err != nil:
		return nil, errors.New("the folder of the exported file cannot be judged against the bundle folder")
	case place.InBundle:
		return nil, &RefusedError{Reasons: []string{ReasonImportInBundle}, Msg: "the exported file lies inside the bundle folder, and a secret key file does not belong in a folder that is kept in a repository: move it out of the bundle and make the plan again; nothing was written"}
	case place.InRepository:
		return nil, &RefusedError{Reasons: []string{ReasonImportInBundle}, Msg: "the exported file lies inside the work tree of the repository that holds the bundle, and a secret key file does not belong in a repository: move it out and make the plan again; nothing was written"}
	}
	root, err := fsx.OpenFS(dir)
	if err != nil {
		if errors.Is(err, fsx.ErrLink) {
			return nil, errors.New("the folder of the exported file is a symbolic link")
		}
		return nil, errors.New("the folder of the exported file cannot be opened")
	}
	defer func() { _ = root.Close() }() // a read-only handle: its close says nothing the read did not
	data, err := fsx.ReadFileOnce(root, name)
	if errors.Is(err, fsx.ErrTooLarge) {
		// The reader of a key refuses a file of this size by the same reason: it is no key file of a person.
		return nil, &RefusedError{Reasons: []string{ReasonImportRefused}, Msg: fmt.Sprintf("the exported file is longer than %d bytes, the most that ritueel reads, so it is not the key file of a person; export the secret key of one key only; nothing was written", fsx.MaxReadSize)}
	}
	if err != nil {
		return nil, errors.New("the exported file " + exportFault(err))
	}
	return data, nil
}

// folderFault is the fault of the folder of the exported file, or of the bundle folder, in words of this command: the
// reason of the judgement of the key directory names "the folder" for the one and "the bundle folder" for the other,
// and neither is the key directory. It holds no path and no name.
func folderFault(reason string) string {
	if rest, ok := strings.CutPrefix(reason, "the folder "); ok {
		return "the folder of the exported file " + rest
	}
	return reason
}

// exportFault says why the exported file could not be read, in fixed words and never with its path or its name.
func exportFault(err error) string {
	switch {
	case errors.Is(err, fsx.ErrLink):
		return "is a symbolic link, which is not followed"
	case errors.Is(err, fsx.ErrNotRegular):
		return "is not a regular file"
	case errors.Is(err, fsx.ErrChanged):
		return "changed while it was read"
	case errors.Is(err, fs.ErrNotExist):
		return "does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "cannot be read: permission is refused"
	}
	return "cannot be read (its name must be ASCII letters, digits, dots, hyphens and underscores, at most 255 bytes, and it must be a regular file)"
}

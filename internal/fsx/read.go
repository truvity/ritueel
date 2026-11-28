package fsx

import (
	"fmt"
	"io/fs"
)

// ReadFile returns the whole content of the regular file at path, which is relative to the
// root of fsys, with "/" as the separator, and is walked from it one element at a time without
// following a link. A file that is not a regular file (a folder, a FIFO, a device) or that is a
// link is an error, and so is a file longer than [MaxReadSize]. The rules for the names of a
// path are those of the writer, except that a read may name a temporary name. The error of a
// failed read is an *[Error] with [StepOpenDir] (a failed walk) or [StepRead]; it does not
// stop any writer.
func ReadFile(fsys FS, path string) ([]byte, error) {
	if fsys == nil {
		return nil, ErrNoRoot
	}
	elems, err := parsePath(path, false)
	if err != nil {
		return nil, err
	}
	dir, name := elems[:len(elems)-1], elems[len(elems)-1]
	d, upto, err := openFolder(fsys, dir)
	if err != nil {
		return nil, &Error{Step: StepOpenDir, Path: upto, Err: err}
	}
	defer d.release()
	data, err := d.fs.ReadFile(name)
	if err != nil {
		return nil, &Error{Step: StepRead, Path: path, Err: err}
	}
	return data, nil
}

// ReadFileMax is [ReadFile] with a limit of its own, which is at most [MaxReadSize]: on the real file system a file longer than
// limit is refused from the size of the open file, before any byte of it is read, and the read takes at most one byte more than
// limit, so a file that grows meanwhile is refused too. The error wraps [ErrTooLarge]. A folder of another kind of FS reads the
// file whole, as [ReadFile] does, and then refuses one that is longer than limit.
func ReadFileMax(fsys FS, path string, limit int64) ([]byte, error) {
	if fsys == nil {
		return nil, ErrNoRoot
	}
	elems, err := parsePath(path, false)
	if err != nil {
		return nil, err
	}
	dir, name := elems[:len(elems)-1], elems[len(elems)-1]
	d, upto, err := openFolder(fsys, dir)
	if err != nil {
		return nil, &Error{Step: StepOpenDir, Path: upto, Err: err}
	}
	defer d.release()
	var data []byte
	if lim, ok := d.fs.(interface {
		ReadFileMax(name string, limit int64) ([]byte, error)
	}); ok {
		data, err = lim.ReadFileMax(name, limit)
	} else if data, err = d.fs.ReadFile(name); err == nil && int64(len(data)) > limit {
		clear(data)
		data, err = nil, fmt.Errorf("%w: more than %d bytes", ErrTooLarge, limit)
	}
	if err != nil {
		return nil, &Error{Step: StepRead, Path: path, Err: err}
	}
	return data, nil
}

// ReadFileOnce is [ReadFile] for a file that may hold a secret. It takes the size from the open file's own
// status and refuses a file longer than [MaxReadSize] before it allocates; it allocates once, reads exactly
// that many bytes into the one buffer, refuses a file that is longer or shorter when the read ends (it grew or
// shrank meanwhile), and clears the one buffer on every error, so that no copy of the content is left behind
// that the caller cannot reach. The caller clears the buffer when it has no more use for it. The rules for the
// path and the errors are those of [ReadFile]. A folder that is not a folder of the real file system gives an
// error that wraps [ErrInvalid]: no fallback copies the content through a growing buffer.
func ReadFileOnce(fsys FS, path string) ([]byte, error) {
	if fsys == nil {
		return nil, ErrNoRoot
	}
	elems, err := parsePath(path, false)
	if err != nil {
		return nil, err
	}
	dir, name := elems[:len(elems)-1], elems[len(elems)-1]
	d, upto, err := openFolder(fsys, dir)
	if err != nil {
		return nil, &Error{Step: StepOpenDir, Path: upto, Err: err}
	}
	defer d.release()
	once, ok := d.fs.(interface {
		ReadFileOnce(name string) ([]byte, error)
	})
	if !ok {
		return nil, &Error{Step: StepRead, Path: path, Err: fmt.Errorf("%w: this folder cannot read a file once", ErrInvalid)}
	}
	data, err := once.ReadFileOnce(name)
	if err != nil {
		return nil, &Error{Step: StepRead, Path: path, Err: err}
	}
	return data, nil
}

// ReadDir lists the folder at path, which is relative to the root of fsys and walked as
// [ReadFile] walks; the path "." is the root itself. The list holds every name in the folder,
// the temporary names that a stop left too. The caller that reads a bundle skips every name
// with the prefix [TempPrefix], compared without case, because a temporary folder holds whole
// files under ordinary names. A folder with more than [MaxDirEntries] names is an error that wraps
// [ErrTooMany], and nothing is returned in part. The names in the list are data from the stick,
// not names that the writer made: a hostile or damaged stick can give them any bytes, a control
// code, a character that reorders a text, bytes that are not UTF-8. A caller checks each name
// with [CheckName] before it shows the name (and shows it with %+q, never as it is) or uses it
// in a path; [ReadFile] refuses a name that breaks the rule in any case. The error of a failed read is an *[Error] as for
// [ReadFile].
func ReadDir(fsys FS, path string) ([]fs.DirEntry, error) {
	if fsys == nil {
		return nil, ErrNoRoot
	}
	var elems []string
	if path != "." {
		var err error
		if elems, err = parsePath(path, false); err != nil {
			return nil, err
		}
	}
	d, upto, err := openFolder(fsys, elems)
	if err != nil {
		return nil, &Error{Step: StepOpenDir, Path: upto, Err: err}
	}
	defer d.release()
	ents, err := d.fs.ReadDir()
	if err != nil {
		return nil, &Error{Step: StepRead, Path: path, Err: err}
	}
	if len(ents) > MaxDirEntries { // an FS that did not keep its promise
		return nil, &Error{Step: StepRead, Path: path, Err: fmt.Errorf("%w: %d names, more than %d", ErrTooMany, len(ents), MaxDirEntries)}
	}
	return ents, nil
}

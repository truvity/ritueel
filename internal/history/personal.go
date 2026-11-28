package history

import (
	"errors"
	"io/fs"
	"strings"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalset"
)

// personalWant is what the records say of the certificate of a trust set that has no root list: the digest that a record
// lists for the .pgp file, the trust sequence of that record, and the OpenPGP fingerprint that the record names for its root.
// conflict is set when two records list the file with another digest, sequence or fingerprint.
type personalWant struct {
	digest      string
	sequence    int64
	fingerprint string
	conflict    bool
}

// notePersonal notes the digest that a record lists for a file trust/<set>/<fingerprint>.pgp, so that a set with no root
// list is judged against what a record holds and never against the file in the bundle.
func (ck *checker) notePersonal(set string, a files.FileRef, sequence int64, root *files.PlanRoot) {
	file, ok := strings.CutPrefix(a.Path, "trust/"+set+"/")
	if !ok || strings.Contains(file, "/") || !strings.HasSuffix(file, personalset.CertificateExt) {
		return
	}
	fp := ""
	if root != nil {
		fp = root.OpenPGP
	}
	w := ck.personal[set]
	switch {
	case w == nil:
		ck.personal[set] = &personalWant{digest: a.SHA256, sequence: sequence, fingerprint: fp}
	case w.digest != a.SHA256 || w.sequence != sequence || w.fingerprint != fp:
		w.conflict = true
	}
}

// noRootList judges a trust set that has no root-list.json. A set that no record lists is left to the findings for an
// unlisted set. A listed set must be a personal set, and a personal set stands only in a personal bundle:
//   - it is exactly the two files of the shape, judged by [personalset.Judge] against the digest of the certificate that the
//     record lists (never the file's own) and the trust sequence of that record;
//   - the record that lists it names, as the OpenPGP fingerprint of its root, the fingerprint in the two file names;
//   - no other set of the bundle has a root list: a bundle is one kind or the other.
//
// A listed set that has neither a root list nor the personal shape is a failure too: no version of ritueel writes one, and
// the anchors and the return of roots would pass over it. Each is [PersonalSetInvalid].
func (ck *checker) noRootList(name string) error {
	if ck.listed[name] == nil {
		return nil
	}
	set := "trust/" + name
	ents, err := fsx.ReadDir(ck.fsys, set)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := ck.count(len(ents)); err != nil {
		return err
	}
	fp, ok := personalset.Shape(ents)
	if !ok {
		ck.col.add(PersonalSetInvalid, set, "the set has no root list, and it is not the two files of a personal set; no version of ritueel writes such a set")
		return nil
	}
	cert := set + "/" + fp + personalset.CertificateExt
	w := ck.personal[name]
	switch {
	case w == nil:
		ck.col.add(PersonalSetInvalid, cert, "no record lists the certificate, so the set cannot be judged")
		return nil
	case ck.listed[name].conflict:
		ck.col.add(PersonalSetInvalid, set, "the set is listed by records at different places of the history; a personal set is written by one ceremony")
		return nil
	case w.conflict:
		ck.col.add(PersonalSetInvalid, cert, "the records that list the certificate differ in its digest, in the trust sequence or in the fingerprint of the root")
		return nil
	case w.fingerprint != fp:
		ck.col.add(PersonalSetInvalid, set, "the record that lists the set does not name the fingerprint in the file names as the OpenPGP fingerprint of its root, and a personal set belongs to a personal key")
		return nil
	case len(ck.rootLists) > 0:
		ck.col.add(PersonalSetInvalid, set, "another set of the bundle has a root list, and a personal set stands only in a bundle where no set has one")
		return nil
	}
	_, err = personalset.Judge(set, ents, func(file string) ([]byte, error) {
		data, st, rerr := ck.rd.read(set + "/" + file)
		switch {
		case rerr != nil:
			return nil, rerr
		case st.kind == standMissing:
			return nil, fs.ErrNotExist
		case st.kind == standNotFile && strings.Contains(st.why, "link"):
			return nil, fsx.ErrLink
		case st.kind == standNotFile && strings.Contains(st.why, "longer"):
			return nil, fsx.ErrTooLarge
		case st.kind == standNotFile:
			return nil, fsx.ErrNotRegular
		}
		return data, nil
	}, w.sequence, w.digest)
	var pe *personalset.Error
	switch {
	case errors.As(err, &pe):
		path := set
		if pe.Member != "" {
			path += "/" + pe.Member
		}
		ck.col.add(PersonalSetInvalid, path, pe.Reason)
		return nil
	case err != nil:
		return err
	}
	return nil
}

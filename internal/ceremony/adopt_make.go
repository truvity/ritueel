package ceremony

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/jsonset"
	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
)

// This file is the make step of an adoption (record 0008, rule 5): it keeps the key of the person in a key file,
// makes the signatures of a verified plan with the KEPT key, stores the revocations that the plan lists, and makes
// the certificate, in this order, which is the order of writes of record 0005 for a key that arrives and not one
// that is born: the key file and the stored revocations exist before any certificate does, so that at every stop
// the secret is already kept and nothing says "adopted" without a key behind it. It is a library: it writes no
// file of the bundle, no attempt and no transcript, asks no confirmation and prompts for nothing. The run that
// wraps it (the confirmation, the passphrases, the attempt, the files of the journals, the trust set, root.json
// and the record) is built on its result.

// The steps of the make step, which a [*StoppedError] names in its Step, in this order.
const (
	StepAdoptKeyFile     = "adopt-key-file"
	StepAdoptOpenKey     = "adopt-open-key"
	StepAdoptSign        = "adopt-sign"
	StepAdoptRevoke      = "adopt-revoke"
	StepAdoptCertificate = "adopt-certificate"
)

// The checks that the make step runs, which [AdoptionMade.Checked] names when they passed, in this order. Each
// is made by code that did not sign what it checks: go-crypto verifies each signature and each revocation, the
// reader of internal/openpgp reads the merged certificate as a later ceremony will, and go-crypto reads it again
// as a keyring and as an armour block.
const (
	CheckedAdoptedKeyFile      = "adopted-key-file"
	CheckedAdoptionSignatures  = "adoption-signatures"
	CheckedAdoptionRevocations = "adoption-revocations"
	CheckedAdoptedCertificate  = "adopted-certificate"
)

// AdoptStore is exactly what the make step uses of a key store: the four methods of the software store in the
// passphrase mode ([software.Store]) that keep and open the key of an adoption and its revocations. A test stops
// the make step at each step by passing a store that fails there.
type AdoptStore interface {
	// SaveAdopted keeps the primary of the exported key in `<label>.openpgp.key.age`; it asks its passphrase source
	// for the passphrase of the exported file (role Import, when the secret is protected) and for the new
	// passphrase (role Choose), and reads the file back itself.
	SaveAdopted(ctx context.Context, label string, fk *openpgp.ForeignKey) error
	// OpenAdopted opens the key file again, with the new passphrase, held to what the plan says of the key.
	OpenAdopted(ctx context.Context, label string, want software.Expect) (*software.AdoptedKey, error)
	// SaveRevocation keeps one key revocation packet under the new passphrase, and ReadRevocation gives it back.
	SaveRevocation(label, reason string, sig []byte) error
	ReadRevocation(ctx context.Context, label, reason string) ([]byte, error)
	// OneNewPassphrase says that the key files of the store have ONE passphrase by construction: its source is a
	// [software.Session] built with [software.ZeroIsChosen], which gives the key file and every revocation file the
	// one passphrase that it chose and answers every opening with it. The make step refuses a store that does not
	// say it before anything is written. (The software store says it for such a session, and a test store says it
	// as it likes.)
	OneNewPassphrase() bool
}

var _ AdoptStore = (*software.Store)(nil)

// AdoptMakeIn is what [MakeAdoption] needs. Every member is required.
type AdoptMakeIn struct {
	// Env gives the clock, for the lines of the journal of signatures and for the bounds of the plan. The
	// signatures themselves are dated by the ceremony time of the plan.
	Env Env
	// Store keeps the key and its revocations.
	Store AdoptStore
	// Plan is the value that [VerifyAdoptionPlan] returned: the plan that the person confirmed, held to the
	// exported file and the wanted copies. [MakeAdoption] wipes it.
	Plan *VerifiedAdoption
	// Confirmed is the digest that the person confirmed, in the form that the run of a plan takes it: the whole
	// digest of the plan in 64 lower-case hexadecimal digits (what --confirm gives), or the first eight characters
	// that a person types, in either case. It must be the digest of the bytes of the verified plan; anything else is
	// [ErrNotConfirmed], before anything is written.
	Confirmed string
	// Label is the label of the key; it must be the label of the plan.
	Label string
	// Trace is where the line of each signature is written: the same seam as the first apply of a test root. An
	// adoption writes no birth line, since no key is born.
	Trace Trace
}

// MadeAdoptSignature is a signature that the make step made, as the journal of signatures has it.
type MadeAdoptSignature struct {
	// N, Kind and Subject are the entry of the plan, and Key the fingerprint of the key.
	N       int64
	Kind    string
	Subject string
	Key     string
	// SignatureSHA256 is the SHA-256 of the signature packet.
	SignatureSHA256 string
}

// MadeAdoptRevocation is a key revocation that was stored: its reason and the SHA-256 of its packet, which is
// the digest that the bundle keeps (record 0007, rule 23).
type MadeAdoptRevocation struct {
	Reason string
	SHA256 string
}

// AdoptionMade is what [MakeAdoption] returns: the certificate of the adopted key with the additions of the plan,
// and what the record needs. Nothing in it is a secret, and nothing of it is written: the caller writes it.
type AdoptionMade struct {
	// Label and Fingerprint are the key's.
	Label       string
	Fingerprint string
	// Certificate is the certificate, binary, and Armoured the same packets in one armour block; both are read
	// back by the reader of internal/openpgp and by go-crypto before they are returned. CertificateSHA256 is the
	// SHA-256 of Certificate, the digest that the record of the bundle holds and a later ceremony reads the
	// certificate against.
	Certificate       []byte
	Armoured          []byte
	CertificateSHA256 string
	// Signatures are the signatures of the adoption in the order of the plan (the key revocations last), and
	// Revocations the stored key revocations by reason, in the order of the plan.
	Signatures  []MadeAdoptSignature
	Revocations []MadeAdoptRevocation
	// Journal is the lines that the journal of signatures accepted, whole.
	Journal JournalRead
	// Record is the root of the ceremony record: the plan's root, which is the adopted key in a software key
	// file that can be copied, rebuilt from the verified plan.
	Record files.PlanRoot
	// Checked names the checks that passed, in the fixed order of the list above.
	Checked []string
}

// MakeAdoption makes the adoption of a verified plan, in this order, each step a named stop ([*StoppedError]) when it
// fails:
//
//	adopt-key-file     the store keeps the key: [AdoptStore.SaveAdopted] (it asks for the passphrase of the exported
//	                   file when the export is protected and for the new passphrase, and reads the file back)
//	adopt-open-key     the store opens the file again with the new passphrase, held to the fingerprint, the creation
//	                   time and the certificate of the plan: from here on the key that signs is the KEPT key, and not
//	                   the secret of the export
//	adopt-sign         the issuer is made from the export's key and that signer; the signatures of the plan are made
//	                   once, on the one snapshot of the key, and each is compared with the entry of the plan at its
//	                   place (digest of what it signs, kind, subject) and verified by go-crypto; then one line of the
//	                   journal of signatures for each
//	adopt-revoke       for each key revocation of the plan, in its order: the planned entry is signed, compared and
//	                   verified by go-crypto, stored under the new passphrase, read back and compared packet for packet,
//	                   and then it has its line
//	adopt-certificate  the certificate is merged, read back as a later ceremony reads it (against the SHA-256 of what
//	                   was just made) and compared with the plan: the fingerprint, the end of the key, the live and the
//	                   retired user IDs, the primary one, the subkeys untouched and not revoked; go-crypto reads it as a
//	                   keyring; and the armoured form is read back to the same packets
//
// It writes nothing into the bundle and no file of its own: it returns the certificate and the digests, and the
// caller writes them. A fault before the first step is an error that writes nothing and is not a stop: no store, no
// trace, a store that does not say [AdoptStore.OneNewPassphrase], a plan that was used already or is being made by
// another call (that call is refused and touches nothing), a clock that is stale for the plan, another label, or a
// confirmation that is not the digest of the plan ([ErrNotConfirmed]). Every call that gets past the first
// check spends the verified plan, also one that refuses before the first step: the caller verifies again to try
// again. One fault does not spend it: a wrong passphrase of the exported file, which the store finds before it writes
// anything, is an [*ExportPassphraseError] ([ErrExportPassphrase]), not a stop; the key directory is as it was, no
// temporary file stands there, and the caller makes the source forget the passphrase of the role Import
// ([software.Session.Forget]) and calls again with the same value.
//
// A stop leaves what the steps before it wrote, and ritueel deletes nothing: the text of the stop says, in fixed
// words, what stands in the key directory (the key file, the revocation files, and a file that already stood there
// and that ritueel did not write or change), whether any of the signatures of the plan was made and how many lines
// the journal of signatures holds, that no certificate, no root file and no record was written, and that the exported
// file was not touched. It does not say what to do next: the words about the attempt, about what a person starts
// again with and about which files to keep are the caller's, since they depend on what the caller wrote before and
// will write after. A stop before the first signature of the plan and a stop after it are different for the person:
// signatures of a real key then exist, though none was published, and the text says which it is. (The key store's own
// check of the key file signs random values with the key; those are no signature of the plan.)
//
// What the caller must have done: made the store's source a session built with [software.ZeroIsChosen]
// ([software.NewSession]), which the make step checks: the key file and every revocation file get ONE new passphrase,
// asked once, and every opening of them is answered with it. It tried the passphrase of the exported file before it
// opened its attempt ([VerifiedAdoption.CheckExportPassphrase], after the confirmation), so that a typing mistake
// costs nothing. The session is the caller's and the caller closes it.
//
// What is wiped, on every path but the retry above: the key that the store opened ([software.AdoptedKey.Close]) and
// the key read from the export, with the secret it holds ([VerifiedAdoption.Wipe]), so a plan is made once. What
// cannot be: the copies that the standard library's key types and the garbage collector made while the secret was
// open and used (the store lists them), the exported file that the caller read (it clears its own buffer), and the
// memory of a source of passphrases that is not the session. No passphrase and no secret byte is in a returned value,
// an error text or a journal line; the certificate is public and holds public bytes of the exported file.
func MakeAdoption(ctx context.Context, in AdoptMakeIn) (*AdoptionMade, error) {
	v := in.Plan
	if v == nil || v.plan == nil || v.plan.Adoption == nil || v.fk == nil || v.built == nil || v.places == nil {
		return nil, makeErr("input", nil, "there is no verified plan: only the value that VerifyAdoptionPlan returns is made")
	}
	// The mark is set first and atomically: a second call, at once or later, is refused here and touches nothing.
	if !v.spent.CompareAndSwap(false, true) {
		return nil, makeErr("input", nil, "the verified plan is being made or was made already, and a plan is made once")
	}
	m := &adoptMaker{in: in}
	defer func() {
		if m.retry {
			v.spent.Store(false)
			return
		}
		v.Wipe()
	}()
	if err := m.checkInput(ctx); err != nil {
		return nil, err
	}
	return m.run(ctx)
}

// adoptMaker is one run of [MakeAdoption].
type adoptMaker struct {
	in  AdoptMakeIn
	v   *VerifiedAdoption
	tap *tapTrace
	pk  *packet.PublicKey

	// What the stops say stands in the key directory and in the journal.
	keyFile    int      // 0 nothing tried, 1 the write was tried, 2 written and read back, 3 opened again
	signs      int      // 0 none made, 1 the signing was tried, 2 every signature of the adoption exists in memory
	journalled int      // the lines of the journal of signatures
	cut        bool     // a write of a line failed, so one more line than journalled may stand
	stored     []string // the reasons whose revocation file the store wrote
	unread     string   // the reason whose file was written and whose read-back or check did not succeed
	storing    string   // the reason whose file was being written
	key        *software.AdoptedKey
	issuer     *openpgp.AdoptedIssuer
	ext        *openpgp.Extension

	// existing is what already stood in the key directory under a name that ritueel was to write.
	existing []string
	// retry is set for the one fault that does not spend the plan.
	retry bool

	made []MadeAdoptSignature
	revs []MadeAdoptRevocation
}

// checkInput refuses everything that is wrong before the first write: [checkAdoptionInput], and a trace that is usable.
func (m *adoptMaker) checkInput(ctx context.Context) error {
	in := m.in
	pk, err := checkAdoptionInput(ctx, in.Env, in.Store, in.Plan, in.Confirmed, in.Label)
	if err != nil {
		return err
	}
	tap, err := newTap(in.Trace)
	if err != nil {
		return makeErr("input", err, "the journals are not usable")
	}
	m.v, m.tap, m.pk = in.Plan, tap, pk
	return nil
}

// checkStoreGivesOneNewPassphrase refuses a store whose source is not a session built to give the key file and every
// revocation file one new passphrase. A run that opens the store asks it at once, so that it is refused before anything is
// asked of a person.
func checkStoreGivesOneNewPassphrase(store AdoptStore) error {
	if isNilValue(store) {
		return makeErr("input", nil, "there is no key store")
	}
	var one bool
	if err := guardMake("key store", func() error { one = store.OneNewPassphrase(); return nil }); err != nil || !one {
		return makeErr("input", nil, "the source of passphrases of the key store is not a session built to give the key file and every revocation file one new passphrase, and nothing was written")
	}
	return nil
}

// checkAdoptionInput holds everything that the make step needs of its input and can judge before it writes: the context, a
// verified plan that was not used or wiped, a store that gives one new passphrase, the confirmation, the label, the clock
// against the plan (the refusals of the verification, with the same reasons and exit code: the plan has grown too old, the
// clock is behind, the key has ended) and the certificate of the exported key as the library reads it. It spends nothing and
// writes nothing, so that the run of an adoption can call it as its last act before an attempt is opened, where a person who
// took long at the prompts would meet these refusals otherwise after it. It returns the public key that the library read.
func checkAdoptionInput(ctx context.Context, env Env, store AdoptStore, v *VerifiedAdoption, confirmed, label string) (*packet.PublicKey, error) {
	bad := func(format string, args ...any) error { return makeErr("input", nil, format, args...) }
	if ctx == nil {
		return nil, bad("there is no context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if v == nil || v.plan == nil || v.fk == nil || v.fk.Wiped() {
		return nil, bad("the verified plan was used or wiped already, and a plan is made once")
	}
	if err := checkStoreGivesOneNewPassphrase(store); err != nil {
		return nil, err
	}
	if !confirmsPlan(confirmed, v.plan.SHA256) {
		return nil, fmt.Errorf("%w: what was passed is not the digest of the verified plan, and nothing was written", ErrNotConfirmed)
	}
	if label != v.plan.Adoption.Label {
		return nil, bad("the label is not the label of the plan")
	}
	now, err := env.now()
	if err != nil {
		return nil, err
	}
	if err := checkAdoptionClock(v.plan, now); err != nil {
		return nil, err
	}
	pk, err := libraryKey(v.fk.Certificate())
	if err != nil {
		return nil, makeErr("input", err, "the certificate of the exported key is not read by the library")
	}
	return pk, nil
}

// confirmsPlan holds a confirmation to the digest of the plan as the run of a plan does: the whole digest exactly, or the
// first [typedLength] characters of it in either case, which a person types.
func confirmsPlan(confirmed, digest string) bool {
	if len(confirmed) == len(digest) {
		return confirmed == digest
	}
	return typedMatches(confirmed, digest)
}

// run is the whole of the make step after the input.
func (m *adoptMaker) run(ctx context.Context) (*AdoptionMade, error) {
	defer func() {
		if m.key != nil {
			_ = m.key.Close()
		}
	}()
	if err := m.saveKey(ctx); err != nil {
		if m.retry {
			return nil, err
		}
		return nil, m.stop(StepAdoptKeyFile, err)
	}
	if err := m.openKey(ctx); err != nil {
		return nil, m.stop(StepAdoptOpenKey, err)
	}
	if err := m.sign(ctx); err != nil {
		return nil, m.stop(StepAdoptSign, err)
	}
	if err := m.revoke(ctx); err != nil {
		return nil, m.stop(StepAdoptRevoke, err)
	}
	made, err := m.certificate(ctx)
	if err != nil {
		return nil, m.stop(StepAdoptCertificate, err)
	}
	return made, nil
}

// saveKey is step a: the key file.
func (m *adoptMaker) saveKey(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.keyFile = 1
	if err := guardMake("key store", func() error { return m.in.Store.SaveAdopted(ctx, m.in.Label, m.v.fk) }); err != nil {
		if errors.Is(err, openpgp.ErrWrongPassphrase) {
			// Only the opening of the EXPORT gives this error (the store wraps it in errAdoptedSource), and the store
			// opens the export before it writes a byte or makes a name: nothing stands in the key directory, and the
			// person may try again. A wrong passphrase that the store's own read-back gives after the write is the
			// store's sentinel and not this one, and it is a stop like any other fault.
			m.retry, m.keyFile = true, 0
			return &ExportPassphraseError{err: err}
		}
		if errors.Is(err, software.ErrKeyExists) {
			m.existing = append(m.existing, m.in.Label+".openpgp.key.age")
		}
		return err
	}
	// The store read the file back and opened it with the new passphrase before it returned.
	m.keyFile = 2
	return nil
}

// openKey is step b: the key file is opened again, and the signer from here on is the kept key.
func (m *adoptMaker) openKey(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a := m.v.plan.Adoption
	want := software.Expect{Fingerprint: a.Fingerprint, Created: m.v.created, Cert: m.v.fk.Certificate()}
	var key *software.AdoptedKey
	err := guardMake("key store", func() (e error) { key, e = m.in.Store.OpenAdopted(ctx, m.in.Label, want); return e })
	if err != nil {
		if !isNilValue(key) {
			_ = key.Close()
		}
		return err
	}
	if isNilValue(key) {
		return ownf("the key store gave no key")
	}
	m.key = key
	m.keyFile = 3
	if key.Fingerprint() != a.Fingerprint || !key.Created().Equal(m.v.created) {
		return ownf("the key that was opened is not the key of the plan")
	}
	return nil
}

// sign is step c: the issuer, the signatures of the plan, their checks, and a line for each.
func (m *adoptMaker) sign(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	issuer, err := openpgp.NewAdoptedIssuer(m.v.fk, m.key)
	if err != nil {
		return ownErr(err, "the issuer of the adopted key was not made")
	}
	m.issuer = issuer
	params := m.v.built.params
	params.Adding = slices.Clone(params.Adding)
	params.Retiring = slices.Clone(params.Retiring)
	params.ResignWeak = slices.Clone(params.ResignWeak)
	params.Reasons = slices.Clone(params.Reasons)
	// the clock once more, right before the first signature: a person confirmed some time ago
	now, err := m.in.Env.now()
	if err != nil {
		return err
	}
	if reason, msg := adoptionClockProblem(m.v.plan, now); reason != "" {
		// The key file was written already: the words are not those of a refusal before anything is written.
		return &RefusedError{Reasons: []string{reason}, Msg: "the clock no longer fits the plan, which was found after the key file was written and before any signature of the plan was made: " + msg}
	}
	m.signs = 1
	var ext *openpgp.Extension
	if err := guardMake("signer", func() (e error) { ext, e = openpgp.ExtendAdopted(nil, issuer, params); return e }); err != nil {
		return ownErr(err, "the signatures of the adoption were not made")
	}
	m.ext = ext
	m.signs = 2
	planned := m.v.built.planned
	got := ext.Plan().Signatures
	adds := ext.Additions()
	revs := countKeyRevocations(planned)
	if len(got) != len(planned) || len(adds) != len(planned)-revs {
		return ownf("the signatures that were made are not as many as the plan lists")
	}
	for i := range planned {
		if !sameEntry(got[i], planned[i]) {
			return ownf("the planned entry %d that the signing used is not the entry of the plan", i+1)
		}
	}
	// Every signature is compared and verified before the first is counted, so that no line stands for a signature
	// that was not checked.
	for i, add := range adds {
		if err := m.checkAddition(i, add); err != nil {
			return err
		}
	}
	for i, add := range adds {
		saved := m.v.plan.AdoptSignatures[i]
		if err := m.count(ctx, saved, digestHex(add.Signature())); err != nil {
			return err
		}
	}
	return nil
}

// countKeyRevocations is the number of key revocations among the planned entries, which come last.
func countKeyRevocations(planned []openpgp.PlannedSignature) int {
	n := 0
	for _, p := range planned {
		if p.Kind == openpgp.PlannedKeyRevocation {
			n++
		}
	}
	return n
}

// sameEntry tells whether two planned entries are the same signature: the same kind, subject, type, time and
// reason, and the same digest of what they hash, which covers everything that the signature says.
func sameEntry(a, b openpgp.PlannedSignature) bool {
	return a.Kind == b.Kind && a.Subject == b.Subject && a.Type == b.Type && a.Created.Equal(b.Created) &&
		a.Reason == b.Reason && a.HasReason == b.HasReason && a.TBSSHA256 == b.TBSSHA256
}

// checkAddition holds the addition at place i to the entry of the plan at that place (the digest of what it signs,
// the kind and the subject) and has go-crypto verify it.
func (m *adoptMaker) checkAddition(i int, add openpgp.Addition) error {
	saved := m.v.plan.AdoptSignatures[i]
	entry := m.v.built.planned[i]
	bad := func(what string) error {
		return ownf("the signature %d (%s of %s) is not the one that the plan lists: %s", saved.N, saved.Kind, saved.Subject, what)
	}
	if hexDigest := fmt.Sprintf("%x", add.PlannedDigest()); hexDigest != saved.TBSSHA256 {
		return bad("the digest of what it signs differs")
	}
	var text, kind string
	userID := true
	switch a := add.(type) {
	case *openpgp.SelfCertification:
		text, kind = a.UserID(), kindPrimarySelf
	case *openpgp.NewUserID:
		text, kind = a.UserID(), kindPrimarySelf
	case *openpgp.UserIDRevocation:
		text, kind = a.UserID(), kindUserIDRevocation
	case *openpgp.DirectKeyCertification:
		kind, userID = kindPrimarySelf, false
	default:
		return bad("its kind is not one that an adoption makes")
	}
	subject := m.in.Label
	if userID {
		place, ok := m.v.places[digestHex([]byte(text))]
		if !ok || text != entry.Subject {
			return bad("its user ID is not the one of the plan")
		}
		subject = userIDWord(m.in.Label, place)
	} else if entry.Kind != openpgp.PlannedDirectKey {
		return bad("it is not the direct-key signature that the plan lists")
	}
	if kind != saved.Kind || subject != saved.Subject {
		return bad("its kind or its subject differs")
	}
	if err := verifyWithLibrary(m.pk, add.Signature(), entry); err != nil {
		return ownErr(err, "the signature %d (%s of %s) does not verify with the library", saved.N, saved.Kind, saved.Subject)
	}
	return nil
}

// count writes the line of a signature that was made and checked, and keeps what the record needs of it.
func (m *adoptMaker) count(ctx context.Context, saved AdoptSignature, sigSHA string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	at, err := m.in.Env.now()
	if err != nil {
		return err
	}
	line := files.SignatureLine{At: timeText(at), N: saved.N, Kind: saved.Kind, Key: m.v.fingerprint, SignatureSHA256: sigSHA}
	raw, err := line.Canonical()
	if err != nil {
		return ownErr(err, "the line of the signature %d cannot be written", saved.N)
	}
	if err := m.tap.signatures.Append(raw); err != nil {
		m.cut = true // the line may stand although its write failed: its flush or its sync was cut
		return ownErr(err, "the line of the signature %d was not written", saved.N)
	}
	m.journalled++
	m.made = append(m.made, MadeAdoptSignature{N: saved.N, Kind: saved.Kind, Subject: saved.Subject, Key: m.v.fingerprint, SignatureSHA256: sigSHA})
	return nil
}

// revoke is step d: each key revocation of the plan, in its order.
func (m *adoptMaker) revoke(ctx context.Context) error {
	planned := m.v.built.planned
	first := len(planned) - countKeyRevocations(planned)
	for i := first; i < len(planned); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry, saved := planned[i], m.v.plan.AdoptSignatures[i]
		if saved.Kind != kindPrimaryRevocation || saved.Reason != entry.Reason.Text || fmt.Sprintf("%x", entry.TBSSHA256) != saved.TBSSHA256 {
			return ownf("the planned revocation %d is not the key revocation of the plan", saved.N)
		}
		var rev *openpgp.KeyRevocation
		if err := guardMake("signer", func() (e error) { rev, e = openpgp.RevokeAdoptedKey(nil, m.issuer, entry); return e }); err != nil {
			return ownErr(err, "the revocation %d (reason %s) was not made", saved.N, saved.Reason)
		}
		sig := rev.Signature()
		if fmt.Sprintf("%x", rev.PlannedDigest()) != saved.TBSSHA256 {
			return ownf("the revocation %d is not the one that the plan lists: the digest of what it signs differs", saved.N)
		}
		if err := verifyWithLibrary(m.pk, sig, entry); err != nil {
			return ownErr(err, "the revocation %d (reason %s) does not verify with the library", saved.N, saved.Reason)
		}
		m.storing = saved.Reason
		if err := guardMake("key store", func() error { return m.in.Store.SaveRevocation(m.in.Label, saved.Reason, sig) }); err != nil {
			if errors.Is(err, software.ErrKeyExists) {
				m.existing = append(m.existing, m.in.Label+".revocation."+saved.Reason+".pgp.age")
				m.storing = ""
			}
			return ownErr(err, "the revocation %d (reason %s) was not stored", saved.N, saved.Reason)
		}
		// The file stands from here: it is counted before it is read back.
		m.stored, m.storing, m.unread = append(m.stored, saved.Reason), "", saved.Reason
		var back []byte
		if err := guardMake("key store", func() (e error) { back, e = m.in.Store.ReadRevocation(ctx, m.in.Label, saved.Reason); return e }); err != nil {
			return ownErr(err, "the stored revocation %d (reason %s) cannot be read back", saved.N, saved.Reason)
		}
		if !bytes.Equal(back, sig) {
			return ownf("the stored revocation %d (reason %s) is not the packet that was made", saved.N, saved.Reason)
		}
		if err := verifyWithLibrary(m.pk, back, entry); err != nil {
			return ownErr(err, "the stored revocation %d (reason %s) does not verify with the library", saved.N, saved.Reason)
		}
		m.unread = ""
		if err := m.count(ctx, saved, digestHex(sig)); err != nil {
			return err
		}
		m.revs = append(m.revs, MadeAdoptRevocation{Reason: saved.Reason, SHA256: digestHex(sig)})
	}
	return nil
}

// stop makes the error of a fault in a step: a [*StoppedError] that says what is on disk and in the journal, true in
// every case. It says nothing about the attempt, about what to do next or about what to keep: those words are the
// caller's, who knows what it wrote before this step and what it will write after it.
func (m *adoptMaker) stop(step string, err error) error {
	var already *StoppedError
	if errors.As(err, &already) {
		return err
	}
	label := m.in.Label
	keyName := label + ".openpgp.key.age"
	var parts []string
	switch {
	case slices.Contains(m.existing, keyName):
		parts = append(parts, "a file named "+keyName+" already stands in the key directory, and ritueel did not write or change it; a temporary file of the writer may stand beside it")
	case m.keyFile == 0:
		parts = append(parts, "ritueel wrote nothing to the key directory")
	case m.keyFile == 1:
		parts = append(parts, "the key directory may hold "+keyName+", which holds the key under the new passphrase when the write got as far as its read back, and a temporary file of the writer may stand beside it")
	case m.keyFile == 2:
		parts = append(parts, "the key directory holds "+keyName+", written and read back, and opening it again did not succeed")
	default:
		parts = append(parts, "the key directory holds "+keyName+", written, read back and opened again")
	}
	var checked []string
	for _, r := range m.stored {
		if r != m.unread {
			checked = append(checked, label+".revocation."+r+".pgp.age")
		}
	}
	if len(checked) > 0 {
		parts = append(parts, "ritueel wrote and read back the revocation files "+strings.Join(checked, ", "))
	}
	if m.unread != "" {
		parts = append(parts, "ritueel wrote the revocation file "+label+".revocation."+m.unread+".pgp.age, and its read-back or its check did not succeed")
	}
	for _, name := range m.existing {
		if name != keyName {
			parts = append(parts, "a file named "+name+" already stands in the key directory, and ritueel did not write or change it")
		}
	}
	if m.storing != "" {
		parts = append(parts, "ritueel may have written the revocation file "+label+".revocation."+m.storing+".pgp.age")
	}
	if m.keyFile >= 1 && len(m.stored) == 0 && m.storing == "" {
		parts = append(parts, "ritueel wrote no revocation file")
	}
	var sigs string
	total := len(m.v.plan.AdoptSignatures)
	additions := total - countKeyRevocations(m.v.built.planned)
	selfTest := ""
	if m.keyFile >= 1 {
		selfTest = " (the key store's own check of the key file may have signed a random test value with the key, which is no signature of the plan)"
	}
	switch m.signs {
	case 0:
		sigs = "none of the signatures of the plan was made" + selfTest
	case 1:
		sigs = "signatures of the plan may have been made with the real key and were not kept, and none was journalled, written or published"
	default:
		sigs = fmt.Sprintf("signatures of the real key exist, though none was published: the %d additions of the plan (the signatures of the user IDs and of the key, which live in this process only) were made, the key revocations that stand in the key directory are those named above (%d of %d), and %d of the %d signatures of the plan have a line in the journal of signatures%s",
			additions, len(m.stored), total-additions, m.journalled, total, m.cutWords())
	}
	msg := fmt.Sprintf("the ceremony history/%s stopped at %s%s; %s; %s; the journal of signatures holds %d lines%s; no certificate, no root file and no record was written by this step; the exported file was not touched; ritueel deleted nothing",
		jsonset.EscapeExact(m.v.plan.Name), step, plainCause(err), strings.Join(parts, "; "), sigs, m.journalled, m.cutWords())
	return &StoppedError{Ceremony: m.v.plan.Name, Step: step, Attempt: true, Msg: jsonset.Escape(msg), err: err}
}

// cutWords says that one more line than counted may stand, when a write of a line failed.
func (m *adoptMaker) cutWords() string {
	if m.cut {
		return ", or one more when the last write was cut"
	}
	return ""
}

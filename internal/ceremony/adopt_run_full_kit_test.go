package ceremony_test

import (
	"context"
	"errors"
	"io/fs"
	"sort"
	"strings"
	"testing"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/keystore/software"
)

// The kit of the tests of the whole run of an adoption, through Run, with the fake store that opens a real key file and
// keeps the revocations in memory.

// crStore is the fake store of the make step as a store of the run: it can be closed, and it checks the kept key.
type crStore struct {
	*mgFake
	closed   int
	checkErr error
	// tamper makes the revocations read differently after the make step has read each back once.
	tamper bool
	// panicRead makes the reads of the revocations after the make step panic, and panicCheck the check of the key.
	panicRead, panicCheck bool
	reads                 int
}

// ReadRevocation is the fake's, except that a reason with no file is a file that is not there, as in the real store.
func (c *crStore) ReadRevocation(ctx context.Context, label, reason string) ([]byte, error) {
	if _, ok := c.revs[reason]; !ok {
		return nil, errors.Join(errors.New("test: the file cannot be read"), fs.ErrNotExist)
	}
	if c.reads++; c.panicRead && c.reads > 2 {
		panic("test: the store panics in a read")
	}
	b, err := c.mgFake.ReadRevocation(ctx, label, reason)
	if c.tamper && c.reads > 2 && err == nil {
		b[0] ^= 1
	}
	return b, err
}

func (c *crStore) Close() error { c.closed++; return nil }

func (c *crStore) CheckAdopted(ctx context.Context, label string, want software.Expect) error {
	if c.panicCheck {
		panic("test: the store panics in its check")
	}
	if c.checkErr != nil {
		return c.checkErr
	}
	return c.real.CheckAdopted(ctx, label, want)
}

// crSetup is an arSetup that runs with the fake store.
type crSetup struct {
	*arSetup
	fake   *crStore
	ctx    context.Context
	cancel context.CancelFunc
}

func crNew(t *testing.T, protect bool) *crSetup {
	t.Helper()
	if !protect {
		t.Fatal("the fake store holds the key file of the protected fixture")
	}
	s := &crSetup{arSetup: arNew(t, true)}
	f, ctx := mgFakeFor(t)
	s.ctx, s.cancel = context.WithCancel(ctx)
	t.Cleanup(s.cancel)
	f.cancel = s.cancel
	s.fake = &crStore{mgFake: f}
	return s
}

// in is the RunIn of the run, with the fake store.
func (s *crSetup) in(saved bool) ceremony.RunIn {
	in := s.arSetup.in(saved)
	in.OpenAdoptStore = func(string, string, software.PassphraseSource) (ceremony.AdoptRunStore, error) {
		s.opened++
		return s.fake, nil
	}
	return in
}

// run is Run.
func (s *crSetup) run(saved bool) (*ceremony.Done, error) { return ceremony.Run(s.ctx, s.in(saved)) }

// failAt makes the writer of the bundle fail at its nth changing call from now on: the bundle is opened again, since the writer
// counts from its start.
func (s *crSetup) failAt(n int) {
	s.t.Helper()
	s.bundle = openBundle(s.t, s.bundleDir(), n)
	s.mark = 0
}

// crAdded lists what a run added to the folder, as paths under the root, in order.
func crAdded(t *testing.T, before, after map[string]string) []string {
	t.Helper()
	var out []string
	for k := range after {
		if _, had := before[k]; !had {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func crHas(list []string, part string) bool {
	for _, p := range list {
		if strings.Contains(p, part) {
			return true
		}
	}
	return false
}

func crTree(t *testing.T, s *crSetup) map[string]string { return tree(t, s.root) }

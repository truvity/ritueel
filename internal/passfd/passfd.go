// Package passfd gives the passphrases of a ceremony to the software key store from a file
// descriptor that a script opened (the flag --passphrase-fd N; record 0005, rule 27). It is the
// way for a script: a person at a terminal is asked by internal/prompt.
//
// The protocol is fixed for each kind of ceremony and is the same every time, so that a script
// cannot shift a line by mistake. A line ends with one line feed. The descriptor is read once, up
// to a small bound, and nothing may follow the lines of the protocol.
//
//   - A ceremony that adopts a key ([ForAdoption]) takes two lines, always: the passphrase of the
//     exported file, which is an EMPTY line when the export is not protected, and then the new
//     passphrase of the key files. A line for a file that is not protected must be empty: a script
//     that gives a passphrase for it believes something else than the file says, and is refused.
//   - A ceremony that only opens key files ([ForOpening]) takes one line: the passphrase of its key
//     files.
//
// Each line is held to the rules of its role ([software.CheckPassphraseFor]) and, besides, may hold
// no carriage return and no NUL byte. A refusal names the line by its number and the rule; it never
// shows the line. The source is meant to sit under a [software.Session], which asks it once for each
// role and hands the answer to every file of the ceremony: a second ask of the same role is a
// refusal.
//
// # How the descriptor is read
//
// The source reads until the last expected line feed has arrived. [Timing.LineWait] (30 seconds by
// default) is ONE total time for all the expected lines, not a time for each line: a writer that has
// not sent them all within it is refused with the number of the first line that is missing. Then the
// source looks for surplus: it waits [Timing.SurplusWait] (one second) for more input. Bytes
// are refused as surplus; the end of the input is accepted; and nothing within that time is accepted
// too (the writer kept its pipe open and sent no more). A regular file never waits. So a script
// that keeps the pipe open does not hang the ceremony, and a script that sends more than the
// protocol, a moment later, can be missed: the protocol is that the writer sends exactly the
// lines and closes its end.
//
// The wait is a poll on the descriptor ([FromDescriptor]), in slices of [Timing.Tick] so that a
// cancelled context is honoured; no [os.File] is made, so no finalizer closes the descriptor and its
// mode (blocking or not) is not changed. The source reads through the small interface [Reader]
// ("read, but wait at most this long"), which a test scripts, so that no test depends on real time.
//
// A read blocks, and the limits of time do not hold, only for an input that is not a descriptor: a
// reader made with [FromReader] or [ReaderInput] (a reader that a test gives, or a standard input
// that is not a file) calls its Read, which may wait for ever. The context is looked at between
// reads only. A descriptor made with [FromDescriptor] never blocks in a read: it reads only after
// poll said that it is readable.
//
// # Who closes the descriptor
//
// The caller. [FromDescriptor] gives an [Input] whose Close closes the descriptor, and the caller
// calls it after the source was read (the descriptor is the script's gift, and nothing closes it
// before or later). For the standard input (the descriptor 0) the closer does nothing and standard
// input is never closed. The source itself never closes anything; its Close only clears memory.
//
// # What is cleared and what cannot be
//
// The buffer that the descriptor was read into is cleared when the last line was given, when the
// descriptor was refused, and on Close; every answer is a copy that the store clears. Out of reach
// are the buffer of the pipe in the kernel (the bytes stay there until read or until the pipe is
// closed), and the memory of the writer, which holds the passphrase before and after it wrote it.
package passfd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"ritueel.id/ritueel/internal/keystore/software"
	"ritueel.id/ritueel/internal/openpgp"
)

// utf8BOM is the byte order mark of UTF-8. No passphrase starts with one: an editor put it there.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// maxEmptyReads is how many reads in a row may return nothing before the descriptor is given up.
const maxEmptyReads = 100

// The times of the read, each stated once.
const (
	// DefaultLineWait is the most time, in all, that the missing lines are waited for: one total for
	// every expected line, not a time for each line.
	DefaultLineWait = 30 * time.Second
	// DefaultSurplusWait is how long the source waits for more input after the last line.
	DefaultSurplusWait = time.Second
	// DefaultTick is the longest single wait, so that a cancelled context is seen.
	DefaultTick = time.Second
)

// Timing says how long the source waits. A zero field is its default. LineWait is one total time for
// all the expected lines, not a time for each line.
type Timing struct {
	LineWait    time.Duration
	SurplusWait time.Duration
	Tick        time.Duration
}

// withDefaults fills the zero fields.
func (t Timing) withDefaults() Timing {
	if t.LineWait <= 0 {
		t.LineWait = DefaultLineWait
	}
	if t.SurplusWait <= 0 {
		t.SurplusWait = DefaultSurplusWait
	}
	if t.Tick <= 0 {
		t.Tick = DefaultTick
	}
	return t
}

// ErrTimeout is what a [Reader] returns when nothing arrived within the time it was given.
var ErrTimeout = errors.New("passfd: nothing arrived in time")

// Reader is "read, but wait at most this long". ReadWithin reads at most len(p) bytes and waits at
// most max for the first one. It returns the bytes read, the time it spent (a test says what it
// likes) and an error: [io.EOF] at the end of the input, [ErrTimeout] when nothing came in time.
type Reader interface {
	ReadWithin(p []byte, max time.Duration) (n int, elapsed time.Duration, err error)
}

// Input is what a descriptor becomes: a [Reader], an [io.ReadCloser], and nothing else. Its Close is
// the caller's to call after the source was read.
type Input interface {
	Reader
	io.ReadCloser
}

// FromReader makes a [Reader] of any io.Reader, for a reader that is not a descriptor (a test, an
// in-process pipe). It cannot wait with a limit: it calls Read, which may block, and says it took no
// time. A descriptor is read with [FromDescriptor].
func FromReader(r io.Reader) Reader { return plainReader{r} }

type plainReader struct{ r io.Reader }

func (p plainReader) ReadWithin(b []byte, _ time.Duration) (int, time.Duration, error) {
	if p.r == nil {
		return 0, 0, io.EOF
	}
	n, err := p.r.Read(b)
	return n, 0, err
}

// LineError is a line of the descriptor that the rules of a passphrase refuse: which line, and the role of the passphrase that the
// line holds, so that a caller can tell a refusal of the new passphrase from a refusal of the passphrase of the exported file even
// when the line is judged at the other's prompt (the whole descriptor is read and judged at the first ask). It wraps the rule's
// own refusal ([software.RuleWords] finds its sentence); its text is the one that it has always had, "line N: " and the refusal.
type LineError struct {
	// N is the number of the line, from 1.
	N int
	// Role is the role of the passphrase that the line holds: [software.Import] or [software.Choose].
	Role software.Role
	err  error
}

// Error says the line and the refusal.
func (e *LineError) Error() string { return fmt.Sprintf("line %d: %s", e.N, e.err) }

// Unwrap returns the refusal.
func (e *LineError) Unwrap() error { return e.err }

// ErrProtocol marks a descriptor that does not hold exactly the lines of the protocol, or an ask
// that the protocol has no line for. It wraps [software.ErrPassphrase], so that a command gives
// it the reason code of a refused passphrase. The text names a line by its number and holds no
// byte of any line.
var ErrProtocol = fmt.Errorf("%w: the descriptor does not follow the protocol", software.ErrPassphrase)

// line is one line of a protocol.
type line struct {
	role software.Role
	// mustBeEmpty is true for the passphrase of an export that is not protected.
	mustBeEmpty bool
}

// Source gives the lines of one descriptor. It is a [software.PassphraseSource]. The descriptor is
// read once, at the first ask: a context that ends during that ask (or before it reads) ends the
// source for good, and every later ask fails with the same error, because the read is not repeated.
type Source struct {
	mu     sync.Mutex
	r      Reader
	timing Timing
	lines  []line // the protocol
	buf    []byte // what was read, until the last line is given; cleared then
	vals   [][]byte
	given  []bool
	loaded bool // the descriptor was read, once, and judged as a whole
	failed error
	closed bool
}

// ForOpening is the source for a ceremony that only opens key files: one line, the passphrase of
// its key files, asked with the zero role. r is the descriptor, which the caller owns and closes
// ([Input]).
func ForOpening(r Reader) *Source {
	return &Source{r: r, timing: Timing{}.withDefaults(), lines: []line{{role: software.KeyFile}}}
}

// ForAdoption is the source for the ceremony that adopts a key: two lines, always. The first is
// the passphrase of the exported file ([software.Import]) and the second the new passphrase of the
// key files ([software.Choose]). exportProtected says whether the exported secret is protected, as
// the caller has read it from the file; when it is not, the first line must be empty and is never
// asked for: an ask with the role [software.Import] then is an [ErrProtocol] that says that the line
// belongs to an export that is not protected, and the store, which asks for it only when the export
// is protected, never makes it. r is the descriptor, which the caller owns and closes ([Input]).
func ForAdoption(r Reader, exportProtected bool) *Source {
	return &Source{r: r, timing: Timing{}.withDefaults(), lines: []line{
		{role: software.Import, mustBeEmpty: !exportProtected},
		{role: software.Choose},
	}}
}

// WithTiming sets the times of the read, before the first ask, and returns the source. A zero field
// is its default.
func (s *Source) WithTiming(t Timing) *Source {
	s.timing = t.withDefaults()
	return s
}

// limit is the most bytes of a line of a role without its line feed.
func limit(role software.Role) int {
	if role == software.Import {
		return openpgp.MaxForeignPassphraseBytes
	}
	return software.MaxPassphraseBytes
}

// bound is the most bytes that the source reads: every line with its line feed at its limit, and
// one byte more, which tells that something follows the last line.
func (s *Source) bound() int {
	n := 1
	for _, l := range s.lines {
		n += limit(l.role) + 1
	}
	return n
}

// Passphrase gives the line of the role that is asked for. The descriptor is read and judged as a
// whole at the first ask, whatever the role: a script that is wrong in its second line is refused
// at its first ask. A role that has no line in the protocol, a role that was given already, and a
// source that is closed are an [ErrProtocol]. The label and the file of the purpose are not used:
// the role fixes the line. The slice is a copy that the store clears. For a source made with
// exportProtected false, an ask with the role [software.Import] is an [ErrProtocol]: line 1 was read
// and judged (it must be empty) but nothing is given for it.
func (s *Source) Passphrase(ctx context.Context, p software.Purpose) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: the context is nil", software.ErrParams)
	}
	if s == nil || s.r == nil {
		return nil, fmt.Errorf("%w: there is no descriptor to read", software.ErrPassphrase)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, fmt.Errorf("%w: the source is closed", ErrProtocol)
	}
	if err := s.load(ctx); err != nil {
		return nil, err
	}
	for i, l := range s.lines {
		if l.role != p.Role {
			continue
		}
		if l.mustBeEmpty {
			return nil, fmt.Errorf("%w: line %d belongs to an export that is not protected, and nothing is given for it", ErrProtocol, i+1)
		}
		if s.given[i] {
			return nil, fmt.Errorf("%w: line %d was given already", ErrProtocol, i+1)
		}
		s.given[i] = true
		out := bytes.Clone(s.vals[i])
		s.clearWhenSpent()
		return out, nil
	}
	return nil, fmt.Errorf("%w: it has no line for the passphrase that is asked", ErrProtocol)
}

// Close clears what was read. The descriptor is the caller's and is not closed. A second Close does
// nothing.
func (s *Source) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.wipe()
	return nil
}

// wipe clears the buffer and drops the lines that point into it.
func (s *Source) wipe() {
	clear(s.buf[:cap(s.buf)])
	s.buf, s.vals = nil, nil
}

// clearWhenSpent clears the buffer when every line that can be asked for was given. A line that is
// never asked for (the empty first line of an export that is not protected) is given at load.
func (s *Source) clearWhenSpent() {
	for _, g := range s.given {
		if !g {
			return
		}
	}
	s.wipe()
}

// load reads the descriptor once and judges every line. A failure is kept, so that every later ask
// gets the same refusal and nothing is read again. The caller holds the lock.
func (s *Source) load(ctx context.Context) error {
	if s.loaded {
		return s.failed
	}
	s.loaded = true
	data, err := s.read(ctx)
	s.buf = data
	if err == nil {
		err = s.judge(data)
	}
	if err != nil {
		s.failed = err
		s.wipe()
		return err
	}
	return nil
}

// read reads the descriptor up to the bound: until the last expected line feed has arrived (a line
// that does not arrive within the time is refused with its number), then a short wait for surplus.
// The buffer is cleared by the caller on every path out. No goroutine is made.
func (s *Source) read(ctx context.Context) ([]byte, error) {
	size := s.bound()
	buf := make([]byte, size)
	n := 0
	var spent time.Duration
	empty := 0
	for {
		have := countLF(buf[:n])
		if have >= len(s.lines) || n == size {
			break
		}
		if err := ctx.Err(); err != nil {
			return buf[:n], err
		}
		if spent >= s.timing.LineWait {
			return buf[:n], fmt.Errorf("%w: line %d did not arrive in time", ErrProtocol, have+1)
		}
		d := min(s.timing.LineWait-spent, s.timing.Tick)
		m, el, err := s.r.ReadWithin(buf[n:], d)
		n += m
		spent += el
		switch {
		case err == nil && m == 0:
			if empty++; empty >= maxEmptyReads {
				return buf[:n], fmt.Errorf("%w: the descriptor gives nothing", software.ErrPassphrase)
			}
		case err == nil:
			empty = 0
		case errors.Is(err, io.EOF):
			return buf[:n], nil
		case errors.Is(err, ErrTimeout):
			spent += d - el // a timeout is the whole wait that was asked for
		default:
			return buf[:n], fmt.Errorf("%w: the descriptor could not be read: %w", software.ErrPassphrase, err)
		}
	}
	// Surplus: bytes after the last line feed are refused by judge. When there are none yet, wait a
	// short, fixed time for more.
	if n == size || n > endOfLines(buf[:n], len(s.lines)) {
		return buf[:n], nil
	}
	m, _, err := s.r.ReadWithin(buf[n:], s.timing.SurplusWait)
	n += m
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, ErrTimeout) {
		return buf[:n], fmt.Errorf("%w: the descriptor could not be read: %w", software.ErrPassphrase, err)
	}
	return buf[:n], nil
}

// countLF is the number of line feeds in b.
func countLF(b []byte) int { return bytes.Count(b, []byte{'\n'}) }

// endOfLines is the length of b up to and with its k-th line feed, or len(b) when there are fewer.
func endOfLines(b []byte, k int) int {
	n := 0
	for i := 0; i < k; i++ {
		j := bytes.IndexByte(b[n:], '\n')
		if j < 0 {
			return len(b)
		}
		n += j + 1
	}
	return n
}

// judge splits what was read into the lines of the protocol and holds each to its rules. The
// slices in vals point into data.
func (s *Source) judge(data []byte) error {
	s.vals = make([][]byte, len(s.lines))
	s.given = make([]bool, len(s.lines))
	rest := data
	for i, l := range s.lines {
		n := i + 1
		lim := limit(l.role)
		end := bytes.IndexByte(rest, '\n')
		switch {
		case end < 0 && len(rest) > lim:
			return fmt.Errorf("%w: line %d is longer than %d bytes", ErrProtocol, n, lim)
		case end < 0 && len(rest) == 0:
			return fmt.Errorf("%w: line %d is missing", ErrProtocol, n)
		case end < 0:
			return fmt.Errorf("%w: line %d does not end with a line feed", ErrProtocol, n)
		case end > lim:
			return fmt.Errorf("%w: line %d is longer than %d bytes", ErrProtocol, n, lim)
		}
		v := rest[:end]
		rest = rest[end+1:]
		if bytes.HasPrefix(v, utf8BOM) {
			return fmt.Errorf("%w: line %d starts with a UTF-8 byte order mark, which an editor put there", ErrProtocol, n)
		}
		if bytes.IndexByte(v, '\r') >= 0 {
			return fmt.Errorf("%w: line %d holds a carriage return", ErrProtocol, n)
		}
		if bytes.IndexByte(v, 0) >= 0 {
			return fmt.Errorf("%w: line %d holds a NUL byte", ErrProtocol, n)
		}
		if l.mustBeEmpty {
			if len(v) != 0 {
				return fmt.Errorf("%w: line %d must be empty, because the exported file is not protected", ErrProtocol, n)
			}
			s.given[i] = true // nothing asks for it
			continue
		}
		if err := software.CheckPassphraseFor(l.role, v); err != nil {
			return &LineError{N: n, Role: l.role, err: err}
		}
		s.vals[i] = v
	}
	if len(rest) != 0 {
		return fmt.Errorf("%w: something follows line %d", ErrProtocol, len(s.lines))
	}
	return nil
}

// String is the text of a source with every verb of the formatter: fixed words, so that printing a
// source never shows what it read.
func (*Source) String() string { return "passfd.Source" }

// Format prints the fixed words for every verb, whatever the verb and the flags are.
func (s *Source) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, s.String())
}

var _ software.PassphraseSource = (*Source)(nil)

// ReaderInput makes an [Input] of any io.Reader, for the standard input of a process that was not
// started with a descriptor (a test, an in-process run). Its Close does nothing: what was not opened
// here is not closed here. The reader cannot be waited on with a limit ([FromReader]).
func ReaderInput(r io.Reader) Input { return readerInput{plainReader{r}, r} }

type readerInput struct {
	Reader
	r io.Reader
}

func (i readerInput) Read(p []byte) (int, error) {
	if i.r == nil {
		return 0, io.EOF
	}
	return i.r.Read(p)
}

func (readerInput) Close() error { return nil }

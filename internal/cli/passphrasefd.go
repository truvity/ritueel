package cli

import (
	"os"
	"runtime"
	"strconv"
	"time"

	"ritueel.id/ritueel/internal/passfd"
	"ritueel.id/ritueel/internal/prompt"
)

// flagPassphraseFD is the name of the flag that gives the passphrases of a script (record 0005,
// rule 27). apply declares it for the adoption of a key (two lines) and check restore for the opening of a copy of the key
// directory (one line).
const flagPassphraseFD = "passphrase-fd"

// fdInfo is what [lookAtFD] says about a descriptor.
type fdInfo struct {
	open        bool // the descriptor is open
	pipeOrFile  bool // it is a pipe (FIFO) or a regular file
	looseFile   bool // it is a regular file that gives access to group or others
	writeOnly   bool // it is open for writing only
	unsupported bool // this system cannot look at a descriptor
}

// ParsePassphraseFD judges the flag --passphrase-fd for a command and returns what to read the
// passphrases from, for [passfd.ForOpening] or [passfd.ForAdoption]. count is how often the flag
// was given (Call.FlagCount) and value its value. Every refusal is a [UsageError]; nothing is read.
//
// The flag is given once. The value is a decimal number of digits only (no sign, no space, no
// leading zero, at most nine digits), not 1 and not 2: those are standard output and standard
// error, where a descriptor of passphrases cannot be. After fstat only a pipe (FIFO) or a regular
// file is accepted, and a descriptor that is open for writing only is refused, so a mistaken number
// (a socket, a log file, a folder, a character device, a descriptor that the program holds for
// itself and that is none of these) is a usage error. A pipe or a file that the program itself holds
// is not told apart from the script's. A regular file is accepted only when its mode gives no
// access to group and others (0600 or tighter), because the passphrase sits at rest in it; a pipe has
// no such rule and is the better source: nothing of it stays on a disk. A terminal is refused: a person at a terminal is asked by
// the prompt, which echoes nothing and asks twice for a new passphrase.
//
// The descriptor 0 means the standard input of the Env. It is the usual way of a script that pipes
// the lines in. It does not conflict with the typed confirmation, which is read only from a
// terminal, and a terminal is refused here. The same rules hold for it when the Env's input is a
// file; an input that is no file (a test) is accepted unless Env.StdinIsTerminal.
//
// Who closes: the caller, with Close on the result, after the source was read. For any number but
// 0 that closes the descriptor, once; for 0 the closer does nothing and standard input is never
// closed. No finalizer closes a descriptor, because no os.File is made, and the descriptor of a
// refusal is left as it was.
func ParsePassphraseFD(count int, value string, env Env) (passfd.Input, error) {
	if count > 1 {
		return nil, UsageError{Msg: "--" + flagPassphraseFD + " is given once"}
	}
	fd, ok := decimalFD(value)
	if !ok {
		return nil, UsageError{Msg: "--" + flagPassphraseFD + " needs a descriptor number N: decimal digits only, as in --" + flagPassphraseFD + " 3"}
	}
	if fd == 1 || fd == 2 {
		return nil, UsageError{Msg: "--" + flagPassphraseFD + " cannot be 1 or 2: those are standard output and standard error"}
	}
	if fd == 0 {
		return env.passphraseStdin()
	}
	if err := judgeFD(fd, value); err != nil {
		return nil, err
	}
	return passfd.FromDescriptor(fd, true), nil
}

// judgeFD holds the open descriptor fd to the rules of the flag.
func judgeFD(fd int, value string) error {
	info := lookAtFD(fd)
	switch {
	case info.unsupported:
		return UsageError{Msg: "--" + flagPassphraseFD + " is not supported on this system"}
	case !info.open:
		return UsageError{Msg: "--" + flagPassphraseFD + " " + value + ": that descriptor is not open"}
	case prompt.IsTerminalFD(fd):
		return terminalFD(value)
	case !info.pipeOrFile:
		return UsageError{Msg: "--" + flagPassphraseFD + " " + value + ": that descriptor is not a pipe or a file"}
	case info.looseFile:
		return UsageError{Msg: "--" + flagPassphraseFD + " " + value + ": that file gives access to group or others; its mode must be 0600 or tighter (no access for group and others), because the passphrase sits at rest in it"}
	case info.writeOnly:
		return UsageError{Msg: "--" + flagPassphraseFD + " " + value + ": that descriptor is open for writing only"}
	}
	return nil
}

// passphraseStdin is the input for the descriptor 0, or a usage error.
func (e Env) passphraseStdin() (passfd.Input, error) {
	e = e.withDefaults()
	if f, ok := e.Stdin.(*os.File); ok {
		if err := judgeFD(int(f.Fd()), "0"); err != nil {
			return nil, err
		}
		return fileInput{passfd.FromDescriptor(int(f.Fd()), false), f}, nil
	}
	if e.StdinIsTerminal {
		return nil, terminalFD("0")
	}
	return passfd.ReaderInput(e.Stdin), nil
}

// fileInput keeps the *os.File of a standard input that is not the process's own reachable while its
// descriptor is read, until the input is closed: a file that was collected would close its
// descriptor from its finalizer in the middle of a read. Its Close closes nothing (the descriptor 0
// is never closed here).
type fileInput struct {
	passfd.Input
	f *os.File
}

func (i fileInput) ReadWithin(p []byte, max time.Duration) (int, time.Duration, error) {
	defer runtime.KeepAlive(i.f)
	return i.Input.ReadWithin(p, max)
}

func (i fileInput) Read(p []byte) (int, error) {
	defer runtime.KeepAlive(i.f)
	return i.Input.Read(p)
}

func (i fileInput) Close() error {
	defer runtime.KeepAlive(i.f)
	return i.Input.Close()
}

// terminalFD is the usage error of a descriptor that is a terminal.
func terminalFD(value string) error {
	return UsageError{Msg: "--" + flagPassphraseFD + " " + value + ": that descriptor is a terminal; leave the flag out to be asked at the terminal"}
}

// decimalFD reads a descriptor number: one to nine ASCII digits, with no leading zero unless the
// number is 0.
func decimalFD(value string) (int, bool) {
	if len(value) == 0 || len(value) > 9 || (len(value) > 1 && value[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(value)
	return n, err == nil
}

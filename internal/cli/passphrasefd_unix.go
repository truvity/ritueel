//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package cli

import "golang.org/x/sys/unix"

// lookAtFD says what a descriptor is without opening or wrapping it. It never closes it.
func lookAtFD(fd int) fdInfo {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fdInfo{} // a descriptor that cannot be looked at is not open
	}
	info := fdInfo{open: true}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFIFO:
		info.pipeOrFile = true
	case unix.S_IFREG:
		info.pipeOrFile = true
		info.looseFile = st.Mode&0o077 != 0
	}
	if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); err == nil {
		info.writeOnly = flags&unix.O_ACCMODE == unix.O_WRONLY
	}
	return info
}

//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package cli

// lookAtFD cannot look at a descriptor here: the flag --passphrase-fd is for Linux and the BSD family.
func lookAtFD(int) fdInfo { return fdInfo{unsupported: true} }

//go:build linux || darwin || freebsd

package selfguard

import "syscall"

func diskSpace(dir string) (free, total uint64, ok bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return 0, 0, false
	}
	bs := uint64(st.Bsize) // #nosec G115 -- block size is positive
	return st.Bavail * bs, st.Blocks * bs, true
}

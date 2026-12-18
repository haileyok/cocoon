package server

import (
	"os"
	"syscall"
)

// fileSpace tells how much room there is for f to grow, and whether it is in
// memory.
func fileSpace(f *os.File) (free int64, inMemory, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return 0, false, false
	}
	const tmpfs, ramfs = 0x01021994, 0x858458f6
	return int64(st.Bavail) * int64(st.Bsize), int64(st.Type) == tmpfs || uint32(st.Type) == ramfs, true
}

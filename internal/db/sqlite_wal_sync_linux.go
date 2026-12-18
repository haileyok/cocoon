package db

import "syscall"

// syncHoldsUpWriters tells if nobody can write to a file next to name while the disk
// stores it. FUSE has them wait, so Unraid's user shares do.
func syncHoldsUpWriters(name string) bool {
	const fuse = 0x65735546 // FUSE_SUPER_MAGIC
	var fs syscall.Statfs_t
	return syscall.Statfs(name, &fs) == nil && uint32(fs.Type) == fuse
}

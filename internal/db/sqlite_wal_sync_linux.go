package db

import (
	"fmt"
	"os"
	"syscall"
)

// goOnSince has the file systems on which others can write to a file while the disk
// stores it (fsync), by what statfs calls them, and since which version of Linux.
//
// btrfs and FUSE, like Unraid's user shares, lock the file for that. ZFS does with
// logbias=throughput, which nothing here can see, and it stores everything after some
// 5 seconds anyway.
var goOnSince = map[uint32][2]int{
	0xEF53:     {5, 4},  // ext4. No older version was looked at.
	0x58465342: {5, 12}, // XFS. Before, it locked the file while it wrote its journal.
}

// writersGoOn tells if it is known that others can write to a file next to name while the
// disk stores that file.
func writersGoOn(name string) bool {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(name, &fs); err != nil {
		return false
	}
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	return err == nil && goOnWith(uint32(fs.Type), string(release))
}

func goOnWith(fileSystem uint32, release string) bool {
	since, ok := goOnSince[fileSystem]
	var major, minor int
	if n, _ := fmt.Sscanf(release, "%d.%d", &major, &minor); !ok || n != 2 {
		return false
	}
	return major > since[0] || major == since[0] && minor >= since[1]
}

package db

import "testing"

func TestGoOnWith(t *testing.T) {
	const ext4, xfs, btrfs, fuse = 0xEF53, 0x58465342, 0x9123683E, 0x65735546
	for _, c := range []struct {
		fileSystem uint32
		release    string
		want       bool
	}{
		{ext4, "7.0.0-44-generic\n", true},
		{ext4, "5.4.0-1-amd64\n", true},
		{ext4, "4.18.0-553.el8_10.x86_64\n", false},
		{ext4, "", false},
		{xfs, "6.12.24-Unraid\n", true},
		{xfs, "5.12.0\n", true},
		{xfs, "5.10.0-32-amd64\n", false},
		{btrfs, "6.12.24-Unraid\n", false},
		{fuse, "6.12.24-Unraid\n", false},
	} {
		if got := goOnWith(c.fileSystem, c.release); got != c.want {
			t.Errorf("%#x with Linux %q: %v", c.fileSystem, c.release, got)
		}
	}
}

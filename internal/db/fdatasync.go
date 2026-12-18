package db

// #if HAVE_FDATASYNC && !defined(__APPLE__)
// enum { uses_fdatasync = 1 };
// #else
// enum { uses_fdatasync = 0 };
// #endif
import "C"

// Fdatasync reports whether SQLite has the disk write a file with fdatasync. It
// does if this was built with CGO_CFLAGS="-g -O2 -DHAVE_FDATASYNC=1", as the
// Dockerfiles and the Makefile do; the flag reaches every C file of the build. A
// plain go build uses fsync, which is as safe and slower: in a WAL that started over
// only the time of the last change is new besides the data, and fdatasync doesn't
// have the file system write that. On ext4 it saves a commit of the journal.
//
// SQLite's own configure script sets the flag wherever the system has fdatasync.
// POSIX has it write everything that is needed to read the data back, so also a new
// size, on every file system: XFS, btrfs and ZFS too. On macOS SQLite never uses it.
const Fdatasync = C.uses_fdatasync != 0

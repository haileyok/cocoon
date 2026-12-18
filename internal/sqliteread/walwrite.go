package sqliteread

// const char *cocoon_wal_writer(void);
import "C"

import "sync"

// WALWriter returns the name of a VFS for connections that write, or "" where there is
// none. SQLite writes each page of a transaction to its WAL with two system calls. With
// this VFS those of many pages are one. A commit is in the file when it returns, as always,
// and other connections don't need the VFS. See walwrite.c.
var WALWriter = sync.OnceValue(func() string { return C.GoString(C.cocoon_wal_writer()) })

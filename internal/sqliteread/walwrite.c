#include "vfs.h"

// A layer for the connections that write. SQLite writes each frame of its WAL with two
// system calls, one for 24 bytes and one for a page. Here the frames of a transaction are
// gathered and go to the file together, at the latest with its last one: that is written
// before SQLite learns that it is, so a commit is in the file when it always was, and the
// error of a write that failed still is the commit's.
//
// What isn't written yet is only known to the connection whose it is. So all of it has to
// be in the file before that connection reads the file, asks for its size, truncates or
// syncs it, and before it gives the write lock back: another connection may write to the
// same place then. SQLite takes that lock on the database file, which is why the layer has
// both files.

API sqlite3_file *sqlite3_database_file_object(const char*);

#define SQLITE_OPEN_WAL 0x00080000
#define SQLITE_SHM_UNLOCK 1
#define SQLITE_SHM_LOCK 2
#define SQLITE_SHM_EXCLUSIVE 8

#define WRITE_LOCK 0      // its place among the locks of a WAL
#define FRAME_HEADER 24   // bytes, of which 4 to 7 are zero but in a transaction's last frame
#define ROOM (31 * (FRAME_HEADER + 4096)) // SQLite's VFS for Unix writes less than 128 KB at a time

typedef struct {
	sqlite3_file *wal; // the usual VFS's file, 0 while there is none
	char *buf;         // ROOM bytes, 0 until there is a use for it
	sqlite3_int64 at;  // where in the WAL buf belongs
	int len;           // what buf holds

	int gather;         // the connection has the write lock, and hasn't committed
	sqlite3_int64 page; // where the page belongs whose header came last, 0 without one
	int last;           // that header is of a transaction's last frame
	int error;          // of a write whose frames are lost: the transaction can't go on
} writer;

static sqlite3_io_methods db_methods, wal_methods;

static int flush(writer *w) {
	if (!w->len) return w->error;
	int n = w->len;
	w->len = 0;
	return w->error = w->wal->pMethods->xWrite(w->wal, w->buf, n, w->at);
}

static void begin(writer *w, int gather) {
	w->gather = gather;
	w->page = 0;
	w->last = w->error = 0;
}

// add takes n bytes for off into buf, and returns 0 if they have no room even in an empty one.
static int add(writer *w, const void *p, int n, sqlite3_int64 off, int *rc) {
	*rc = SQLITE_OK;
	if (w->len && (off != w->at + w->len || n > ROOM - w->len)) *rc = flush(w);
	if (*rc) return 1;
	if (n > ROOM || (!w->buf && !(w->buf = malloc(ROOM)))) return 0;
	if (!w->len) w->at = off;
	memcpy(w->buf + w->len, p, n);
	w->len += n;
	return 1;
}

static int wal_write(sqlite3_file *f, const void *p, int n, sqlite3_int64 off) {
	writer *w = OWN(f);
	int rc = w->error;
	if (rc) return rc;
	const unsigned char *b = p;
	if (w->gather && n == FRAME_HEADER) {
		if (add(w, p, n, off, &rc)) {
			w->page = off + n;
			w->last = b[4] | b[5] | b[6] | b[7];
			return rc;
		}
	} else if (w->page && off == w->page) {
		int last = w->last, added = add(w, p, n, off, &rc);
		w->page = 0;
		// What SQLite writes after that are headers with another checksum, for the frames that
		// were changed since they were written, and frames that fill up a sector.
		if (last) w->gather = 0;
		if (added) return rc || !last ? rc : flush(w);
	}
	rc = flush(w);
	return rc ? rc : w->wal->pMethods->xWrite(w->wal, p, n, off);
}

static int wal_read(sqlite3_file *f, void *p, int n, sqlite3_int64 off) {
	writer *w = OWN(f);
	int rc = flush(w);
	return rc ? rc : w->wal->pMethods->xRead(w->wal, p, n, off);
}

static int wal_truncate(sqlite3_file *f, sqlite3_int64 size) {
	writer *w = OWN(f);
	int rc = flush(w);
	return rc ? rc : w->wal->pMethods->xTruncate(w->wal, size);
}

static int wal_sync(sqlite3_file *f, int flags) {
	writer *w = OWN(f);
	int rc = flush(w);
	return rc ? rc : w->wal->pMethods->xSync(w->wal, flags);
}

static int wal_size(sqlite3_file *f, sqlite3_int64 *size) {
	writer *w = OWN(f);
	int rc = flush(w);
	return rc ? rc : w->wal->pMethods->xFileSize(w->wal, size);
}

static int wal_close(sqlite3_file *f) {
	writer *w = OWN(f);
	flush(w);
	begin(w, 0);
	free(w->buf);
	w->buf = 0;
	w->wal = 0;
	return cocoon_passing.xClose(f);
}

static int db_lock(sqlite3_file *f, int off, int n, int flags) {
	writer *w = OWN(f);
	int ours = off == WRITE_LOCK && (flags & SQLITE_SHM_EXCLUSIVE);
	if (ours && (flags & SQLITE_SHM_UNLOCK)) {
		if (w->wal) flush(w); // of a transaction that didn't commit
		begin(w, 0);
	}
	int rc = cocoon_passing.xShmLock(f, off, n, flags);
	if (ours && (flags & SQLITE_SHM_LOCK) && !rc) begin(w, 1);
	return rc;
}

static int db_close(sqlite3_file *f) {
	free(OWN(f));
	return cocoon_passing.xClose(f);
}

static int open_file(sqlite3_vfs *v, sqlite3_filename name, sqlite3_file *f, int flags, int *out) {
	if (flags & SQLITE_OPEN_MAIN_DB) {
		writer *w = calloc(1, sizeof *w);
		f->pMethods = 0;
		if (!w) return SQLITE_NOMEM;
		int rc = cocoon_open_as(&db_methods, w, name, f, flags, out);
		if (!f->pMethods) free(w); // SQLite won't close it
		return rc;
	}
	if (flags & SQLITE_OPEN_WAL) {
		sqlite3_file *db = sqlite3_database_file_object(name);
		if (db->pMethods == &db_methods && !((writer *)OWN(db))->wal) {
			int rc = cocoon_open_as(&wal_methods, OWN(db), name, f, flags, out);
			if (f->pMethods) ((writer *)OWN(db))->wal = REAL(f);
			return rc;
		}
	}
	return cocoon_open_usual(name, f, flags, out);
}

// cocoon_wal_writer registers the layer and returns the name of its VFS, or 0. It has to be
// called once.
const char *cocoon_wal_writer(void) {
	static sqlite3_vfs vfs;
	static const char *name = "cocoon-wal-writer";
#define NEED(f) if (!f) return 0;
	NEED(sqlite3_database_file_object)
	db_methods = wal_methods = cocoon_passing;
	db_methods.xShmLock = db_lock;
	db_methods.xClose = db_close;
	wal_methods.xRead = wal_read;
	wal_methods.xWrite = wal_write;
	wal_methods.xTruncate = wal_truncate;
	wal_methods.xSync = wal_sync;
	wal_methods.xFileSize = wal_size;
	wal_methods.xClose = wal_close;
	return cocoon_vfs_add(&vfs, name, open_file) ? 0 : name;
}

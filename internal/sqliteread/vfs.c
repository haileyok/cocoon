#include "vfs.h"

static int file_close(sqlite3_file *f) { return REAL(f)->pMethods->xClose(REAL(f)); }
static int file_read(sqlite3_file *f, void *p, int n, sqlite3_int64 off) { return REAL(f)->pMethods->xRead(REAL(f), p, n, off); }
static int file_write(sqlite3_file *f, const void *p, int n, sqlite3_int64 off) { return REAL(f)->pMethods->xWrite(REAL(f), p, n, off); }
static int file_truncate(sqlite3_file *f, sqlite3_int64 size) { return REAL(f)->pMethods->xTruncate(REAL(f), size); }
static int file_sync(sqlite3_file *f, int flags) { return REAL(f)->pMethods->xSync(REAL(f), flags); }
static int file_size(sqlite3_file *f, sqlite3_int64 *size) { return REAL(f)->pMethods->xFileSize(REAL(f), size); }
static int file_lock(sqlite3_file *f, int level) { return REAL(f)->pMethods->xLock(REAL(f), level); }
static int file_unlock(sqlite3_file *f, int level) { return REAL(f)->pMethods->xUnlock(REAL(f), level); }
static int file_reserved(sqlite3_file *f, int *out) { return REAL(f)->pMethods->xCheckReservedLock(REAL(f), out); }
static int file_control(sqlite3_file *f, int op, void *arg) { return REAL(f)->pMethods->xFileControl(REAL(f), op, arg); }
static int file_sector(sqlite3_file *f) { return REAL(f)->pMethods->xSectorSize(REAL(f)); }
static int file_traits(sqlite3_file *f) { return REAL(f)->pMethods->xDeviceCharacteristics(REAL(f)); }
static int shm_map(sqlite3_file *f, int i, int size, int extend, void volatile **pp) { return REAL(f)->pMethods->xShmMap(REAL(f), i, size, extend, pp); }
static int shm_lock(sqlite3_file *f, int off, int n, int flags) { return REAL(f)->pMethods->xShmLock(REAL(f), off, n, flags); }
static void shm_barrier(sqlite3_file *f) { REAL(f)->pMethods->xShmBarrier(REAL(f)); }
static int shm_unmap(sqlite3_file *f, int remove) { return REAL(f)->pMethods->xShmUnmap(REAL(f), remove); }
static int file_fetch(sqlite3_file *f, sqlite3_int64 off, int n, void **pp) { return REAL(f)->pMethods->xFetch(REAL(f), off, n, pp); }
static int file_unfetch(sqlite3_file *f, sqlite3_int64 off, void *p) { return REAL(f)->pMethods->xUnfetch(REAL(f), off, p); }

// The files of SQLite's own VFSes for Unix and Windows have all three versions' methods.
const sqlite3_io_methods cocoon_passing = {
	3, file_close, file_read, file_write, file_truncate, file_sync, file_size, file_lock, file_unlock, file_reserved,
	file_control, file_sector, file_traits, shm_map, shm_lock, shm_barrier, shm_unmap, file_fetch, file_unfetch,
};

int cocoon_vfs_add(sqlite3_vfs *v, const char *name, int (*xOpen)(sqlite3_vfs*, sqlite3_filename, sqlite3_file*, int, int*)) {
	sqlite3_vfs *usual = sqlite3_vfs_find(0);
	if (!usual || usual->iVersion < 3) return SQLITE_ERROR;
	*v = *usual;
	v->iVersion = 3;
	v->pNext = 0;
	v->zName = name;
	v->szOsFile = sizeof(cocoon_file) + usual->szOsFile;
	v->xOpen = xOpen;
	return sqlite3_vfs_register(v, 0);
}

int cocoon_open_as(const sqlite3_io_methods *methods, void *own, sqlite3_filename name, sqlite3_file *f, int flags, int *out) {
	sqlite3_vfs *usual = sqlite3_vfs_find(0);
	OWN(f) = own;
	int rc = usual->xOpen(usual, name, REAL(f), flags, out);
	// SQLite closes a file that has methods, also after an error.
	f->pMethods = REAL(f)->pMethods ? methods : 0;
	return rc;
}

int cocoon_open_usual(sqlite3_filename name, sqlite3_file *f, int flags, int *out) {
	sqlite3_vfs *usual = sqlite3_vfs_find(0);
	return usual->xOpen(usual, name, f, flags, out);
}

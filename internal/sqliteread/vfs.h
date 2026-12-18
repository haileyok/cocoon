// The part of sqlite3.h that VFSes need, besides sqliteread.h. TestDeclarations compares
// it with the library's header too. What is cocoon's own is at the end.

#include "sqliteread.h"

typedef struct sqlite3_file sqlite3_file;
typedef struct sqlite3_vfs sqlite3_vfs;
typedef const char *sqlite3_filename;
typedef void (*sqlite3_syscall_ptr)(void);

struct sqlite3_file {
	const struct sqlite3_io_methods *pMethods;
};

typedef struct sqlite3_io_methods sqlite3_io_methods;
struct sqlite3_io_methods {
	int iVersion;
	int (*xClose)(sqlite3_file*);
	int (*xRead)(sqlite3_file*, void*, int iAmt, sqlite3_int64 iOfst);
	int (*xWrite)(sqlite3_file*, const void*, int iAmt, sqlite3_int64 iOfst);
	int (*xTruncate)(sqlite3_file*, sqlite3_int64 size);
	int (*xSync)(sqlite3_file*, int flags);
	int (*xFileSize)(sqlite3_file*, sqlite3_int64 *pSize);
	int (*xLock)(sqlite3_file*, int);
	int (*xUnlock)(sqlite3_file*, int);
	int (*xCheckReservedLock)(sqlite3_file*, int *pResOut);
	int (*xFileControl)(sqlite3_file*, int op, void *pArg);
	int (*xSectorSize)(sqlite3_file*);
	int (*xDeviceCharacteristics)(sqlite3_file*);
	int (*xShmMap)(sqlite3_file*, int iPg, int pgsz, int, void volatile**);
	int (*xShmLock)(sqlite3_file*, int offset, int n, int flags);
	void (*xShmBarrier)(sqlite3_file*);
	int (*xShmUnmap)(sqlite3_file*, int deleteFlag);
	int (*xFetch)(sqlite3_file*, sqlite3_int64 iOfst, int iAmt, void **pp);
	int (*xUnfetch)(sqlite3_file*, sqlite3_int64 iOfst, void *p);
};

struct sqlite3_vfs {
	int iVersion;
	int szOsFile;
	int mxPathname;
	sqlite3_vfs *pNext;
	const char *zName;
	void *pAppData;
	int (*xOpen)(sqlite3_vfs*, sqlite3_filename zName, sqlite3_file*, int flags, int *pOutFlags);
	int (*xDelete)(sqlite3_vfs*, const char *zName, int syncDir);
	int (*xAccess)(sqlite3_vfs*, const char *zName, int flags, int *pResOut);
	int (*xFullPathname)(sqlite3_vfs*, const char *zName, int nOut, char *zOut);
	void *(*xDlOpen)(sqlite3_vfs*, const char *zFilename);
	void (*xDlError)(sqlite3_vfs*, int nByte, char *zErrMsg);
	void (*(*xDlSym)(sqlite3_vfs*,void*, const char *zSymbol))(void);
	void (*xDlClose)(sqlite3_vfs*, void*);
	int (*xRandomness)(sqlite3_vfs*, int nByte, char *zOut);
	int (*xSleep)(sqlite3_vfs*, int microseconds);
	int (*xCurrentTime)(sqlite3_vfs*, double*);
	int (*xGetLastError)(sqlite3_vfs*, int, char *);
	int (*xCurrentTimeInt64)(sqlite3_vfs*, sqlite3_int64*);
	int (*xSetSystemCall)(sqlite3_vfs*, const char *zName, sqlite3_syscall_ptr);
	sqlite3_syscall_ptr (*xGetSystemCall)(sqlite3_vfs*, const char *zName);
	const char *(*xNextSystemCall)(sqlite3_vfs*, const char *zName);
};

API sqlite3_vfs *sqlite3_vfs_find(const char *zVfsName);
API int sqlite3_vfs_register(sqlite3_vfs*, int makeDflt);

#define SQLITE_OPEN_MAIN_DB 0x00000100

// A VFS of cocoon's is a layer over the usual one. It has methods of its own for the files
// it is about, and leaves the others to the usual one.

// A file with methods of cocoon's.
typedef struct {
	sqlite3_file base;
	void *own;           // the layer's
	sqlite3_file real[]; // the usual VFS's file, which is longer than this
} cocoon_file;

#define OWN(f) (((cocoon_file *)(f))->own)
#define REAL(f) (((cocoon_file *)(f))->real)

// Methods that pass every call on. A layer copies them and sets those that it changes.
extern const sqlite3_io_methods cocoon_passing;

// cocoon_vfs_add makes v the usual VFS but for xOpen, and registers it as name. xOpen
// decides about each file: it calls either cocoon_open_as, or cocoon_open_usual.
int cocoon_vfs_add(sqlite3_vfs *v, const char *name,
                   int (*xOpen)(sqlite3_vfs*, sqlite3_filename zName, sqlite3_file*, int flags, int *pOutFlags));

int cocoon_open_as(const sqlite3_io_methods *methods, void *own, sqlite3_filename name, sqlite3_file *f, int flags, int *out);
int cocoon_open_usual(sqlite3_filename name, sqlite3_file *f, int flags, int *out);

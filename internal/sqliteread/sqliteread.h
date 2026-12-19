// The part of sqlite3.h that this package uses. The library itself is the one
// that github.com/mattn/go-sqlite3 compiles and links: a second copy in one
// process would break SQLite's file locks. TestDeclarations compares these
// lines with that package's header.
//
// They are weak so that cgo can link this package on its own. missing()
// reports one that nobody defines.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef long long int sqlite3_int64;
typedef unsigned long long int sqlite3_uint64;

#define API __attribute__((weak))

API int sqlite3_open_v2(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
API int sqlite3_close_v2(sqlite3*);
API const char *sqlite3_errmsg(sqlite3*);
API const char *sqlite3_errstr(int);
API int sqlite3_extended_errcode(sqlite3 *db);
API int sqlite3_extended_result_codes(sqlite3*, int onoff);
API int sqlite3_system_errno(sqlite3*);
API int sqlite3_busy_timeout(sqlite3*, int ms);
API void sqlite3_progress_handler(sqlite3*, int, int(*)(void*), void*);
API int sqlite3_db_config(sqlite3*, int op, ...);
API int sqlite3_exec(sqlite3*, const char *sql, int (*callback)(void*,int,char**,char**), void *, char **errmsg);
API int sqlite3_prepare_v3(sqlite3 *db, const char *zSql, int nByte, unsigned int prepFlags, sqlite3_stmt **ppStmt, const char **pzTail);
API int sqlite3_finalize(sqlite3_stmt *pStmt);
API int sqlite3_step(sqlite3_stmt*);
API int sqlite3_reset(sqlite3_stmt *pStmt);
API int sqlite3_stmt_readonly(sqlite3_stmt *pStmt);
API int sqlite3_stmt_status(sqlite3_stmt*, int op,int resetFlg);
API int sqlite3_bind_parameter_count(sqlite3_stmt*);
API int sqlite3_bind_null(sqlite3_stmt*, int);
API int sqlite3_bind_double(sqlite3_stmt*, int, double);
API int sqlite3_bind_int64(sqlite3_stmt*, int, sqlite3_int64);
API int sqlite3_bind_text(sqlite3_stmt*,int,const char*,int,void(*)(void*));
API int sqlite3_bind_blob(sqlite3_stmt*, int, const void*, int n, void(*)(void*));
API int sqlite3_column_count(sqlite3_stmt *pStmt);
API int sqlite3_column_type(sqlite3_stmt*, int iCol);
API sqlite3_int64 sqlite3_column_int64(sqlite3_stmt*, int iCol);
API double sqlite3_column_double(sqlite3_stmt*, int iCol);
API const void *sqlite3_column_blob(sqlite3_stmt*, int iCol);
API const unsigned char *sqlite3_column_text(sqlite3_stmt*, int iCol);
API int sqlite3_column_bytes(sqlite3_stmt*, int iCol);

#define SQLITE_OK 0
#define SQLITE_ERROR 1
#define SQLITE_NOMEM 7
#define SQLITE_MISUSE 21
#define SQLITE_RANGE 25
#define SQLITE_ROW 100
#define SQLITE_DONE 101
#define SQLITE_INTEGER 1
#define SQLITE_FLOAT 2
#define SQLITE_TEXT 3
#define SQLITE_BLOB 4
#define SQLITE_NULL 5
#define SQLITE_OPEN_READWRITE 0x00000002
#define SQLITE_OPEN_NOMUTEX 0x00008000
#define SQLITE_PREPARE_PERSISTENT 0x01
#define SQLITE_DBCONFIG_ENABLE_QPSG 1007
#define SQLITE_STMTSTATUS_REPREPARE 5

const char *cocoon_read_missing(void);

// A file that connections read from memory: see mapped.c. Only failed and over are for
// others.
typedef struct cocoon_mapping {
	uint32_t failed; // a page of it couldn't be read
	uint32_t over;   // why nobody gets a page of it now, or 0
	uint32_t bad;    // what the last look found
	int64_t looked, faults; // when, in s, and how many faults of the process had read from the disk by then
	unsigned char *base;
	int64_t len;
	int fd;
	uint64_t dev, ino;
	struct cocoon_mapping *next;
} cocoon_mapping;

#define COCOON_MAPPED_VFS "cocoon-mapped"
#define COCOON_NOT_IN_MEMORY -1

// It returns an errno, or COCOON_NOT_IN_MEMORY.
int cocoon_map(int fd, cocoon_mapping **out);
int cocoon_map_again(cocoon_mapping *m);
void cocoon_map_opening(cocoon_mapping *m);

// A connection. Only one thread uses it at a time, but stop may be set by any.
typedef struct {
	sqlite3 *db;
	cocoon_mapping *m;  // or 0
	int stop;           // the query has to end
	unsigned char *arg; // the arguments of the query that runs
	int64_t arg_size;
} cocoon_reader;

typedef struct {
	int64_t len;  // bytes written to out
	int64_t rows; // whole rows in them
	int64_t next; // with READ_FULL: how many bytes the next row takes
} cocoon_result;

// Tags of a value in arguments and results. NULL is the tag alone. The numbers
// follow as 8 bytes, text and blobs as a length of 4 bytes and the bytes.
enum { TAG_NULL = 0, TAG_INT = 1, TAG_FLOAT = 2, TAG_TEXT = 3, TAG_BLOB = 4 };

// READ_FULL: out has no room for the next row, at which the statement stands.
// cocoon_read_more goes on with more room, cocoon_read_end gives up.
// READ_ENOUGH: out has as many rows as cocoon_read_some was asked for. The statement
// stands at the last of them.
#define READ_FULL 1000
#define READ_ENOUGH 1001

int cocoon_read_open(const char *path, cocoon_mapping *m, int busy_ms, int cache_pages, cocoon_reader **out);
void cocoon_read_close(cocoon_reader *r);
int cocoon_read_prepare(cocoon_reader *r, const char *sql, int nsql, sqlite3_stmt **st);
int cocoon_read_recompiled(sqlite3_stmt *st);
int cocoon_read_query(cocoon_reader *r, sqlite3_stmt *st, int64_t narg, unsigned char *out, int64_t cap, cocoon_result *res);
int cocoon_read_more(sqlite3_stmt *st, unsigned char *out, int64_t cap, cocoon_result *res);
// cocoon_read_begin binds the arguments. cocoon_read_some reads up to most rows from the
// next one on, or from the one it stands at if at_row, which it returned READ_FULL for.
int cocoon_read_begin(cocoon_reader *r, sqlite3_stmt *st, int64_t narg);
int cocoon_read_some(sqlite3_stmt *st, int at_row, int64_t most, unsigned char *out, int64_t cap, cocoon_result *res);
void cocoon_read_end(sqlite3_stmt *st);

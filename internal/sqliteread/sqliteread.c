#include "vfs.h"

// stop_wanted is called every so many steps of SQLite's virtual machine.
static int stop_wanted(void *p) { return __atomic_load_n(&((cocoon_reader *)p)->stop, __ATOMIC_RELAXED); }

// The connection reads pages from m, unless that is 0. cache_pages is the size of SQLite's
// page cache, or 0 for the usual one.
int cocoon_read_open(const char *path, cocoon_mapping *m, int busy_ms, int cache_pages, cocoon_reader **out) {
	cocoon_reader *r = calloc(1, sizeof *r);
	*out = r;
	if (!r) return SQLITE_NOMEM;
	r->m = m;
	cocoon_map_opening(m);
	int rc = sqlite3_open_v2(path, &r->db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOMUTEX, m ? COCOON_MAPPED_VFS : 0);
	cocoon_map_opening(0);
	if (rc) return rc;
	sqlite3_extended_result_codes(r->db, 1);
	// A plan doesn't depend on the arguments then. Otherwise SQLite compiles a statement
	// anew for each new value of a LIMIT and of some conditions, which took longer than
	// reading a short page.
	sqlite3_db_config(r->db, SQLITE_DBCONFIG_ENABLE_QPSG, 1, (int *)0);
	sqlite3_busy_timeout(r->db, busy_ms);
	sqlite3_progress_handler(r->db, 1000, stop_wanted, r);
	rc = sqlite3_exec(r->db, "PRAGMA query_only = 1", 0, 0, 0);
	// Without this SQLite doesn't ask the VFS for pages in memory. The number is of no use.
	if (!rc && m) rc = sqlite3_exec(r->db, "PRAGMA mmap_size = 1000000000", 0, 0, 0);
	if (rc || !cache_pages) return rc;
	char sql[64];
	snprintf(sql, sizeof sql, "PRAGMA cache_size = %d", cache_pages);
	return sqlite3_exec(r->db, sql, 0, 0, 0);
}

// The statements must be finalized.
void cocoon_read_close(cocoon_reader *r) {
	if (!r) return;
	if (r->db) sqlite3_close_v2(r->db);
	free(r->arg);
	free(r);
}

int cocoon_read_prepare(cocoon_reader *r, const char *sql, int nsql, sqlite3_stmt **st) {
	return sqlite3_prepare_v3(r->db, sql, nsql, SQLITE_PREPARE_PERSISTENT, st, 0);
}

// How often SQLite has compiled st again.
int cocoon_read_recompiled(sqlite3_stmt *st) { return sqlite3_stmt_status(st, SQLITE_STMTSTATUS_REPREPARE, 0); }

static int bind_all(sqlite3_stmt *st, const unsigned char *a, const unsigned char *end) {
	int n = 0, rc = SQLITE_OK;
	while (a < end && rc == SQLITE_OK) {
		int tag = *a++;
		n++;
		if (tag == TAG_NULL) {
			rc = sqlite3_bind_null(st, n);
		} else if (tag == TAG_INT) {
			int64_t v;
			memcpy(&v, a, 8);
			a += 8;
			rc = sqlite3_bind_int64(st, n, v);
		} else if (tag == TAG_FLOAT) {
			double v;
			memcpy(&v, a, 8);
			a += 8;
			rc = sqlite3_bind_double(st, n, v);
		} else {
			uint32_t len;
			memcpy(&len, a, 4);
			a += 4;
			// SQLite reads the bytes where they are: r->arg stays as it is
			// until the statement is reset.
			rc = tag == TAG_TEXT ? sqlite3_bind_text(st, n, (const char *)a, (int)len, 0)
			                     : sqlite3_bind_blob(st, n, a, (int)len, 0);
			a += len;
		}
	}
	// A parameter without an argument would keep the one of an earlier query.
	if (rc == SQLITE_OK && n != sqlite3_bind_parameter_count(st)) rc = SQLITE_RANGE;
	return rc;
}

// row_size is how many bytes the row takes that st stands at.
static int64_t row_size(sqlite3_stmt *st, int ncol) {
	int64_t n = 0;
	for (int i = 0; i < ncol; i++) {
		int type = sqlite3_column_type(st, i);
		n += type == SQLITE_NULL ? 1 : type == SQLITE_INTEGER || type == SQLITE_FLOAT ? 9 : 5 + (int64_t)sqlite3_column_bytes(st, i);
	}
	return n + 9; // put_row wants that much for the last one, whatever it is
}

// put_row copies the row st stands at, or returns READ_FULL and changes nothing.
static int put_row(sqlite3_stmt *st, int ncol, unsigned char *out, int64_t cap, cocoon_result *res) {
	int64_t n = res->len;
	for (int i = 0; i < ncol; i++) {
		if (cap - n < 9) return READ_FULL;
		int type = sqlite3_column_type(st, i);
		if (type == SQLITE_NULL) {
			out[n++] = TAG_NULL;
		} else if (type == SQLITE_INTEGER) {
			int64_t v = sqlite3_column_int64(st, i);
			out[n++] = TAG_INT;
			memcpy(out + n, &v, 8);
			n += 8;
		} else if (type == SQLITE_FLOAT) {
			double v = sqlite3_column_double(st, i);
			out[n++] = TAG_FLOAT;
			memcpy(out + n, &v, 8);
			n += 8;
		} else {
			const void *p = type == SQLITE_TEXT ? (const void *)sqlite3_column_text(st, i) : sqlite3_column_blob(st, i);
			uint32_t len = (uint32_t)sqlite3_column_bytes(st, i);
			if (!p && (len || type == SQLITE_TEXT)) return SQLITE_NOMEM;
			if (cap - n < 5 + (int64_t)len) return READ_FULL;
			out[n++] = type == SQLITE_TEXT ? TAG_TEXT : TAG_BLOB;
			memcpy(out + n, &len, 4);
			n += 4;
			if (len) memcpy(out + n, p, len);
			n += len;
		}
	}
	res->len = n;
	res->rows++;
	return SQLITE_OK;
}

// rows copies rows until there are no more or it has most of them, from the one st stands
// at if at_row. Unless it returns READ_FULL or READ_ENOUGH, the statement is reset, which
// ends the read transaction.
static int rows(sqlite3_stmt *st, int at_row, int64_t most, unsigned char *out, int64_t cap, cocoon_result *res) {
	int ncol = at_row ? sqlite3_column_count(st) : 0;
	for (;;) {
		if (!at_row) {
			if (res->rows == most) return READ_ENOUGH;
			int rc = sqlite3_step(st);
			if (rc != SQLITE_ROW) {
				int rr = sqlite3_reset(st); // says again what the step said
				return rc == SQLITE_DONE ? SQLITE_OK : rr ? rr : rc;
			}
			// Now, as a step prepares the statement again if the schema changed.
			if (!ncol) ncol = sqlite3_column_count(st);
		}
		at_row = 0;
		int rc = put_row(st, ncol, out, cap, res);
		if (rc == READ_FULL) {
			res->next = row_size(st, ncol);
			return rc;
		}
		if (rc) {
			sqlite3_reset(st);
			return rc;
		}
	}
}

int cocoon_read_query(cocoon_reader *r, sqlite3_stmt *st, int64_t narg, unsigned char *out, int64_t cap, cocoon_result *res) {
	int rc = bind_all(st, r->arg, r->arg + narg);
	return rc ? rc : rows(st, 0, INT64_MAX, out, cap, res);
}

int cocoon_read_more(sqlite3_stmt *st, unsigned char *out, int64_t cap, cocoon_result *res) {
	return rows(st, 1, INT64_MAX, out, cap, res);
}

int cocoon_read_begin(cocoon_reader *r, sqlite3_stmt *st, int64_t narg) { return bind_all(st, r->arg, r->arg + narg); }

int cocoon_read_some(sqlite3_stmt *st, int at_row, int64_t most, unsigned char *out, int64_t cap, cocoon_result *res) {
	return rows(st, at_row, most, out, cap, res);
}

void cocoon_read_end(sqlite3_stmt *st) { sqlite3_reset(st); }

const char *cocoon_read_missing(void) {
#define NEED(f) if (!f) return #f;
	NEED(sqlite3_open_v2) NEED(sqlite3_close_v2) NEED(sqlite3_errmsg) NEED(sqlite3_errstr)
	NEED(sqlite3_extended_errcode) NEED(sqlite3_extended_result_codes) NEED(sqlite3_system_errno)
	NEED(sqlite3_busy_timeout) NEED(sqlite3_progress_handler) NEED(sqlite3_db_config) NEED(sqlite3_exec) NEED(sqlite3_prepare_v3)
	NEED(sqlite3_finalize) NEED(sqlite3_step) NEED(sqlite3_reset) NEED(sqlite3_stmt_readonly) NEED(sqlite3_stmt_status)
	NEED(sqlite3_bind_parameter_count) NEED(sqlite3_bind_null) NEED(sqlite3_bind_int64) NEED(sqlite3_bind_double)
	NEED(sqlite3_bind_text) NEED(sqlite3_bind_blob) NEED(sqlite3_column_count) NEED(sqlite3_column_type)
	NEED(sqlite3_column_int64) NEED(sqlite3_column_double) NEED(sqlite3_column_blob)
	NEED(sqlite3_column_text) NEED(sqlite3_column_bytes)
	NEED(sqlite3_vfs_find) NEED(sqlite3_vfs_register)
	return 0;
}

// SQLite's page cache, but a commit doesn't search all of it.
//
// To keep the pages of a B-tree in order SQLite swaps the numbers of two. One of them takes
// a number in between that belongs to no page: that of the page with the byte at 1 GB, which
// a database leaves out. The cache notes the largest number it has seen, and when a file
// is shorter than that, the next commit looks at every page in the cache for some behind the
// end of the file. The connection that writes has up to 8,000.
//
// So here such a page gets the number 0 in between, which belongs to no page either. The two
// calls come right after another in the same thread, and until the second SQLite asks the
// cache for nothing but whether the page's next number is free.
//
// With pages of another size than 4 KB, another page is left out, and the one with this
// number is like any other. So all of this ends with the first cache for such pages.

#include "sqliteread.h"

// The part of sqlite3.h for this. TestDeclarations compares it with the library's.
typedef struct sqlite3_pcache sqlite3_pcache;
typedef struct sqlite3_pcache_page sqlite3_pcache_page;
typedef struct sqlite3_pcache_methods2 sqlite3_pcache_methods2;
struct sqlite3_pcache_methods2 {
	int iVersion;
	void *pArg;
	int (*xInit)(void*);
	void (*xShutdown)(void*);
	sqlite3_pcache *(*xCreate)(int szPage, int szExtra, int bPurgeable);
	void (*xCachesize)(sqlite3_pcache*, int nCachesize);
	int (*xPagecount)(sqlite3_pcache*);
	sqlite3_pcache_page *(*xFetch)(sqlite3_pcache*, unsigned key, int createFlag);
	void (*xUnpin)(sqlite3_pcache*, sqlite3_pcache_page*, int discard);
	void (*xRekey)(sqlite3_pcache*, sqlite3_pcache_page*, unsigned oldKey, unsigned newKey);
	void (*xTruncate)(sqlite3_pcache*, unsigned iLimit);
	void (*xDestroy)(sqlite3_pcache*);
	void (*xShrink)(sqlite3_pcache*);
};
API int sqlite3_config(int, ...);
#define SQLITE_CONFIG_PCACHE2 18
#define SQLITE_CONFIG_GETPCACHE2 19

static sqlite3_pcache_methods2 usual;
static _Atomic int other_size; // a cache for pages of another size was made
static _Thread_local sqlite3_pcache_page *parked;

enum { page_size = 4096, left_out = 0x40000000 / page_size + 1 };

static sqlite3_pcache *create(int size, int extra, int purgeable) {
	if (size != page_size) other_size = 1;
	return usual.xCreate(size, extra, purgeable);
}

static void rekey(sqlite3_pcache *c, sqlite3_pcache_page *page, unsigned from, unsigned to) {
	if (page == parked) {
		parked = 0;
		from = 0;
	} else if (to == left_out && !other_size) {
		parked = page;
		to = 0;
	}
	usual.xRekey(c, page, from, to);
}

// cocoon_cache_set has SQLite use this cache. It returns 0 if it does. It has to be called
// before anything else that uses SQLite, and no other thread may use it meanwhile.
int cocoon_cache_set(void) {
#define NEED(f) if (!f) return SQLITE_ERROR;
	NEED(sqlite3_config)
	int rc = sqlite3_config(SQLITE_CONFIG_GETPCACHE2, &usual);
	if (rc) return rc;
	if (usual.iVersion != 1 || !usual.xCreate || !usual.xRekey) return SQLITE_ERROR;
	sqlite3_pcache_methods2 own = usual;
	own.xCreate = create;
	own.xRekey = rekey;
	return sqlite3_config(SQLITE_CONFIG_PCACHE2, &own);
}

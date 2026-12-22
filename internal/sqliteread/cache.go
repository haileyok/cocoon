package sqliteread

// int cocoon_cache_set(void);
import "C"

// SQLite takes a page cache only before it's used for the first time.
var cacheSet = C.cocoon_cache_set() == 0

// CacheSet reports whether SQLite uses the page cache of cache.c, for all of the process. Its
// commits cost less than with the usual one.
func CacheSet() bool { return cacheSet }

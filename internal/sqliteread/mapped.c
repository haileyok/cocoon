#include "vfs.h"
#include <errno.h>

#if defined(__linux__) && __SIZEOF_POINTER__ == 8

#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// A VFS over the usual one, for connections that only read. They get the pages of the
// database file that are in the system's page cache from one mapping of it that the whole
// process shares and that stays, instead of copying each with a system call.
//
// SQLite can map the file itself, but it does so for each connection, and has to drop the
// mapping whenever another connection has committed. After that each page is a fault
// again, which costs more than the copy.
//
// All else goes to the usual VFS: opening, locks, the WAL and its index.

static sqlite3_vfs vfs;
static sqlite3_io_methods methods;
static struct sigaction before; // who had SIGBUS before us: Go's runtime
static size_t page_size;
static int ready; // an errno, or 0

static cocoon_mapping *all; // none is ever removed
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;

// The mapping for the database file that this thread is opening.
static __thread cocoon_mapping *opening;

static int64_t now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// map_file maps the file, at base if that isn't 0. A fault in the mapping reads its own page
// from the disk and none around it. The system would read 128 KB or more otherwise, which
// drops as many other pages when memory is short.
static void *map_file(void *base, int64_t len, int fd) {
	void *p = mmap(base, len, PROT_READ, MAP_SHARED | MAP_NORESERVE | (base ? MAP_FIXED : 0), fd, 0);
	if (p != MAP_FAILED) madvise(p, len, MADV_RANDOM);
	return p;
}

// A page that the disk can't read, or that is no longer in the file, is a SIGBUS for
// whoever touches it, where a system call would have returned an error. on_bus puts an
// empty page there, so that the reader can go on to its end. Before that it counts the
// failure: every query of every connection that has read since then is void, see
// conn.failed. From then on fetch gives no pages, until renew.
//
// Whatever is outside our mappings, and signals that a process sent, go to the handler
// that was there before.
static void on_bus(int sig, siginfo_t *si, void *ctx) {
	int err = errno;
	uintptr_t at = (uintptr_t)si->si_addr;
	for (cocoon_mapping *m = __atomic_load_n(&all, __ATOMIC_ACQUIRE); m && si->si_code > 0; m = m->next) {
		if (at - (uintptr_t)m->base >= (uint64_t)m->len) continue;
		__atomic_store_n(&m->when, now(), __ATOMIC_SEQ_CST);
		__atomic_fetch_add(&m->failed, 1, __ATOMIC_SEQ_CST);
		void *p = mmap((void *)(at & ~(page_size - 1)), page_size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		__atomic_fetch_add(&m->replaced, 1, __ATOMIC_SEQ_CST);
		if (p == MAP_FAILED) break;
		errno = err;
		return;
	}
	errno = err;
	if (before.sa_flags & SA_SIGINFO) {
		before.sa_sigaction(sig, si, ctx);
	} else if (before.sa_handler != SIG_DFL && before.sa_handler != SIG_IGN) {
		before.sa_handler(sig);
	} else { // the instruction runs again, and ends the process
		signal(sig, SIG_DFL);
	}
}

// A page that the system hasn't cached is a fault that reads from the disk. A system call
// is the better way for those: the kernel then sees whether someone reads in order, and
// reads ahead. So fetch only gives pages that count as cached, which are those that system
// calls have read twice, or that mincore has seen (cocoon_map_look). To ask for each page
// would cost as much as to read it.
//
// Once isn't enough: a page in the mapping, and up to 15 around it, look used to the kernel,
// which then keeps them longer than others. When memory is short, that is for pages that
// many ask for.
static int64_t first_page(int64_t off) { return off / page_size; }
static int64_t last_page(int64_t off, int64_t n) { return (off + n - 1) / page_size; }

static int has(uint64_t *bits, int64_t page) { return __atomic_load_n(&bits[page / 64], __ATOMIC_RELAXED) >> page % 64 & 1; }
static void note(uint64_t *bits, int64_t page) { __atomic_fetch_or(&bits[page / 64], (uint64_t)1 << page % 64, __ATOMIC_RELAXED); }

static int is_cached(cocoon_mapping *m, int64_t off, int n) {
	for (int64_t i = first_page(off); i <= last_page(off, n); i++) {
		if (!has(m->cached, i)) return 0;
	}
	return 1;
}

static size_t bits_size(int64_t len) { return (len / page_size / 64 + 1) * 8; } // of cached, and of seen

static void forget_cached(cocoon_mapping *m) {
	madvise(m->cached, 2 * bits_size(m->len), MADV_DONTNEED); // and of seen: all bits are 0 then
}

static int read_page(sqlite3_file *f, void *p, int n, sqlite3_int64 off) {
	cocoon_mapping *m = OWN(f);
	int rc = REAL(f)->pMethods->xRead(REAL(f), p, n, off);
	if (rc || off + n > m->len) return rc;
	for (int64_t i = first_page(off); i <= last_page(off, n); i++) {
		if (!has(m->seen, i)) note(m->seen, i);
		else if (!has(m->cached, i)) note(m->cached, i);
	}
	return rc;
}

// cocoon_map_check is called for each query. Once a second it looks how many faults had to
// read from the disk. If the system needs its memory for other things, there are many: then
// what was cached isn't, and every page is read again before it comes from the mapping.
void cocoon_map_check(cocoon_mapping *m) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC_COARSE, &t);
	int64_t checked = __atomic_load_n(&m->checked, __ATOMIC_RELAXED);
	if (t.tv_sec == checked || !__atomic_compare_exchange_n(&m->checked, &checked, t.tv_sec, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
	struct rusage r;
	getrusage(RUSAGE_SELF, &r);
	if (r.ru_majflt - __atomic_exchange_n(&m->faults, r.ru_majflt, __ATOMIC_RELAXED) > 20) forget_cached(m);
}

// cocoon_map_look has the pages from off on, for n bytes, count as cached if they are.
void cocoon_map_look(cocoon_mapping *m, int64_t off, int64_t n) {
	unsigned char in[4096];
	for (int64_t end = off + n < m->len ? off + n : m->len; off < end; off += sizeof in * page_size) {
		int64_t pages = (end - off + page_size - 1) / page_size;
		if (pages > (int64_t)sizeof in) pages = sizeof in;
		if (mincore(m->base + off, pages * page_size, in)) return;
		for (int64_t i = 0; i < pages; i++) {
			if (in[i] & 1) note(m->cached, off / page_size + i);
		}
	}
}

// The system only says what it has cached to those who may write to the file. The others
// hear that all is there, even what lies behind its end.
int cocoon_map_honest(cocoon_mapping *m) {
	unsigned char in;
	return !mincore(m->base + m->len - page_size, page_size, &in) && !(in & 1);
}

// renew maps the file again some time after a failure, which removes the empty pages. Then
// each page is read by a system call first. So one that still can't be read is an error, and
// no failure of the mapping again.
//
// Queries that still run since before the failure can see pages change below them. They
// are void anyway. Later ones have got no page from the mapping.
static int renew(cocoon_mapping *m) {
	if (now() - __atomic_load_n(&m->when, __ATOMIC_SEQ_CST) < m->rest || pthread_mutex_trylock(&mu)) return 0;
	// In this order: equal numbers mean that no handler is between its two steps, where
	// its empty page could come after the new mapping. One that starts now makes failed
	// larger than renewed again.
	uint64_t replaced = __atomic_load_n(&m->replaced, __ATOMIC_SEQ_CST);
	uint64_t failed = __atomic_load_n(&m->failed, __ATOMIC_SEQ_CST);
	if (replaced == failed && m->renewed != failed &&
	    map_file(m->base, m->len, m->fd) != MAP_FAILED) {
		forget_cached(m);
		__atomic_store_n(&m->renewed, failed, __ATOMIC_SEQ_CST);
	}
	pthread_mutex_unlock(&mu);
	return __atomic_load_n(&m->failed, __ATOMIC_SEQ_CST) == __atomic_load_n(&m->renewed, __ATOMIC_SEQ_CST);
}

static int fetch(sqlite3_file *f, sqlite3_int64 off, int n, void **pp) {
	cocoon_mapping *m = OWN(f);
	*pp = 0; // SQLite reads the page with xRead then
	if (__atomic_load_n(&m->failed, __ATOMIC_ACQUIRE) != __atomic_load_n(&m->renewed, __ATOMIC_ACQUIRE) && !renew(m)) return SQLITE_OK;
	// SQLite can read a little past the end of a page that is damaged. Pages that the file
	// doesn't have are up to on_bus: only a damaged database makes SQLite ask for them.
	if (off + n + 256 <= m->len && is_cached(m, off, n)) *pp = m->base + off;
	return SQLITE_OK;
}

// The mapping stays, whatever other connections have written: it shows the file as it is
// now, like a system call. That the pages of a query don't change while it runs is up to
// the WAL's locks, for both.
static int unfetch(sqlite3_file *f, sqlite3_int64 off, void *p) { return SQLITE_OK; }

static int open_file(sqlite3_vfs *v, sqlite3_filename name, sqlite3_file *f, int flags, int *out) {
	cocoon_mapping *m = opening;
	struct stat st;
	// Another file may have this name by now.
	if ((flags & SQLITE_OPEN_MAIN_DB) && m && !stat(name, &st) && st.st_dev == m->dev && st.st_ino == m->ino) {
		return cocoon_open_as(&methods, m, name, f, flags, out);
	}
	return cocoon_open_usual(name, f, flags, out);
}

static void get_ready(void) {
	page_size = sysconf(_SC_PAGESIZE);
	methods = cocoon_passing;
	methods.xRead = read_page;
	methods.xFetch = fetch;
	methods.xUnfetch = unfetch;
	if (cocoon_vfs_add(&vfs, COCOON_MAPPED_VFS, open_file)) {
		ready = ENOSYS;
		return;
	}
	// On the stack for signals, as Go demands. Its runtime never sets SIGBUS again.
	struct sigaction on = {.sa_sigaction = on_bus, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART};
	sigfillset(&on.sa_mask);
	if (sigaction(SIGBUS, &on, &before)) ready = errno;
}

// cocoon_map maps the file fd, which has to stay open. It takes much more of the address
// space than the file needs now, as that costs nothing until there are pages: what the
// file grows by is in the mapping at once.
int cocoon_map(int fd, cocoon_mapping **out) {
	static pthread_once_t once = PTHREAD_ONCE_INIT;
	pthread_once(&once, get_ready);
	if (ready) return ready;
	struct stat st;
	if (fstat(fd, &st)) return errno;
	cocoon_mapping *m = calloc(1, sizeof *m);
	if (!m) return ENOMEM;
	int64_t len = (int64_t)1 << 36; // 64 GB
	while (len <= st.st_size || (len < 8 * st.st_size && len < (int64_t)1 << 40)) len *= 2;
	void *p = MAP_FAILED;
	for (; len > st.st_size && len >= 1 << 20; len /= 2) {
		p = map_file(0, len, fd);
		if (p != MAP_FAILED || errno != ENOMEM) break;
	}
	void *cached = p == MAP_FAILED ? MAP_FAILED : mmap(0, 2 * bits_size(len), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (cached == MAP_FAILED) {
		int err = errno;
		if (p != MAP_FAILED) munmap(p, len);
		free(m);
		return err;
	}
	struct rusage r;
	getrusage(RUSAGE_SELF, &r);
	*m = (cocoon_mapping){.faults = r.ru_majflt, .base = p, .len = len, .cached = cached, .seen = (uint64_t *)((char *)cached + bits_size(len)), .fd = fd, .dev = st.st_dev, .ino = st.st_ino, .rest = 60000000000LL};
	pthread_mutex_lock(&mu);
	m->next = all;
	__atomic_store_n(&all, m, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&mu);
	*out = m;
	return 0;
}

void cocoon_map_opening(cocoon_mapping *m) { opening = m; }

#else // A 32-bit process has no room for a large file. Elsewhere nobody has tried it.

int cocoon_map(int fd, cocoon_mapping **out) { return ENOTSUP; }
void cocoon_map_opening(cocoon_mapping *m) {}
void cocoon_map_check(cocoon_mapping *m) {}
void cocoon_map_look(cocoon_mapping *m, int64_t off, int64_t n) {}
int cocoon_map_honest(cocoon_mapping *m) { return 0; }

#endif

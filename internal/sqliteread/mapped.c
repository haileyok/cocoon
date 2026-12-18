#include "vfs.h"
#include <errno.h>

#if defined(__linux__) && __SIZEOF_POINTER__ == 8

#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// A VFS over the usual one, for connections that only read. They get the pages of the
// database file from one mapping of it that the whole process shares and that stays,
// instead of copying each with a system call.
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

// renew maps the file again some time after a failure, which removes the empty pages. The
// disk may be fine now, and otherwise the next failure is as good as the last one.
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
	    mmap(m->base, m->len, PROT_READ, MAP_SHARED | MAP_NORESERVE | MAP_FIXED, m->fd, 0) != MAP_FAILED) {
		madvise(m->base, m->len, MADV_RANDOM);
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
	if (off + n + 256 <= m->len) *pp = m->base + off;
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
		p = mmap(0, len, PROT_READ, MAP_SHARED | MAP_NORESERVE, fd, 0);
		if (p != MAP_FAILED || errno != ENOMEM) break;
	}
	if (p == MAP_FAILED) {
		int err = errno;
		free(m);
		return err;
	}
	// A page is read when someone needs it, and none beside it: where SQLite puts the
	// pages of an account has no order that the system could guess.
	madvise(p, len, MADV_RANDOM);
	*m = (cocoon_mapping){.base = p, .len = len, .fd = fd, .dev = st.st_dev, .ino = st.st_ino, .rest = 60000000000LL};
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

#endif

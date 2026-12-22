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
// database file from one mapping of it that the whole process shares and that stays,
// instead of copying each with a system call.
//
// That is only good while all of the file is in the system's page cache. A page that isn't
// is a fault that reads from the disk, and the kernel can't tell from faults who reads in
// order: it reads the pages around each, and none ahead. The mapping therefore needs the
// whole file in memory to begin with, and is given up when that no longer holds, until
// cocoon_map_again finds all of it there again. If a page couldn't be read, it is over for
// good.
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

// Why a mapping is over, in m->over. Only the first can end.
enum { NOT_IN_MEMORY = 1, NOT_READ = 2 };

// The mapping for the database file that this thread is opening.
static __thread cocoon_mapping *opening;

// A page that the disk can't read, or that is no longer in the file, is a SIGBUS for
// whoever touches it, where a system call would have returned an error. on_bus puts an
// empty page there, so that the reader can go on to its end. Before that it notes the
// failure: every query of every connection from before then is void, see conn.failed. And
// before that it gives up the mapping, so that later ones get no page of it.
//
// Whatever is outside our mappings, and signals that a process sent, go to the handler
// that was there before.
static void on_bus(int sig, siginfo_t *si, void *ctx) {
	int err = errno;
	uintptr_t at = (uintptr_t)si->si_addr;
	for (cocoon_mapping *m = __atomic_load_n(&all, __ATOMIC_ACQUIRE); m && si->si_code > 0; m = m->next) {
		if (at - (uintptr_t)m->base >= (uint64_t)m->len) continue;
		__atomic_fetch_or(&m->over, NOT_READ, __ATOMIC_SEQ_CST);
		__atomic_store_n(&m->failed, 1, __ATOMIC_SEQ_CST);
		void *p = mmap((void *)(at & ~(page_size - 1)), page_size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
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

// in_memory returns whether the page cache has the file, but for a page in a thousand. It
// looks at all of it, or at so many parts of it.
static int in_memory(cocoon_mapping *m, int64_t parts) {
	unsigned char in[64];
	struct stat st;
	if (fstat(m->fd, &st)) return 0;
	int64_t pages = ((st.st_size < m->len ? st.st_size : m->len) + page_size - 1) / page_size;
	int64_t step = parts && pages / parts > (int64_t)sizeof in ? pages / parts : (int64_t)sizeof in;
	int64_t seen = 0, missing = 0;
	for (int64_t at = 0; at < pages; at += step) {
		int64_t n = pages - at < (int64_t)sizeof in ? pages - at : (int64_t)sizeof in;
		if (mincore(m->base + at * page_size, n * page_size, in)) return 0;
		for (int64_t i = 0; i < n; i++) missing += !(in[i] & 1);
		seen += n;
		if (missing * 1000 > pages) return 0; // whatever the rest is
	}
	return missing * 1000 <= seen;
}

// look gives up the mapping if many faults had to read from the disk since the last time,
// and if parts of the file aren't in memory, twice in a row. The faults alone say too
// little: those of the whole process count, and just after its start it reads itself from
// the disk. And when memory is short for a moment, a few pages go that are back at once.
//
// It looks at most once a second, so a mapping that is of no use any more stays for one
// second longer. At worst each query then waits for a slow disk, one fault after the other:
// some 80 of them in that second on a spinning one, as with system calls.
static void look(cocoon_mapping *m) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC_COARSE, &t);
	int64_t last = __atomic_load_n(&m->looked, __ATOMIC_RELAXED);
	if (t.tv_sec <= last || !__atomic_compare_exchange_n(&m->looked, &last, t.tv_sec, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
	struct rusage r;
	getrusage(RUSAGE_SELF, &r);
	int64_t faults = r.ru_majflt - __atomic_exchange_n(&m->faults, r.ru_majflt, __ATOMIC_RELAXED);
	uint32_t bad = faults > 20 * (t.tv_sec - last) && !in_memory(m, 256);
	if (__atomic_exchange_n(&m->bad, bad, __ATOMIC_RELAXED) && bad) __atomic_fetch_or(&m->over, NOT_IN_MEMORY, __ATOMIC_SEQ_CST);
}

static int fetch(sqlite3_file *f, sqlite3_int64 off, int n, void **pp) {
	static __thread unsigned count;
	cocoon_mapping *m = OWN(f);
	*pp = 0; // SQLite reads the page with xRead then
	if (__atomic_load_n(&m->over, __ATOMIC_ACQUIRE)) return SQLITE_OK;
	if (++count % 64 == 0) look(m);
	// SQLite can read a little past the end of a page that is damaged. Pages that the file
	// doesn't have are up to on_bus: only a damaged database makes SQLite ask for them.
	if (off + n + 256 <= m->len) *pp = m->base + off;
	return SQLITE_OK;
}

// SQLite asks for a copy of the first page, and of the pages with the rest of a value that
// is longer than one: for those it goes past its page cache, 16 times for 64 KB.
static int read_page(sqlite3_file *f, void *to, int n, sqlite3_int64 off) {
	void *p;
	fetch(f, off, n, &p);
	if (!p) return cocoon_passing.xRead(f, to, n, off);
	memcpy(to, p, n);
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
		p = mmap(0, len, PROT_READ, MAP_SHARED | MAP_NORESERVE, fd, 0);
		if (p != MAP_FAILED || errno != ENOMEM) break;
	}
	if (p == MAP_FAILED) {
		int err = errno;
		free(m);
		return err;
	}
	// No madvise. With MADV_RANDOM or MADV_SEQUENTIAL Linux ignores that a page was used
	// through the mapping (vma_has_recency), takes the whole file for unused since it was
	// read at the start, and drops it first when memory is short.
	struct rusage r;
	getrusage(RUSAGE_SELF, &r);
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC_COARSE, &t);
	*m = (cocoon_mapping){.faults = r.ru_majflt, .looked = t.tv_sec, .base = p, .len = len, .fd = fd, .dev = st.st_dev, .ino = st.st_ino};
	// The system only says what it has cached to those who may write to the file. The
	// others hear that all is there, even what lies behind its end.
	unsigned char in;
	int blind = mincore(m->base + len - page_size, page_size, &in) || (in & 1);
	if (blind || !in_memory(m, 0)) {
		munmap(p, len);
		free(m);
		return blind ? EPERM : COCOON_NOT_IN_MEMORY;
	}
	pthread_mutex_lock(&mu);
	m->next = all;
	__atomic_store_n(&all, m, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&mu);
	*out = m;
	return 0;
}

// cocoon_map_again takes back that m was given up, if the whole file is in memory again.
// The mapping was there all the time, and it always shows the file as it is now. So
// connections that are open already may get pages of it again, also in the middle of a
// query: that its pages don't change is up to the WAL's locks, wherever they come from.
int cocoon_map_again(cocoon_mapping *m) {
	uint32_t over = __atomic_load_n(&m->over, __ATOMIC_SEQ_CST);
	if (!over) return 0;
	if (over & NOT_READ) return EIO;
	if (!in_memory(m, 0)) return COCOON_NOT_IN_MEMORY;
	struct rusage r;
	getrusage(RUSAGE_SELF, &r);
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC_COARSE, &t);
	__atomic_store_n(&m->faults, r.ru_majflt, __ATOMIC_RELAXED);
	__atomic_store_n(&m->looked, t.tv_sec, __ATOMIC_RELAXED);
	__atomic_store_n(&m->bad, 0, __ATOMIC_RELAXED);
	// Only this reason: on_bus may set the other one at any moment.
	return __atomic_and_fetch(&m->over, ~NOT_IN_MEMORY, __ATOMIC_SEQ_CST) ? EIO : 0;
}

void cocoon_map_opening(cocoon_mapping *m) { opening = m; }

#else // A 32-bit process has no room for a large file. Elsewhere nobody has tried it.

int cocoon_map(int fd, cocoon_mapping **out) { return ENOTSUP; }
int cocoon_map_again(cocoon_mapping *m) { return ENOTSUP; }
void cocoon_map_opening(cocoon_mapping *m) {}

#endif

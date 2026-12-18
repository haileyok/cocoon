package main

/*
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

// The start of SQLite's struct sqlite3_vfs, which is linked in by go-sqlite3.
typedef struct sqlite3_vfs sqlite3_vfs;
struct sqlite3_vfs {
	int iVersion, szOsFile, mxPathname;
	sqlite3_vfs *pNext;
	const char *zName;
	void *pAppData;
	void *xOpen, *xDelete, *xAccess, *xFullPathname, *xDlOpen, *xDlError, *xDlSym, *xDlClose;
	void *xRandomness, *xSleep, *xCurrentTime, *xGetLastError, *xCurrentTimeInt64;
	int (*xSetSystemCall)(sqlite3_vfs *, const char *, void (*)(void));
};
extern sqlite3_vfs *sqlite3_vfs_find(const char *);

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static double rate, due; // bytes a second; when the last write is paid for

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

// pay waits until n more bytes are within the rate.
static void pay(int64_t n) {
	if (rate <= 0) return;
	pthread_mutex_lock(&mu);
	double t = now();
	if (due < t - 1) due = t - 1; // unused time is not saved up
	due += n / rate;
	double wait = due - t;
	pthread_mutex_unlock(&mu);
	if (wait > 0.005) {
		struct timespec s = {(time_t)wait, (long)((wait - (time_t)wait) * 1e9)};
		nanosleep(&s, 0);
	}
}

// flush starts writing what the page cache holds of a file. The kernel would
// collect it for 30 seconds and then write it all at once.
static void flush(int fd) {
	if (rate > 0) sync_file_range(fd, 0, 0, SYNC_FILE_RANGE_WRITE);
}

static ssize_t slow_pwrite(int fd, const void *b, size_t n, off_t at) {
	static __thread int64_t since;
	ssize_t done = pwrite(fd, b, n, at);
	pay(n);
	if ((since += n) > 8 << 20) {
		since = 0;
		flush(fd);
	}
	return done;
}

static int throttle(double bytes) {
	rate = bytes;
	sqlite3_vfs *v = sqlite3_vfs_find(0);
	int a = v->xSetSystemCall(v, "pwrite", (void (*)(void))slow_pwrite);
	int b = v->xSetSystemCall(v, "pwrite64", (void (*)(void))slow_pwrite);
	return a && b; // 0 is success
}
*/
import "C"

import (
	"fmt"
	"os"
)

// throttleWrites limits what this process writes to disk to so many MB a second,
// SQLite's pages included, and spreads it. A disk is shared, and others measure.
func throttleWrites(mb float64) error {
	if mb > 0 && C.throttle(C.double(mb*1e6)) != 0 {
		return fmt.Errorf("SQLite has no pwrite to replace")
	}
	return nil
}

// paid accounts for n bytes that Go wrote to f.
func paid(f *os.File, n int) {
	C.pay(C.int64_t(n))
	if f != nil {
		C.flush(C.int(f.Fd()))
	}
}

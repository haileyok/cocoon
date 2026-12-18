package db

/*
#include <stdlib.h> // defines __GLIBC__
#ifdef __GLIBC__
#include <malloc.h>
#endif

static void free_memory(void) {
#ifdef __GLIBC__
	malloc_trim(0);
#endif
}
*/
import "C"

// freeMemory gives the system what SQLite has freed. glibc keeps nearly all of it, as
// the pages of a cache lie between others that are in use. musl doesn't.
//
// It takes 3 ms for each 100 MB that is free in single pages. 128 connections with full
// caches have 256 MB.
func freeMemory() { C.free_memory() }

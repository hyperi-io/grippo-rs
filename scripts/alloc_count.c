// Project:   grippo
// File:      scripts/alloc_count.c
// Purpose:   Count the heap blocks and bytes a bench run asks for, preloaded into it
// Language:  C
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

// Preloaded, so a release tag's binary is counted with no code of its own, at native speed.

#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void *__libc_memalign(size_t, size_t);

static atomic_ullong blocks, bytes;

static void count(size_t size) {
  atomic_fetch_add_explicit(&blocks, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&bytes, size, memory_order_relaxed);
}

void *malloc(size_t size) {
  count(size);
  return __libc_malloc(size);
}

void *calloc(size_t n, size_t size) {
  count(n * size);
  return __libc_calloc(n, size);
}

void *realloc(void *old, size_t size) {
  count(size);
  return __libc_realloc(old, size);
}

void *aligned_alloc(size_t align, size_t size) {
  count(size);
  return __libc_memalign(align, size);
}

int posix_memalign(void **out, size_t align, size_t size) {
  count(size);
  *out = __libc_memalign(align, size);
  return *out ? 0 : ENOMEM;
}

__attribute__((destructor)) static void report(void) {
  unsigned long long b = atomic_load(&blocks), s = atomic_load(&bytes);
  fprintf(stderr, "allocations %llu %llu\n", b, s);
}

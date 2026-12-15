// SPDX-License-Identifier: GPL-3.0-or-later
// Memory calls whose effect on page contents Android's runtime relies on:
// MADV_DONTNEED empties private anonymous memory, and mremap with
// MREMAP_DONTUNMAP moves pages and leaves the old range mapped and empty.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif

// The guest page size; a multiple of the host's on Linux too.
#define P 16384

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static char *map(int pages, int prot, int flags) {
    char *p = mmap(NULL, (size_t)pages * P, prot, flags | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

// Page i of p holds byte i + 1 throughout.
static void fill(char *p, int pages) {
    for (int i = 0; i < pages; i++) memset(p + (size_t)i * P, i + 1, P);
}

static int holds(const char *p, int value) {
    for (int i = 0; i < P; i++)
        if (p[i] != value) return 0;
    return 1;
}

// ART discards unused pages below the active stack after installing
// a guard. Run the syscall with 2 KiB between the range and guest SP.
// No C code or stack access in the temporary-stack window.
static long trim(char *base, long nr, long arg) {
    register long x0 __asm__("x0") = (long)base;
    register long x1 __asm__("x1") = 4 * P;
    register long x2 __asm__("x2") = arg;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("mov x19, sp\n mov sp, %4\n svc #0\n mov sp, x19"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x8), "r"(base + 4 * P + 2048)
                     : "x19", "memory");
    return x0;
}

static void trim_stack(void) {
    char *p = map(5, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    if (!p) { check("stack mapping", 0); return; }
    fill(p, 5);
    check("discard below SP", trim(p, SYS_madvise, MADV_DONTNEED) == 0 &&
          holds(p, 0) && holds(p + 3 * P, 0) && p[4 * P + 2048] == 5);
    check("protect below SP", trim(p, SYS_mprotect, PROT_NONE) == 0 &&
          p[4 * P + 2048] == 5);
    munmap(p, 5 * P);
}

static void dontneed(void) {
    char *p = map(4, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    fill(p, 4);
    check("MADV_DONTNEED", madvise(p + P, 2 * P, MADV_DONTNEED) == 0);
    check("emptied pages read as zero", holds(p + P, 0) && holds(p + 2 * P, 0));
    check("pages around them keep their data", holds(p, 1) && holds(p + 3 * P, 4));
    p[P] = 7;
    check("emptied pages stay writable", p[P] == 7);

    mprotect(p, 4 * P, PROT_READ);
    check("MADV_DONTNEED on read-only memory", madvise(p, P, MADV_DONTNEED) == 0);
    check("which reads as zero", holds(p, 0));

    errno = 0;
    check("unaligned address is EINVAL", madvise(p + 1, P, MADV_DONTNEED) == -1 && errno == EINVAL);
    munmap(p + 2 * P, P);
    errno = 0;
    int r = madvise(p, 4 * P, MADV_DONTNEED);
    check("a hole in the range is ENOMEM", r == -1 && errno == ENOMEM);
    munmap(p, 4 * P);

    char *s = map(2, PROT_READ | PROT_WRITE, MAP_SHARED);
    fill(s, 2);
    madvise(s, 2 * P, MADV_DONTNEED);
    check("shared memory keeps its data", holds(s, 1) && holds(s + P, 2));
    munmap(s, 2 * P);

    char *w = map(1, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    fill(w, 1);
    check("other advice succeeds", madvise(w, P, MADV_WILLNEED) == 0 && holds(w, 1));
    munmap(w, P);
}

static void dontunmap(void) {
    char *p = map(4, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    fill(p, 4);
    char *q = mremap(p, 4 * P, 4 * P, MREMAP_MAYMOVE | MREMAP_DONTUNMAP);
    check("MREMAP_DONTUNMAP", q != MAP_FAILED && q != p);
    if (q == MAP_FAILED) return;
    check("the pages moved", holds(q, 1) && holds(q + 3 * P, 4));
    check("the old range reads as zero", holds(p, 0) && holds(p + 3 * P, 0));
    p[0] = 9;
    q[0] = 8;
    check("both ranges are writable and separate", p[0] == 9 && q[0] == 8 && holds(p + P, 0));
    munmap(q, 4 * P);

    char *to = map(2, PROT_NONE, MAP_PRIVATE);
    fill(p, 2);
    mprotect(p, 2 * P, PROT_READ);
    char *f = mremap(p, 2 * P, 2 * P, MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP, to);
    check("with MREMAP_FIXED", f == to && holds(f, 1) && holds(f + P, 2));
    check("the old range keeps its protection", holds(p, 0) && holds(p + P, 0));
    munmap(to, 2 * P);
    munmap(p, 4 * P);

    char *s = map(2, PROT_READ | PROT_WRITE, MAP_SHARED);
    fill(s, 2);
    char *t = mremap(s, 2 * P, 2 * P, MREMAP_MAYMOVE | MREMAP_DONTUNMAP);
    check("shared memory", t != MAP_FAILED && holds(t, 1));
    if (t != MAP_FAILED) {
        t[0] = 5;
        check("shows through both ranges", s[0] == 5 && holds(s + P, 2));
        munmap(t, 2 * P);
    }
    munmap(s, 2 * P);

    char *e = map(2, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    errno = 0;
    check("a new length is EINVAL",
          mremap(e, 2 * P, 3 * P, MREMAP_MAYMOVE | MREMAP_DONTUNMAP) == MAP_FAILED && errno == EINVAL);
    errno = 0;
    check("without MREMAP_MAYMOVE is EINVAL",
          mremap(e, 2 * P, 2 * P, MREMAP_DONTUNMAP) == MAP_FAILED && errno == EINVAL);
    munmap(e, 2 * P);
}

int main(void) {
    trim_stack();
    dontneed();
    dontunmap();
    printf("%d failures\n", failures);
    return failures != 0;
}

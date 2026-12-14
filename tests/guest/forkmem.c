// SPDX-License-Identifier: GPL-3.0-or-later
// fork(2), mmap(2): a child can replace a shared mapping without
// replacing the parent's view or undoing earlier writes to the object.
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define P 16384
#define RW (PROT_READ | PROT_WRITE)

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    failures += !ok;
}

static int exercise(int fd, int flags) {
    volatile char *p = mmap(NULL, 3 * P, RW, flags | (fd < 0 ? MAP_ANONYMOUS : 0), fd, 0);
    if (p == MAP_FAILED) return 0;
    p[0] = 1;
    p[P] = 2;
    p[2 * P] = 3;
    pid_t child = fork();
    if (!child) {
        if (p[0] != 1 || p[P] != 2 || p[2 * P] != 3) _exit(1);
        p[0] = 4;
        p[P] = 5;
        p[2 * P] = 6;
        if (mmap((void *)(p + P), P, RW, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
                 -1, 0) == MAP_FAILED || p[P] != 0) _exit(2);
        p[P] = 9;
        if (mprotect((void *)p, P, PROT_NONE) || munmap((void *)(p + 2 * P), P)) _exit(3);
        _exit(0);
    }
    int status;
    int delta = flags == MAP_SHARED ? 3 : 0;
    int ok = child > 0 && waitpid(child, &status, 0) == child && status == 0 &&
             p[0] == 1 + delta && p[P] == 2 + delta && p[2 * P] == 3 + delta;
    if (ok && fd >= 0 && flags == MAP_SHARED) {
        char byte;
        p[P] = 7;
        ok = pread(fd, &byte, 1, P) == 1 && byte == 7;
    }
    munmap((void *)p, 3 * P);
    return ok;
}

int main(void) {
    check("private anonymous range", exercise(-1, MAP_PRIVATE));
    check("shared anonymous range", exercise(-1, MAP_SHARED));
    int fd = open("/forkmem.tmp", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0 || unlink("/forkmem.tmp") || pwrite(fd, "", 1, 3 * P - 1) != 1) return 1;
    check("private file range", exercise(fd, MAP_PRIVATE));
    check("shared file range retains backing", exercise(fd, MAP_SHARED));
    close(fd);
    return failures != 0;
}

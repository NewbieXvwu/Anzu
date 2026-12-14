// SPDX-License-Identifier: GPL-3.0-or-later
// Run in a writable working directory with GUEST_TESTS=efault:0.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failures;

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

#define FAULT(call) ((call) == -1 && errno == EFAULT)

int main(void) {
    const size_t page = 16384;
    char *p = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || munmap(p + page, page)) return 2;
    char *bad = p + page;
    int fd = open(".", O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 2;
    check("fstat unmapped", FAULT(syscall(SYS_fstat, fd, bad)));
    if (mprotect(p, page, PROT_READ)) return 2;
    check("fstat read-only", FAULT(syscall(SYS_fstat, fd, p)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    check("fstat retry", syscall(SYS_fstat, fd, p) == 0);
    memset(bad - 4, 'x', 4);
    check("openat split path", FAULT(syscall(SYS_openat, AT_FDCWD, bad - 4, O_RDONLY, 0)));
    check("mkdirat path", FAULT(syscall(SYS_mkdirat, AT_FDCWD, bad, 0700)));
    check("readlinkat path", FAULT(syscall(SYS_readlinkat, fd, bad, p, 64)));
    check("statx path", FAULT(syscall(SYS_statx, fd, bad, 0, 0x7ff, p)));
    check("statx output", FAULT(syscall(SYS_statx, fd, ".", 0, 0x7ff, bad)));
    check("statx retry", syscall(SYS_statx, fd, ".", 0, 0x7ff, p) == 0 &&
          (*(unsigned *)p & 1) && (*(unsigned short *)(p + 28) & 0170000) == 0040000);
    check("newfstatat output", FAULT(syscall(SYS_newfstatat, fd, ".", bad, 0)));
    check("getdents64 output", FAULT(syscall(SYS_getdents64, fd, bad, 512)));
    check("getdents64 retry", syscall(SYS_getdents64, fd, p, 512) > 0);
    check("getcwd output", FAULT(syscall(SYS_getcwd, bad, 4096)));
    check("fstatfs output", FAULT(syscall(SYS_fstatfs, fd, bad)));
    check("pipe2 output", FAULT(syscall(SYS_pipe2, bad, 0)));
    close(fd);
    return failures != 0;
}

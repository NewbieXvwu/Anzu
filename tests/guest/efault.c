// SPDX-License-Identifier: GPL-3.0-or-later
// Run in a writable working directory with GUEST_TESTS=efault:0.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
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
    bad[-1] = 0;
    bad[-2] = '.';
    check("path ends at boundary", syscall(SYS_newfstatat, fd, bad - 2, p, 0) == 0);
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
    struct stat cwd, st;
    struct statx sx;
    if (syscall(SYS_newfstatat, AT_FDCWD, ".", &cwd, 0)) return 2;
    check("newfstatat cwd empty", syscall(SYS_newfstatat, AT_FDCWD, "", &st, AT_EMPTY_PATH) == 0 &&
          st.st_ino == cwd.st_ino);
    check("statx cwd empty", syscall(SYS_statx, AT_FDCWD, "", AT_EMPTY_PATH, STATX_INO, &sx) == 0 &&
          sx.stx_ino == cwd.st_ino);
    check("newfstatat fd empty", syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH) == 0 &&
          st.st_ino == cwd.st_ino);
    check("statx fd empty", syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_INO, &sx) == 0 &&
          sx.stx_ino == cwd.st_ino);
    check("newfstatat missing empty flag", syscall(SYS_newfstatat, AT_FDCWD, "", &st, 0) == -1 &&
          errno == ENOENT);
    check("statx missing empty flag", syscall(SYS_statx, AT_FDCWD, "", 0, STATX_INO, &sx) == -1 &&
          errno == ENOENT);
    check("newfstatat bad flags", syscall(SYS_newfstatat, AT_FDCWD, ".", &st, 0x400000) == -1 &&
          errno == EINVAL);
    check("statx conflicting sync flags", syscall(SYS_statx, fd, ".", 0x6000, STATX_INO, &sx) == -1 &&
          errno == EINVAL);
    close(fd);
    check("newfstatat closed fd", syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH) == -1 &&
          errno == EBADF);
    check("statx closed fd", syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_INO, &sx) == -1 &&
          errno == EBADF);
    fd = open("efault.tmp", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return 2;
    if (unlink("efault.tmp")) return 2;
    if (write(fd, "abcdefgh", 8) != 8 || lseek(fd, 0, SEEK_SET)) return 2;
    check("read unmapped", FAULT(read(fd, bad, 8)));
    check("write unmapped", FAULT(write(fd, bad, 8)));
    if (mprotect(p, page, PROT_NONE)) return 2;
    check("write protected", FAULT(write(fd, p, 8)));
    if (mprotect(p, page, PROT_READ)) return 2;
    check("read protected", FAULT(read(fd, p, 8)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    char *tail = bad - 4;
    // qemu-user 10 and 11 reject the entire range before entering Linux.
    // Opt in only on that runner. Native Linux and Anzu must transfer four.
    int qemu = getenv("EFAULT_QEMU_USER") != NULL;
    if (qemu) {
        if (!FAULT(read(fd, tail, 8)) || !FAULT(write(fd, tail, 8)) ||
            !FAULT(pread(fd, tail, 8, 0)) || !FAULT(pwrite(fd, tail, 8, 0))) return 2;
        fprintf(stderr, "qemu-user rejected split buffers; checking the valid prefix separately\n");
    }
    size_t len = qemu ? 4 : 8;
    check("read prefix", read(fd, tail, len) == 4 && !memcmp(tail, "abcd", 4));
    check("write prefix", write(fd, tail, len) == 4 && lseek(fd, 0, SEEK_CUR) == 8);
    check("contents", pread(fd, p, 8, 0) == 8 && !memcmp(p, "abcdabcd", 8));
    check("pread prefix", pread(fd, tail, len, 0) == 4);
    check("pwrite prefix", pwrite(fd, tail, len, 0) == 4);
    check("zero length", read(fd, bad, 0) == 0 && write(fd, bad, 0) == 0);
    close(fd);
    return failures != 0;
}

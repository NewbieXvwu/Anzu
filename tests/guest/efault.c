// SPDX-License-Identifier: GPL-3.0-or-later
// Run in a writable working directory with GUEST_TESTS=efault:0.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <poll.h>
#include <stdint.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <time.h>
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
    close(fd);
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

    // Timer, polling and clock syscalls (#176).
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd < 0) return 2;
    struct itimerspec arm = {{0, 0}, {100, 0}};
    struct itimerspec disarm = {{0, 0}, {0, 0}};
    struct itimerspec cur;
    if (timerfd_settime(tfd, 0, &arm, NULL) != 0) return 2;
    check("timerfd_settime bad new",
          FAULT(syscall(SYS_timerfd_settime, tfd, 0, bad, &cur)));
    check("timerfd_settime bad new unchanged",
          syscall(SYS_timerfd_gettime, tfd, &cur) == 0 && cur.it_value.tv_sec > 0);
    check("timerfd_settime split new",
          FAULT(syscall(SYS_timerfd_settime, tfd, 0, bad - 8, NULL)));
    check("timerfd_settime bad old",
          FAULT(syscall(SYS_timerfd_settime, tfd, 0, &disarm, bad)));
    if (mprotect(p, page, PROT_READ)) return 2;
    check("timerfd_settime read-only old",
          FAULT(syscall(SYS_timerfd_settime, tfd, 0, &arm, p)));
    check("timerfd_gettime read-only cur",
          FAULT(syscall(SYS_timerfd_gettime, tfd, p)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    check("timerfd_gettime bad cur",
          FAULT(syscall(SYS_timerfd_gettime, tfd, bad)));

    int efd = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd < 0) return 2;
    check("eventfd write bad buf", FAULT(write(efd, bad, 8)));
    check("eventfd read bad buf", FAULT(read(efd, bad, 8)));
    uint64_t one = 1;
    if (write(efd, &one, sizeof one) != sizeof one) return 2;

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return 2;
    check("epoll_ctl ADD bad event",
          FAULT(syscall(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, efd, bad)));
    check("epoll_ctl ADD split event",
          FAULT(syscall(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, efd, bad - 4)));
    // DEL ignores the event pointer even when invalid.
    check("epoll_ctl DEL ignores bad event",
          syscall(SYS_epoll_ctl, ep, EPOLL_CTL_DEL, efd, bad) == -1 && errno == ENOENT);
    struct epoll_event ev = {0};
    ev.events = EPOLLIN;
    ev.data.u64 = 7;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev) != 0) return 2;
    check("epoll_ctl MOD bad event",
          FAULT(syscall(SYS_epoll_ctl, ep, EPOLL_CTL_MOD, efd, bad)));
    check("epoll_pwait bad sigmask",
          FAULT(syscall(SYS_epoll_pwait, ep, p, 1, 0, bad, 8)));
    check("epoll_pwait bad events",
          FAULT(syscall(SYS_epoll_pwait, ep, bad, 1, 0, NULL, 8)));
    if (mprotect(p, page, PROT_READ)) return 2;
    check("epoll_pwait read-only events",
          FAULT(syscall(SYS_epoll_pwait, ep, p, 1, 0, NULL, 8)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    check("epoll_pwait retry",
          syscall(SYS_epoll_pwait, ep, p, 1, 0, NULL, 8) == 1);

    struct timespec zero_ts = {0, 0};
    struct pollfd pfd = {.fd = efd, .events = POLLIN, .revents = 0};
    check("ppoll bad fds",
          FAULT(syscall(SYS_ppoll, bad, 1, &zero_ts, NULL, 8)));
    check("ppoll bad timeout",
          FAULT(syscall(SYS_ppoll, &pfd, 1, bad, NULL, 8)));
    check("ppoll bad sigmask",
          FAULT(syscall(SYS_ppoll, &pfd, 1, &zero_ts, bad, 8)));
    memcpy(p, &pfd, sizeof pfd);
    if (mprotect(p, page, PROT_READ)) return 2;
    check("ppoll read-only fds",
          FAULT(syscall(SYS_ppoll, p, 1, &zero_ts, NULL, 8)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    check("ppoll retry",
          syscall(SYS_ppoll, p, 1, &zero_ts, NULL, 8) == 1);

    check("clock_gettime bad ts",
          FAULT(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, bad)));
    if (mprotect(p, page, PROT_READ)) return 2;
    check("clock_gettime read-only ts",
          FAULT(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, p)));
    check("clock_getres read-only ts",
          FAULT(syscall(SYS_clock_getres, CLOCK_MONOTONIC, p)));
    check("gettimeofday read-only tv",
          FAULT(syscall(SYS_gettimeofday, p, NULL)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    check("clock_gettime retry",
          syscall(SYS_clock_gettime, CLOCK_MONOTONIC, p) == 0);
    check("clock_getres bad ts",
          FAULT(syscall(SYS_clock_getres, CLOCK_MONOTONIC, bad)));
    check("gettimeofday bad tv",
          FAULT(syscall(SYS_gettimeofday, bad, NULL)));
    check("nanosleep bad req",
          FAULT(syscall(SYS_nanosleep, bad, NULL)));
    check("nanosleep split req",
          FAULT(syscall(SYS_nanosleep, bad - 8, NULL)));

    close(ep);
    close(efd);
    close(tfd);

    return failures != 0;
}

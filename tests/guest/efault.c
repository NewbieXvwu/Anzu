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
#include <poll.h>
#include <pthread.h>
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

struct ppoll_edit_ctx {
    struct pollfd *pfd;
    int efd;
};

static void *ppoll_edit_worker(void *arg) {
    struct ppoll_edit_ctx *ctx = (struct ppoll_edit_ctx *)arg;
    usleep(50000);
    // Modify fd and events while ppoll is waiting; ppoll must write only revents.
    ctx->pfd->fd = -1;
    ctx->pfd->events = POLLOUT;
    __sync_synchronize();
    uint64_t one = 1;
    if (write(ctx->efd, &one, sizeof one) != sizeof one) abort();
    return NULL;
}

static volatile sig_atomic_t sleep_sig_seen;
static pthread_t main_tid;

static void sleep_sig_handler(int sig) {
    (void)sig;
    sleep_sig_seen = 1;
}

static void *signal_main_worker(void *arg) {
    (void)arg;
    usleep(50000);
    pthread_kill(main_tid, SIGUSR1);
    return NULL;
}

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

    // EPOLLONESHOT: faulting copyout must not disarm the watch (retry without MOD).
    int ep_one = epoll_create1(EPOLL_CLOEXEC);
    int efd_one = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
    if (ep_one < 0 || efd_one < 0) return 2;
    struct epoll_event ev_one = {.events = EPOLLIN | EPOLLONESHOT, .data.u64 = 0x111};
    if (epoll_ctl(ep_one, EPOLL_CTL_ADD, efd_one, &ev_one) != 0) return 2;
    check("epoll_pwait ONESHOT bad events",
          FAULT(syscall(SYS_epoll_pwait, ep_one, bad, 1, 0, NULL, 8)));
    if (mprotect(p, page, PROT_READ)) return 2;
    check("epoll_pwait ONESHOT read-only events",
          FAULT(syscall(SYS_epoll_pwait, ep_one, p, 1, 0, NULL, 8)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    struct epoll_event out_ev[2] = {0};
    check("epoll_pwait ONESHOT retry without MOD",
          syscall(SYS_epoll_pwait, ep_one, out_ev, 1, 0, NULL, 8) == 1 &&
              out_ev[0].data.u64 == 0x111 &&
              syscall(SYS_epoll_pwait, ep_one, out_ev, 1, 0, NULL, 8) == 0);
    // The delivered ONESHOT event is disarmed until MOD re-arms it.
    struct epoll_event ev_rearm = {.events = EPOLLIN | EPOLLONESHOT, .data.u64 = 0x112};
    check("epoll_pwait ONESHOT MOD rearm",
          epoll_ctl(ep_one, EPOLL_CTL_MOD, efd_one, &ev_rearm) == 0 &&
              syscall(SYS_epoll_pwait, ep_one, out_ev, 1, 0, NULL, 8) == 1 &&
              out_ev[0].data.u64 == 0x112 &&
              syscall(SYS_epoll_pwait, ep_one, out_ev, 1, 0, NULL, 8) == 0);
    close(ep_one);
    close(efd_one);

    // EPOLLET: faulting copyout must not consume the edge (retry without re-arming).
    int ep_et = epoll_create1(EPOLL_CLOEXEC);
    int efd_et = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
    if (ep_et < 0 || efd_et < 0) return 2;
    struct epoll_event ev_et = {.events = EPOLLIN | EPOLLET, .data.u64 = 0x222};
    if (epoll_ctl(ep_et, EPOLL_CTL_ADD, efd_et, &ev_et) != 0) return 2;
    check("epoll_pwait ET bad events",
          FAULT(syscall(SYS_epoll_pwait, ep_et, bad, 1, 0, NULL, 8)));
    if (mprotect(p, page, PROT_READ)) return 2;
    check("epoll_pwait ET read-only events",
          FAULT(syscall(SYS_epoll_pwait, ep_et, p, 1, 0, NULL, 8)));
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    memset(out_ev, 0, sizeof out_ev);
    check("epoll_pwait ET retry without re-trigger",
          syscall(SYS_epoll_pwait, ep_et, out_ev, 1, 0, NULL, 8) == 1 &&
              out_ev[0].data.u64 == 0x222 &&
              syscall(SYS_epoll_pwait, ep_et, out_ev, 1, 0, NULL, 8) == 0);
    // A write after delivery is a new edge.
    uint64_t two = 2;
    check("epoll_pwait ET new edge",
          write(efd_et, &two, sizeof two) == sizeof two &&
              syscall(SYS_epoll_pwait, ep_et, out_ev, 1, 0, NULL, 8) == 1 &&
              out_ev[0].data.u64 == 0x222);
    close(ep_et);
    close(efd_et);

    // Two-event split buffer: event 0 fits in p, event 1 crosses into bad.
    // Native Linux and Anzu return 1 and keep the second event ready; qemu-user
    // rejects the entire maxevents range upfront with EFAULT and keeps both ready.
    int ep_split = epoll_create1(EPOLL_CLOEXEC);
    int efd_s1 = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
    int efd_s2 = eventfd(1, EFD_NONBLOCK | EFD_CLOEXEC);
    if (ep_split < 0 || efd_s1 < 0 || efd_s2 < 0) return 2;
    struct epoll_event ev_s1 = {.events = EPOLLIN | EPOLLONESHOT, .data.u64 = 0xaaa};
    struct epoll_event ev_s2 = {.events = EPOLLIN | EPOLLET, .data.u64 = 0xbbb};
    if (epoll_ctl(ep_split, EPOLL_CTL_ADD, efd_s1, &ev_s1) != 0) return 2;
    if (epoll_ctl(ep_split, EPOLL_CTL_ADD, efd_s2, &ev_s2) != 0) return 2;
    char *ep_split_buf = bad - sizeof(struct epoll_event) - 4;
    memset(ep_split_buf, 0, sizeof(struct epoll_event));
    long split_n = syscall(SYS_epoll_pwait, ep_split, ep_split_buf, 2, 0, NULL, 8);
    int split_err = errno;
    if (qemu) {
        if (!(split_n == -1 && split_err == EFAULT)) return 2;
        fprintf(stderr, "qemu-user rejected split epoll_pwait buffer; verifying both events remain ready\n");
        memset(out_ev, 0, sizeof out_ev);
        long rem_n = syscall(SYS_epoll_pwait, ep_split, out_ev, 2, 0, NULL, 8);
        int both = rem_n == 2 &&
                   ((out_ev[0].data.u64 == 0xaaa && out_ev[1].data.u64 == 0xbbb) ||
                    (out_ev[0].data.u64 == 0xbbb && out_ev[1].data.u64 == 0xaaa));
        check("epoll_pwait two-event split buffer", both &&
              syscall(SYS_epoll_pwait, ep_split, out_ev, 2, 0, NULL, 8) == 0);
    } else {
        struct epoll_event first_ev;
        memcpy(&first_ev, ep_split_buf, sizeof first_ev);
        uint64_t want_second = (first_ev.data.u64 == 0xaaa) ? 0xbbb : 0xaaa;
        int first_ok = split_n == 1 && (first_ev.data.u64 == 0xaaa || first_ev.data.u64 == 0xbbb);
        memset(out_ev, 0, sizeof out_ev);
        long rem_n = syscall(SYS_epoll_pwait, ep_split, out_ev, 2, 0, NULL, 8);
        check("epoll_pwait two-event split buffer",
              first_ok && rem_n == 1 && out_ev[0].data.u64 == want_second &&
                  syscall(SYS_epoll_pwait, ep_split, out_ev, 2, 0, NULL, 8) == 0);
    }
    close(ep_split);
    close(efd_s1);
    close(efd_s2);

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

    // ppoll must write back only revents, preserving concurrent edits to fd/events.
    int efd_poll = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (efd_poll < 0) return 2;
    struct pollfd shared_pfd = {.fd = efd_poll, .events = POLLIN, .revents = 0};
    struct ppoll_edit_ctx pctx = {.pfd = &shared_pfd, .efd = efd_poll};
    struct timespec two_sec = {2, 0};
    pthread_t pt;
    if (pthread_create(&pt, NULL, ppoll_edit_worker, &pctx) != 0) return 2;
    long pr = syscall(SYS_ppoll, &shared_pfd, 1, &two_sec, NULL, 8);
    pthread_join(pt, NULL);
    check("ppoll preserves concurrent fd and events edits",
          pr == 1 && (shared_pfd.revents & POLLIN) != 0 &&
              shared_pfd.fd == -1 && shared_pfd.events == POLLOUT);
    close(efd_poll);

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
    check("clock_nanosleep bad req",
          FAULT(syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, bad, NULL)));
    check("clock_nanosleep split req",
          FAULT(syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, bad - 8, NULL)));

    // Interrupted relative sleeps with bad/read-only rem return EFAULT.
    main_tid = pthread_self();
    struct sigaction sa = {0};
    sa.sa_handler = sleep_sig_handler;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0) return 2;
    struct timespec long_ts = {2, 0};

    sleep_sig_seen = 0;
    if (pthread_create(&pt, NULL, signal_main_worker, NULL) != 0) return 2;
    long cn_bad = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &long_ts, bad);
    int cn_bad_err = errno;
    pthread_join(pt, NULL);
    check("clock_nanosleep interrupted bad rem",
          cn_bad == -1 && cn_bad_err == EFAULT && sleep_sig_seen == 1);

    if (mprotect(p, page, PROT_READ)) return 2;
    sleep_sig_seen = 0;
    if (pthread_create(&pt, NULL, signal_main_worker, NULL) != 0) return 2;
    long cn_ro = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &long_ts, p);
    int cn_ro_err = errno;
    pthread_join(pt, NULL);
    if (mprotect(p, page, PROT_READ | PROT_WRITE)) return 2;
    check("clock_nanosleep interrupted read-only rem",
          cn_ro == -1 && cn_ro_err == EFAULT && sleep_sig_seen == 1);

    sleep_sig_seen = 0;
    if (pthread_create(&pt, NULL, signal_main_worker, NULL) != 0) return 2;
    long ns_bad = syscall(SYS_nanosleep, &long_ts, bad);
    int ns_bad_err = errno;
    pthread_join(pt, NULL);
    check("nanosleep interrupted bad rem",
          ns_bad == -1 && ns_bad_err == EFAULT && sleep_sig_seen == 1);

    // Clock ids other than REALTIME/MONOTONIC/BOOTTIME follow the kernel's
    // clock_nanosleep validation order: unknown clocks are EINVAL, clocks with
    // no sleep callback are EOPNOTSUPP, both before req is read.
    struct timespec tiny = {0, 1000000};
    check("clock_nanosleep bad clock",
          syscall(SYS_clock_nanosleep, 42, 0, &tiny, NULL) == -1 && errno == EINVAL);
    check("clock_nanosleep bad clock bad req",
          syscall(SYS_clock_nanosleep, 42, 0, bad, NULL) == -1 && errno == EINVAL);
    check("clock_nanosleep thread cpu unsupported",
          syscall(SYS_clock_nanosleep, CLOCK_THREAD_CPUTIME_ID, 0, &tiny, NULL) == -1 &&
              errno == EOPNOTSUPP);
    check("clock_nanosleep unsupported clock bad req",
          syscall(SYS_clock_nanosleep, CLOCK_THREAD_CPUTIME_ID, 0, bad, NULL) == -1 &&
              errno == EOPNOTSUPP);
    check("clock_nanosleep raw and coarse clocks unsupported",
          syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC_RAW, 0, bad, NULL) == -1 &&
              errno == EOPNOTSUPP &&
              syscall(SYS_clock_nanosleep, CLOCK_REALTIME_COARSE, 0, &tiny, NULL) == -1 &&
              errno == EOPNOTSUPP &&
              syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC_COARSE, 0, &tiny, NULL) == -1 &&
              errno == EOPNOTSUPP);
    // BOOTTIME and the alarm clocks are wall-clock timers; a bad req is EFAULT.
    check("clock_nanosleep boottime bad req",
          FAULT(syscall(SYS_clock_nanosleep, CLOCK_BOOTTIME, 0, bad, NULL)));
    check("clock_nanosleep alarm clock bad req",
          FAULT(syscall(SYS_clock_nanosleep, CLOCK_REALTIME_ALARM, 0, bad, NULL)));
    check("clock_nanosleep boottime alarm bad req",
          FAULT(syscall(SYS_clock_nanosleep, CLOCK_BOOTTIME_ALARM, 0, bad, NULL)));

    // Linux alarm clocks sleep when the caller holds CAP_WAKE_ALARM, return
    // EPERM without it, or EOPNOTSUPP when the host has no RTC device
    // (alarm_timer_nsleep in kernel/time/alarmtimer.c); all are valid here.
    errno = 0;
    long cn_alarm = syscall(SYS_clock_nanosleep, CLOCK_REALTIME_ALARM, 0, &tiny, NULL);
    int cn_alarm_err = errno;
    check("clock_nanosleep alarm relative",
          cn_alarm == 0 ||
              (cn_alarm == -1 && (cn_alarm_err == EPERM || cn_alarm_err == EOPNOTSUPP)));
    errno = 0;
    long cn_boot_alarm = syscall(SYS_clock_nanosleep, CLOCK_BOOTTIME_ALARM, 0, &tiny, NULL);
    int cn_boot_alarm_err = errno;
    check("clock_nanosleep boottime alarm relative",
          cn_boot_alarm == 0 ||
              (cn_boot_alarm == -1 &&
               (cn_boot_alarm_err == EPERM || cn_boot_alarm_err == EOPNOTSUPP)));

    // Range checks happen after req is copied; a completed sleep never writes rem.
    struct timespec neg_ts = {-1, -1};
    struct timespec big_ns = {0, 1000000000};
    check("nanosleep negative req",
          syscall(SYS_nanosleep, &neg_ts, NULL) == -1 && errno == EINVAL);
    check("nanosleep nsec out of range",
          syscall(SYS_nanosleep, &big_ns, NULL) == -1 && errno == EINVAL);
    check("nanosleep completed bad rem",
          syscall(SYS_nanosleep, &tiny, bad) == 0);
    check("clock_nanosleep completed bad rem",
          syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &tiny, bad) == 0);
    struct timespec sentinel = {123, 456};
    check("nanosleep completed leaves rem",
          syscall(SYS_nanosleep, &tiny, &sentinel) == 0 &&
              sentinel.tv_sec == 123 && sentinel.tv_nsec == 456);

    // An interrupted relative sleep writes the remaining time; an interrupted
    // absolute sleep ignores rem (EINTR even when it is bad).
    struct timespec rem = {-7, -7};
    sleep_sig_seen = 0;
    if (pthread_create(&pt, NULL, signal_main_worker, NULL) != 0) return 2;
    long ns_rem = syscall(SYS_nanosleep, &long_ts, &rem);
    int ns_rem_err = errno;
    pthread_join(pt, NULL);
    check("nanosleep interrupted rem",
          ns_rem == -1 && ns_rem_err == EINTR && sleep_sig_seen == 1 &&
              rem.tv_sec >= 0 && rem.tv_sec < 2 && rem.tv_nsec >= 0 &&
              rem.tv_nsec < 1000000000 && (rem.tv_sec != 0 || rem.tv_nsec > 0));

    struct timespec abs_future = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &abs_future)) return 2;
    abs_future.tv_sec += 2;
    sleep_sig_seen = 0;
    if (pthread_create(&pt, NULL, signal_main_worker, NULL) != 0) return 2;
    long cn_abs = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME,
                          &abs_future, bad);
    int cn_abs_err = errno;
    pthread_join(pt, NULL);
    check("clock_nanosleep absolute interrupted bad rem",
          cn_abs == -1 && cn_abs_err == EINTR && sleep_sig_seen == 1);

    struct timespec abs_past = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &abs_past)) return 2;
    abs_past.tv_sec -= 1;
    check("clock_nanosleep absolute completed bad rem",
          syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME,
                  &abs_past, bad) == 0);

    // An interrupted relative clock_nanosleep on BOOTTIME writes rem too.
    struct timespec boot_rem = {-7, -7};
    sleep_sig_seen = 0;
    if (pthread_create(&pt, NULL, signal_main_worker, NULL) != 0) return 2;
    long cn_boot = syscall(SYS_clock_nanosleep, CLOCK_BOOTTIME, 0, &long_ts, &boot_rem);
    int cn_boot_err = errno;
    pthread_join(pt, NULL);
    check("clock_nanosleep boottime interrupted rem",
          cn_boot == -1 && cn_boot_err == EINTR && sleep_sig_seen == 1 &&
              boot_rem.tv_sec >= 0 && boot_rem.tv_sec < 2 && boot_rem.tv_nsec >= 0 &&
              boot_rem.tv_nsec < 1000000000 &&
              (boot_rem.tv_sec != 0 || boot_rem.tv_nsec > 0));

    close(ep);
    close(efd);
    close(tfd);

    return failures != 0;
}

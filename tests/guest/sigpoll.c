// SPDX-License-Identifier: GPL-3.0-or-later
// Signals against poll, epoll and descriptor reads and writes (man 7
// signal): a signal sent at any moment either interrupts the call or is
// delivered right after it returns; pipe reads and writes, eventfd and
// timerfd reads restart under SA_RESTART when nothing was transferred and
// return the partial count otherwise; epoll_pwait, epoll_pwait2, ppoll and
// pselect6 always fail with EINTR, wait with the mask they are given and
// restore the old one after the handler (man 2 epoll_wait, man 2 ppoll,
// man 2 pselect6); readiness that comes with a signal is reported; and
// timeouts hold across another thread's forks. System calls go straight
// to the kernel so that libc cannot substitute another. Every wait is
// bounded: a sender thread wakes each call that missed its signal, and
// ends the program after two seconds. qemu-user 8.2 lacks epoll_pwait2,
// so the Linux reference is a real arm64 kernel.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ROUNDS 24
#define USR1 (1ULL << (SIGUSR1 - 1))
#define USR2 (1ULL << (SIGUSR2 - 1))

static pthread_t target;
static atomic_int finished;
static volatile sig_atomic_t hits, masked;
static int failures;

// What the sender does after its signal, to end a call that restarted or
// missed the signal: writes 8 bytes to the descriptor, or keeps draining
// it, from wake_ms milliseconds after the signal; a negative wake_ms
// writes just before the signal instead.
enum wake { WRITE, DRAIN };
static enum wake wake_how;
static int wake_fd, wake_ms;

static void handler(int sig) {
    (void)sig;
    int saved = errno;
    sigset_t current;
    sigprocmask(SIG_SETMASK, NULL, &current);
    masked = sigismember(&current, SIGUSR2);
    hits++;
    errno = saved;
}

static void drain(int fd) {
    char buf[4096];
    while (read(fd, buf, sizeof buf) > 0) {
    }
}

static void *send_signal(void *arg) {
    uintptr_t delay = (uintptr_t)arg;
    if (delay) usleep(delay);
    if (wake_ms < 0) {
        uint64_t one = 1;
        if (write(wake_fd, &one, sizeof one) != sizeof one) abort();
    }
    if (pthread_kill(target, SIGUSR1)) abort();
    for (int i = 0; i < 2000; i++) {
        if (finished) return NULL;
        usleep(1000);
        if (i == wake_ms && wake_how == WRITE) {
            uint64_t one = 1;
            if (write(wake_fd, &one, sizeof one) != sizeof one) abort();
        }
        if (i >= wake_ms && wake_how == DRAIN) drain(wake_fd);
    }
    _exit(124);
}

static pthread_t start(int round, enum wake how, int fd, int ms) {
    static const int delays[] = {0, 50, 500, 3000, 10, 200, 1000, 5000};
    pthread_t sender;
    finished = 0;
    hits = 0;
    masked = 0;
    wake_how = how;
    wake_fd = fd;
    wake_ms = ms;
    if (pthread_create(&sender, NULL, send_signal, (void *)(uintptr_t)delays[round % 8]))
        abort();
    return sender;
}

static void stop(pthread_t sender) {
    finished = 1;
    pthread_join(sender, NULL);
}

// Ends the program after two seconds unless the test stops it, so a wait
// that never returns cannot hang the run.
static void *watchdog(void *arg) {
    (void)arg;
    for (int i = 0; i < 2000 && !finished; i++) usleep(1000);
    if (!finished) _exit(124);
    return NULL;
}

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static uint64_t thread_mask(void) {
    uint64_t m = 0;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &m, sizeof m);
    return m;
}

static void set_mask(uint64_t m) {
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &m, NULL, sizeof m);
}

static int64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

// The waits of the poll family, on one descriptor that becomes readable.
enum call { EPOLL_PWAIT, EPOLL_PWAIT2, PPOLL, PSELECT6 };
static const char *const call_names[] = {"epoll_pwait", "epoll_pwait2", "ppoll", "pselect6"};

// Waits for fd (through epoll set ep for the epoll calls) to become
// readable, at most timeout_ms (-1: no limit), with signal mask *mask
// unless mask is NULL.
static long wait_call(enum call c, int ep, int fd, int timeout_ms, const uint64_t *mask) {
    struct timespec ts = {timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
    struct timespec *tp = timeout_ms < 0 ? NULL : &ts;
    switch (c) {
    case EPOLL_PWAIT: {
        struct epoll_event ev;
        return syscall(SYS_epoll_pwait, ep, &ev, 1, timeout_ms, mask, sizeof *mask);
    }
    case EPOLL_PWAIT2: {
        struct epoll_event ev;
        return syscall(SYS_epoll_pwait2, ep, &ev, 1, tp, mask, sizeof *mask);
    }
    case PPOLL: {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        return syscall(SYS_ppoll, &p, 1, tp, mask, sizeof *mask);
    }
    case PSELECT6: {
        fd_set r;
        FD_ZERO(&r);
        FD_SET(fd, &r);
        struct {
            const uint64_t *ss;
            size_t len;
        } data = {mask, sizeof *mask};
        return syscall(SYS_pselect6, fd + 1, &r, NULL, NULL, tp, &data);
    }
    }
    return -1;
}

static int epoll_on(int fd) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.fd = fd};
    if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev)) abort();
    return ep;
}

// One of the poll family on an eventfd (a runtime object) or a pipe (a
// host descriptor) that the sender makes readable only long after its
// signal. Without a mask, delivery may come before the call, which then
// ends at that write. With a mask that alone lets SIGUSR1 through, the
// call must end with EINTR, the handler must run under that mask (SIGUSR2
// blocked) and the old one must come back after it. Never restarted.
static void test_wait(enum call c, int use_pipe, int with_mask) {
    int fds[2];
    if (use_pipe) {
        if (pipe2(fds, O_CLOEXEC | O_NONBLOCK)) abort();
    } else {
        fds[0] = fds[1] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (fds[0] < 0) abort();
    }
    int ep = c <= EPOLL_PWAIT2 ? epoll_on(fds[0]) : -1;
    uint64_t old = thread_mask();
    uint64_t during = USR2;
    if (with_mask) set_mask(old | USR1);
    int ok = 1, interrupted = 0;
    for (int i = 0; i < ROUNDS; i++) {
        pthread_t sender = start(i, WRITE, fds[1], with_mask ? 300 : 12);
        long r = wait_call(c, ep, fds[0], -1, with_mask ? &during : NULL);
        int err = errno;
        uint64_t after = thread_mask();
        stop(sender);
        drain(fds[0]);
        if (with_mask) {
            ok &= r == -1 && err == EINTR && hits == 1 && masked && after == (old | USR1);
        } else {
            ok &= hits == 1 && !masked && after == old && (r == 1 || (r == -1 && err == EINTR));
        }
        interrupted += r == -1;
    }
    set_mask(old);
    if (ep >= 0) close(ep);
    close(fds[0]);
    if (use_pipe) close(fds[1]);
    char name[80];
    snprintf(name, sizeof name, "%s on %s%s", call_names[c], use_pipe ? "a pipe" : "an eventfd",
             with_mask ? " with a mask" : "");
    check(name, ok && interrupted);
}

// Readiness and a signal at once: the descriptor turns readable just
// before SIGUSR1, which only the call's mask lets through. Whenever the
// signal is pending the descriptor is ready, and the readiness wins: Linux
// checks for events before signals (ep_poll in fs/eventpoll.c, do_poll
// and do_select in fs/select.c). The signal is not lost either: it is
// delivered by the time the old mask is back.
static void test_ready(enum call c) {
    int efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    int ep = epoll_on(efd);
    uint64_t old = thread_mask();
    uint64_t during = USR2;
    set_mask(old | USR1);
    int ok = 1;
    for (int i = 0; i < ROUNDS; i++) {
        pthread_t sender = start(i, WRITE, efd, -1);
        long r = wait_call(c, ep, efd, -1, &during);
        int err = errno;
        if (r == -1) {
            fprintf(stderr, "%s: errno %d with readiness, round %d\n", call_names[c], err, i);
            ok &= err == EINTR && wait_call(c, ep, efd, 1000, &during) == 1;
        }
        ok &= r == 1;
        stop(sender);
        // A signal still pending arrives with the old mask.
        set_mask(old);
        set_mask(old | USR1);
        ok &= hits == 1;
        drain(efd);
    }
    set_mask(old);
    close(ep);
    close(efd);
    char name[80];
    snprintf(name, sizeof name, "%s keeps readiness that comes with a signal", call_names[c]);
    check(name, ok);
}

// Another thread's forks during a timed wait end neither the wait nor its
// timeout. The children's SIGCHLD is ignored by default.
static atomic_int forking;

static void *fork_often(void *arg) {
    (void)arg;
    for (int i = 0; i < 15 && forking; i++) {
        pid_t pid = fork();
        if (pid < 0) abort();
        if (!pid) _exit(0);
        waitpid(pid, NULL, 0);
        usleep(20000);
    }
    return NULL;
}

static void test_timeout(enum call c) {
    int efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    int ep = epoll_on(efd);
    uint64_t none = 0;
    pthread_t forker;
    forking = 1;
    if (pthread_create(&forker, NULL, fork_often, NULL)) abort();
    int64_t before = now_ns();
    long r = wait_call(c, ep, efd, 100, &none);
    int64_t elapsed = now_ns() - before;
    forking = 0;
    pthread_join(forker, NULL);
    close(ep);
    close(efd);
    char name[80];
    snprintf(name, sizeof name, "%s timeout holds across forks", call_names[c]);
    int ok = r == 0 && elapsed >= 100000000 && elapsed < 250000000;
    if (!ok) fprintf(stderr, "%s: returned %ld (errno %d) after %lld ms\n", name, r, errno,
                     (long long)(elapsed / 1000000));
    check(name, ok);
}

// ppoll and pselect6 with no descriptors, the sleep idiom: a signal ends
// the wait with EINTR, a timeout with 0, and the thread sleeps meanwhile
// instead of spinning.
static int64_t cpu_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static long sleep_call(enum call c, int timeout_ms) {
    struct timespec ts = {timeout_ms / 1000, (timeout_ms % 1000) * 1000000L};
    struct timespec *tp = timeout_ms < 0 ? NULL : &ts;
    if (c == PPOLL) return syscall(SYS_ppoll, NULL, 0, tp, NULL, 8);
    return syscall(SYS_pselect6, 0, NULL, NULL, NULL, tp, NULL);
}

static void test_sleep(enum call c) {
    int ok = 1;
    for (int i = 0; i < 8; i++) {
        // Nothing to wake: a call that missed its signal ends at the
        // sender's two-second limit.
        pthread_t sender = start(i, WRITE, -1, 5000);
        long r = sleep_call(c, -1);
        ok &= r == -1 && errno == EINTR;
        stop(sender);
        ok &= hits == 1;
    }
    int64_t before = now_ns(), cpu = cpu_ns();
    long r = sleep_call(c, 100);
    int64_t elapsed = now_ns() - before;
    cpu = cpu_ns() - cpu;
    ok &= r == 0 && elapsed >= 100000000 && elapsed < 250000000 && cpu < 50000000;
    if (!ok) fprintf(stderr, "%s sleep: returned %ld after %lld ms, %lld ms of CPU\n",
                     call_names[c], r, (long long)(elapsed / 1000000), (long long)(cpu / 1000000));
    char name[80];
    snprintf(name, sizeof name, "%s without descriptors", call_names[c]);
    check(name, ok);
}

// A 50 ms pselect6 with fd in one set only (set: 1 write, 2 except) that
// has nothing to report: it must wait out the timeout and return 0 with
// the set cleared. The watchdog bounds a call that never returns; the
// thread CPU bound catches a wait that spins on a persistent host
// readiness no requested set reports.
static void expect_wait_timeout(int fd, int set, const char *name) {
    fd_set s;
    FD_ZERO(&s);
    FD_SET(fd, &s);
    struct timespec ts = {0, 50 * 1000000L};
    finished = 0;
    pthread_t dog;
    if (pthread_create(&dog, NULL, watchdog, NULL)) abort();
    int64_t before = now_ns(), cpu = cpu_ns();
    long rv = syscall(SYS_pselect6, fd + 1, NULL, set == 1 ? &s : NULL, set == 2 ? &s : NULL,
                      &ts, NULL);
    int err = errno;
    int64_t elapsed = now_ns() - before;
    cpu = cpu_ns() - cpu;
    stop(dog);
    int ok = rv == 0 && elapsed >= 50000000 && elapsed < 250000000 && cpu < 25000000
             && !FD_ISSET(fd, &s);
    if (!ok) fprintf(stderr, "%s: returned %ld (errno %d) after %lld ms, %lld ms of CPU, set %d\n",
                     name, rv, err, (long long)(elapsed / 1000000), (long long)(cpu / 1000000),
                     FD_ISSET(fd, &s));
    check(name, ok);
}

// A pipe reader whose writer is closed reports POLLHUP: poll(POLLPRI, 0)
// returns revents 0x10, but only the read set reports a hangup (fs/select.c:
// POLLIN_SET has POLLHUP; POLLOUT_SET and POLLEX_SET do not). An
// exception-only pselect6 on it has nothing to report: it must wait out
// its timeout and return 0 with the set cleared, not finish at once on the
// hangup.
static void test_hangup(void) {
    int fds[2];
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK)) abort();
    close(fds[1]);

    // The read set reports the hangup, and the exception set in the same
    // call reports nothing: one bit set, in the read set only.
    fd_set r, ex;
    FD_ZERO(&r);
    FD_ZERO(&ex);
    FD_SET(fds[0], &r);
    FD_SET(fds[0], &ex);
    struct timespec zero = {0, 0};
    long rv = syscall(SYS_pselect6, fds[0] + 1, &r, NULL, &ex, &zero, NULL);
    int ok = rv == 1 && FD_ISSET(fds[0], &r) && !FD_ISSET(fds[0], &ex);
    if (!ok) fprintf(stderr, "pselect6 hangup: returned %ld, read set %d, except set %d\n", rv,
                     FD_ISSET(fds[0], &r), FD_ISSET(fds[0], &ex));
    check("pselect6 reports a hangup in the read set", ok);

    // Linux's poll(POLLPRI, 0) on the same reader reports revents 0x10
    // (POLLHUP) and no POLLPRI. Darwin's poll echoes POLLPRI for a readable
    // pipe, so ppoll must drop it and still report the hangup.
    struct pollfd pri = {.fd = fds[0], .events = POLLPRI, .revents = 0};
    rv = syscall(SYS_ppoll, &pri, 1, &zero, NULL, 0);
    ok = rv == 1 && pri.revents == POLLHUP;
    if (!ok) fprintf(stderr, "ppoll(POLLPRI) hangup: returned %ld, revents 0x%x\n", rv, pri.revents);
    check("ppoll(POLLPRI) reports only the hangup", ok);

    // Only the read set reports a hangup, so a write-only and an
    // exception-only pselect6 have nothing to report: each waits out its
    // 50 ms timeout and returns 0 with the set cleared.
    expect_wait_timeout(fds[0], 1, "pselect6 waits out a write-only hangup");
    expect_wait_timeout(fds[0], 2, "pselect6 waits out an exception-only hangup");
    close(fds[0]);

    // The same with a pipe that has data: the host's poll echoes POLLPRI
    // for a readable pipe, which is no exception the guest asked for. The
    // wait must still run to its timeout, and the CPU bound must show it
    // did not spin on the readiness.
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK)) abort();
    if (write(fds[1], "x", 1) != 1) abort();
    expect_wait_timeout(fds[0], 2, "pselect6 waits out an exception-only pipe with data");
    close(fds[0]);
    close(fds[1]);
}

// The exception-only hangup wait with SIGUSR1 due during it. As with the
// other waits, a mask that alone lets SIGUSR1 through makes the signal
// arrive during the call: the hangup must not end the call before it does,
// so it fails with EINTR, the handler runs under the call's mask (SIGUSR2
// blocked) and the old mask comes back after it.
static void test_hangup_interrupt(void) {
    int fds[2];
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK)) abort();
    close(fds[1]);
    uint64_t old = thread_mask();
    uint64_t during = USR2;
    set_mask(old | USR1);
    int ok = 1, interrupted = 0;
    for (int i = 0; i < ROUNDS; i++) {
        fd_set ex;
        FD_ZERO(&ex);
        FD_SET(fds[0], &ex);
        struct timespec ts = {0, 50 * 1000000L};
        struct {
            const uint64_t *ss;
            size_t len;
        } data = {&during, sizeof during};
        // Nothing else wakes the wait: a call that misses the signal ends
        // at the sender's two-second limit.
        pthread_t sender = start(i, WRITE, -1, 5000);
        long r = syscall(SYS_pselect6, fds[0] + 1, NULL, NULL, &ex, &ts, &data);
        int err = errno;
        uint64_t after = thread_mask();
        stop(sender);
        ok &= r == -1 && err == EINTR && hits == 1 && masked && after == (old | USR1);
        interrupted += r == -1;
    }
    set_mask(old);
    close(fds[0]);
    check("pselect6 exception-only hangup interrupted by a signal", ok && interrupted);
}

// A blocking read on an empty pipe or eventfd, or of an unexpired
// timerfd: EINTR without SA_RESTART, a restart with it.
enum object { PIPE, EVENTFD, TIMERFD };
static const char *const object_names[] = {"pipe", "eventfd", "timerfd"};

static void test_read(enum object o, int restart) {
    int fds[2];
    if (o == PIPE) {
        if (pipe2(fds, O_CLOEXEC)) abort();
    } else if (o == EVENTFD) {
        fds[0] = fds[1] = eventfd(0, EFD_CLOEXEC);
    } else {
        fds[0] = fds[1] = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    }
    if (fds[0] < 0) abort();
    int ok = 1, interrupted = 0;
    for (int i = 0; i < ROUNDS; i++) {
        uint64_t got = 0;
        if (o == TIMERFD) {
            struct itimerspec t = {.it_value = {0, 30000000}};
            if (timerfd_settime(fds[0], 0, &t, NULL)) abort();
        }
        pthread_t sender = start(i, WRITE, o == TIMERFD ? -1 : fds[1], o == TIMERFD ? 5000 : 12);
        long r = syscall(SYS_read, fds[0], &got, sizeof got);
        if (r == -1) {
            ok &= errno == EINTR && !restart;
            interrupted++;
            // What comes later is still read.
            r = syscall(SYS_read, fds[0], &got, sizeof got);
        }
        stop(sender);
        ok &= hits == 1 && r == 8 && got == 1;
    }
    close(fds[0]);
    if (o == PIPE) close(fds[1]);
    char name[80];
    snprintf(name, sizeof name, "%s read", object_names[o]);
    check(name, ok && (restart || interrupted));
}

// A blocking write to a full pipe transfers nothing before the signal:
// EINTR without SA_RESTART, a restart with it. A large write to an empty
// pipe fills it first, and returns that partial count either way.
static void test_write(int restart, int partial) {
    int fds[2];
    if (pipe2(fds, O_CLOEXEC)) abort();
    // The sender drains the read end without blocking.
    if (fcntl(fds[0], F_SETFL, O_NONBLOCK)) abort();
    size_t len = partial ? 1 << 20 : 1;
    char *buf = calloc(1, len);
    int ok = 1, interrupted = 0;
    for (int i = 0; i < ROUNDS; i++) {
        if (!partial) {
            if (fcntl(fds[1], F_SETFL, O_NONBLOCK)) abort();
            char fill[4096] = {0};
            while (write(fds[1], fill, sizeof fill) > 0) {
            }
            while (write(fds[1], fill, 1) > 0) {
            }
            if (fcntl(fds[1], F_SETFL, 0)) abort();
        }
        pthread_t sender = start(i, DRAIN, fds[0], 12);
        long r = syscall(SYS_write, fds[1], buf, len);
        int err = errno;
        stop(sender);
        drain(fds[0]);
        ok &= hits == 1;
        if (r == -1) {
            ok &= err == EINTR && !restart && !partial;
            interrupted++;
        } else if (r < (long)len) {
            ok &= partial && r > 0;
            interrupted++;
        } else {
            ok &= r == (long)len;
        }
    }
    free(buf);
    close(fds[0]);
    close(fds[1]);
    check(partial ? "pipe write partial" : "pipe write", ok && (interrupted || (restart && !partial)));
}

int main(void) {
    target = pthread_self();
    for (int restart = 0; restart <= 1; restart++) {
        struct sigaction sa = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGUSR1, &sa, NULL) || sigaction(SIGUSR2, &sa, NULL)) abort();
        puts(restart ? "SA_RESTART" : "no SA_RESTART");
        for (enum call c = EPOLL_PWAIT; c <= PSELECT6; c++) {
            test_wait(c, 0, 0);
            test_wait(c, 0, 1);
            // Anzu's epoll cannot watch a host descriptor yet.
            if (c == PPOLL || c == PSELECT6) {
                test_wait(c, 1, 0);
                test_wait(c, 1, 1);
            }
            test_ready(c);
        }
        test_sleep(PPOLL);
        test_sleep(PSELECT6);
        test_hangup();
        test_hangup_interrupt();
        test_read(PIPE, restart);
        test_read(EVENTFD, restart);
        test_read(TIMERFD, restart);
        test_write(restart, 0);
        test_write(restart, 1);
    }
    puts("timeouts");
    for (enum call c = EPOLL_PWAIT; c <= PSELECT6; c++) test_timeout(c);
    return failures;
}

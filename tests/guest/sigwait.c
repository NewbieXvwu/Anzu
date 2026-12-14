// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the kernel ABI directly so libc cannot substitute another wait.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <stdatomic.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <sys/wait.h>
#include <unistd.h>

static pthread_t target;
static atomic_int word;
static int wake_word;
static atomic_int finished;
static volatile sig_atomic_t hits, masked;
static int failures;

static void handler(int sig) {
    (void)sig;
    int saved = errno;
    sigset_t current;
    sigprocmask(SIG_SETMASK, NULL, &current);
    masked = sigismember(&current, SIGUSR2);
    hits++;
    errno = saved;
}

static void *send_signal(void *arg) {
    uintptr_t delay = (uintptr_t)arg;
    if (delay) usleep(delay);
    if (pthread_kill(target, SIGUSR1)) abort();
    if (wake_word) {
        usleep(12000);
        word = 1;
        syscall(SYS_futex, &word, FUTEX_WAKE, 1, NULL, NULL, 0);
    }
    // Bound even calls without a timeout, including sigsuspend.
    for (int i = 0; i < 2000; i++) {
        if (finished) return NULL;
        usleep(1000);
    }
    _exit(124);
}

static pthread_t start(int round) {
    static const int delays[] = {0, 50, 500, 3000};
    pthread_t sender;
    finished = 0;
    hits = 0;
    if (pthread_create(&sender, NULL, send_signal, (void *)(uintptr_t)delays[round % 4]))
        abort();
    return sender;
}

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static struct timespec after_ms(int ms) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    t.tv_nsec += ms * 1000000L;
    t.tv_sec += t.tv_nsec / 1000000000;
    t.tv_nsec %= 1000000000;
    return t;
}

static void test_sleep(int call, int absolute, const char *name) {
    int ok = 1, interrupted = 0;
    for (int i = 0; i < 12; i++) {
        struct timespec req = {0, 40000000}, rem = {-1, -1};
        pthread_t sender = start(i);
        if (absolute) req = after_ms(40);
        long r = call == SYS_nanosleep
            ? syscall(call, &req, &rem)
            : syscall(call, CLOCK_MONOTONIC, absolute ? TIMER_ABSTIME : 0, &req, &rem);
        int err = errno;
        finished = 1;
        pthread_join(sender, NULL);
        ok &= hits == 1;
        // Delivery can precede entry or follow expiry in a racing round.
        if (r == 0) continue;
        ok &= r == -1 && err == EINTR;
        interrupted++;
        if (absolute)
            ok &= rem.tv_sec == -1 && rem.tv_nsec == -1;
        else
            ok &= rem.tv_sec == 0 && rem.tv_nsec > 0 && rem.tv_nsec < req.tv_nsec + 1000000;
    }
    check(name, ok && interrupted);
}

static void test_suspend(void) {
    sigset_t block, old, during, now;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &block, &old);
    during = old;
    sigaddset(&during, SIGUSR2);
    int ok = 1;
    for (int i = 0; i < 12; i++) {
        masked = 0;
        pthread_t sender = start(i);
        long r = syscall(SYS_rt_sigsuspend, &during, sizeof(uint64_t));
        int err = errno;
        pthread_sigmask(SIG_SETMASK, NULL, &now);
        finished = 1;
        pthread_join(sender, NULL);
        ok &= r == -1 && err == EINTR && hits == 1 && masked &&
              sigismember(&now, SIGUSR1) && !sigismember(&now, SIGUSR2);
    }
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    check("rt_sigsuspend masks", ok);
}

static void test_timedwait(void) {
    sigset_t wanted, old;
    sigemptyset(&wanted);
    sigaddset(&wanted, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &wanted, &old);
    int ok = 1, interrupted = 0;
    for (int i = 0; i < 12; i++) {
        struct timespec limit = {0, 40000000};
        pthread_t sender = start(i);
        long r = syscall(SYS_rt_sigtimedwait, &wanted, NULL, &limit, sizeof(uint64_t));
        int err = errno;
        finished = 1;
        pthread_join(sender, NULL);
        ok &= hits == 1 && r == -1 && (err == EINTR || err == EAGAIN);
        interrupted += err == EINTR;
    }
    // A signal in the wait set is consumed without running its handler.
    sigset_t block_usr1, wanted_old;
    sigemptyset(&block_usr1);
    sigaddset(&block_usr1, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &block_usr1, &wanted_old);
    pthread_t sender = start(3);
    struct timespec bound = {1, 0};
    long caught = syscall(SYS_rt_sigtimedwait, &block_usr1, NULL, &bound, sizeof(uint64_t));
    finished = 1;
    pthread_join(sender, NULL);
    ok &= caught == SIGUSR1 && !hits;
    pthread_sigmask(SIG_SETMASK, &wanted_old, NULL);

    struct timespec zero = {0};
    siginfo_t info = {0};
    raise(SIGUSR2);
    ok &= syscall(SYS_rt_sigtimedwait, &wanted, &info, &zero, sizeof(uint64_t)) == SIGUSR2;
    ok &= info.si_signo == SIGUSR2;
    ok &= syscall(SYS_rt_sigtimedwait, &wanted, NULL, &zero, sizeof(uint64_t)) == -1 &&
          errno == EAGAIN;
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    check("rt_sigtimedwait", ok && interrupted);
}

// Anzu resumes the fork parent on exec. Use the translated root's
// toybox there. The Linux reference chroot has no toybox.
static void test_child(int use_id, int restart) {
    int ok = 1, interrupted = 0;
    for (int i = 0; i < 8; i++) {
        pid_t pid = fork();
        if (pid < 0) abort();
        if (!pid) {
            execl("/system/bin/toybox", "toybox", "sleep", "0.04", (char *)NULL);
            if (errno != ENOENT) _exit(99);
            usleep(40000);
            _exit(0);
        }
        int status = 0;
        siginfo_t info = {0};
        pthread_t sender = start(i);
        long r = use_id
            ? syscall(SYS_waitid, P_PID, pid, &info, WEXITED, NULL)
            : syscall(SYS_wait4, pid, &status, 0, NULL);
        int err = errno;
        finished = 1;
        pthread_join(sender, NULL);
        ok &= hits == 1;
        if (r == -1) {
            ok &= err == EINTR && !restart;
            interrupted++;
            ok &= waitpid(pid, &status, 0) == pid;
        } else if (use_id) {
            ok &= r == 0 && info.si_pid == pid && info.si_code == CLD_EXITED &&
                  info.si_status == 0;
            continue;
        } else {
            ok &= r == pid;
        }
        ok &= WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    check(use_id ? "waitid" : "wait4", ok && (restart || interrupted));
}

// A caught signal ends a timed futex wait even with SA_RESTART. Only
// untimed waits restart. The sender changes the word before waking so
// even a wake that races a restart bounds the wait.
static void test_futex(int bitset, int timed, int restart, const char *name) {
    int ok = 1, interrupted = 0;
    wake_word = !timed;
    for (int i = 0; i < 12; i++) {
        word = 0;
        struct timespec limit = {0, 20000000};
        pthread_t sender = start(i);
        if (bitset) limit = after_ms(20);
        long r = syscall(SYS_futex, &word, bitset ? FUTEX_WAIT_BITSET : FUTEX_WAIT,
                         0, timed ? &limit : NULL, NULL, FUTEX_BITSET_MATCH_ANY);
        int err = errno;
        finished = 1;
        pthread_join(sender, NULL);
        ok &= hits == 1;
        if (r == -1 && err == EINTR) {
            interrupted++;
            ok &= timed || !restart;
        } else if (timed) {
            ok &= r == -1 && err == ETIMEDOUT;
        } else {
            ok &= r == 0 || (r == -1 && err == EAGAIN);
        }
    }
    wake_word = 0;
    check(name, ok && (interrupted || (!timed && restart)));
}

// A blocked signal must leave the original deadline in force. Observe
// delivery on unmasking before starting another round.
static void test_deadline(void) {
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &block, &old);
    struct timespec req = {0, 30000000};
    struct timespec before = after_ms(0);
    pthread_t sender = start(3);
    long r = syscall(SYS_nanosleep, &req, NULL);
    struct timespec end = after_ms(0);
    finished = 1;
    pthread_join(sender, NULL);
    int ok = r == 0 && !hits;
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    int64_t elapsed = (end.tv_sec - before.tv_sec) * 1000000000LL + end.tv_nsec - before.tv_nsec;
    check("masked signal during nanosleep", ok && hits == 1 && elapsed >= req.tv_nsec);
}

int main(void) {
    target = pthread_self();
    for (int restart = 0; restart <= 1; restart++) {
        struct sigaction sa = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGUSR1, &sa, NULL) || sigaction(SIGUSR2, &sa, NULL)) abort();
        puts(restart ? "SA_RESTART" : "no SA_RESTART");
        test_futex(0, 0, restart, "FUTEX_WAIT");
        test_futex(1, 0, restart, "FUTEX_WAIT_BITSET");
        test_futex(0, 1, restart, "timed FUTEX_WAIT");
        test_futex(1, 1, restart, "timed FUTEX_WAIT_BITSET");
        test_child(0, restart);
        test_child(1, restart);
        test_deadline();
        test_suspend();
        test_timedwait();
        test_sleep(SYS_nanosleep, 0, "nanosleep");
        test_sleep(SYS_clock_nanosleep, 0, "clock_nanosleep relative");
        test_sleep(SYS_clock_nanosleep, 1, "clock_nanosleep absolute");
    }
    return failures;
}

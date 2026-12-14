// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise the kernel ABI directly so libc cannot substitute another wait.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static pthread_t target;
static volatile sig_atomic_t hits;
static int failures;

static void handler(int sig) {
    (void)sig;
    hits++;
}

static void *send_signal(void *arg) {
    uintptr_t delay = (uintptr_t)arg;
    if (delay) usleep(delay);
    if (pthread_kill(target, SIGUSR1)) abort();
    return NULL;
}

static pthread_t start(int round) {
    static const int delays[] = {0, 50, 500, 3000};
    pthread_t sender;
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

int main(void) {
    target = pthread_self();
    for (int restart = 0; restart <= 1; restart++) {
        struct sigaction sa = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGUSR1, &sa, NULL)) abort();
        puts(restart ? "SA_RESTART" : "no SA_RESTART");
        test_sleep(SYS_nanosleep, 0, "nanosleep");
        test_sleep(SYS_clock_nanosleep, 0, "clock_nanosleep relative");
        test_sleep(SYS_clock_nanosleep, 1, "clock_nanosleep absolute");
    }
    return failures;
}

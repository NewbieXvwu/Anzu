// SPDX-License-Identifier: GPL-3.0-or-later
// sigaction(2): each handler must observe the mask installed with it.
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

static atomic_int stop, started;
static volatile sig_atomic_t bad, hits;
static struct sigaction actions[2];

static void verify(int first) {
    sigset_t mask;
    if (sigprocmask(SIG_SETMASK, NULL, &mask) ||
        sigismember(&mask, SIGUSR2) != first ||
        sigismember(&mask, SIGALRM) != !first) bad = 1;
    hits++;
}

static void a(int sig) { verify(1); }
static void b(int sig) { verify(0); }

static void *publish(void *unused) {
    unsigned i = 0;
    while (!stop) {
        if (sigaction(SIGUSR1, &actions[i++ & 1], NULL)) abort();
        started = 1;
    }
    return NULL;
}

int main(void) {
    pthread_t t;
    actions[0].sa_handler = a;
    actions[1].sa_handler = b;
    sigaddset(&actions[0].sa_mask, SIGUSR2);
    sigaddset(&actions[1].sa_mask, SIGALRM);
    if (pthread_create(&t, NULL, publish, NULL)) return 1;
    while (!started) {}
    for (int i = 0; i < 1000; ++i)
        if (pthread_kill(pthread_self(), SIGUSR1)) return 1;
    stop = 1;
    if (pthread_join(t, NULL)) return 1;
    int ok = hits == 1000 && !bad;
    printf("handler and mask: %s\n", ok ? "ok" : "FAIL");
    return !ok;
}

// SPDX-License-Identifier: GPL-3.0-or-later
// bionic's threads on the runtime's futex: pthread_create and
// pthread_join, mutexes and condition variables under contention, and
// raw futex calls: a value mismatch, a timeout, a wake from another
// thread, and a wait that a signal interrupts.
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static long futex(atomic_int *word, int op, int val, const struct timespec *ts) {
    long r = syscall(SYS_futex, word, op, val, ts, NULL, 0);
    return r < 0 ? -errno : r;
}

static void *returns_arg(void *arg) { return arg; }

#define THREADS 4
#define ROUNDS 20000

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static long counter;

static void *count(void *arg) {
    (void)arg;
    for (int i = 0; i < ROUNDS; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int queue[16];
static int queued, taken, sum;

static void *consume(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&lock);
        while (queued == taken) pthread_cond_wait(&cond, &lock);
        int v = queue[taken++ % 16];
        pthread_cond_broadcast(&cond);
        pthread_mutex_unlock(&lock);
        if (v < 0) return NULL;
        sum += v;
    }
}

static atomic_int word;
static atomic_int waiter_tid;
static long woken;

static void *wait_on_word(void *arg) {
    (void)arg;
    atomic_store(&waiter_tid, gettid());
    woken = futex(&word, FUTEX_WAIT_PRIVATE, 0, NULL);
    return NULL;
}

static volatile int caught_by;

static void on_usr1(int sig) {
    (void)sig;
    caught_by = gettid();
}

static void wait_started(void) {
    while (atomic_load(&waiter_tid) == 0) sched_yield();
    struct timespec ts = {0, 20000000};
    nanosleep(&ts, NULL);
}

int main(void) {
    pthread_t t;
    void *ret = NULL;
    check("pthread_create", pthread_create(&t, NULL, returns_arg, (void *)42) == 0);
    check("pthread_join returns the value", pthread_join(t, &ret) == 0 && ret == (void *)42);

    pthread_t ts[THREADS];
    int created = 1;
    for (int i = 0; i < THREADS; i++) created &= pthread_create(&ts[i], NULL, count, NULL) == 0;
    for (int i = 0; i < THREADS; i++) pthread_join(ts[i], NULL);
    check("mutex under contention", created && counter == (long)THREADS * ROUNDS);

    check("consumer", pthread_create(&t, NULL, consume, NULL) == 0);
    int expect = 0;
    for (int v = 1; v <= 1000; v++) {
        pthread_mutex_lock(&lock);
        while (queued - taken == 16) pthread_cond_wait(&cond, &lock);
        queue[queued++ % 16] = v;
        pthread_cond_broadcast(&cond);
        pthread_mutex_unlock(&lock);
        expect += v;
    }
    pthread_mutex_lock(&lock);
    while (queued - taken == 16) pthread_cond_wait(&cond, &lock);
    queue[queued++ % 16] = -1;
    pthread_cond_broadcast(&cond);
    pthread_mutex_unlock(&lock);
    pthread_join(t, NULL);
    check("condition variable hands over every item", sum == expect);

    atomic_store(&word, 1);
    check("FUTEX_WAIT on another value gives EAGAIN",
          futex(&word, FUTEX_WAIT_PRIVATE, 0, NULL) == -EAGAIN);
    struct timespec soon = {0, 10000000};
    check("FUTEX_WAIT times out", futex(&word, FUTEX_WAIT_PRIVATE, 1, &soon) == -ETIMEDOUT);
    check("FUTEX_WAKE with nobody waiting", futex(&word, FUTEX_WAKE_PRIVATE, 1, NULL) == 0);

    atomic_store(&word, 0);
    pthread_create(&t, NULL, wait_on_word, NULL);
    wait_started();
    long n = futex(&word, FUTEX_WAKE_PRIVATE, 1, NULL);
    pthread_join(t, NULL);
    check("FUTEX_WAKE wakes the waiter", n == 1 && woken == 0);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);
    atomic_store(&waiter_tid, 0);
    pthread_create(&t, NULL, wait_on_word, NULL);
    wait_started();
    check("tgkill to a thread in FUTEX_WAIT",
          syscall(SYS_tgkill, getpid(), atomic_load(&waiter_tid), SIGUSR1) == 0);
    pthread_join(t, NULL);
    check("its wait ends with EINTR after the handler",
          woken == -EINTR && caught_by == atomic_load(&waiter_tid));
    return failures;
}

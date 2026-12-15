// SPDX-License-Identifier: GPL-3.0-or-later
#include <sys/mman.h>
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}
static pthread_mutex_t m;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int count, ready;
static void *worker(void *unused) {
    for (int i = 0; i < 500; i++) {
        if (pthread_mutex_lock(&m)) return (void *)1;
        count++;
        if (pthread_mutex_unlock(&m)) return (void *)1;
    }
    return NULL;
}
static void *timer(void *unused) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (void *)(intptr_t)pthread_mutex_timedlock(&m, &ts);
}
static void *broadcast(void *unused) {
    pthread_mutex_lock(&m);
    ready = 1;
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&m);
    return NULL;
}
static atomic_int pi, cond;
static long op(atomic_int *p, int cmd, int val, long arg) {
    return syscall(SYS_futex, p, cmd, val, arg, &pi, 0);
}
// bionic lacks pthread_mutexattr_setrobust. Register a tagged PI node directly.
static struct { struct robust_list node; atomic_int lock; } item;
static struct robust_list_head head;
static void *owner(void *unused) {
    head.list.next = (void *)((uintptr_t)&item.node | 1);
    head.futex_offset = (char *)&item.lock - (char *)&item;
    item.node.next = &head.list;
    if (syscall(SYS_set_robust_list, &head, sizeof head)) return (void *)1;
    return (void *)op(&item.lock, FUTEX_LOCK_PI, 0, 0);
}
static void *waiter(void *unused) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += 3;
    if (op(&cond, FUTEX_WAIT_REQUEUE_PI, 0, (long)&ts) ||
        (pi & FUTEX_TID_MASK) != gettid()) return (void *)1;
    return (void *)op(&pi, FUTEX_UNLOCK_PI, 0, 0);
}
int main(void) {
    alarm(20);
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    if (pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) ||
        pthread_mutex_init(&m, &attr)) return 1;
    pthread_t t[4];
    void *result;
    for (int i = 0; i < 4; i++) pthread_create(&t[i], NULL, worker, NULL);
    for (int i = 0; i < 4; i++) pthread_join(t[i], NULL);
    check("PI counter", count == 2000);
    pthread_mutex_lock(&m);
    pthread_create(t, NULL, timer, NULL);
    pthread_join(*t, &result);
    check("PI timedlock", (intptr_t)result == ETIMEDOUT);
    pthread_create(t, NULL, broadcast, NULL);
    while (!ready) pthread_cond_wait(&cv, &m);
    check("PI broadcast", !pthread_mutex_unlock(&m));
    pthread_create(t, NULL, owner, NULL);
    pthread_join(*t, &result);
    int died = !result && (item.lock & FUTEX_OWNER_DIED) &&
        !op(&item.lock, FUTEX_LOCK_PI, 0, 0) && (item.lock & FUTEX_OWNER_DIED);
    atomic_fetch_and(&item.lock, ~FUTEX_OWNER_DIED);
    check("PI robust recovery", died && !op(&item.lock, FUTEX_UNLOCK_PI, 0, 0));
    int locked = !op(&pi, FUTEX_LOCK_PI2, 0, 0);
    check("PI self lock", locked && op(&pi, FUTEX_TRYLOCK_PI, 0, 0) == -1 && errno == EDEADLK);
    pthread_create(t, NULL, waiter, NULL);
    long n = 0;
    for (int i = 0; i < 1000 && !n; i++) {
        n = op(&cond, FUTEX_CMP_REQUEUE_PI, 1, 1);
        if (!n) usleep(1000);
    }
    int unlocked = !op(&pi, FUTEX_UNLOCK_PI, 0, 0);
    pthread_join(*t, &result);
    check("PI requeue", n == 1 && unlocked && !result);
    struct shared { pthread_mutex_t mutex; int value; };
    struct shared *s = mmap(NULL, sizeof *s, PROT_READ|PROT_WRITE,
                            MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    if (s == MAP_FAILED || pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED)
        || pthread_mutex_init(&s->mutex, &attr)) return 1;
    pid_t pid = fork();
    if (!pid) {
        if (pthread_mutex_lock(&s->mutex)) _exit(1);
        s->value++;
        _exit(pthread_mutex_unlock(&s->mutex));
    }
    int status;
    check("PI shared", pid > 0 && waitpid(pid, &status, 0) == pid && !status &&
          !pthread_mutex_lock(&s->mutex) && s->value == 1 && !pthread_mutex_unlock(&s->mutex));
    printf("%d failures\n", failures);
    return failures != 0;
}

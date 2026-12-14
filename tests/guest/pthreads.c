// SPDX-License-Identifier: GPL-3.0-or-later
// bionic's threads on the runtime's futex: pthread_create and
// pthread_join, mutexes and condition variables under contention, and
// raw futex calls: a value mismatch, a timeout, a wake from another
// thread, and a wait that a signal interrupts; fork beside a running
// thread, one blocked in read and one in a futex wait.
#include <errno.h>
#include <linux/futex.h>
#include <linux/membarrier.h>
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

static atomic_int suspended;
static int suspend_ok;

static void *wait_for_signal(void *arg) {
    (void)arg;
    sigset_t mask, old;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &mask, &old);
    sigdelset(&old, SIGUSR1);
    atomic_store(&suspended, 1);
    int r = sigsuspend(&old);
    pthread_sigmask(SIG_SETMASK, NULL, &mask);
    suspend_ok = r == -1 && sigismember(&mask, SIGUSR1) && caught_by == gettid();
    return NULL;
}

static atomic_long spins;
static atomic_int stop_spinning;

static void *spin(void *arg) {
    (void)arg;
    while (!atomic_load(&stop_spinning)) atomic_fetch_add(&spins, 1);
    return NULL;
}

static int pipe_fds[2];
static ssize_t got;
static char got_byte;

static void *read_pipe(void *arg) {
    (void)arg;
    atomic_store(&waiter_tid, gettid());
    got = read(pipe_fds[0], &got_byte, 1);
    return NULL;
}

static void pause_ms(long ms) {
    struct timespec ts = {0, ms * 1000000};
    nanosleep(&ts, NULL);
}


static long sys_membarrier(int cmd, unsigned int flags, int cpu_id) {
    long r = syscall(SYS_membarrier, cmd, flags, cpu_id);
    return r < 0 ? -errno : r;
}

static atomic_int mb_worker_ok;

static void *mb_worker(void *arg) {
    (void)arg;
    int ok = 1;
    for (int i = 0; i < 16; i++) {
        if (sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) != 0) ok = 0;
    }
    atomic_store(&mb_worker_ok, ok);
    return NULL;
}

static void check_membarrier(void) {
    long q = sys_membarrier(MEMBARRIER_CMD_QUERY, 0, 0);
    int need = MEMBARRIER_CMD_PRIVATE_EXPEDITED | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED;
    check("membarrier QUERY lists private expedited", q > 0 && (q & need) == need);
    check("membarrier rejects nonzero flags and unknown cmds",
          sys_membarrier(MEMBARRIER_CMD_QUERY, 1, 0) == -EINVAL &&
              sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 1, 0) == -EINVAL &&
              sys_membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 1, 0) == -EINVAL &&
              sys_membarrier(-1, 0, 0) == -EINVAL &&
              sys_membarrier(need, 0, 0) == -EINVAL);
    check("membarrier PRIVATE_EXPEDITED before REGISTER is EPERM",
          sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == -EPERM);
    check("membarrier REGISTER_PRIVATE_EXPEDITED succeeds",
          sys_membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0) == 0 &&
              sys_membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0) == 0);
    check("membarrier PRIVATE_EXPEDITED after REGISTER succeeds",
          sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == 0);

    // Sibling threads share registration and can invoke the barrier concurrently.
    pthread_t t;
    atomic_store(&mb_worker_ok, 0);
    int spawned = pthread_create(&t, NULL, mb_worker, NULL) == 0;
    int main_ok = 1;
    for (int i = 0; i < 16; i++) {
        if (sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) != 0) main_ok = 0;
    }
    if (spawned) pthread_join(t, NULL);
    check("membarrier PRIVATE_EXPEDITED across sibling threads",
          spawned && main_ok && atomic_load(&mb_worker_ok) == 1);

    int sc_ok = 1;
    int sc_pair = MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE |
                  MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE;
    if ((q & sc_pair) == sc_pair) {
        if (sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0) != -EPERM) sc_ok = 0;
        if (sys_membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0) != 0)
            sc_ok = 0;
        if (sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0) != 0) sc_ok = 0;
    }
    check("membarrier SYNC_CORE if advertised", sc_ok);

    // fork() clears membarrier registration in the child, as Linux mm_init does.
    pid_t pid = fork();
    if (pid == 0) {
        int child_ok = sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == -EPERM &&
                       sys_membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0) == 0 &&
                       sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == 0;
        _exit(child_ok ? 0 : 1);
    }
    int status = 0;
    check("membarrier registration resets across fork",
          pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0);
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

    // fork beside other threads: the child has only the forking thread, so
    // what the others write does not change under it, and afterwards they
    // go on as if nothing had happened.
    pthread_t spinner, reader, waiter, sleeper;
    if (pthread_create(&sleeper, NULL, wait_for_signal, NULL) != 0) return 1;
    while (!atomic_load(&suspended)) sched_yield();
    if (pipe(pipe_fds) != 0) return 1;
    pthread_create(&spinner, NULL, spin, NULL);
    atomic_store(&waiter_tid, 0);
    pthread_create(&reader, NULL, read_pipe, NULL);
    wait_started();
    atomic_store(&word, 0);
    atomic_store(&waiter_tid, 0);
    pthread_create(&waiter, NULL, wait_on_word, NULL);
    wait_started();
    while (atomic_load(&spins) == 0) sched_yield();
    pid_t pid = fork();
    if (pid == 0) {
        long before = atomic_load(&spins);
        pause_ms(50);
        _exit(atomic_load(&spins) == before ? 0 : 1);
    }
    int status = 0;
    check("fork beside running threads",
          pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
              WEXITSTATUS(status) == 0);
    pthread_kill(sleeper, SIGUSR1);
    pthread_join(sleeper, NULL);
    if (!suspend_ok) return 1;
    long seen = atomic_load(&spins);
    pause_ms(20);
    check("they run again after the child", atomic_load(&spins) > seen);
    atomic_store(&stop_spinning, 1);
    pthread_join(spinner, NULL);
    if (write(pipe_fds[1], "x", 1) != 1) return 1;
    pthread_join(reader, NULL);
    check("a blocked read goes on", got == 1 && got_byte == 'x');
    atomic_store(&word, 1);
    futex(&word, FUTEX_WAKE_PRIVATE, 1, NULL);
    pthread_join(waiter, NULL);
    check("a futex wait goes on", woken == 0);

    check_membarrier();
    return failures;
}

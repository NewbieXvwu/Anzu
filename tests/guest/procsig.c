// SPDX-License-Identifier: GPL-3.0-or-later
// A process-directed signal goes to a thread that accepts it, not to the
// leader: kill(2) and signal(7) for SIGUSR1 and SIGCHLD.
//
// Built twice. `procsig` is the driver: it forks a child that runs
// `procsig-child`, sends what the child asks for, and reports how the
// child ended. The two are separate executables because the child gets
// its own process image by `execve`, and an image at the default base
// would collide with the driver's mappings kept for its fork.
//
// `procsig-child` runs the cases, each with a blocked leader and a worker
// that accepts the signal, and prints one line per case.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef PROCSIG_DRIVER

// Requests from the child: A and B send SIGUSR1 by process id, C sends it
// to the leader with tgkill. Each is acknowledged so the child knows the
// signal was sent before it unblocks or checks anything.
int main(int argc, char **argv)
{
    (void)argc;
    int req[2], ack[2];
    if (pipe(req) != 0 || pipe(ack) != 0) {
        perror("pipe");
        return 1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        char path[4096], r[16], a[16];
        if (snprintf(path, sizeof path, "%s-child", argv[0]) >= (int)sizeof path) {
            _exit(126);
        }
        snprintf(r, sizeof r, "%d", req[1]);
        snprintf(a, sizeof a, "%d", ack[0]);
        close(req[0]);
        close(ack[1]);
        char *args[] = { path, "child", r, a, NULL };
        execve(path, args, environ);
        perror("execve");
        _exit(127);
    }
    close(req[1]);
    close(ack[0]);
    int status = 0;
    ssize_t n;
    char c;
    while ((n = read(req[0], &c, 1)) == 1) {
        int r = 0;
        if (c == 'A' || c == 'B') {
            r = kill(pid, SIGUSR1);
        } else if (c == 'C') {
            r = syscall(SYS_tgkill, pid, pid, SIGUSR1);
        } else {
            fprintf(stderr, "procsig: unknown request %d\n", c);
            return 1;
        }
        if (r != 0) {
            fprintf(stderr, "procsig: sending %c: %s\n", c, strerror(errno));
            return 1;
        }
        if (write(ack[1], &c, 1) != 1) {
            perror("write");
            return 1;
        }
    }
    if (n < 0) {
        perror("read");
        return 1;
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            perror("waitpid");
            return 1;
        }
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        fprintf(stderr, "procsig: child killed by signal %d\n", WTERMSIG(status));
        return 1;
    }
    fprintf(stderr, "procsig: child ended with status 0x%x\n", status);
    return 1;
}

#else

static void sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static int failures;

static void check(const char *what, int ok)
{
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) {
        failures++;
    }
}

static atomic_int hits_leader;
static atomic_int hits_worker;
static atomic_int sigchld_pid;
static atomic_int sigchld_code;
static atomic_int sigchld_status;
static atomic_int hit_tid;
static atomic_int worker_ready;
static atomic_int worker_go;
static atomic_int worker_tid;
static atomic_int worker_reaped;
static atomic_int worker_child;

static void note_hit(void)
{
    int tid = (int)syscall(SYS_gettid);
    atomic_store(&hit_tid, tid);
    if (tid == (int)syscall(SYS_getpid)) {
        atomic_fetch_add(&hits_leader, 1);
    } else {
        atomic_fetch_add(&hits_worker, 1);
    }
}

static void on_usr1(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)si;
    (void)uc;
    note_hit();
}

static void on_chld(int sig, siginfo_t *si, void *uc)
{
    (void)sig;
    (void)uc;
    atomic_store(&sigchld_pid, si->si_pid);
    atomic_store(&sigchld_code, si->si_code);
    atomic_store(&sigchld_status, si->si_status);
    note_hit();
}

static void install(int sig, void (*fn)(int, siginfo_t *, void *))
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fn;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(sig, &sa, NULL) != 0) {
        perror("sigaction");
        exit(2);
    }
}

static int g_sync = -1;
static int g_ack = -1;

// Asks the driver for a signal and waits until it was sent.
static void request(char c)
{
    if (write(g_sync, &c, 1) != 1) {
        perror("write");
        exit(2);
    }
    char a;
    if (read(g_ack, &a, 1) != 1) {
        perror("read");
        exit(2);
    }
}

// Waits until the child `pid` is waitable without reaping it.
static void wait_until_exited(pid_t pid)
{
    siginfo_t si;
    for (;;) {
        memset(&si, 0, sizeof si);
        if (waitid(P_PID, (id_t)pid, &si, WEXITED | WNOWAIT) == 0) {
            if (si.si_pid == pid) {
                return;
            }
            continue;
        }
        if (errno != EINTR) {
            perror("waitid");
            exit(2);
        }
    }
}

// Waits for the `pid` child `want` and requires its exit status.
static int reap_status(pid_t pid, int want)
{
    int st = 0;
    pid_t r;
    do {
        r = waitpid(pid, &st, 0);
    } while (r < 0 && errno == EINTR);
    return r == pid && WIFEXITED(st) && WEXITSTATUS(st) == want;
}

#define WORK_MS 200

static void *worker_main(void *arg)
{
    int which = (int)(intptr_t)arg;
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, which == 'D' || which == 'E' ? SIGCHLD : SIGUSR1);
    switch (which) {
    case 'A':
    case 'C':
    case 'E':
        pthread_sigmask(SIG_UNBLOCK, &one, NULL);
        atomic_store(&worker_tid, (int)syscall(SYS_gettid));
        atomic_store(&worker_ready, 1);
        for (int i = 0; i < WORK_MS / 5; i++) {
            sleep_ms(5);
        }
        return NULL;
    case 'B':
        atomic_store(&worker_tid, (int)syscall(SYS_gettid));
        atomic_store(&worker_ready, 1);
        while (!atomic_load(&worker_go)) {
            sleep_ms(2);
        }
        pthread_sigmask(SIG_UNBLOCK, &one, NULL);
        for (int i = 0; i < WORK_MS / 5; i++) {
            sleep_ms(5);
        }
        return NULL;
    case 'D': {
        sigset_t chld;
        sigemptyset(&chld);
        sigaddset(&chld, SIGCHLD);
        pthread_sigmask(SIG_BLOCK, &chld, NULL);
        atomic_store(&worker_tid, (int)syscall(SYS_gettid));
        atomic_store(&worker_ready, 1);
        while (!atomic_load(&worker_go)) {
            sleep_ms(2);
        }
        // Both threads block SIGCHLD while the grandchild ends; only this
        // thread unblocks it, so only this thread may take it.
        pthread_sigmask(SIG_UNBLOCK, &chld, NULL);
        pid_t g = (pid_t)atomic_load(&worker_child);
        if (reap_status(g, 46)) {
            atomic_store(&worker_reaped, (int)g);
        } else {
            atomic_store(&worker_reaped, -1);
        }
        sleep_ms(50);
        return NULL;
    }
    }
    return NULL;
}

static void reset(void)
{
    atomic_store(&hits_leader, 0);
    atomic_store(&hits_worker, 0);
    atomic_store(&sigchld_pid, 0);
    atomic_store(&sigchld_code, 0);
    atomic_store(&sigchld_status, 0);
    atomic_store(&hit_tid, 0);
    atomic_store(&worker_ready, 0);
    atomic_store(&worker_go, 0);
    atomic_store(&worker_tid, 0);
    atomic_store(&worker_reaped, 0);
    atomic_store(&worker_child, 0);
}

static void wait_worker_ready(void)
{
    while (!atomic_load(&worker_ready)) {
        sleep_ms(2);
    }
}

static void block(int sig)
{
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, sig);
    pthread_sigmask(SIG_BLOCK, &one, NULL);
}

static void unblock(int sig)
{
    sigset_t one;
    sigemptyset(&one);
    sigaddset(&one, sig);
    pthread_sigmask(SIG_UNBLOCK, &one, NULL);
}

static int hits_are(int leader, int worker)
{
    return atomic_load(&hits_leader) == leader && atomic_load(&hits_worker) == worker;
}

static void child(int sync_fd, int ack_fd)
{
    g_sync = sync_fd;
    g_ack = ack_fd;
    pid_t self = getpid();
    install(SIGUSR1, on_usr1);
    install(SIGCHLD, on_chld);

    // A: the leader blocks SIGUSR1 and the worker accepts it; kill by
    // process id must deliver to the worker.
    reset();
    block(SIGUSR1);
    pthread_t t;
    if (pthread_create(&t, NULL, worker_main, (void *)(intptr_t)'A') != 0) {
        perror("pthread_create");
        exit(2);
    }
    wait_worker_ready();
    request('A');
    pthread_join(t, NULL);
    check("A kill by pid, leader blocked, worker ready",
          hits_are(0, 1) && atomic_load(&hit_tid) == atomic_load(&worker_tid));
    unblock(SIGUSR1);

    // B: both block SIGUSR1; after the signal is pending, only the worker
    // unblocks it. The process keeps it pending until then.
    reset();
    block(SIGUSR1);
    if (pthread_create(&t, NULL, worker_main, (void *)(intptr_t)'B') != 0) {
        perror("pthread_create");
        exit(2);
    }
    wait_worker_ready();
    request('B');
    atomic_store(&worker_go, 1);
    pthread_join(t, NULL);
    check("B both blocked, then worker unblocks",
          hits_are(0, 1) && atomic_load(&hit_tid) == atomic_load(&worker_tid));
    unblock(SIGUSR1);

    // C: tgkill to the leader targets that thread: the worker does not
    // receive it, and the leader takes it once it unblocks.
    reset();
    block(SIGUSR1);
    if (pthread_create(&t, NULL, worker_main, (void *)(intptr_t)'C') != 0) {
        perror("pthread_create");
        exit(2);
    }
    wait_worker_ready();
    request('C');
    pthread_join(t, NULL);
    int worker_quiet = atomic_load(&hits_worker) == 0;
    unblock(SIGUSR1);
    check("C tgkill to the leader reaches it, not the worker",
          worker_quiet && hits_are(1, 0) && atomic_load(&hit_tid) == (int)self);
    unblock(SIGUSR1);

    // D: both block SIGCHLD while the grandchild ends; only the worker
    // unblocks it, and takes the SIGCHLD then.
    reset();
    block(SIGCHLD);
    if (pthread_create(&t, NULL, worker_main, (void *)(intptr_t)'D') != 0) {
        perror("pthread_create");
        exit(2);
    }
    wait_worker_ready();
    pid_t g = fork();
    if (g < 0) {
        perror("fork");
        exit(2);
    }
    if (g == 0) {
        _exit(46);
    }
    wait_until_exited(g);
    atomic_store(&worker_child, (int)g);
    atomic_store(&worker_go, 1);
    pthread_join(t, NULL);
    check("D SIGCHLD, both blocked, then worker unblocks",
          hits_are(0, 1) && atomic_load(&hit_tid) == atomic_load(&worker_tid) &&
              atomic_load(&sigchld_pid) == (int)g && atomic_load(&sigchld_code) == CLD_EXITED &&
              atomic_load(&sigchld_status) == 46 && atomic_load(&worker_reaped) == (int)g);
    unblock(SIGCHLD);

    // E: the leader blocks SIGCHLD and the worker accepts it; the
    // grandchild's end reaches the worker.
    reset();
    block(SIGCHLD);
    if (pthread_create(&t, NULL, worker_main, (void *)(intptr_t)'E') != 0) {
        perror("pthread_create");
        exit(2);
    }
    wait_worker_ready();
    g = fork();
    if (g < 0) {
        perror("fork");
        exit(2);
    }
    if (g == 0) {
        _exit(46);
    }
    wait_until_exited(g);
    pthread_join(t, NULL);
    check("E SIGCHLD, leader blocked, worker ready",
          hits_are(0, 1) && atomic_load(&hit_tid) == atomic_load(&worker_tid) &&
              atomic_load(&sigchld_pid) == (int)g && atomic_load(&sigchld_code) == CLD_EXITED &&
              atomic_load(&sigchld_status) == 46);
    unblock(SIGCHLD);

    exit(failures ? 1 : 0);
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "child") == 0) {
        child(atoi(argv[2]), atoi(argv[3]));
    }
    return 1;
}

#endif

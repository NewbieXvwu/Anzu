// SPDX-License-Identifier: GPL-3.0-or-later
// Signals and child processes: handlers with siginfo, masks and pending
// signals, the alternate stack, sigsuspend, a restarted read, fork with a
// copy of memory and a pipe, wait statuses and SIGCHLD.
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static volatile sig_atomic_t hits, last_sig, last_code, on_alt, chld;
static volatile pid_t last_pid;
static volatile uid_t child_uid;
static char altstack[64 << 10];

static void handler(int sig, siginfo_t *info, void *uc) {
    (void)uc;
    hits++;
    last_sig = sig;
    last_code = info->si_code;
    last_pid = info->si_pid;
    char here;
    on_alt = (uintptr_t)&here >= (uintptr_t)altstack &&
             (uintptr_t)&here < (uintptr_t)altstack + sizeof altstack;
}

static void on_chld(int sig, siginfo_t *info, void *uc) {
    (void)uc;
    child_uid = info->si_uid;
    (void)sig;
    chld++;
}

static int copied = 1;
static pthread_t main_thread;
static int pipe_w;

// Sends the main thread SIGCHLD after a while; with an argument, then
// writes a byte to pipe_w.
static void *poke(void *arg) {
    usleep(100000);
    pthread_kill(main_thread, SIGCHLD);
    if (arg) {
        usleep(100000);
        if (write(pipe_w, "x", 1) != 1) abort();
    }
    return NULL;
}

// Changes registers the interrupted code relies on; the frame must restore
// them.
static void clobber(int sig) {
    (void)sig;
    volatile double d = 1.5;
    for (int i = 0; i < 3; i++) d *= 3.25;
    hits += (int)d > 0;
}

static void set(int sig, void (*fn)(int, siginfo_t *, void *), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fn;
    sa.sa_flags = SA_SIGINFO | flags;
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, NULL);
}

int main(void) {
    set(SIGUSR1, handler, 0);
    raise(SIGUSR1);
    int info_ok = hits == 1 && last_sig == SIGUSR1 && last_pid == getpid() &&
                  last_code <= 0;
    check("handler runs with siginfo", info_ok);
    if (!info_ok)
        printf("  hits %d sig %d code %d pid %d (getpid %d)\n", (int)hits, (int)last_sig,
               (int)last_code, (int)last_pid, (int)getpid());

    struct sigaction old;
    sigaction(SIGUSR1, NULL, &old);
    check("sigaction reports the handler", old.sa_sigaction == handler);

    sigset_t block, pending;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    sigprocmask(SIG_BLOCK, &block, NULL);
    kill(getpid(), SIGUSR1);
    sigpending(&pending);
    check("blocked signal is pending", hits == 1 && sigismember(&pending, SIGUSR1));
    sigprocmask(SIG_UNBLOCK, &block, NULL);
    check("delivered when unblocked", hits == 2);

    stack_t ss = {.ss_sp = altstack, .ss_size = sizeof altstack, .ss_flags = 0};
    sigaltstack(&ss, NULL);
    set(SIGUSR2, handler, SA_ONSTACK);
    raise(SIGUSR2);
    check("handler on the alternate stack", hits == 3 && last_sig == SIGUSR2 && on_alt);

    signal(SIGALRM, clobber);
    volatile double x = 2.0;
    double y = x * 7.0;
    raise(SIGALRM);
    check("registers survive a handler", y == 14.0 && x * 7.0 == y);

    // A signal Darwin does not have.
    set(SIGRTMIN + 3, handler, 0);
    raise(SIGRTMIN + 3);
    check("real-time signal to self", hits == 5 && last_sig == SIGRTMIN + 3);

    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    check("ignored signal", hits == 5);

    // fork: the child has a copy of memory, its own id and the caller as
    // its parent; exit status and SIGCHLD.
    struct sigaction sc;
    memset(&sc, 0, sizeof sc);
    sc.sa_sigaction = on_chld;
    sc.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGCHLD, &sc, NULL);
    volatile int on_stack = 1;
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        copied = 2;
        on_stack = 2;
        _exit(getppid() == parent && getpid() != parent ? 42 : 1);
    }
    int status = 0;
    pid_t w = waitpid(pid, &status, 0);
    check("fork and exit status", w == pid && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    check("fork child has a copy of memory", copied == 1 && on_stack == 1);
    check("SIGCHLD", chld >= 1 && child_uid == getuid());

    // A pipe carries what the child wrote, then reads end of file once
    // the child is gone.
    int fds[2];
    if (pipe(fds) != 0) abort();
    pid = fork();
    if (pid == 0) {
        close(fds[0]);
        _exit(write(fds[1], "hi", 2) == 2 ? 0 : 1);
    }
    close(fds[1]);
    char buf[4] = {0};
    ssize_t n = read(fds[0], buf, sizeof buf);
    ssize_t end = read(fds[0], buf + 2, 1);
    w = waitpid(pid, &status, 0);
    check("pipe from a child", n == 2 && memcmp(buf, "hi", 2) == 0 && end == 0 && w == pid &&
                                   WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(fds[0]);

    // A child killed by a signal Linux and Darwin number differently.
    sigset_t usr2;
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    sigprocmask(SIG_BLOCK, &usr2, NULL);
    pid = fork();
    if (pid == 0) {
        signal(SIGUSR2, SIG_DFL);
        sigprocmask(SIG_UNBLOCK, &usr2, NULL);
        kill(getpid(), SIGUSR2);
        for (;;) pause();
    }
    sigprocmask(SIG_UNBLOCK, &usr2, NULL);
    w = waitpid(pid, &status, 0);
    check("child killed by a signal", w == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGUSR2);

    // sigsuspend waits for SIGCHLD with it blocked otherwise.
    sigset_t chldset, orig;
    sigemptyset(&chldset);
    sigaddset(&chldset, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chldset, &orig);
    int before = chld;
    pid = fork();
    if (pid == 0) _exit(0);
    sigset_t wait_mask = orig;
    sigdelset(&wait_mask, SIGCHLD);
    while (chld == before) sigsuspend(&wait_mask);
    sigset_t now;
    sigprocmask(SIG_SETMASK, NULL, &now);
    check("sigsuspend", chld > before && sigismember(&now, SIGCHLD));
    sigprocmask(SIG_SETMASK, &orig, NULL);
    waitpid(pid, NULL, 0);

    // A read interrupted by SIGCHLD restarts under SA_RESTART. Another
    // thread sends it, then writes.
    if (pipe(fds) != 0) abort();
    main_thread = pthread_self();
    pipe_w = fds[1];
    before = chld;
    pthread_t t;
    pthread_create(&t, NULL, poke, (void *)1);
    char c = 0;
    n = read(fds[0], &c, 1);
    pthread_join(t, NULL);
    check("read restarted after SIGCHLD", n == 1 && c == 'x' && chld > before);

    // Without SA_RESTART the read fails with EINTR.
    sc.sa_flags = SA_SIGINFO;
    sigaction(SIGCHLD, &sc, NULL);
    pthread_create(&t, NULL, poke, NULL);
    n = read(fds[0], &c, 1);
    int err = errno;
    pthread_join(t, NULL);
    check("read interrupted without SA_RESTART", n == -1 && err == EINTR);

    printf("%d failures\n", failures);
    return failures;
}

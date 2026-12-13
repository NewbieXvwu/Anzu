// SPDX-License-Identifier: GPL-3.0-or-later
// Signals and child processes: handlers with siginfo, masks and pending
// signals, the alternate stack, sigsuspend, a restarted read, fork, wait
// statuses and SIGCHLD.
#include <errno.h>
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

static void on_chld(int sig) {
    (void)sig;
    chld++;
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
                  (last_code == SI_TKILL || last_code == SI_USER);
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

    // fork, exit status, and SIGCHLD.
    struct sigaction sc;
    memset(&sc, 0, sizeof sc);
    sc.sa_handler = on_chld;
    sc.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sc, NULL);
    pid_t pid = fork();
    if (pid == 0) _exit(42);
    int status = 0;
    pid_t w = waitpid(pid, &status, 0);
    check("fork and exit status", w == pid && WIFEXITED(status) && WEXITSTATUS(status) == 42);
    check("SIGCHLD", chld >= 1);

    // A child killed by a signal Linux and Darwin number differently.
    sigset_t usr2;
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    sigprocmask(SIG_BLOCK, &usr2, NULL);
    pid = fork();
    if (pid == 0) {
        signal(SIGUSR2, SIG_DFL);
        sigprocmask(SIG_UNBLOCK, &usr2, NULL);
        for (;;) pause();
    }
    sigprocmask(SIG_UNBLOCK, &usr2, NULL);
    kill(pid, SIGUSR2);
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

    // A read interrupted by SIGCHLD restarts under SA_RESTART.
    int fds[2];
    pipe(fds);
    pid = fork();
    if (pid == 0) {
        usleep(100000);
        write(fds[1], "x", 1);
        _exit(0);
    }
    pid_t second = fork();
    if (second == 0) _exit(0);
    char c = 0;
    ssize_t n = read(fds[0], &c, 1);
    check("read restarted after SIGCHLD", n == 1 && c == 'x');
    waitpid(pid, NULL, 0);
    waitpid(second, NULL, 0);

    // Without SA_RESTART the read fails with EINTR.
    sc.sa_flags = 0;
    sigaction(SIGCHLD, &sc, NULL);
    pid = fork();
    if (pid == 0) {
        usleep(100000);
        _exit(0);
    }
    n = read(fds[0], &c, 1);
    check("read interrupted without SA_RESTART", n == -1 && errno == EINTR);
    waitpid(pid, NULL, 0);

    printf("%d failures\n", failures);
    return failures;
}

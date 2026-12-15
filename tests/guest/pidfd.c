// SPDX-License-Identifier: GPL-3.0-or-later
// pidfd_open(2), poll(2), waitid(2). Wait for a zombie without consuming it.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failed;
static void check(const char *label, int ok) {
    printf("%s: %s\n", label, ok ? "ok" : "FAIL");
    failed |= !ok;
}
static int open_pid(int pid, int flags) {
    return syscall(__NR_pidfd_open, pid, flags);
}
static void *worker(void *unused) {
    int tid = syscall(__NR_gettid);
    int fd = open_pid(tid, 0), error = errno;
    // Linux with PIDFD_THREAD (O_EXCL) can return ENOENT for a nonleader.
    int thread = open_pid(tid, O_EXCL);
    check("nonleader", fd == -1 && (error == EINVAL || (thread >= 0 && error == ENOENT)));
    if (thread >= 0) close(thread);
    return NULL;
}
int main(void) {
    check("invalid flags", open_pid(getpid(), 1) == -1 && errno == EINVAL);
    check("missing", open_pid(INT_MAX, 0) == -1 && errno == ESRCH);
    pthread_t t;
    if (pthread_create(&t, NULL, worker, NULL) || pthread_join(t, NULL)) return 1;
    int self = open_pid(getpid(), O_NONBLOCK);
    struct pollfd live = { .fd = self, .events = POLLIN };
    check("live", self >= 0 && fcntl(self, F_GETFL) >= 0 && (fcntl(self, F_GETFL) & O_NONBLOCK) &&
          fcntl(self, F_GETFD) == FD_CLOEXEC && poll(&live, 1, 5) == 0);
    close(self);
    pid_t pid = fork();
    if (!pid) _exit(7);
    siginfo_t info;
    if (pid < 0 || waitid(P_PID, pid, &info, WEXITED | WNOWAIT)) return 1;
    int a = open_pid(pid, 0), b = open_pid(pid, 0);
    struct pollfd p = { .fd = a, .events = POLLIN };
    check("zombie", a >= 0 && poll(&p, 1, 0) == 1 && p.revents == POLLIN);
    int ep = epoll_create1(0);
    struct epoll_event e = { .events = EPOLLIN, .data.u64 = 1 }, events[2];
    int first = epoll_ctl(ep, EPOLL_CTL_ADD, a, &e);
    e.data.u64 = 2;
    check("two watches", !first && !epoll_ctl(ep, EPOLL_CTL_ADD, b, &e) &&
          epoll_wait(ep, events, 2, 0) == 2 &&
          (events[0].data.u64 | events[1].data.u64) == 3);
    int status;
    check("reaped", waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
          WEXITSTATUS(status) == 7 && poll(&p, 1, 0) == 1 &&
          p.revents == (POLLIN | POLLHUP) && open_pid(pid, 0) == -1 && errno == ESRCH);
    close(ep);
    close(a);
    close(b);
    return failed;
}

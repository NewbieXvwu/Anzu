// SPDX-License-Identifier: GPL-3.0-or-later
// Per-process resource limits, as man 2 getrlimit describes them and
// kernel/sys.c (do_prlimit, check_prlimit_permission) implements them:
// soft limits move freely below the hard one, a hard limit only falls
// without CAP_SYS_RESOURCE, a fork child starts with its parent's limits
// and keeps its own, prlimit64 reaches another process of the same user,
// and the RLIMIT_NOFILE soft limit bounds the descriptors open, dup, pipe,
// socket and fcntl hand out (man 2 dup, man 2 fcntl). Runs as root or as
// another user; a root run drops to nobody where it needs no privilege.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define NOBODY 65534

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static long sys(long r) { return r < 0 ? -errno : r; }

// The raw calls, so that bionic's wrappers do not pick the call. The
// resource is a long so that bits above 32 reach the kernel.
static long get(long resource, struct rlimit *rl) {
    return sys(syscall(SYS_getrlimit, resource, rl));
}

static long set(long resource, rlim_t cur, rlim_t max) {
    struct rlimit rl = {cur, max};
    return sys(syscall(SYS_setrlimit, resource, &rl));
}

static long pr(pid_t pid, long resource, const struct rlimit *new, struct rlimit *old) {
    return sys(syscall(SYS_prlimit64, pid, resource, new, old));
}

static int is(const struct rlimit *rl, rlim_t cur, rlim_t max) {
    return rl->rlim_cur == cur && rl->rlim_max == max;
}

// Waits for child pid; true when it exited with status 0.
static int passed(pid_t pid) {
    int status;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void limits(rlim_t max) {
    struct rlimit rl, old;
    check("getrlimit", get(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur <= rl.rlim_max);
    check("lower the soft limit", set(RLIMIT_NOFILE, 64, max) == 0 &&
                                      get(RLIMIT_NOFILE, &rl) == 0 && is(&rl, 64, max));
    check("raise the soft limit to 128", set(RLIMIT_NOFILE, 128, max) == 0 &&
                                             get(RLIMIT_NOFILE, &rl) == 0 &&
                                             is(&rl, 128, max));
    struct rlimit want = {100, max};
    check("prlimit64 returns the old pair",
          pr(0, RLIMIT_NOFILE, &want, &old) == 0 && is(&old, 128, max) &&
              pr(getpid(), RLIMIT_NOFILE, NULL, &rl) == 0 && is(&rl, 100, max));
    check("prlimit64 with neither pair", pr(0, RLIMIT_NOFILE, NULL, NULL) == 0);
    check("soft above hard is EINVAL", set(RLIMIT_NOFILE, max, max - 1) == -EINVAL);
    check("an unknown resource is EINVAL",
          get(RLIM_NLIMITS, &rl) == -EINVAL && set(RLIM_NLIMITS, 1, 1) == -EINVAL &&
              pr(0, RLIM_NLIMITS, NULL, &rl) == -EINVAL);
    // The kernel declares the resource as unsigned int, so bits above 32
    // are dropped before the range check.
    long high = (long)((1ULL << 32) | RLIMIT_NOFILE);
    check("bits above 32 in the resource are ignored",
          get(high, &rl) == 0 && is(&rl, 100, max) &&
              set(high, 100, max) == 0 && pr(0, high, NULL, &rl) == 0 && is(&rl, 100, max) &&
              pr(0, (long)((1ULL << 32) | RLIM_NLIMITS), NULL, &rl) == -EINVAL);
    check("getrlimit to a null pointer is EFAULT", get(RLIMIT_NOFILE, NULL) == -EFAULT);
    check("setrlimit from a null pointer is EFAULT",
          sys(syscall(SYS_setrlimit, RLIMIT_NOFILE, NULL)) == -EFAULT);
    // Above fs.nr_open, which RLIM_INFINITY always is, even for root.
    check("an infinite hard RLIMIT_NOFILE is EPERM",
          set(RLIMIT_NOFILE, 100, RLIM_INFINITY) == -EPERM);
    check("prlimit64 on a missing process is ESRCH",
          pr(0x3ffffff0, RLIMIT_NOFILE, NULL, &rl) == -ESRCH);
    check("failed calls leave the limit",
          get(RLIMIT_NOFILE, &rl) == 0 && is(&rl, 100, max));
}

// A fork child starts with the parent's limits, and each changes its own.
// The child reports by exit status alone and never waits on the parent,
// which Anzu's fork keeps stopped until the child ends.
static void fork_child(rlim_t max) {
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        struct rlimit rl, want = {95, max};
        if (get(RLIMIT_NOFILE, &rl) != 0 || !is(&rl, 100, max)) _exit(1);
        if (set(RLIMIT_NOFILE, 90, max) != 0) _exit(2);
        if (pr(parent, RLIMIT_NOFILE, NULL, &rl) != 0 || !is(&rl, 100, max)) _exit(3);
        if (pr(parent, RLIMIT_NOFILE, &want, &rl) != 0 || !is(&rl, 100, max)) _exit(4);
        if (get(RLIMIT_NOFILE, &rl) != 0 || !is(&rl, 90, max)) _exit(5);
        _exit(0);
    }
    int status = -1;
    check("fork child", waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    check("the child sees the parent's limits", code != 1);
    check("the child's change stays in the child", code != 2 && code != 3 && code != 5);
    check("prlimit64 sets another process's limits", code == 0);
    struct rlimit rl;
    check("and the parent sees it", get(RLIMIT_NOFILE, &rl) == 0 && is(&rl, 95, max));
    set(RLIMIT_NOFILE, 100, max);
}

// Without CAP_SYS_RESOURCE a hard limit falls and never rises again.
static void unprivileged(rlim_t max) {
    int root = getuid() == 0;
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        if (root && (setgid(NOBODY) != 0 || setuid(NOBODY) != 0)) _exit(10);
        struct rlimit rl;
        if (set(RLIMIT_NOFILE, 50, 60) != 0) _exit(11);
        if (set(RLIMIT_NOFILE, 50, 61) != -EPERM) _exit(12);
        if (set(RLIMIT_NOFILE, 60, 60) != 0) _exit(13);
        if (set(RLIMIT_NOFILE, 61, 61) != -EPERM) _exit(14);
        if (set(RLIMIT_NOFILE, 40, 50) != 0) _exit(15);
        if (set(RLIMIT_NOFILE, 50, 60) != -EPERM) _exit(16);
        if (get(RLIMIT_NOFILE, &rl) != 0 || !is(&rl, 40, 50)) _exit(17);
        // A process with other ids is off limits, here root's.
        if (root && pr(parent, RLIMIT_NOFILE, NULL, &rl) != -EPERM) _exit(18);
        _exit(0);
    }
    check("unprivileged, a hard limit falls but does not rise", passed(pid));
    struct rlimit rl;
    check("the parent keeps its hard limit", get(RLIMIT_NOFILE, &rl) == 0 && is(&rl, 100, max));
}

static int opendir_fd(void) { return open("/", O_RDONLY | O_DIRECTORY); }

// RLIMIT_NOFILE bounds new descriptors, not the ones already open.
static void nofile(rlim_t max) {
    int keep = opendir_fd();
    if (keep < 0) {
        check("open", 0);
        return;
    }
    // keep is the lowest free descriptor, and the only one allowed.
    check("set the soft limit just above a descriptor", set(RLIMIT_NOFILE, keep + 1, max) == 0);
    close(keep);
    check("open takes the last free descriptor", opendir_fd() == keep);
    check("open is EMFILE", sys(opendir_fd()) == -EMFILE);
    check("dup is EMFILE", sys(dup(keep)) == -EMFILE);
    int p[2];
    check("pipe is EMFILE", sys(pipe(p)) == -EMFILE);
    check("socket is EMFILE", sys(socket(AF_UNIX, SOCK_STREAM, 0)) == -EMFILE);
    check("F_DUPFD from 0 is EMFILE", sys(fcntl(keep, F_DUPFD, 0)) == -EMFILE);
    check("F_DUPFD at the limit is EINVAL", sys(fcntl(keep, F_DUPFD, keep + 1)) == -EINVAL &&
                                                sys(fcntl(keep, F_DUPFD_CLOEXEC, keep + 1)) ==
                                                    -EINVAL);
    check("dup3 to the limit is EBADF", sys(dup3(keep, keep + 1, 0)) == -EBADF &&
                                            sys(dup3(keep, keep + 1, O_CLOEXEC)) == -EBADF);
    check("dup2 to the limit is EBADF", sys(dup2(keep, keep + 1)) == -EBADF);
    pid_t pid = fork();
    if (pid == 0) _exit(sys(opendir_fd()) == -EMFILE ? 0 : 1);
    check("a fork child has the same bound", passed(pid));
    check("lower the soft limit below an open descriptor", set(RLIMIT_NOFILE, keep, max) == 0);
    check("the descriptor stays open", fcntl(keep, F_GETFD) >= 0 && close(keep) == 0);
    check("and is not handed out again", sys(opendir_fd()) == -EMFILE);
    check("raise the soft limit again", set(RLIMIT_NOFILE, 100, max) == 0);
    int fd = opendir_fd();
    check("open works again", fd == keep);
    int high = sys(dup2(fd, 99));
    check("dup2 below the limit", high == 99);
    close(high);
    close(fd);
}

// A zero soft limit hands out no descriptor at all (fs/file.c alloc_fd: the
// first free slot is at or above the bound, so EMFILE), while calls that name
// a descriptor at or above the bound fail with EINVAL or EBADF first. The
// descriptor already open stays usable.
static void zero_limit(rlim_t max) {
    struct rlimit rl;
    int keep = opendir_fd();
    if (keep < 0) {
        check("open", 0);
        return;
    }
    check("set a zero soft limit", set(RLIMIT_NOFILE, 0, max) == 0 &&
                                        get(RLIMIT_NOFILE, &rl) == 0 && is(&rl, 0, max));
    check("the open descriptor stays open at zero", fcntl(keep, F_GETFD) >= 0);
    check("open at zero is EMFILE", sys(opendir_fd()) == -EMFILE);
    check("dup at zero is EMFILE", sys(dup(keep)) == -EMFILE);
    int p[2];
    check("pipe at zero is EMFILE", sys(pipe(p)) == -EMFILE);
    check("socket at zero is EMFILE", sys(socket(AF_UNIX, SOCK_STREAM, 0)) == -EMFILE);
    check("F_DUPFD at zero is EINVAL",
          sys(fcntl(keep, F_DUPFD, 0)) == -EINVAL &&
              sys(fcntl(keep, F_DUPFD_CLOEXEC, 0)) == -EINVAL);
    check("dup3 at zero is EBADF", sys(dup3(keep, 1, 0)) == -EBADF);
    check("dup2 at zero is EBADF", sys(dup2(keep, 1)) == -EBADF);
    check("raise the soft limit from zero", set(RLIMIT_NOFILE, 100, max) == 0);
    close(keep);
    check("open works after zero", opendir_fd() == keep);
    close(keep);
}

int main(void) {
    struct rlimit saved;
    if (get(RLIMIT_NOFILE, &saved) != 0 || saved.rlim_max < 128) {
        printf("RLIMIT_NOFILE hard limit below 128\n");
        return 1;
    }
    rlim_t max = saved.rlim_max;
    limits(max);
    fork_child(max);
    unprivileged(max);
    nofile(max);
    zero_limit(max);
    set(RLIMIT_NOFILE, saved.rlim_cur, max);
    return failures != 0;
}

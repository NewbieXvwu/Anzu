// SPDX-License-Identifier: GPL-3.0-or-later
// fcntl_locking(2), flock(2). The translated runner supplies an executable
// guest path for the helper so parent and child can run concurrently.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    failures += !ok;
}
static int set(int fd, int cmd, int kind, int start, int len) {
    struct flock l = {.l_type=kind, .l_start=start, .l_len=len};
    return fcntl(fd, cmd, &l);
}
static int owner(int fd, int pos) {
    struct flock l = {.l_type=F_WRLCK, .l_start=pos, .l_len=1};
    if (fcntl(fd, F_GETLK, &l)) return -2;
    return l.l_type == F_UNLCK ? 0 : l.l_pid;
}
static void send_byte(int fd, char c) {
    if (write(fd, &c, 1) != 1) _exit(3);
}
static char receive(int fd) {
    char c;
    if (read(fd, &c, 1) != 1) _exit(4);
    return c;
}
static void child(int fd, int in, int out) {
    int denied = set(fd, F_SETLK, F_WRLCK, 0, 1) < 0 &&
                 (errno == EAGAIN || errno == EACCES);
    send_byte(out, denied && !set(fd, F_SETLK, F_WRLCK, 5, 1));
    receive(in);
    send_byte(out, !set(fd, F_SETLKW, F_WRLCK, 0, 1));
    receive(in);
    int r = set(fd, F_SETLKW, F_WRLCK, 9, 1);
    send_byte(out, !r ? 1 : errno == EDEADLK ? 2 : 0);
    _exit(0);
}
static atomic_int done;
static pthread_t main_thread;
static void handler(int s) {}
static void *interrupt(void *unused) {
    while (!done) {
        usleep(10000);
        pthread_kill(main_thread, SIGUSR1);
    }
    return NULL;
}
int main(int argc, char **argv) {
    if (argc == 5 && !strcmp(argv[1], "child"))
        child(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
    char path[] = "locks-XXXXXX";
    int fd = mkstemp(path), other = open(path, O_RDWR), copy = dup(fd);
    int separate = open(path, O_RDWR);
    unlink(path);
    if (fd < 0 || other < 0 || copy < 0) return 1;
    struct flock relative = {.l_type=F_WRLCK, .l_whence=SEEK_CUR, .l_start=-2, .l_len=2};
    int cur = write(fd, "abcd", 4) == 4 && lseek(fd, 0, SEEK_CUR) == 4 && !fcntl(fd, F_OFD_SETLK, &relative);
    relative.l_type = F_RDLCK;
    relative.l_whence = SEEK_END;
    relative.l_start = -2;
    check("relative OFD conflict", cur &&
          !fcntl(other, F_OFD_GETLK, &relative) && relative.l_pid == -1 &&
          relative.l_type == F_WRLCK && relative.l_whence == SEEK_SET &&
          relative.l_start == 2 && relative.l_len == 2);
    if (set(fd, F_OFD_SETLK, F_UNLCK, 0, 0)) return 1;
    int got = !set(fd, F_SETLK, F_WRLCK, 4, -4);
    check("negative length", got && !set(fd, F_SETLK, F_UNLCK, 1, 2));
    int a[2], b[2];
    if (pipe(a) || pipe(b)) return 1;
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (!pid) {
        close(a[1]); close(b[0]);
        if (argc > 1 && !strcmp(argv[1], "--exec")) {
            char x[16], y[16], z[16];
            snprintf(x, sizeof x, "%d", fd);
            snprintf(y, sizeof y, "%d", a[0]);
            snprintf(z, sizeof z, "%d", b[1]);
            const char *helper = argc > 2 ? argv[2] : argv[0];
            execl(helper, helper, "child", x, y, z, NULL);
            _exit(5);
        }
        child(fd, a[0], b[1]);
    }
    close(a[0]); close(b[1]);
    check("child conflict", receive(b[0]));
    check("GETLK pid", owner(fd, 5) == pid);
    send_byte(a[1], 1);
    usleep(20000);
    close(copy);
    check("close releases POSIX locks", receive(b[0]) && owner(fd, 0) == pid);
    if (set(fd, F_SETLK, F_WRLCK, 9, 1)) return 1;
    send_byte(a[1], 1);
    int r = set(fd, F_SETLKW, F_WRLCK, 5, 1);
    int cycle = r < 0 && errno == EDEADLK;
    set(fd, F_SETLK, F_UNLCK, 0, 0);
    int reply = receive(b[0]), status;
    check("deadlock", (cycle && reply == 1) || (!r && reply == 2));
    check("exit releases locks", waitpid(pid, &status, 0) == pid && !status && owner(fd, 0) == 0);
    copy = dup(fd);
    int ofd = !set(fd, F_OFD_SETLK, F_WRLCK, 2, 0);
    close(separate);
    close(fd);
    check("OFD survives dup", ofd && owner(other, 2) == -1 &&
          !set(copy, F_OFD_SETLK, F_WRLCK, 2, 1));
    struct sigaction sa = {.sa_handler=handler};
    sigaction(SIGUSR1, &sa, NULL);
    pthread_t t;
    main_thread = pthread_self();
    if (pthread_create(&t, NULL, interrupt, NULL)) return 1;
    int interrupted = set(other, F_SETLKW, F_WRLCK, 2, 1) < 0 && errno == EINTR;
    done = 1;
    pthread_join(t, NULL);
    check("blocking lock interrupted", interrupted);
    check("independent flock", !flock(copy, LOCK_SH) && !flock(other, LOCK_SH) &&
          flock(copy, LOCK_EX|LOCK_NB) < 0 && errno == EWOULDBLOCK &&
          !flock(other, LOCK_UN) && !flock(copy, LOCK_EX|LOCK_NB));
    close(copy);
    check("last close", !flock(other, LOCK_EX|LOCK_NB) && owner(other, 2) == 0);
    return failures != 0;
}

// SPDX-License-Identifier: GPL-3.0-or-later
// fork(2), vfork(2), wait4(2): exercise a suspended parent without
// requiring it to run alongside its pre-exec child.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static volatile int marker;

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    failures += !ok;
}

static int reap(pid_t which, pid_t child, int code) {
    int status;
    return child > 0 && waitpid(which, &status, 0) == child &&
           WIFEXITED(status) && WEXITSTATUS(status) == code;
}

static int nested(int depth) {
    if (!depth) return 1;
    marker = depth;
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0) {
        int ok = getppid() == parent && marker == depth && nested(depth - 1);
        marker = -1;
        _exit(ok ? depth : 99);
    }
    return reap(child, child, depth) && marker == depth;
}

static void *worker(void *arg) {
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0)
        _exit(gettid() == getpid() && getppid() == parent ? 17 : 99);
    return reap(child, child, 17) ? arg : NULL;
}

int main(void) {
    check("nested parent, status and memory", nested(4));
    pthread_t thread;
    void *result = NULL;
    check("worker fork child is leader",
          pthread_create(&thread, NULL, worker, &thread) == 0 &&
          pthread_join(thread, &result) == 0 && result == &thread);

    char *args[] = {"missing", NULL};
    pid_t child = vfork();
    if (child == 0) {
        execve("/no-such-anzu-program", args, args + 1);
        _exit(errno == ENOENT ? 23 : 99);
    }
    check("vfork failed exec", reap(child, child, 23));
    // execve(2): pathname errors precede executable format checks.
    check("missing parent", execve("/missing/program", args, args + 1) == -1 && errno == ENOENT);
    check("empty path", execve("", args, args + 1) == -1 && errno == ENOENT);
    check("directory", execve("/etc", args, args + 1) == -1 && errno == EACCES);
    check("not executable", execve("/etc/greeting.txt", args, args + 1) == -1 && errno == EACCES);
    check("not a directory", execve("/etc/greeting.txt/x", args, args + 1) == -1 && errno == ENOTDIR);
    check("link cycle", execve("/etc/loop", args, args + 1) == -1 && errno == ELOOP);
    const char script[] = "#!/no-such-interpreter\n";
    int fd = open("/forks-script", O_CREAT | O_WRONLY | O_EXCL, 0755);
    if (fd < 0 || write(fd, script, sizeof(script) - 1) != sizeof(script) - 1 || close(fd)) return 1;
    check("missing interpreter", execve("/forks-script", args, args + 1) == -1 && errno == ENOENT);
    unlink("/forks-script");

    pid_t first = fork();
    if (first == 0) _exit(31);
    pid_t second = fork();
    if (second == 0) _exit(32);
    check("distinct unreaped children", first > 0 && second > 0 && first != second);
    check("reap second first", reap(second, second, 32));
    check("wait any remaining child", reap(-1, first, 31));
    check("no children left", waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
    return failures != 0;
}

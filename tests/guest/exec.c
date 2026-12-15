// SPDX-License-Identifier: GPL-3.0-or-later
// execve from a second thread while others spin, block in read and wait
// on a futex: the new program keeps the process id, the descriptors that
// are not close-on-exec, ignored signals and the signal mask, and starts
// with one thread and caught signals at their default action.
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

static char *self;
static atomic_int started;
static int pipe_fds[2];

static void check(const char *what, int ok) { printf("%s: %s\n", what, ok ? "ok" : "FAILED"); }

static void on_usr1(int s) { (void)s; }

static void *spin(void *p) {
    (void)p;
    started++;
    for (volatile unsigned long n = 0;; n++) {
    }
    return NULL;
}

static void *block(void *p) {
    (void)p;
    started++;
    char c;
    if (read(pipe_fds[0], &c, 1) < 0) {
        return NULL;
    }
    return NULL;
}

static void *run_exec(void *p) {
    (void)p;
    while (started < 2) {
        usleep(1000);
    }
    usleep(20000);
    char pid[32];
    snprintf(pid, sizeof pid, "EXEC_PID=%d", getpid());
    char *argv[] = {self, "child", NULL};
    char *envp[] = {pid, NULL};
    execve(self, argv, envp);
    printf("execve: %s\n", strerror(errno));
    exit(1);
}

static int child(void) {
    const char *want = getenv("EXEC_PID");
    check("same process id", want && atoi(want) == getpid());
    check("the thread id is the process id", gettid() == getpid());
    check("descriptor kept", fcntl(10, F_GETFD) == 0);
    errno = 0;
    check("close-on-exec descriptor closed", fcntl(11, F_GETFD) == -1 && errno == EBADF);
    struct sigaction sa;
    sigaction(SIGUSR1, NULL, &sa);
    check("caught signal back to default", sa.sa_handler == SIG_DFL);
    sigaction(SIGUSR2, NULL, &sa);
    check("ignored signal stays ignored", sa.sa_handler == SIG_IGN);
    sigset_t mask;
    sigprocmask(SIG_SETMASK, NULL, &mask);
    check("signal mask kept", sigismember(&mask, SIGHUP) == 1);
    return 0;
}

// A child which has already execed runs on its own thread. Keep its
// sibling alive across a second exec and check both status and EOF.
static int late_exec(void) {
    int gate[2], life[2], status;
    if (pipe(gate)) return 1;
    pid_t sibling = fork();
    if (!sibling) {
        char fd[24];
        close(gate[1]);
        snprintf(fd, sizeof fd, "%d", gate[0]);
        execl(self, self, "sibling", fd, NULL);
        _exit(2);
    }
    if (sibling < 0 || pipe(life)) return 1;
    close(gate[0]);
    pid_t child_pid = fork();
    if (!child_pid) {
        close(gate[1]);
        close(life[0]);
        execl(self, self, "again", NULL);
        _exit(3);
    }
    close(life[1]);
    char byte;
    if (child_pid < 0 || waitpid(child_pid, &status, 0) != child_pid ||
        !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL ||
        waitpid(child_pid, NULL, WNOHANG) != -1 || errno != ECHILD ||
        read(life[0], &byte, 1) != 0) return 1;
    if (write(gate[1], "x", 1) != 1 || waitpid(sibling, &status, 0) != sibling ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 23) return 1;
    puts("late exec contained: ok");
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    self = argv[0];
    if (argc == 2 && !strcmp(argv[1], "late")) return late_exec();
    if (argc == 3 && !strcmp(argv[1], "sibling")) {
        char byte;
        return read(atoi(argv[2]), &byte, 1) == 1 && byte == 'x' ? 23 : 4;
    }
    if (argc == 2 && !strcmp(argv[1], "again")) {
        execl("/data/local/tmp/no-such-file", self, NULL);
        if (errno != ENOENT) return 5;
        execl(self, self, "late-target", NULL);
        return 6;
    }
    if (argc == 2 && !strcmp(argv[1], "late-target")) return 7;
    if (argc == 2 && strcmp(argv[1], "child") == 0) {
        return child();
    }
    char *none[] = {"missing", NULL};
    errno = 0;
    check("execve of a missing file fails",
          execve("/data/local/tmp/missing", none, none) == -1 && errno == ENOENT);

    int fd = open("/dev/null", O_RDONLY);
    dup2(fd, 10);
    dup3(fd, 11, O_CLOEXEC);
    close(fd);
    signal(SIGUSR1, on_usr1);
    signal(SIGUSR2, SIG_IGN);
    sigset_t hup;
    sigemptyset(&hup);
    sigaddset(&hup, SIGHUP);
    pthread_sigmask(SIG_BLOCK, &hup, NULL);
    if (pipe(pipe_fds) != 0) {
        return 1;
    }

    pthread_t t;
    pthread_create(&t, NULL, spin, NULL);
    pthread_create(&t, NULL, block, NULL);
    pthread_create(&t, NULL, run_exec, NULL);
    // The main thread waits on a futex until the execve ends it.
    pthread_join(t, NULL);
    printf("pthread_join returned\n");
    return 1;
}

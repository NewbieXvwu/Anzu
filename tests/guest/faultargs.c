// SPDX-License-Identifier: GPL-3.0-or-later
// EFAULT from guest pointers nested in system call arguments: execve(2)'s
// argument and environment arrays and the strings in them. Runs as root
// (qemu.sh runs it under sudo, check.sh with --uid 0), in a writable root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int failures;
static volatile int marker = 42;

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

#define FAULT(call) ((call) == -1 && errno == EFAULT)

static int pipefd[2];

static void *waiter(void *arg) {
    char c;
    return read(pipefd[0], &c, 1) == 1 ? arg : NULL;
}

// execve(2): a bad argv or envp array, or a bad string in one, is EFAULT,
// with the calling process, its other threads included, unchanged.
static void exec_checks(char *bad) {
    static const char script[] = "/faultargs-script";
    static const char text[] = "#!/no-such-interpreter\n";
    int fd = open(script, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (fd < 0 || write(fd, text, sizeof(text) - 1) != sizeof(text) - 1 || close(fd)) {
        check("execve script", 0);
        return;
    }
    pthread_t thread;
    if (pipe(pipefd) || pthread_create(&thread, NULL, waiter, &thread)) {
        check("execve thread", 0);
        return;
    }
    char *good[] = {"faultargs", NULL};
    char *bad_string[] = {"faultargs", bad, NULL};
    check("execve path", FAULT(execve(bad, good, good + 1)));
    check("execve argv array", FAULT(execve(script, (char **)bad, good + 1)));
    check("execve argv string", FAULT(execve(script, bad_string, good + 1)));
    // A string running into the inaccessible page without a NUL.
    memset(bad - 4, 'x', 4);
    char *split_string[] = {"faultargs", bad - 4, NULL};
    check("execve argv split string", FAULT(execve(script, split_string, good + 1)));
    // An array whose terminating NULL would be on the inaccessible page.
    char **split_array = (char **)(bad - 2 * sizeof(char *));
    split_array[0] = "faultargs";
    split_array[1] = "more";
    check("execve argv split array", FAULT(execve(script, split_array, good + 1)));
    check("execve envp array", FAULT(execve(script, good, (char **)bad)));
    check("execve envp string", FAULT(execve(script, good, bad_string + 1)));
    check("execve envp split array", FAULT(execve(script, good, split_array)));
    check("execveat argv array",
          FAULT(syscall(SYS_execveat, AT_FDCWD, script, bad, good + 1, 0)));
    check("execveat envp string",
          FAULT(syscall(SYS_execveat, AT_FDCWD, script, good, bad_string + 1, 0)));
    // The same call with good arguments gets past them, to the script's
    // missing interpreter.
    check("execve good arguments", execve(script, good, good + 1) == -1 && errno == ENOENT);
    void *result = NULL;
    check("execve leaves the process unchanged",
          marker == 42 && write(pipefd[1], "x", 1) == 1 &&
          pthread_join(thread, &result) == 0 && result == &thread);
    close(pipefd[0]);
    close(pipefd[1]);
    // The script is tracked in tests/guest/root and check.sh runs against that
    // directory, so leave it in place: the test wrote the same bytes back.
}

int main(void) {
    const size_t page = 16384;
    char *p = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    // An inaccessible page rather than an unmapped one, which later mappings
    // (a thread's stack, or the runtime's own memory) could reuse.
    if (p == MAP_FAILED || mprotect(p + page, page, PROT_NONE)) return 2;
    char *bad = p + page;
    exec_checks(bad);
    return failures != 0;
}

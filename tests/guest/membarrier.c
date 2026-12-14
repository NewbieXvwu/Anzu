// SPDX-License-Identifier: GPL-3.0-or-later
// membarrier(2) fork semantics: a child starts unregistered (matching Linux's
// mm_init clearing mm->membarrier_state), so PRIVATE_EXPEDITED returns EPERM
// until the child registers again. Kept out of qemu-user's default list
// because qemu-user's syscall passthrough behaves differently across fork.

#include <errno.h>
#include <linux/membarrier.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static long sys_membarrier(int cmd, unsigned int flags, int cpu_id) {
    long r = syscall(SYS_membarrier, cmd, flags, cpu_id);
    return r < 0 ? -errno : r;
}

int main(void) {
    check("PRIVATE_EXPEDITED before REGISTER is EPERM",
          sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == -EPERM);
    check("REGISTER_PRIVATE_EXPEDITED succeeds",
          sys_membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0) == 0);
    check("PRIVATE_EXPEDITED after REGISTER succeeds",
          sys_membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0) == 0);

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

    return failures;
}

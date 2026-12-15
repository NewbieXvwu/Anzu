// SPDX-License-Identifier: GPL-3.0-or-later
// set_robust_list and get_robust_list: their checks, the list the kernel
// walks when a thread exits, and the state fork does not copy and execve
// clears (man 2 set_robust_list, man 2 get_robust_list). qemu-user answers
// both calls with ENOSYS, so this runs on a Linux kernel and translated.
// The execve case runs the program again through argv[0], so it needs a
// runner that passes a path the guest can execute.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static long set_list(void *head, size_t len) { return syscall(SYS_set_robust_list, head, len); }

static long get_list(long pid, void **head, size_t *len) {
    return syscall(SYS_get_robust_list, pid, head, len);
}

static struct robust_list_head parent_head;
static struct robust_list_head child_head;

// One robust futex: the list links it through `list`, the kernel finds the
// lock word at `futex_offset` from it.
struct lock {
    struct robust_list list;
    uint32_t word;
};

struct holder {
    struct robust_list_head head;
    struct lock held;
    struct lock pending;
    struct lock other;
    pid_t tid;
};

// Takes three locks: one on the list, one only in list_op_pending, and one
// on the list whose word names another thread. Then exits holding them.
static void *hold_and_exit(void *arg) {
    struct holder *h = arg;
    h->tid = gettid();
    h->head.list.next = &h->held.list;
    h->held.list.next = &h->other.list;
    h->other.list.next = &h->head.list;
    h->head.futex_offset = offsetof(struct lock, word) - offsetof(struct lock, list);
    h->head.list_op_pending = &h->pending.list;
    h->held.word = (uint32_t)h->tid | FUTEX_WAITERS;
    h->pending.word = (uint32_t)h->tid;
    h->other.word = 1;
    if (set_list(&h->head, sizeof h->head) != 0) h->tid = -1;
    return NULL;
}

static int exec_child(void) {
    void *head = (void *)1;
    size_t len = 0;
    check("robust_list cleared by execve",
          get_list(0, &head, &len) == 0 && head == NULL && len == sizeof(struct robust_list_head));
    return failures;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 2 && strcmp(argv[1], "exec-child") == 0) return exec_child();

    // kernel/futex/syscalls.c: a length other than the structure's is EINVAL.
    errno = 0;
    check("set_robust_list wrong size gives EINVAL",
          set_list(&parent_head, sizeof parent_head - 1) == -1 && errno == EINVAL);
    void *head = (void *)1;
    size_t len = 0;
    check("set_robust_list and get_robust_list",
          set_list(&parent_head, sizeof parent_head) == 0 && get_list(0, &head, &len) == 0 &&
              head == &parent_head && len == sizeof parent_head);
    head = (void *)1;
    check("get_robust_list by own tid",
          get_list(gettid(), &head, &len) == 0 && head == &parent_head);
    errno = 0;
    check("get_robust_list unknown pid gives ESRCH",
          get_list(-1, &head, &len) == -1 && errno == ESRCH);

    // kernel/fork.c: a fork child starts without a list.
    pid_t pid = fork();
    if (pid == 0) {
        void *h = (void *)1;
        size_t l = 0;
        int ok = get_list(0, &h, &l) == 0 && h == NULL && l == sizeof child_head &&
                 set_list(&child_head, sizeof child_head) == 0 && get_list(0, &h, &l) == 0 &&
                 h == &child_head;
        _exit(ok ? 0 : 1);
    }
    int st = 0;
    check("robust_list not inherited across fork",
          pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0 &&
              get_list(0, &head, &len) == 0 && head == &parent_head);

    // kernel/futex/core.c: when a thread exits, each lock word on its list
    // and in list_op_pending that names it becomes FUTEX_OWNER_DIED, keeping
    // only FUTEX_WAITERS; a word naming another thread is left alone.
    struct holder h = {0};
    pthread_t t;
    int made = pthread_create(&t, NULL, hold_and_exit, &h) == 0 && pthread_join(t, NULL) == 0;
    check("exit marks held robust lock owner died",
          made && h.tid > 0 &&
              h.held.word == (FUTEX_OWNER_DIED | FUTEX_WAITERS));
    check("exit marks pending robust lock owner died",
          made && h.pending.word == FUTEX_OWNER_DIED);
    check("exit leaves other owner's robust lock", made && h.other.word == 1);

    // fs/exec.c: execve drops the list.
    fflush(stdout);
    char *args[] = {argv[0], "exec-child", NULL};
    char *envp[] = {NULL};
    execve(argv[0], args, envp);
    check("execve", 0);
    return 1;
}

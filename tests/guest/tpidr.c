// SPDX-License-Identifier: GPL-3.0-or-later
// Thread-pointer survival across signals, synchronous faults, futex waits,
// clone(CLONE_THREAD) with and without CLONE_SETTLS, fork stops, and
// unhandled faults in child processes.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CLONE_VM 0x100
#define CLONE_FS 0x200
#define CLONE_FILES 0x400
#define CLONE_SIGHAND 0x800
#define CLONE_THREAD 0x10000
#define CLONE_SYSVSEM 0x40000
#define CLONE_SETTLS 0x80000
#define CLONE_CHILD_CLEARTID 0x200000

#define P 16384

long raw_clone(unsigned long, void *, int *, void *, int *, void (*)(void *), void *);
__asm__(
    ".text\n"
    ".globl raw_clone\n"
    "raw_clone:\n"
    "  stp x5, x6, [x1, #-16]!\n"
    "  mov x8, #220\n"
    "  svc #0\n"
    "  cbz x0, 1f\n"
    "  ret\n"
    "1:\n"
    "  ldp x1, x0, [sp], #16\n"
    "  blr x1\n"
    "  mov x0, #0\n"
    "  mov x8, #93\n"
    "  svc #0\n"
    "  brk #0\n");

static inline uint64_t read_tp(void) {
    uint64_t tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return tp;
}

static long raw_sys4(long nr, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}

static int failures;
static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static void pause_ms(int ms) {
    struct timespec ts = {0, (long)ms * 1000000L};
    nanosleep(&ts, NULL);
}

static int wait_cleared(volatile atomic_int *ctid) {
    for (int i = 0; i < 5000 && atomic_load(ctid) != 0; i++) {
        pause_ms(1);
    }
    return atomic_load(ctid) == 0;
}

static uint64_t tls_sig[16];
static uint64_t tls_fault[16];
static uint64_t tls_futex[16];
static uint64_t tls_fork[16];

static atomic_uint_fast64_t expected_sig_tp;
static atomic_int sig_ready, sig_done, sig_mismatch, sig_handler_ok, sig_after_ok;
static atomic_int sig_tid;

static void on_usr1(int sig) {
    (void)sig;
    if (read_tp() == atomic_load(&expected_sig_tp)) {
        atomic_store(&sig_handler_ok, 1);
    }
    atomic_store(&sig_done, 1);
}

static void spin_signal_fn(void *arg) {
    (void)arg;
    uint64_t want = (uint64_t)tls_sig;
    atomic_store(&sig_tid, (int)raw_sys4(SYS_gettid, 0, 0, 0, 0));
    atomic_store(&sig_ready, 1);
    while (!atomic_load(&sig_done)) {
        if (read_tp() != want) {
            atomic_store(&sig_mismatch, 1);
        }
    }
    if (read_tp() == want) {
        atomic_store(&sig_after_ok, 1);
    }
}

static uint64_t expected_inherit_tp;
static atomic_int inherit_ok;

static void inherit_fn(void *arg) {
    (void)arg;
    if (read_tp() == expected_inherit_tp) {
        atomic_store(&inherit_ok, 1);
    }
}

static char *volatile fault_page;
static atomic_int segv_handler_ok, segv_after_ok;

static void on_segv(int sig, siginfo_t *info, void *uc) {
    (void)sig;
    (void)info;
    (void)uc;
    if (read_tp() == (uint64_t)tls_fault) {
        atomic_store(&segv_handler_ok, 1);
    }
    raw_sys4(SYS_mprotect, (long)fault_page, P, PROT_READ | PROT_WRITE, 0);
}

static void fault_fn(void *arg) {
    (void)arg;
    volatile int *p = (volatile int *)fault_page;
    (void)*p;
    if (read_tp() == (uint64_t)tls_fault && *p == 0) {
        atomic_store(&segv_after_ok, 1);
    }
}

static atomic_int futex_word;
static atomic_int futex_tid, futex_after_ok;

static void futex_fn(void *arg) {
    (void)arg;
    atomic_store(&futex_tid, (int)raw_sys4(SYS_gettid, 0, 0, 0, 0));
    while (!atomic_load(&sig_done)) {
        long r = raw_sys4(SYS_futex, (long)&futex_word, FUTEX_WAIT_PRIVATE, 0, 0);
        if (r == -EINTR) {
            break;
        }
    }
    if (read_tp() == (uint64_t)tls_futex) {
        atomic_store(&futex_after_ok, 1);
    }
}

static atomic_int fork_spin_count, fork_spin_stop, fork_spin_mismatch;

static void fork_spin_fn(void *arg) {
    (void)arg;
    uint64_t want = (uint64_t)tls_fork;
    while (!atomic_load(&fork_spin_stop)) {
        if (read_tp() != want) {
            atomic_store(&fork_spin_mismatch, 1);
        }
        atomic_fetch_add(&fork_spin_count, 1);
    }
}

int main(void) {
    const size_t size = 256 << 10;
    char *stack = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) return 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);

    // 1. Signal interrupting guest code preserves custom tpidr_el0.
    atomic_store(&expected_sig_tp, (uint64_t)tls_sig);
    atomic_int ctid = -1;
    unsigned long flags_tls = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                              CLONE_SYSVSEM | CLONE_SETTLS | CLONE_CHILD_CLEARTID;
    long t1 = raw_clone(flags_tls, stack + size, NULL, tls_sig, (int *)&ctid, spin_signal_fn, NULL);
    for (int i = 0; i < 5000 && !atomic_load(&sig_ready); i++) pause_ms(1);
    pause_ms(5);
    int tid1 = atomic_load(&sig_tid);
    if (t1 > 0 && tid1 > 0) {
        tgkill(getpid(), tid1, SIGUSR1);
    }
    int done1 = wait_cleared(&ctid);
    check("signal in guest code preserves custom tpidr_el0",
          done1 && atomic_load(&sig_handler_ok) && !atomic_load(&sig_mismatch) &&
              atomic_load(&sig_after_ok));

    // 2. clone(CLONE_THREAD) without CLONE_SETTLS inherits caller tpidr_el0.
    expected_inherit_tp = read_tp();
    ctid = -1;
    unsigned long flags_inherit = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                                  CLONE_SYSVSEM | CLONE_CHILD_CLEARTID;
    raw_clone(flags_inherit, stack + size, NULL, NULL, (int *)&ctid, inherit_fn, NULL);
    int done2 = wait_cleared(&ctid);
    check("clone without CLONE_SETTLS inherits tpidr_el0", done2 && atomic_load(&inherit_ok));

    // 3. Synchronous SIGSEGV handled by guest preserves custom tpidr_el0.
    fault_page = mmap(NULL, P, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fault_page == MAP_FAILED) return 1;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    ctid = -1;
    raw_clone(flags_tls, stack + size, NULL, tls_fault, (int *)&ctid, fault_fn, NULL);
    int done3 = wait_cleared(&ctid);
    check("fault in guest code preserves custom tpidr_el0",
          done3 && atomic_load(&segv_handler_ok) && atomic_load(&segv_after_ok));
    signal(SIGSEGV, SIG_DFL);

    // 4. futex wait interrupted by tgkill preserves custom tpidr_el0.
    atomic_store(&expected_sig_tp, (uint64_t)tls_futex);
    atomic_store(&sig_handler_ok, 0);
    atomic_store(&sig_done, 0);
    ctid = -1;
    raw_clone(flags_tls, stack + size, NULL, tls_futex, (int *)&ctid, futex_fn, NULL);
    for (int i = 0; i < 5000 && atomic_load(&futex_tid) == 0; i++) pause_ms(1);
    pause_ms(10);
    int tid4 = atomic_load(&futex_tid);
    for (int i = 0; i < 100 && atomic_load(&ctid) != 0; i++) {
        if (tid4 > 0) tgkill(getpid(), tid4, SIGUSR1);
        pause_ms(5);
    }
    int done4 = wait_cleared(&ctid);
    check("futex wait interrupted by signal preserves tpidr_el0",
          done4 && atomic_load(&sig_handler_ok) && atomic_load(&futex_after_ok));

    // 5. fork beside guest loop preserves tpidr_el0 across pause and resume.
    uint64_t main_tp = read_tp();
    ctid = -1;
    raw_clone(flags_tls, stack + size, NULL, tls_fork, (int *)&ctid, fork_spin_fn, NULL);
    for (int i = 0; i < 5000 && atomic_load(&fork_spin_count) < 1000; i++) pause_ms(1);
    pid_t pid = fork();
    if (pid == 0) {
        pause_ms(20);
        _exit(read_tp() == main_tp ? 0 : 1);
    }
    int st = 0;
    pid_t w = waitpid(pid, &st, 0);
    atomic_store(&fork_spin_stop, 1);
    int done5 = wait_cleared(&ctid);
    check("fork pause and resume preserve tpidr_el0",
          done5 && w == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0 &&
              read_tp() == main_tp && !atomic_load(&fork_spin_mismatch));

    // 6. Unhandled synchronous SIGSEGV in fork child ends child cleanly.
    mprotect(fault_page, P, PROT_NONE);
    pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        *(volatile int *)fault_page = 1;
        _exit(1);
    }
    st = 0;
    w = waitpid(pid, &st, 0);
    check("unhandled SIGSEGV in child ends cleanly",
          w == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);

    return failures;
}

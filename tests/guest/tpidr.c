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

// A timed-out wait leaves a live thread on the shared stack with ctid still
// armed for CLONE_CHILD_CLEARTID. End the whole test at once so no later
// clone can run on that thread's stack.
static void fail(const char *what, const char *why) {
    printf("%s: FAIL (%s)\n", what, why);
    fflush(stdout);
    _exit(1);
}

static void wait_started(const char *what, volatile atomic_int *value, const char *why) {
    for (int i = 0; i < 5000 && atomic_load(value) == 0; i++) {
        pause_ms(1);
    }
    if (atomic_load(value) == 0) {
        fail(what, why);
    }
}

static void wait_thread_exit(const char *what, volatile atomic_int *ctid) {
    if (!wait_cleared(ctid)) {
        fail(what, "thread did not exit");
    }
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
static atomic_int fork_check_req, fork_check_ack;

static void fork_spin_fn(void *arg) {
    (void)arg;
    uint64_t want = (uint64_t)tls_fork;
    while (!atomic_load(&fork_spin_stop)) {
        // Sample the post-wait request before reading TP. Only an iteration
        // that saw the request acknowledges below, after its TP check, so an
        // increment before the pause cannot stand in for the post-resume check.
        int check_req = atomic_load(&fork_check_req);
        __asm__ volatile("" ::: "memory");  // keep read_tp() after the sample
        if (read_tp() != want) {
            atomic_store(&fork_spin_mismatch, 1);
        }
        if (check_req) {
            atomic_fetch_add(&fork_check_ack, 1);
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
    const char *signal_what = "signal in guest code preserves custom tpidr_el0";
    atomic_store(&expected_sig_tp, (uint64_t)tls_sig);
    atomic_int ctid = -1;
    unsigned long flags_tls = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                              CLONE_SYSVSEM | CLONE_SETTLS | CLONE_CHILD_CLEARTID;
    long t1 = raw_clone(flags_tls, stack + size, NULL, tls_sig, (int *)&ctid, spin_signal_fn, NULL);
    if (t1 <= 0) fail(signal_what, "clone failed");
    wait_started(signal_what, &sig_ready, "worker did not start");
    pause_ms(5);
    int tid1 = atomic_load(&sig_tid);
    if (tid1 <= 0) fail(signal_what, "worker has no thread id");
    if (tgkill(getpid(), tid1, SIGUSR1) != 0) fail(signal_what, "tgkill failed");
    wait_thread_exit(signal_what, &ctid);
    check(signal_what, atomic_load(&sig_handler_ok) && !atomic_load(&sig_mismatch) &&
                           atomic_load(&sig_after_ok));

    // 2. clone(CLONE_THREAD) without CLONE_SETTLS inherits caller tpidr_el0.
    const char *inherit_what = "clone without CLONE_SETTLS inherits tpidr_el0";
    expected_inherit_tp = read_tp();
    ctid = -1;
    unsigned long flags_inherit = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                                  CLONE_SYSVSEM | CLONE_CHILD_CLEARTID;
    long t2 = raw_clone(flags_inherit, stack + size, NULL, NULL, (int *)&ctid, inherit_fn, NULL);
    if (t2 <= 0) fail(inherit_what, "clone failed");
    wait_thread_exit(inherit_what, &ctid);
    check(inherit_what, atomic_load(&inherit_ok));

    // 3. Synchronous SIGSEGV handled by guest preserves custom tpidr_el0.
    const char *fault_what = "fault in guest code preserves custom tpidr_el0";
    fault_page = mmap(NULL, P, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fault_page == MAP_FAILED) return 1;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    ctid = -1;
    long t3 = raw_clone(flags_tls, stack + size, NULL, tls_fault, (int *)&ctid, fault_fn, NULL);
    if (t3 <= 0) fail(fault_what, "clone failed");
    wait_thread_exit(fault_what, &ctid);
    check(fault_what, atomic_load(&segv_handler_ok) && atomic_load(&segv_after_ok));
    signal(SIGSEGV, SIG_DFL);

    // 4. futex wait interrupted by tgkill preserves custom tpidr_el0.
    const char *futex_what = "futex wait interrupted by signal preserves tpidr_el0";
    atomic_store(&expected_sig_tp, (uint64_t)tls_futex);
    atomic_store(&sig_handler_ok, 0);
    atomic_store(&sig_done, 0);
    ctid = -1;
    long t4 = raw_clone(flags_tls, stack + size, NULL, tls_futex, (int *)&ctid, futex_fn, NULL);
    if (t4 <= 0) fail(futex_what, "clone failed");
    wait_started(futex_what, &futex_tid, "worker did not start");
    pause_ms(10);
    int tid4 = atomic_load(&futex_tid);
    for (int i = 0; i < 100 && atomic_load(&ctid) != 0; i++) {
        tgkill(getpid(), tid4, SIGUSR1);
        pause_ms(5);
    }
    wait_thread_exit(futex_what, &ctid);
    check(futex_what, atomic_load(&sig_handler_ok) && atomic_load(&futex_after_ok));

    // 5. fork beside guest loop preserves tpidr_el0 across pause and resume.
    const char *fork_what = "fork pause and resume preserve tpidr_el0";
    uint64_t main_tp = read_tp();
    ctid = -1;
    long t5 = raw_clone(flags_tls, stack + size, NULL, tls_fork, (int *)&ctid, fork_spin_fn, NULL);
    if (t5 <= 0) fail(fork_what, "clone failed");
    for (int i = 0; i < 5000 && atomic_load(&fork_spin_count) < 1000; i++) pause_ms(1);
    int before = atomic_load(&fork_spin_count);
    if (before < 1000) fail(fork_what, "worker did not make progress before fork");
    pid_t pid = fork();
    if (pid == 0) {
        pause_ms(20);
        _exit(read_tp() == main_tp ? 0 : 1);
    }
    int st = -1;
    pid_t w = pid > 0 ? waitpid(pid, &st, 0) : -1;
    // Require an iteration whose TP check starts after waitpid returned: the
    // worker samples the request before reading TP and acknowledges after the
    // check, so an iteration that finished before the pause cannot pass it.
    atomic_store(&fork_check_req, 1);
    for (int i = 0; i < 5000 && atomic_load(&fork_check_ack) == 0; i++) {
        pause_ms(1);
    }
    if (atomic_load(&fork_check_ack) == 0) {
        fail(fork_what, "worker did not check tpidr_el0 after waitpid");
    }
    if (atomic_load(&fork_spin_mismatch)) {
        fail(fork_what, "tpidr_el0 mismatch in fork worker");
    }
    int after = atomic_load(&fork_spin_count);
    for (int i = 0; i < 5000 && after <= before; i++) {
        pause_ms(1);
        after = atomic_load(&fork_spin_count);
    }
    atomic_store(&fork_spin_stop, 1);
    wait_thread_exit(fork_what, &ctid);
    check(fork_what,
          pid > 0 && w == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0 && after > before &&
              read_tp() == main_tp && !atomic_load(&fork_spin_mismatch));

    // 6. Unhandled synchronous SIGSEGV in fork child ends child cleanly.
    const char *segv_what = "unhandled SIGSEGV in child ends cleanly";
    mprotect(fault_page, P, PROT_NONE);
    pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        *(volatile int *)fault_page = 1;
        _exit(1);
    }
    st = -1;
    w = pid > 0 ? waitpid(pid, &st, 0) : -1;
    check(segv_what, pid > 0 && w == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);

    return failures;
}

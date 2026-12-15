// SPDX-License-Identifier: GPL-3.0-or-later
// Guest threads started with a raw clone(CLONE_THREAD), as bionic's
// pthread_create does, but without the futex calls pthread_create makes:
// thread ids, the thread pointer, CLONE_PARENT_SETTID and
// CLONE_CHILD_CLEARTID, two threads blocked in the runtime at once, tkill
// to the calling thread, tgkill to another thread (blocked in the runtime,
// and running guest code), exit of one thread, and the scheduling queries
// ART makes when it dumps its threads.
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

// raw_clone(flags, stack, ptid, tls, ctid, fn, arg): fn(arg) runs on the
// new thread, which then calls exit(0); the caller gets the thread id.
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

static long sys(long nr, long a, long b, long c) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

// Written only by the threads, through raw system calls: they have no
// bionic thread of their own.
struct seen {
    volatile long tid;
    volatile uint64_t tp;
    volatile long got;
    volatile long tkill;
    char byte;
    int fd;
};

static volatile int caught_by;

static void on_usr1(int sig) {
    (void)sig;
    caught_by = (int)sys(SYS_gettid, 0, 0, 0);
}

static volatile int usr2_by;

static void on_usr2(int sig) {
    (void)sig;
    usr2_by = (int)sys(SYS_gettid, 0, 0, 0);
}

// Waits in read until another thread's signal interrupts it.
static void blocked(void *arg) {
    struct seen *s = arg;
    s->tid = sys(SYS_gettid, 0, 0, 0);
    s->got = sys(SYS_read, s->fd, (long)&s->byte, 1);
}

// Runs guest code until another thread's signal arrives.
static void spinning(void *arg) {
    struct seen *s = arg;
    s->tid = sys(SYS_gettid, 0, 0, 0);
    while (usr2_by != s->tid) {
    }
    s->got = 1;
}

static void body(void *arg) {
    struct seen *s = arg;
    s->tid = sys(SYS_gettid, 0, 0, 0);
    uint64_t tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    s->tp = tp;
    // Blocks in the runtime until the first thread writes.
    s->got = sys(SYS_read, s->fd, (long)&s->byte, 1);
    s->tkill = sys(SYS_tkill, s->tid, SIGUSR1, 0);
}

static int wait_for(volatile long *v) {
    for (int i = 0; i < 5000 && *v == 0; i++) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    return *v != 0;
}

static int wait_cleared(volatile int *ctid) {
    for (int i = 0; i < 5000 && *ctid != 0; i++) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }
    return *ctid == 0;
}

int main(void) {
    const size_t size = 256 << 10;
    char *stack = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check("stack", stack != MAP_FAILED);
    int p[2];
    check("pipe", pipe(p) == 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);

    static uint64_t tls[8];
    static struct seen s;
    s.fd = p[0];
    int ptid = 0;
    volatile int ctid = -1;
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                          CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID |
                          CLONE_CHILD_CLEARTID;
    long tid = raw_clone(flags, stack + size, &ptid, tls, (int *)&ctid, body, &s);
    check("clone returns a thread id", tid > 0);
    check("CLONE_PARENT_SETTID", ptid == tid);
    // Two threads in the runtime at once: this one sleeps while the new
    // one waits in read.
    struct timespec ts = {0, 20000000};
    nanosleep(&ts, NULL);
    check("the thread runs while this one sleeps", s.tid == tid);
    check("the thread has its own thread id", tid != gettid() && getpid() == gettid());
    check("CLONE_SETTLS", s.tp == (uint64_t)tls);
    check("write wakes the reader", write(p[1], "x", 1) == 1);
    check("CLONE_CHILD_CLEARTID", wait_cleared(&ctid));
    check("read in the thread", s.got == 1 && s.byte == 'x');
    check("tkill to itself", s.tkill == 0 && caught_by == tid);

    // tgkill to a thread blocked in the runtime: its read fails with EINTR
    // (no SA_RESTART) once its handler has run.
    sa.sa_handler = on_usr2;
    sigaction(SIGUSR2, &sa, NULL);
    static struct seen b;
    int p2[2];
    check("second pipe", pipe(p2) == 0);
    b.fd = p2[0];
    ctid = -1;
    long t2 = raw_clone(flags, stack + size, &ptid, tls, (int *)&ctid, blocked, &b);
    check("second thread", t2 > 0 && wait_for(&b.tid));

    // An ordinary thread, as ART's thread dump asks about it: the raw
    // getpriority(2) returns 20 minus nice (nice 0), sched_getparam(2)
    // succeeds with priority 0 under SCHED_OTHER. Ids above PID_MAX_LIMIT
    // name no thread.
    const long missing = 0x3fffffff;
    struct sched_param sp = {.sched_priority = -1};
    check("getpriority of the caller", sys(SYS_getpriority, PRIO_PROCESS, 0, 0) == 20);
    check("getpriority of its own id", sys(SYS_getpriority, PRIO_PROCESS, gettid(), 0) == 20);
    check("getpriority of another thread", sys(SYS_getpriority, PRIO_PROCESS, t2, 0) == 20);
    check("getpriority of a missing thread",
          sys(SYS_getpriority, PRIO_PROCESS, missing, 0) == -ESRCH);
    check("sched_getparam of the caller",
          sys(SYS_sched_getparam, 0, (long)&sp, 0) == 0 && sp.sched_priority == 0);
    sp.sched_priority = -1;
    check("sched_getparam of its own id",
          sys(SYS_sched_getparam, gettid(), (long)&sp, 0) == 0 && sp.sched_priority == 0);
    sp.sched_priority = -1;
    check("sched_getparam of another thread",
          sys(SYS_sched_getparam, t2, (long)&sp, 0) == 0 && sp.sched_priority == 0);
    check("sched_getparam of a missing thread",
          sys(SYS_sched_getparam, missing, (long)&sp, 0) == -ESRCH);
    check("sched_getparam without a param", sys(SYS_sched_getparam, 0, 0, 0) == -EINVAL);
    check("sched_getscheduler of another thread",
          sys(SYS_sched_getscheduler, t2, 0, 0) == SCHED_OTHER);
    check("sched_getscheduler of a missing thread",
          sys(SYS_sched_getscheduler, missing, 0, 0) == -ESRCH);
    nanosleep(&ts, NULL);
    check("tgkill to a blocked thread", tgkill(getpid(), (int)t2, SIGUSR2) == 0);
    check("its call is interrupted", wait_cleared(&ctid) && b.got == -EINTR && usr2_by == t2);

    // tgkill to a thread running guest code.
    static struct seen c;
    usr2_by = 0;
    ctid = -1;
    long t3 = raw_clone(flags, stack + size, &ptid, tls, (int *)&ctid, spinning, &c);
    check("third thread", t3 > 0 && wait_for(&c.tid));
    check("tgkill to a running thread", tgkill(getpid(), (int)t3, SIGUSR2) == 0);
    check("its handler runs", wait_cleared(&ctid) && c.got == 1 && usr2_by == t3);

    uint64_t mine;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(mine));
    check("this thread's pointer is its own", mine != (uint64_t)tls);
    return failures;
}

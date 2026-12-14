// SPDX-License-Identifier: GPL-3.0-or-later
// mmap(2), mprotect(2), sigaction(2). Keep the fixture in non-executable
// data so that only the file mapping, never the translator, runs it.
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#define STR1(x) #x
#define STR(x) STR1(x)
#define PAGE 16384
extern const char fixture[], spin[], fault[], constant[], fixture_end[];
// Let the NDK assembler encode the position-independent instruction words.
// All local branches stay within the copied region.
__asm__(
    ".pushsection .rodata\n.balign 16\nfixture:\n"
    "stp x19,x30,[sp,#-16]!\n mov x19,x0\n"
    "mov x8,#" STR(__NR_getpid) "\n svc #0\n mrs x1,tpidr_el0\n"
    "fmov d0,#1.5\n fadd d0,d0,d0\n"
    "movi v1.4s,#7\n add v1.4s,v1.4s,v1.4s\n umov w2,v1.s[3]\n"
    "blr x19\n ldp x19,x30,[sp],#16\n add w0,w0,#1\n ret\n"
    "spin:\n mov w1,#1\n stlr w1,[x0]\n"
    "1: ldar w1,[x0]\n cmp w1,#2\n b.ne 1b\n ret\n"
    "fault:\n ldr w0,[x0]\n ret\n"
    "constant:\n mov w0,#11\n ret\n mov w0,#22\n ret\n"
    "fixture_end:\n.popsection\n");

static char *base;
#define AT(label) (base + ((uintptr_t)(label) - (uintptr_t)fixture))
static atomic_int phase, arrivals;
static pthread_t target;
static volatile sig_atomic_t seen, caught;
static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    failures += !ok;
}

static int callback(long pid, void *tp, int lane, double value) {
    return pid == getpid() && tp == __builtin_thread_pointer() &&
           lane == 14 && value == 3.0 ? 41 : 0;
}

static int concurrent;
static void *invoke(void *arg) {
    if (concurrent) {
        atomic_fetch_add(&arrivals, 1);
        while (atomic_load(&arrivals) != 2) sched_yield();
    }
    int (*call)(typeof(&callback)) = (void *)base;
    for (int i = 0; i < (concurrent ? 256 : 1); ++i)
        if (call(callback) != 42) return NULL;
    return arg;
}

static void handle(int sig, siginfo_t *info, void *frame) {
    mcontext_t *mc = &((ucontext_t *)frame)->uc_mcontext;
    if (sig == SIGUSR1) {
        seen = mc->pc >= (uintptr_t)AT(spin) && mc->pc < (uintptr_t)AT(fault);
        atomic_store(&phase, 2);
    } else {
        if (mc->pc != (uintptr_t)AT(fault)) _exit(2);
        caught = info->si_addr == NULL;
        mc->pc += 4;
    }
}

static void *sender(void *unused) {
    (void)unused;
    while (!atomic_load(&phase)) sched_yield();
    pthread_kill(target, SIGUSR1);
    return NULL;
}

int main(void) {
    size_t size = (uintptr_t)fixture_end - (uintptr_t)fixture;
    int fd = open("/interp.tmp", O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || unlink("/interp.tmp") || size > PAGE ||
        write(fd, fixture, size) != (ssize_t)size) return 1;
    base = mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) return 1;
    target = pthread_self();
    check("syscall, TLS, FP, NEON and callback", invoke(base) == base);

    struct sigaction sa = {.sa_sigaction = handle, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) || sigaction(SIGSEGV, &sa, NULL)) return 1;
    pthread_t thread;
    if (pthread_create(&thread, NULL, sender, NULL)) return 1;
    ((void (*)(atomic_int *))AT(spin))(&phase);
    pthread_join(thread, NULL);
    check("signal in file code", seen);
    ((void (*)(void *))AT(fault))(NULL);
    check("fault PC and resume", caught);

    concurrent = 1;
    void *result = NULL;
    if (pthread_create(&thread, NULL, invoke, base)) return 1;
    int ok = invoke(base) == base;
    check("two thread pointers", pthread_join(thread, &result) == 0 && result == base && ok);

    int (*read_value)(void) = (void *)AT(constant);
    ok = read_value() == 11;
    if (mprotect(base, PAGE, PROT_READ | PROT_WRITE)) return 1;
    __builtin_memcpy(AT(constant), constant + 8, 4);
    __builtin___clear_cache(base, base + size);
    if (mprotect(base, PAGE, PROT_READ | PROT_EXEC)) return 1;
    check("updated code", ok && read_value() == 22);
    if (munmap(base, PAGE) ||
        mmap(base, PAGE, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd, 0) != base)
        return 1;
    check("remapped code", read_value() == 11);
    close(fd);
    return failures != 0;
}

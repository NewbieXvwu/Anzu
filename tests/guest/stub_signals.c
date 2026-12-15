// SPDX-License-Identifier: GPL-3.0-or-later
// sigaction(2), sigreturn(2): while armed, the entire legal PC range
// is a known sequence of guest instructions, excluding any helper code.
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <ucontext.h>
#include <unistd.h>

static sigjmp_buf back;
static volatile sig_atomic_t mode, hits, bad, iterations;
static volatile sig_atomic_t armed;
static volatile uintptr_t expected_sp;
static pthread_t target;
static atomic_int done;
static int timer;
extern char sample_start[], sample_end[], recover_pc[];

static void sample(int sig, siginfo_t *info, void *frame) {
    (void)sig;
    (void)info;
    if (!armed) return;
    mcontext_t *m = &((ucontext_t *)frame)->uc_mcontext;
    ++hits;
    if (m->pc < (uintptr_t)sample_start || m->pc > (uintptr_t)sample_end ||
        m->sp != expected_sp || m->regs[19] != 123 || m->regs[16] != 456) {
        bad = 1;
        return;
    }
    if (mode != 0) {
        iterations += 1024 - (int)m->regs[10];
        armed = 0;
    }
    if (mode == 1) m->pc = (uintptr_t)recover_pc;
    if (mode == 2) {
        siglongjmp(back, 1);
    }
}

// Use a periodic timerfd and a directed signal: setitimer isn't implemented.
// Keep timer reads off the thread whose PC is being checked.
static void *tick(void *unused) {
    (void)unused;
    uint64_t count;
    while (!atomic_load(&done) && read(timer, &count, sizeof(count)) == sizeof(count))
        pthread_kill(target, SIGUSR1);
    return NULL;
}

__attribute__((noinline)) static void batch(void) {
    // x19 and x16 carry sentinels. No C prologue or epilogue runs armed.
    __asm__ volatile(
        "mov x19, #123\n mov x16, #456\n mov x8, %c[nr]\n"
        "mov x10, #1024\n mov x11, sp\n str x11, [%[stack]]\n"
        "mov w12, #1\n str w12, [%[flag]]\n"
        "sample_start:\n"
        ".rept 32\n mrs x9, tpidr_el0\n .endr\n"
        "tst x10, #255\n b.ne 1f\n svc #0\n"
        "1: subs x10, x10, #1\n b.ne sample_start\n"
        "recover_pc:\n sample_end:\n str wzr, [%[flag]]\n"
        :
        : [nr] "i"(SYS_getpid), [flag] "r"(&armed), [stack] "r"(&expected_sp)
        : "x0", "x8", "x9", "x10", "x11", "x12", "x16", "x19", "cc", "memory");
}

int main(void) {
    struct sigaction sa = {.sa_sigaction = sample, .sa_flags = SA_SIGINFO};
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL)) return 1;
    target = pthread_self();
    timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    struct itimerspec period = {{0, 50000}, {0, 50000}};
    pthread_t sender;
    if (timer < 0 || timerfd_settime(timer, 0, &period, NULL) ||
        pthread_create(&sender, NULL, tick, NULL)) return 1;
    const char *names[] = {"sigreturn", "rewrite pc", "siglongjmp"};
    int failed = 0;
    for (mode = 0; mode < 3; ++mode) {
        hits = bad = iterations = 0;
        while (iterations < 1000000 && !bad) {
            if (mode == 2) {
                if (sigsetjmp(back, 1) != 0) continue;
            }
            int before = hits;
            batch();
            if (mode == 0 || hits == before) iterations += 1024;
        }
        int ok = hits && !bad;
        printf("%s: %s\n", names[mode], ok ? "ok" : "FAIL");
        failed |= !ok;
    }
    atomic_store(&done, 1);
    pthread_join(sender, NULL);
    close(timer);
    return failed;
}

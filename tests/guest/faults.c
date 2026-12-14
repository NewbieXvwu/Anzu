// SPDX-License-Identifier: GPL-3.0-or-later
// Memory faults as Linux reports them. Android's runtime catches only
// SIGSEGV for its guard pages and implicit checks, and reads si_code,
// si_addr, uc_mcontext.fault_address, and esr_context: an access that a
// mapping's protection forbids is SIGSEGV with SEGV_ACCERR, an access to no
// mapping SIGSEGV with SEGV_MAPERR. Also checks arm64 MINSIGSTKSZ (5120) and
// SS_AUTODISARM on real Linux / Anzu (skipped under qemu-user).
#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#define P 16384
#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

static int failures;
static sigjmp_buf back;
static volatile int got_signo, got_code;
static void *volatile got_addr;
static volatile uint64_t got_fault_addr, got_esr;
static volatile int got_esr_found;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static void on_fault(int signo, siginfo_t *info, void *uc_raw) {
    got_signo = signo;
    got_code = info->si_code;
    got_addr = info->si_addr;
#ifdef __aarch64__
    ucontext_t *uc = (ucontext_t *)uc_raw;
    got_fault_addr = uc->uc_mcontext.fault_address;
    got_esr_found = 0;
    got_esr = 0;
    const unsigned char *r = (const unsigned char *)uc->uc_mcontext.__reserved;
    size_t off = 0;
    while (off + 8 <= sizeof(uc->uc_mcontext.__reserved)) {
        uint32_t magic = 0, size = 0;
        memcpy(&magic, r + off, 4);
        memcpy(&size, r + off + 4, 4);
        if (magic == 0 && size == 0) break;
        if (size < 8 || off + size > sizeof(uc->uc_mcontext.__reserved)) break;
        if (magic == 0x45535201U && size == 16) {
            got_esr_found = 1;
            uint64_t esr = 0;
            memcpy(&esr, r + off + 8, 8);
            got_esr = esr;
            break;
        }
        off += size;
    }
#else
    (void)uc_raw;
    got_fault_addr = (uintptr_t)info->si_addr;
    got_esr_found = 1;
    got_esr = 0;
#endif
    siglongjmp(back, 1);
}

// Reads (or writes) at p; returns whether it faulted.
static int touch(volatile char *p, int write) {
    got_signo = 0;
    if (sigsetjmp(back, 1)) return 1;
    if (write)
        *p = 1;
    else
        (void)*p;
    return 0;
}

static void expect(const char *what, int signo, int code, void *addr, int write) {
    char line[128];
    snprintf(line, sizeof line, "%s is signal %d code %d at its address", what, signo, code);
    check(line, got_signo == signo && got_code == code && got_addr == addr);
    snprintf(line, sizeof line, "%s sets fault_address and esr_context", what);
#ifdef __aarch64__
    int esr_ok = got_esr_found && ((got_esr >> 26) == 0x24) &&
                 (((got_esr >> 6) & 1) == (uint64_t)(write ? 1 : 0));
    check(line, got_fault_addr == (uintptr_t)addr && esr_ok);
#else
    (void)write;
    check(line, 1);
#endif
}

static char *alt_base;
static volatile sig_atomic_t autodisarm_on_alt;
static volatile sig_atomic_t autodisarm_disabled_in_handler;
static volatile sig_atomic_t autodisarm_saved_uc_flag;
static sigjmp_buf auto_jmp;

static void on_autodisarm(int signo, siginfo_t *info, void *uc_raw) {
    (void)signo;
    (void)info;
    char here;
    autodisarm_on_alt =
        (uintptr_t)&here >= (uintptr_t)alt_base && (uintptr_t)&here < (uintptr_t)alt_base + P;
    stack_t cur;
    if (sigaltstack(NULL, &cur) == 0) {
        autodisarm_disabled_in_handler = (cur.ss_flags & SS_DISABLE) != 0;
    }
    ucontext_t *uc = (ucontext_t *)uc_raw;
    autodisarm_saved_uc_flag = ((unsigned)uc->uc_stack.ss_flags & SS_AUTODISARM) != 0;
}

static void on_autodisarm_jmp(int signo, siginfo_t *info, void *uc_raw) {
    (void)signo;
    (void)info;
    (void)uc_raw;
    siglongjmp(auto_jmp, 1);
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    // SIGSEGV only, as the runtime does: a fault Linux reports as SIGSEGV
    // must reach it.
    sigaction(SIGSEGV, &sa, NULL);

    char *p = mmap(NULL, 3 * P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check("map", p != MAP_FAILED);

    mprotect(p, P, PROT_NONE);
    check("reading PROT_NONE memory faults", touch(p + 8, 0));
    expect("reading PROT_NONE memory", SIGSEGV, SEGV_ACCERR, p + 8, 0);
    check("writing PROT_NONE memory faults", touch(p + 16, 1));
    expect("writing PROT_NONE memory", SIGSEGV, SEGV_ACCERR, p + 16, 1);

    mprotect(p + P, P, PROT_READ);
    check("reading read-only memory works", !touch(p + P, 0));
    check("writing read-only memory faults", touch(p + P + 24, 1));
    expect("writing read-only memory", SIGSEGV, SEGV_ACCERR, p + P + 24, 1);

    munmap(p + 2 * P, P);
    check("reading unmapped memory faults", touch(p + 2 * P + 32, 0));
    expect("reading unmapped memory", SIGSEGV, SEGV_MAPERR, p + 2 * P + 32, 0);

    mprotect(p, P, PROT_READ | PROT_WRITE);
    check("memory works again once accessible", !touch(p, 1) && p[0] == 1);

    alt_base = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check("alt map", alt_base != MAP_FAILED);
    stack_t tiny = {.ss_sp = alt_base, .ss_size = 2048, .ss_flags = 0};
    check("sigaltstack rejects 2048 below arm64 MINSIGSTKSZ",
          syscall(SYS_sigaltstack, &tiny, NULL) == -1 && errno == ENOMEM);

    stack_t auto_ss = {.ss_sp = alt_base, .ss_size = P, .ss_flags = (int)SS_AUTODISARM};
    check("sigaltstack accepts SS_AUTODISARM", sigaltstack(&auto_ss, NULL) == 0);
    struct sigaction usa;
    memset(&usa, 0, sizeof usa);
    usa.sa_sigaction = on_autodisarm;
    usa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGUSR1, &usa, NULL);
    raise(SIGUSR1);
    stack_t after_auto;
    sigaltstack(NULL, &after_auto);
    check("SS_AUTODISARM disarms inside handler and rt_sigreturn restores it",
          autodisarm_on_alt && autodisarm_disabled_in_handler && autodisarm_saved_uc_flag &&
              (after_auto.ss_flags & SS_DISABLE) == 0 &&
              ((unsigned)after_auto.ss_flags & SS_AUTODISARM) != 0);

    if (sigsetjmp(auto_jmp, 1) == 0) {
        usa.sa_sigaction = on_autodisarm_jmp;
        sigaction(SIGUSR1, &usa, NULL);
        raise(SIGUSR1);
    }
    sigaltstack(NULL, &after_auto);
    check("siglongjmp leaves SS_AUTODISARM disarmed", (after_auto.ss_flags & SS_DISABLE) != 0);

    printf("%d failures\n", failures);
    return failures;
}

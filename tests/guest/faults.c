// SPDX-License-Identifier: GPL-3.0-or-later
// Memory faults as Linux reports them. Android's runtime catches only
// SIGSEGV for its guard pages and implicit checks, and reads si_code and
// si_addr: an access that a mapping's protection forbids is SIGSEGV with
// SEGV_ACCERR, an access to no mapping SIGSEGV with SEGV_MAPERR.
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define P 16384

static int failures;
static sigjmp_buf back;
static volatile int got_signo, got_code;
static void *volatile got_addr;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static void on_fault(int signo, siginfo_t *info, void *uc) {
    (void)uc;
    got_signo = signo;
    got_code = info->si_code;
    got_addr = info->si_addr;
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

static void expect(const char *what, int signo, int code, void *addr) {
    char line[128];
    snprintf(line, sizeof line, "%s is signal %d code %d at its address", what, signo, code);
    check(line, got_signo == signo && got_code == code && got_addr == addr);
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
    expect("reading PROT_NONE memory", SIGSEGV, SEGV_ACCERR, p + 8);
    check("writing PROT_NONE memory faults", touch(p + 16, 1));
    expect("writing PROT_NONE memory", SIGSEGV, SEGV_ACCERR, p + 16);

    mprotect(p + P, P, PROT_READ);
    check("reading read-only memory works", !touch(p + P, 0));
    check("writing read-only memory faults", touch(p + P + 24, 1));
    expect("writing read-only memory", SIGSEGV, SEGV_ACCERR, p + P + 24);

    munmap(p + 2 * P, P);
    check("reading unmapped memory faults", touch(p + 2 * P + 32, 0));
    expect("reading unmapped memory", SIGSEGV, SEGV_MAPERR, p + 2 * P + 32);

    mprotect(p, P, PROT_READ | PROT_WRITE);
    check("memory works again once accessible", !touch(p, 1) && p[0] == 1);

    printf("%d failures\n", failures);
    return failures;
}

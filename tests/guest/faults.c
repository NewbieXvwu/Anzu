// SPDX-License-Identifier: GPL-3.0-or-later
// Memory faults as Linux reports them. Android's runtime catches only
// SIGSEGV for its guard pages and implicit checks, and reads si_code and
// si_addr: an access that a mapping's protection forbids is SIGSEGV with
// SEGV_ACCERR, an access to no mapping SIGSEGV with SEGV_MAPERR.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <sys/wait.h>
#include <ucontext.h>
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

static volatile uint64_t syndrome;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static void on_fault(int signo, siginfo_t *info, void *uc) {
    ucontext_t *ctx = uc;
    const unsigned char *r = ctx->uc_mcontext.__reserved;
    syndrome = 0;
    for (size_t i = 0; i + 8 <= sizeof(ctx->uc_mcontext.__reserved);) {
        struct _aarch64_ctx h;
        memcpy(&h, r + i, sizeof h);
        if (h.size < 16 || h.size > sizeof(ctx->uc_mcontext.__reserved) - i) break;
        if (h.magic == ESR_MAGIC && h.size == sizeof(struct esr_context)) {
            struct esr_context record;
            memcpy(&record, r + i, sizeof record);
            syndrome = record.esr;
            break;
        }
        i += h.size;
    }
    got_signo = signo;
    got_code = info->si_code;
    got_addr = info->si_addr;
    siglongjmp(back, 1);
}

// Reads (or writes) at p; returns whether it faulted.
static int touch(volatile char *p, int write) {
    got_signo = got_code = 0;
    got_addr = NULL;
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
    int ok = got_signo == signo && got_code == code && got_addr == addr;
    if (!ok)
        fprintf(stderr, "%s: actual signal %d code %d si_addr %s\n",
                what, got_signo, got_code, got_addr == addr ? "matched" : "mismatched");
    check(line, ok);
}

// Each symbol names the actual trapping instruction, independent of inlining.
extern char bad_opcode[], breakpoint[];
__asm__(".text\n.p2align 2\nbad_opcode: udf #0\nret\nbreakpoint: brk #17\nret");

static void trap(void *pc) {
    got_signo = got_code = 0;
    got_addr = NULL;
    if (!sigsetjmp(back, 1)) ((void (*)(void))pc)();
}

static int dies(char *p, int block) {
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGSEGV);
        if (block) {
            if (sigprocmask(SIG_BLOCK, &set, NULL)) _exit(2);
        } else if (signal(SIGSEGV, SIG_IGN) == SIG_ERR) {
            _exit(3);
        }
        _exit(touch(p, 0));
    }
    int status;
    return pid > 0 && waitpid(pid, &status, 0) == pid &&
           WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV;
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

    check("write abort ESR", (syndrome >> 26) == 0x24 && (syndrome & 64));

    mprotect(p + P, P, PROT_READ);
    check("reading read-only memory works", !touch(p + P, 0));
    check("writing read-only memory faults", touch(p + P + 24, 1));
    expect("writing read-only memory", SIGSEGV, SEGV_ACCERR, p + P + 24);

    munmap(p + 2 * P, P);
    check("reading unmapped memory faults", touch(p + 2 * P + 32, 0));
    expect("reading unmapped memory", SIGSEGV, SEGV_MAPERR, p + 2 * P + 32);

    check("blocked fault terminates child", dies(p, 1));
    check("ignored fault terminates child", dies(p, 0));

    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGTRAP, &sa, NULL);
    trap(bad_opcode);
    expect("undefined instruction", SIGILL, ILL_ILLOPC, bad_opcode);
    trap(breakpoint);
    expect("breakpoint", SIGTRAP, TRAP_BRKPT, breakpoint);

    int fd = open("faults.tmp", O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || unlink("faults.tmp") || pwrite(fd, "", 1, P - 1) != 1) return 1;
    char *file = mmap(NULL, 2 * P, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (file == MAP_FAILED) return 1;
    touch(file + P + 8, 0);
    expect("past EOF", SIGBUS, BUS_ADRERR, file + P + 8);
    munmap(file, 2 * P);

    mprotect(p, P, PROT_READ | PROT_WRITE);
    got_signo = got_code = 0;
    got_addr = NULL;
    if (!sigsetjmp(back, 1))
        __asm__ volatile("ldxr xzr, [%0]" :: "r"(p + 15) : "memory");
    expect("misaligned exclusive", SIGBUS, BUS_ADRALN, p + 15);
    check("memory works again once accessible", !touch(p, 1) && p[0] == 1);

    printf("%d failures\n", failures);
    return failures;
}

// SPDX-License-Identifier: GPL-3.0-or-later
// Arm64 signal frame layout, uc_mcontext.__reserved records, rt_sigreturn
// register/mask/altstack restoration, sigaction flags, nested signals,
// siglongjmp, and stack-overflow SIGSEGV conformance (#133).

#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

#ifdef __aarch64__

#ifndef SA_SIGINFO
#define SA_SIGINFO 0x00000004UL
#endif
#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000UL
#endif
#ifndef SA_ONSTACK
#define SA_ONSTACK 0x08000000UL
#endif
#ifndef SA_RESTART
#define SA_RESTART 0x10000000UL
#endif
#ifndef SA_NODEFER
#define SA_NODEFER 0x40000000UL
#endif
#ifndef SA_RESETHAND
#define SA_RESETHAND 0x80000000UL
#endif

#define FPSIMD_MAGIC_VAL 0x46508001U
#define SVE_MAGIC_VAL 0x53564501U
#define EXTRA_MAGIC_VAL 0x45585401U

struct k_sigaction {
    uintptr_t handler;
    uint64_t flags;
    uintptr_t restorer;
    uint64_t mask;
};

struct a64_ctx {
    uint32_t magic;
    uint32_t size;
};

struct a64_fpsimd {
    struct a64_ctx head;
    uint32_t fpsr;
    uint32_t fpcr;
    __uint128_t vregs[32];
};

struct a64_sve {
    struct a64_ctx head;
    uint16_t vl;
    uint16_t flags;
    uint16_t reserved[2];
};

struct a64_extra {
    struct a64_ctx head;
    uint64_t datap;
    uint32_t size;
    uint32_t reserved[3];
};

static volatile sig_atomic_t saw_layout_ok;
static volatile sig_atomic_t saw_unwind_ok;
static volatile sig_atomic_t saw_regs_in_handler;
static volatile sig_atomic_t saw_siginfo_clear;
static volatile sig_atomic_t resethand_hits;
static volatile sig_atomic_t nodefer_depth;
static volatile sig_atomic_t nodefer_max;
static volatile sig_atomic_t outer_ran;
static volatile sig_atomic_t inner_ran;
static volatile sig_atomic_t pipe_fd_write = -1;
volatile int restorer_ran __attribute__((used));
volatile uintptr_t resume_pc_target __attribute__((used));
static sigjmp_buf jmp_env;

static void rt_sigact(int sig, const struct k_sigaction *act, struct k_sigaction *old) {
    if (syscall(SYS_rt_sigaction, sig, act, old, 8) != 0) abort();
}

static __attribute__((used, noinline)) void frame_probe_inner(
    int sig, siginfo_t *info, void *uc_raw, uint64_t *rec) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)uc_raw;
    int aligned = (((uintptr_t)info & 15) == 0) && (((uintptr_t)uc & 15) == 0) &&
                  ((uintptr_t)uc == (uintptr_t)info + 128);
    int uc_hdr_ok = uc->uc_flags == 0 && uc->uc_link == NULL;

    int mask_ok = sigismember(&uc->uc_sigmask, SIGUSR2) == 1;

    // Walk __reserved for fpsimd_context and terminating zero record.
    const unsigned char *p = (const unsigned char *)uc->uc_mcontext.__reserved;
    size_t off = 0;
    int found_fpsimd = 0;
    int found_end = 0;
    while (off + sizeof(struct a64_ctx) <= sizeof(uc->uc_mcontext.__reserved)) {
        const struct a64_ctx *ctx = (const struct a64_ctx *)(p + off);
        if (ctx->magic == 0 && ctx->size == 0) {
            found_end = 1;
            break;
        }
        if (ctx->size < sizeof(struct a64_ctx) || off + ctx->size > sizeof(uc->uc_mcontext.__reserved)) {
            break;
        }
        if (ctx->magic == FPSIMD_MAGIC_VAL && ctx->size == 528) {
            found_fpsimd = 1;
        }
        off += ctx->size;
    }
    saw_layout_ok = aligned && uc_hdr_ok && mask_ok && found_fpsimd && found_end;
    saw_unwind_ok = (((uintptr_t)rec & 15) == 0) &&
                    rec[0] == uc->uc_mcontext.regs[29] &&
                    rec[1] == uc->uc_mcontext.regs[30];
}

__attribute__((naked)) static void frame_probe_handler(void) {
    __asm__ volatile(
        "mov x3, x29\n"
        "b frame_probe_inner\n");
}

static void scan_ctx_list(unsigned char *p, size_t limit, struct a64_fpsimd **fp_out,
                          struct a64_sve **sve_out, int depth) {
    if (depth > 2) return;
    size_t off = 0;
    while (off + sizeof(struct a64_ctx) <= limit) {
        struct a64_ctx *ctx = (struct a64_ctx *)(p + off);
        if (ctx->magic == 0) break;
        if (ctx->size < sizeof(struct a64_ctx) || off + ctx->size > limit) break;
        if (ctx->magic == FPSIMD_MAGIC_VAL && ctx->size >= sizeof(struct a64_fpsimd)) {
            *fp_out = (struct a64_fpsimd *)ctx;
        } else if (ctx->magic == SVE_MAGIC_VAL && ctx->size >= sizeof(struct a64_sve)) {
            *sve_out = (struct a64_sve *)ctx;
        } else if (ctx->magic == EXTRA_MAGIC_VAL && ctx->size >= sizeof(struct a64_extra)) {
            struct a64_extra *ex = (struct a64_extra *)ctx;
            if (ex->datap != 0 && ex->size >= sizeof(struct a64_ctx)) {
                scan_ctx_list((unsigned char *)(uintptr_t)ex->datap, ex->size, fp_out, sve_out,
                              depth + 1);
            }
        }
        off += ctx->size;
    }
}

static void reg_modify_handler(int sig, siginfo_t *info, void *uc_raw) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uc_raw;
    struct a64_fpsimd *fp = NULL;
    struct a64_sve *sve = NULL;
    scan_ctx_list((unsigned char *)uc->uc_mcontext.__reserved,
                  sizeof(uc->uc_mcontext.__reserved), &fp, &sve, 0);
    if (fp) {
        uint64_t vlo = (uint64_t)fp->vregs[0];
        uint64_t vhi = (uint64_t)(fp->vregs[0] >> 64);
        saw_regs_in_handler = uc->uc_mcontext.regs[19] == 0x22221111ULL &&
                              uc->uc_mcontext.regs[20] == 0x44443333ULL &&
                              (uc->uc_mcontext.pstate & 0xf0000000ULL) == 0xa0000000ULL &&
                              vlo == 0x01020304ULL && vhi == 0x05060708ULL;
        __uint128_t new_v0 = ((__uint128_t)0xdeadbeefULL << 64) | 0xcafebabeULL;
        fp->vregs[0] = new_v0;
        // On SVE-enabled Linux/qemu-user kernels, sigreturn restores v0..v31
        // from sve_context when present with register payload (z0 starts at +16).
        if (sve && sve->vl >= 16 && sve->head.size >= sizeof(*sve) + 16) {
            memcpy((unsigned char *)sve + sizeof(*sve), &new_v0, sizeof(new_v0));
        }
    }
    uc->uc_mcontext.regs[0] = 0x12345678ULL;
    uc->uc_mcontext.regs[19] = 0x55667788ULL;
    uc->uc_mcontext.pstate = (uc->uc_mcontext.pstate & ~0xf0000000ULL) | 0x50000000ULL;
    uc->uc_mcontext.pc = resume_pc_target;
    sigaddset(&uc->uc_sigmask, SIGUSR2);
}

__attribute__((naked)) static void custom_restorer(void) {
    __asm__ volatile(
        "adrp x0, restorer_ran\n"
        "add x0, x0, :lo12:restorer_ran\n"
        "mov w1, #1\n"
        "str w1, [x0]\n"
        "mov x8, #139\n"
        "svc #0\n");
}

static __attribute__((used)) void plain_check(uint64_t x0, uint64_t x1, uint64_t x2) {
    if (x0 == SIGUSR1 && x1 == (uint64_t)SIGUSR1 && x2 == 0x55667788ULL) {
        saw_siginfo_clear = 1;
    }
}

__attribute__((naked)) static void plain_handler(void) {
    __asm__ volatile(
        "b plain_check\n");
}

static void resethand_handler(int sig) {
    (void)sig;
    resethand_hits++;
}

static void nodefer_handler(int sig) {
    (void)sig;
    nodefer_depth++;
    if (nodefer_depth > nodefer_max) nodefer_max = nodefer_depth;
    if (nodefer_depth == 1) raise(SIGUSR1);
    nodefer_depth--;
}

static void nested_inner_handler(int sig) {
    (void)sig;
    inner_ran = 1;
}

static void nested_outer_handler(int sig) {
    (void)sig;
    raise(SIGUSR2);
    outer_ran = inner_ran ? 1 : 0;
}

static void restart_handler(int sig) {
    (void)sig;
    if (pipe_fd_write >= 0) {
        char b = 'R';
        if (write(pipe_fd_write, &b, 1) != 1) abort();
    }
}

static void longjmp_handler(int sig) {
    (void)sig;
    siglongjmp(jmp_env, 42);
}

static void noop_handler(int sig) {
    (void)sig;
}

static void *alt_sp;
static volatile sig_atomic_t onstack_flag_in_handler;
static volatile sig_atomic_t uc_stack_disabled_before;

static void altstack_restore_handler(int sig, siginfo_t *info, void *uc_raw) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uc_raw;
    char here;
    int on = (uintptr_t)&here >= (uintptr_t)alt_sp &&
             (uintptr_t)&here < (uintptr_t)alt_sp + 16384;
    stack_t cur;
    if (sigaltstack(NULL, &cur) == 0) {
        onstack_flag_in_handler = on && ((cur.ss_flags & SS_ONSTACK) != 0);
    }
    uc_stack_disabled_before = (uc->uc_stack.ss_flags & SS_DISABLE) == 0;
    // Ask rt_sigreturn to disable the altstack via uc_stack.
    uc->uc_stack.ss_sp = NULL;
    uc->uc_stack.ss_size = 0;
    uc->uc_stack.ss_flags = SS_DISABLE;
}

static void overflow_altstack_handler(int sig) {
    (void)sig;
    raise(SIGUSR1);
}

static volatile uint64_t active_mask_seen;

static void active_mask_handler(int sig) {
    (void)sig;
    uint64_t m = 0;
    if (syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &m, 8) == 0) {
        active_mask_seen = m;
    }
}

int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return 2;

    // 1. Frame layout, __reserved walk, uc_sigmask, and frame record unwinding.
    sigset_t usr2_mask, prev_mask;
    sigemptyset(&usr2_mask);
    sigaddset(&usr2_mask, SIGUSR2);
    sigprocmask(SIG_BLOCK, &usr2_mask, &prev_mask);

    struct k_sigaction ka = {
        .handler = (uintptr_t)frame_probe_handler,
        .flags = SA_SIGINFO,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    raise(SIGUSR1);
    check("rt_sigframe layout and __reserved", saw_layout_ok);
    check("frame record x29 unwinding chain", saw_unwind_ok);
    sigprocmask(SIG_SETMASK, &prev_mask, NULL);

    // 2. rt_sigreturn restores pre-signal and handler-modified registers & mask,
    //    using a guest-supplied SA_RESTORER.
    ka = (struct k_sigaction){
        .handler = (uintptr_t)reg_modify_handler,
        .flags = SA_SIGINFO | SA_RESTORER,
        .restorer = (uintptr_t)custom_restorer,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);

    uint64_t out_x0 = 0, out_x19 = 0, out_nzcv = 0, out_vlo = 0, out_vhi = 0;
    pid_t pid = getpid();
    __asm__ volatile(
        "adr x11, 2f\n"
        "adrp x12, resume_pc_target\n"
        "add x12, x12, :lo12:resume_pc_target\n"
        "str x11, [x12]\n"
        "mov x19, #0x1111\n"
        "movk x19, #0x2222, lsl #16\n"
        "mov x20, #0x3333\n"
        "movk x20, #0x4444, lsl #16\n"
        "mov x9, #0x0304\n"
        "movk x9, #0x0102, lsl #16\n"
        "mov x10, #0x0708\n"
        "movk x10, #0x0506, lsl #16\n"
        "fmov d0, x9\n"
        "ins v0.d[1], x10\n"
        "mov x9, #0xa0000000\n"
        "msr nzcv, x9\n"
        "mov w0, %w[pid]\n"
        "mov w1, %w[sig]\n"
        "mov x8, #129\n"
        "svc #0\n"
        "mov x0, #0xbad\n"
        "2:\n"
        "mrs %[nzcv], nzcv\n"
        "mov %[x0], x0\n"
        "mov %[x19], x19\n"
        "umov %[vlo], v0.d[0]\n"
        "umov %[vhi], v0.d[1]\n"
        : [x0] "=&r"(out_x0), [x19] "=&r"(out_x19), [nzcv] "=&r"(out_nzcv),
          [vlo] "=&r"(out_vlo), [vhi] "=&r"(out_vhi)
        : [pid] "r"(pid), [sig] "r"(SIGUSR1)
        : "x0", "x1", "x8", "x9", "x10", "x11", "x12", "x19", "x20", "v0", "cc", "memory");

    sigset_t after_mask;
    sigprocmask(SIG_SETMASK, NULL, &after_mask);
    check("pre-signal registers in handler", saw_regs_in_handler);
    check("custom SA_RESTORER runs", restorer_ran == 1);
    check("rt_sigreturn restores modified x0, x19, pc",
          out_x0 == 0x12345678ULL && out_x19 == 0x55667788ULL);
    check("rt_sigreturn restores modified pstate and v0",
          (out_nzcv & 0xf0000000ULL) == 0x50000000ULL &&
              out_vlo == 0xcafebabeULL && out_vhi == 0xdeadbeefULL);
    check("rt_sigreturn restores modified uc_sigmask",
          sigismember(&after_mask, SIGUSR2));
    sigprocmask(SIG_SETMASK, &prev_mask, NULL);

    // 3. Handler without SA_SIGINFO, SA_RESETHAND, and SA_NODEFER.
    ka = (struct k_sigaction){
        .handler = (uintptr_t)plain_handler,
        .flags = 0,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    pid_t me = getpid();
    __asm__ volatile(
        "mov w0, %w[me]\n"
        "mov w1, %w[sig]\n"
        "mov x2, #0x7788\n"
        "movk x2, #0x5566, lsl #16\n"
        "mov x8, #129\n"
        "svc #0\n"
        :
        : [me] "r"(me), [sig] "r"(SIGUSR1)
        : "x0", "x1", "x2", "x8", "memory");
    check("handler without SA_SIGINFO", saw_siginfo_clear);

    ka = (struct k_sigaction){
        .handler = (uintptr_t)resethand_handler,
        .flags = SA_RESETHAND,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    raise(SIGUSR1);
    struct k_sigaction queried;
    rt_sigact(SIGUSR1, NULL, &queried);
    check("SA_RESETHAND resets to SIG_DFL",
          resethand_hits == 1 && queried.handler == (uintptr_t)SIG_DFL);

    ka = (struct k_sigaction){
        .handler = (uintptr_t)nodefer_handler,
        .flags = SA_NODEFER,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    raise(SIGUSR1);
    check("SA_NODEFER allows self-reentry", nodefer_max == 2 && nodefer_depth == 0);

    uint64_t sigusr1_bit = 1ULL << (SIGUSR1 - 1);
    uint64_t sigusr2_bit = 1ULL << (SIGUSR2 - 1);
    uint64_t zero_mask = 0;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &zero_mask, NULL, 8);

    active_mask_seen = 0;
    ka = (struct k_sigaction){
        .handler = (uintptr_t)active_mask_handler,
        .flags = 0,
        .restorer = 0,
        .mask = sigusr2_bit,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    raise(SIGUSR1);
    uint64_t post_mask = ~0ULL;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &post_mask, 8);
    check("handler active mask blocks sa_mask and delivered signal",
          (active_mask_seen & (sigusr1_bit | sigusr2_bit)) == (sigusr1_bit | sigusr2_bit) &&
              (post_mask & (sigusr1_bit | sigusr2_bit)) == 0);

    active_mask_seen = 0;
    ka = (struct k_sigaction){
        .handler = (uintptr_t)active_mask_handler,
        .flags = SA_NODEFER,
        .restorer = 0,
        .mask = sigusr2_bit,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    raise(SIGUSR1);
    post_mask = ~0ULL;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &post_mask, 8);
    check("handler active mask with SA_NODEFER blocks sa_mask only",
          (active_mask_seen & sigusr2_bit) == sigusr2_bit &&
              (active_mask_seen & sigusr1_bit) == 0 &&
              (post_mask & (sigusr1_bit | sigusr2_bit)) == 0);

    // 4. Nested signals (SIGUSR1 handler unblocked SIGUSR2, triggers SIGUSR2).
    ka = (struct k_sigaction){
        .handler = (uintptr_t)nested_inner_handler,
        .flags = 0,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR2, &ka, NULL);
    ka = (struct k_sigaction){
        .handler = (uintptr_t)nested_outer_handler,
        .flags = 0,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    raise(SIGUSR1);
    check("nested signal delivery", inner_ran == 1 && outer_ran == 1);

    // 5. SA_ONSTACK, MINSIGSTKSZ (5120), restore_altstack on rt_sigreturn, and siglongjmp.
    alt_sp = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (alt_sp == MAP_FAILED) return 2;

    stack_t small = {.ss_sp = alt_sp, .ss_size = 1024, .ss_flags = 0};
    check("sigaltstack rejects size < MINSIGSTKSZ",
          syscall(SYS_sigaltstack, &small, NULL) == -1 && errno == ENOMEM);

    stack_t ss = {.ss_sp = alt_sp, .ss_size = 16384, .ss_flags = 0};
    if (sigaltstack(&ss, NULL) != 0) return 2;

    ka = (struct k_sigaction){
        .handler = (uintptr_t)altstack_restore_handler,
        .flags = SA_SIGINFO | SA_ONSTACK,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    raise(SIGUSR1);
    stack_t after_ss;
    sigaltstack(NULL, &after_ss);
    check("SA_ONSTACK sets SS_ONSTACK and rt_sigreturn restores uc_stack",
          onstack_flag_in_handler && uc_stack_disabled_before &&
              (after_ss.ss_flags & SS_DISABLE) != 0);

    // siglongjmp out of an SA_ONSTACK handler clears SS_ONSTACK and unblocks signal.
    ss = (stack_t){.ss_sp = alt_sp, .ss_size = 16384, .ss_flags = 0};
    sigaltstack(&ss, NULL);
    ka = (struct k_sigaction){
        .handler = (uintptr_t)longjmp_handler,
        .flags = SA_ONSTACK,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR2, &ka, NULL);
    if (sigsetjmp(jmp_env, 1) == 0) {
        raise(SIGUSR2);
        return 2;
    }
    sigaltstack(NULL, &after_ss);
    sigprocmask(SIG_SETMASK, NULL, &after_mask);
    check("siglongjmp clears SS_ONSTACK and restores mask",
          (after_ss.ss_flags & (SS_ONSTACK | SS_DISABLE)) == 0 &&
              !sigismember(&after_mask, SIGUSR2));

    // Disable altstack for subsequent tests.
    stack_t dis = {.ss_sp = NULL, .ss_size = 0, .ss_flags = SS_DISABLE};
    sigaltstack(&dis, NULL);

    // 6. SA_RESTART across a signal that wakes a blocked read.
    int pfd[2];
    if (pipe(pfd) != 0) return 2;
    pipe_fd_write = pfd[1];
    ka = (struct k_sigaction){
        .handler = (uintptr_t)restart_handler,
        .flags = SA_RESTART,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &ka, NULL);
    pid_t child = fork();
    if (child == 0) {
        usleep(50000);
        kill(getppid(), SIGUSR1);
        _exit(0);
    }
    char ch = 0;
    ssize_t rn = read(pfd[0], &ch, 1);
    waitpid(child, NULL, 0);
    check("SA_RESTART restarts interrupted read", rn == 1 && ch == 'R');
    close(pfd[0]);
    close(pfd[1]);

    // 7. Altstack overflow into guard page ends process with SIGSEGV.
    size_t alt_pages = (size_t)page < 8192 ? 2 * (size_t)page : (size_t)page;
    char *guarded = mmap(NULL, (size_t)page + alt_pages, PROT_NONE,
                         MAP_PRIVATE | MAP_ANON, -1, 0);
    if (guarded == MAP_FAILED) return 2;
    if (mprotect(guarded + page, alt_pages, PROT_READ | PROT_WRITE)) return 2;
    child = fork();
    if (child == 0) {
        stack_t s2 = {.ss_sp = guarded + page, .ss_size = 5120, .ss_flags = 0};
        if (sigaltstack(&s2, NULL) != 0) _exit(2);
        struct k_sigaction ov = {
            .handler = (uintptr_t)overflow_altstack_handler,
            .flags = SA_ONSTACK | SA_NODEFER,
            .restorer = 0,
            .mask = 0,
        };
        rt_sigact(SIGUSR1, &ov, NULL);
        raise(SIGUSR1);
        _exit(3);
    }
    int st = 0;
    waitpid(child, &st, 0);
    check("altstack frame overflow ends with SIGSEGV",
          WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);

    // 8. Unmapped guest sp when delivering a signal ends process with SIGSEGV.
    child = fork();
    if (child == 0) {
        struct k_sigaction np = {
            .handler = (uintptr_t)noop_handler,
            .flags = 0,
            .restorer = 0,
            .mask = 0,
        };
        rt_sigact(SIGUSR1, &np, NULL);
        pid_t me = getpid();
        uint64_t bad_sp = (uint64_t)(guarded + 64);
        __asm__ volatile(
            "mov sp, %[badsp]\n"
            "mov w0, %w[me]\n"
            "mov w1, %w[sig]\n"
            "mov x8, #129\n"
            "svc #0\n"
            :
            : [badsp] "r"(bad_sp), [me] "r"(me), [sig] "r"(SIGUSR1)
            : "x0", "x1", "x8", "memory");
        _exit(4);
    }
    st = 0;
    waitpid(child, &st, 0);
    check("unmapped guest stack frame ends with SIGSEGV",
          WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);

    // 9. rt_sigaction, rt_sigprocmask, and sigaltstack commit new state before
    //    writing old snapshot to output (read-only output -> EFAULT with new
    //    state applied; aliased input/output preserves original snapshot).
    void *ro_page = mmap(NULL, (size_t)page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ro_page == MAP_FAILED) return 2;

    struct k_sigaction act_init = {
        .handler = (uintptr_t)SIG_IGN,
        .flags = 0,
        .restorer = 0,
        .mask = 0,
    };
    rt_sigact(SIGUSR1, &act_init, NULL);
    struct k_sigaction act_next = {
        .handler = (uintptr_t)noop_handler,
        .flags = SA_NODEFER,
        .restorer = 0,
        .mask = sigusr2_bit,
    };
    errno = 0;
    long r_act = syscall(SYS_rt_sigaction, SIGUSR1, &act_next, ro_page, 8);
    int act_err = errno;
    struct k_sigaction act_cur = {0};
    rt_sigact(SIGUSR1, NULL, &act_cur);
    struct k_sigaction act_alias = {
        .handler = (uintptr_t)SIG_IGN,
        .flags = 0,
        .restorer = 0,
        .mask = 0,
    };
    long r_act_alias = syscall(SYS_rt_sigaction, SIGUSR1, &act_alias, &act_alias, 8);
    struct k_sigaction act_after_alias = {0};
    rt_sigact(SIGUSR1, NULL, &act_after_alias);
    check("rt_sigaction commits before oact copyout and handles alias",
          r_act == -1 && act_err == EFAULT &&
              act_cur.handler == (uintptr_t)noop_handler &&
              act_cur.mask == sigusr2_bit &&
              r_act_alias == 0 &&
              act_alias.handler == (uintptr_t)noop_handler &&
              act_alias.mask == sigusr2_bit &&
              act_after_alias.handler == (uintptr_t)SIG_IGN);

    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &zero_mask, NULL, 8);
    errno = 0;
    long r_mask = syscall(SYS_rt_sigprocmask, SIG_BLOCK, &sigusr1_bit, ro_page, 8);
    int mask_err = errno;
    uint64_t mask_cur = 0;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &mask_cur, 8);
    uint64_t mask_alias = sigusr2_bit;
    long r_mask_alias = syscall(SYS_rt_sigprocmask, SIG_SETMASK, &mask_alias, &mask_alias, 8);
    uint64_t mask_after_alias = 0;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &mask_after_alias, 8);
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &zero_mask, NULL, 8);
    check("rt_sigprocmask commits before oset copyout and handles alias",
          r_mask == -1 && mask_err == EFAULT &&
              mask_cur == sigusr1_bit &&
              r_mask_alias == 0 &&
              mask_alias == sigusr1_bit &&
              mask_after_alias == sigusr2_bit);

    syscall(SYS_sigaltstack, &dis, NULL);
    stack_t ss_next = {.ss_sp = alt_sp, .ss_size = 16384, .ss_flags = 0};
    errno = 0;
    long r_ss = syscall(SYS_sigaltstack, &ss_next, ro_page);
    int ss_err = errno;
    stack_t ss_cur = {0};
    syscall(SYS_sigaltstack, NULL, &ss_cur);
    stack_t ss_alias = {.ss_sp = NULL, .ss_size = 0, .ss_flags = SS_DISABLE};
    long r_ss_alias = syscall(SYS_sigaltstack, &ss_alias, &ss_alias);
    stack_t ss_after_alias = {0};
    syscall(SYS_sigaltstack, NULL, &ss_after_alias);
    check("sigaltstack commits before oss copyout and handles alias",
          r_ss == -1 && ss_err == EFAULT &&
              ss_cur.ss_sp == alt_sp && ss_cur.ss_size == 16384 && ss_cur.ss_flags == 0 &&
              r_ss_alias == 0 &&
              ss_alias.ss_sp == alt_sp && ss_alias.ss_size == 16384 && ss_alias.ss_flags == 0 &&
              (ss_after_alias.ss_flags & SS_DISABLE) != 0);

    return failures != 0;
}

#else
int main(void) {
    check("arm64-only test", 1);
    return 0;
}
#endif

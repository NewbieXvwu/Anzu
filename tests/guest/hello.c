// SPDX-License-Identifier: GPL-3.0-or-later
// A freestanding static arm64 Linux program for the M1 pipeline: raw
// system calls, no libc. It prints what it checks; the CI job compares its
// output with hello.expected.

typedef unsigned long u64;
typedef long i64;

long check_preserved(void);

static i64 sys6(i64 nr, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

#define sys3(nr, a, b, c) sys6(nr, (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)

enum {
    NR_write = 64,
    NR_exit_group = 94,
    NR_clock_gettime = 113,
    NR_sched_yield = 124,
    NR_uname = 160,
    NR_getpid = 172,
    NR_munmap = 215,
    NR_mmap = 222,
};

static u64 len(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void put(const char *s) { sys3(NR_write, 1, s, len(s)); }

static void put_dec(u64 v) {
    char buf[24];
    int i = 23;
    buf[i] = 0;
    do {
        buf[--i] = '0' + v % 10;
        v /= 10;
    } while (v);
    put(buf + i);
}

static void check(const char *what, int ok) {
    put(what);
    put(ok ? ": ok\n" : ": FAILED\n");
}

// Linux coarse clocks can lag by one tick. Compare epochs in whole
// seconds and leave room for rounding and scheduling between syscalls.
static int same_epoch(i64 clock, i64 coarse) {
    u64 t[2], c[2];
    if (sys3(NR_clock_gettime, clock, t, 0) || sys3(NR_clock_gettime, coarse, c, 0))
        return 0;
    return (t[0] > c[0] ? t[0] - c[0] : c[0] - t[0]) <= 2;
}

static u64 get_tp(void) {
    u64 v;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(v));
    return v;
}

static void set_tp(u64 v) { __asm__ volatile("msr tpidr_el0, %0" ::"r"(v)); }

static u64 tls_block[4];

void guest_main(u64 *sp) {
    u64 argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;

    put("hello from arm64 linux\n");
    put("argc ");
    put_dec(argc);
    put("\n");
    for (u64 i = 0; i < argc; i++) {
        put("argv ");
        put_dec(i);
        put(" ");
        put(argv[i]);
        put("\n");
    }

    // auxv: page size must be 16 KiB.
    char **e = envp;
    while (*e) e++;
    u64 *auxv = (u64 *)(e + 1);
    u64 pagesz = 0;
    for (u64 *a = auxv; a[0]; a += 2)
        if (a[0] == 6) pagesz = a[1];
    check("page size 16384", pagesz == 16384);

    set_tp((u64)tls_block);
    check("thread pointer reads back", get_tp() == (u64)tls_block);
    sys3(NR_getpid, 0, 0, 0);
    sys3(NR_sched_yield, 0, 0, 0);
    check("thread pointer survives system calls", get_tp() == (u64)tls_block);

    long changed = check_preserved();
    check("system call keeps registers", changed == 0);
    if (changed) {
        put("changed mask ");
        put_dec((u64)changed);
        put("\n");
    }

    char uts[6 * 65];
    check("uname", sys3(NR_uname, uts, 0, 0) == 0);
    put("machine ");
    put(uts + 4 * 65);
    put("\n");

    u64 t1[2], t2[2];
    sys3(NR_clock_gettime, 1, t1, 0);
    sys3(NR_clock_gettime, 1, t2, 0);
    check("monotonic clock", t2[0] > t1[0] || (t2[0] == t1[0] && t2[1] >= t1[1]));

    check("coarse realtime clock", same_epoch(0, 5));
    check("coarse monotonic clock", same_epoch(1, 6));

    // An anonymous mapping, written and unmapped.
    i64 p = sys6(NR_mmap, 0, 65536, 3, 0x22, -1, 0);
    check("mmap", p > 0 && (p & 16383) == 0);
    if (p > 0) {
        ((volatile char *)p)[65535] = 1;
        check("munmap", sys3(NR_munmap, p, 65536, 0) == 0);
    }

    check("bad fd gives EBADF", sys3(NR_write, 99, "x", 1) == -9);

    put("bye\n");
    sys3(NR_exit_group, 7, 0, 0);
    for (;;) {
    }
}

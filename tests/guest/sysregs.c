// SPDX-License-Identifier: GPL-3.0-or-later
// Exercises rewritten system-register reads: direct CTR_EL0, bionic's
// sysconf cache line queries (which read CTR_EL0), EL0 ID registers, and
// agreement with AT_HWCAP (including --cpu-profile conservative).

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

#ifndef AT_HWCAP2
#define AT_HWCAP2 26
#endif
#ifndef HWCAP_FP
#define HWCAP_FP (1UL << 0)
#endif
#ifndef HWCAP_ASIMD
#define HWCAP_ASIMD (1UL << 1)
#endif
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1UL << 7)
#endif
#ifndef HWCAP_ATOMICS
#define HWCAP_ATOMICS (1UL << 8)
#endif
#ifndef HWCAP_FPHP
#define HWCAP_FPHP (1UL << 9)
#endif
#ifndef HWCAP_ASIMDHP
#define HWCAP_ASIMDHP (1UL << 10)
#endif

static int is_pow2_line(unsigned v) {
    return v >= 16 && v <= 256 && (v & (v - 1)) == 0;
}

static int sfield(uint64_t reg, unsigned shift) {
    return (int)(((int64_t)(reg << (60 - shift))) >> 60);
}

int main(int argc, char **argv) {
    int conservative = argc > 1 && strcmp(argv[1], "--conservative") == 0;
    int fail = 0;

    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    unsigned iline = 4u << (ctr & 0xf);
    unsigned dline = 4u << ((ctr >> 16) & 0xf);
    long sc_dline = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
    long sc_iline = sysconf(_SC_LEVEL1_ICACHE_LINESIZE);
    int ok_lines = is_pow2_line(iline) && is_pow2_line(dline);
    int ok_dcache = sc_dline == (long)dline;
    int ok_icache = sc_iline == (long)iline;
    printf("ctr lines %s\n", ok_lines ? "ok" : "bad");
    printf("sysconf dcache %s\n", ok_dcache ? "ok" : "bad");
    printf("sysconf icache %s\n", ok_icache ? "ok" : "bad");
    if (!ok_lines || !ok_dcache || !ok_icache) fail = 1;

    uint64_t midr = 0, mpidr = 0, revidr = 0, pfr0 = 0, isar0 = 0, isar1 = 0;
    __asm__ volatile("mrs %0, midr_el1" : "=r"(midr));
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    __asm__ volatile("mrs %0, revidr_el1" : "=r"(revidr));
    __asm__ volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr0));
    __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
    __asm__ volatile("mrs %0, id_aa64isar1_el1" : "=r"(isar1));
    // Also exercise xzr destination (must not fault or clobber sp).
    __asm__ volatile("mrs xzr, ctr_el0");

    unsigned crc32 = (unsigned)((isar0 >> 16) & 0xf);
    unsigned atomic = (unsigned)((isar0 >> 20) & 0xf);
    int fp = sfield(pfr0, 16);
    int asimd = sfield(pfr0, 20);
    unsigned long hwcap = getauxval(AT_HWCAP);

    int has_fp = (hwcap & HWCAP_FP) != 0;
    int has_fphp = (hwcap & HWCAP_FPHP) != 0;
    int has_asimd = (hwcap & HWCAP_ASIMD) != 0;
    int has_asimdhp = (hwcap & HWCAP_ASIMDHP) != 0;
    int has_crc32 = (hwcap & HWCAP_CRC32) != 0;
    int has_atomics = (hwcap & HWCAP_ATOMICS) != 0;

    int ok_midr = midr != 0;
    int ok_mpidr = mpidr != 0;
    int ok_isar0 = crc32 >= 1 && atomic >= 2;
    int ok_atomics = has_atomics == (atomic >= 2);
    int ok_crc32 = has_crc32 == (crc32 >= 1);
    int ok_fp = has_fp == (fp >= 0) && has_fphp == (fp >= 1);
    int ok_asimd = has_asimd == (asimd >= 0) && has_asimdhp == (asimd >= 1);
    int ok_reads = (pfr0 | revidr | isar1) != ~0ULL;

    printf("midr %s\n", ok_midr ? "ok" : "bad");
    printf("mpidr %s\n", ok_mpidr ? "ok" : "bad");
    printf("isar0 %s\n", ok_isar0 ? "ok" : "bad");
    printf("hwcap atomics %s\n", ok_atomics ? "ok" : "bad");
    printf("hwcap crc32 %s\n", ok_crc32 ? "ok" : "bad");
    printf("hwcap fp %s\n", ok_fp ? "ok" : "bad");
    printf("hwcap asimd %s\n", ok_asimd ? "ok" : "bad");
    printf("id_reads %s\n", ok_reads ? "ok" : "bad");
    if (!ok_midr || !ok_mpidr || !ok_isar0 || !ok_atomics || !ok_crc32 || !ok_fp || !ok_asimd ||
        !ok_reads) {
        fail = 1;
    }

    if (conservative) {
        uint64_t pfr1 = 0, isar2 = 0, mmfr2 = 0;
        __asm__ volatile("mrs %0, s3_0_c0_c4_1" : "=r"(pfr1));
        __asm__ volatile("mrs %0, s3_0_c0_c6_2" : "=r"(isar2));
        __asm__ volatile("mrs %0, s3_0_c0_c7_2" : "=r"(mmfr2));
        unsigned long hwcap2 = getauxval(AT_HWCAP2);
        unsigned long want_hwcap = HWCAP_FP | HWCAP_ASIMD | HWCAP_CRC32 | HWCAP_ATOMICS;
        int ok_cons = pfr0 == 0x11ULL && isar0 == ((1ULL << 16) | (2ULL << 20)) && isar1 == 0 &&
                      pfr1 == 0 && isar2 == 0 && mmfr2 == 0 && hwcap == want_hwcap && hwcap2 == 0;
        printf("conservative %s\n", ok_cons ? "ok" : "bad");
        if (!ok_cons) fail = 1;
    }

    fflush(stdout);
    return fail;
}

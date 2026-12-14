// SPDX-License-Identifier: GPL-3.0-or-later
// Exercises rewritten system-register reads: direct CTR_EL0, bionic's
// sysconf cache line queries (which read CTR_EL0), and EL0 ID registers.

#include <stdint.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <unistd.h>

#ifndef HWCAP_ATOMICS
#define HWCAP_ATOMICS (1UL << 8)
#endif

static int is_pow2_line(unsigned v) {
    return v >= 16 && v <= 256 && (v & (v - 1)) == 0;
}

int main(void) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    unsigned iline = 4u << (ctr & 0xf);
    unsigned dline = 4u << ((ctr >> 16) & 0xf);

    long sc_dline = sysconf(_SC_LEVEL1_DCACHE_LINESIZE);
    long sc_iline = sysconf(_SC_LEVEL1_ICACHE_LINESIZE);

    printf("ctr lines %s\n", (is_pow2_line(iline) && is_pow2_line(dline)) ? "ok" : "bad");
    printf("sysconf dcache %s\n", sc_dline == (long)dline ? "ok" : "bad");
    printf("sysconf icache %s\n", sc_iline == (long)iline ? "ok" : "bad");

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
    printf("midr %s\n", midr != 0 ? "ok" : "bad");
    printf("mpidr %s\n", mpidr != 0 ? "ok" : "bad");
    unsigned long hwcap = getauxval(AT_HWCAP);
    int has_atomics = (hwcap & HWCAP_ATOMICS) != 0;
    printf("isar0 %s\n", (crc32 >= 1 && atomic >= 2) ? "ok" : "bad");
    printf("hwcap atomics %s\n", (has_atomics == (atomic >= 2)) ? "ok" : "bad");
    printf("id_reads %s\n", (pfr0 | revidr | isar1) != ~0ULL ? "ok" : "bad");
    fflush(stdout);
    return 0;
}

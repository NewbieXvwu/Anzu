// SPDX-License-Identifier: GPL-3.0-or-later
// WFI and WFIT from user code return at once with no signal: Linux traps
// them (SCTLR_EL1.nTWI clear) and wfi_handler in arch/arm64/kernel/traps.c
// skips the instruction. WFE and WFET are not trapped and return on an
// event or their timeout. WFIT and WFET need FEAT_WFxT (HWCAP2_WFXT);
// without it they are reported as ok and skipped, noted on stderr only.

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/auxv.h>

#ifndef HWCAP2_WFXT
#define HWCAP2_WFXT (1UL << 31)
#endif

static volatile sig_atomic_t sigill_runs;

static void on_sigill(int s) {
    (void)s;
    sigill_runs++;
}

static uint64_t cntvct(void) {
    uint64_t v;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static void wfi(void) { __asm__ volatile("wfi" ::: "memory"); }

// wfit x1 and wfet x1, spelled as words for assemblers without WFxT.
static void wfit(uint64_t deadline) {
    register uint64_t x1 __asm__("x1") = deadline;
    __asm__ volatile(".inst 0xd5031021" : : "r"(x1) : "memory");
}

static void wfet(uint64_t deadline) {
    register uint64_t x1 __asm__("x1") = deadline;
    __asm__ volatile(".inst 0xd5031001" : : "r"(x1) : "memory");
}

int main(void) {
    int wfxt = (getauxval(AT_HWCAP2) & HWCAP2_WFXT) != 0;
    if (!wfxt) {
        fprintf(stderr, "no HWCAP2_WFXT: wfit and wfet skipped\n");
    }

    wfi();
    printf("wfi: ok\n");

    if (wfxt) {
        wfit(~0ULL);
    }
    printf("wfit ~0: ok\n");
    if (wfxt) {
        wfit(0x4000000000000000ULL);
    }
    printf("wfit 1<<62: ok\n");
    if (wfxt) {
        wfit(cntvct() + 1);
    }
    printf("wfit cntvct+1: ok\n");

    // SEVL sets the event register, so the WFE after it returns at once.
    __asm__ volatile("sevl; wfe" ::: "memory");
    printf("wfe: ok\n");
    if (wfxt) {
        // About 4 us at the 24 MHz of Apple cores, less on most others.
        wfet(cntvct() + 100);
    }
    printf("wfet cntvct+100: ok\n");

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigill;
    sigaction(SIGILL, &sa, NULL);
    wfi();
    if (wfxt) {
        wfit(~0ULL);
    }
    printf("wfi and wfit with a SIGILL handler: %s\n",
           sigill_runs == 0 ? "ok" : "handler ran");
    return 0;
}

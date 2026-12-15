// SPDX-License-Identifier: GPL-3.0-or-later
// Calls the arm64 CPU options of prctl (SVE, SME, pointer authentication)
// and checks each result against what Linux returns for the features the
// auxiliary vector advertises (Documentation/arch/arm64/sve.rst, sme.rst,
// pointer-authentication.rst, kernel/sys.c), so the output is the same on
// any CPU. Each line says "ok", or "bad" with what came back.

#include <errno.h>
#include <stdio.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef HWCAP_SVE
#define HWCAP_SVE (1UL << 22)
#endif
#ifndef HWCAP_PACA
#define HWCAP_PACA (1UL << 30)
#endif
#ifndef HWCAP2_SME
#define HWCAP2_SME (1UL << 23)
#endif

#define PAC_ADDRESS_KEYS \
    (PR_PAC_APIAKEY | PR_PAC_APIBKEY | PR_PAC_APDAKEY | PR_PAC_APDBKEY)

static int failures;

static long call(int option, unsigned long a2, unsigned long a3, unsigned long a4,
                 unsigned long a5, int *err) {
    errno = 0;
    long ret = prctl(option, a2, a3, a4, a5);
    *err = errno;
    return ret;
}

// The same call through syscall(2), with the option as a full 64-bit argument.
// Linux kernel/sys.c declares prctl's option as int and arg2..arg5 as
// unsigned long, so the kernel keeps the low 32 bits of option and all 64
// bits of the trailing arguments.
static long raw_call(unsigned long option, unsigned long a2, unsigned long a3,
                     unsigned long a4, unsigned long a5, int *err) {
    errno = 0;
    long ret = syscall(SYS_prctl, option, a2, a3, a4, a5);
    *err = errno;
    return ret;
}

static void check(const char *name, int good, long ret, int err) {
    if (good) {
        printf("%s: ok\n", name);
    } else {
        printf("%s: bad (%ld, errno %d)\n", name, ret, err);
        failures++;
    }
}

// The plain call and the raw syscall give the same return value and errno.
static void same(const char *name, long plain, int plain_err, long raw, int raw_err) {
    if (plain == raw && plain_err == raw_err) {
        printf("%s: ok\n", name);
    } else {
        printf("%s: bad (plain %ld errno %d, raw %ld errno %d)\n", name, plain, plain_err,
               raw, raw_err);
        failures++;
    }
}

// The call fails with EINVAL.
static void einval(const char *name, int option, unsigned long a2, unsigned long a3,
                   unsigned long a4, unsigned long a5) {
    int err;
    long ret = call(option, a2, a3, a4, a5, &err);
    check(name, ret == -1 && err == EINVAL, ret, err);
}

// SVE and SME: EINVAL without the feature; with it, the vector length can
// be read and set to its current value.
static void vector(const char *name, int has, int set_option, int get_option,
                   unsigned long len_mask) {
    char what[64];
    int err;
    long got = call(get_option, 0, 0, 0, 0, &err);
    snprintf(what, sizeof(what), "%s get_vl", name);
    check(what, has ? got > 0 : (got == -1 && err == EINVAL), got, err);
    unsigned long len = has && got > 0 ? (unsigned long)got & len_mask : 16;
    long set = call(set_option, len, 0, 0, 0, &err);
    snprintf(what, sizeof(what), "%s set_vl", name);
    check(what, has ? set > 0 : (set == -1 && err == EINVAL), set, err);
}

int main(void) {
    unsigned long hwcap = getauxval(AT_HWCAP);
    unsigned long hwcap2 = getauxval(AT_HWCAP2);
    int sve = (hwcap & HWCAP_SVE) != 0;
    int sme = (hwcap2 & HWCAP2_SME) != 0;
    int paca = (hwcap & HWCAP_PACA) != 0;

    vector("sve", sve, PR_SVE_SET_VL, PR_SVE_GET_VL, PR_SVE_VL_LEN_MASK);
    vector("sme", sme, PR_SME_SET_VL, PR_SME_GET_VL, PR_SME_VL_LEN_MASK);

    // With HWCAP_PACA the enabled keys are some of the four address keys;
    // without it, EINVAL.
    int err;
    long keys = call(PR_PAC_GET_ENABLED_KEYS, 0, 0, 0, 0, &err);
    check("pac get_enabled_keys",
          paca ? (keys >= 0 && (keys & ~PAC_ADDRESS_KEYS) == 0)
               : (keys == -1 && err == EINVAL),
          keys, err);

    // Linux takes prctl's option as int and the trailing arguments as
    // unsigned long, so a raw syscall with upper option bits set returns the
    // same mask as the plain option.
    int raw_err;
    long raw_keys = raw_call((1UL << 32) | (unsigned long)PR_PAC_GET_ENABLED_KEYS, 0, 0, 0,
                             0, &raw_err);
    same("pac get_enabled_keys high option bits", keys, err, raw_keys, raw_err);

    // A request that leaves every key as it is succeeds with HWCAP_PACA.
    long ret = call(PR_PAC_SET_ENABLED_KEYS, 0, 0, 0, 0, &err);
    check("pac set_enabled_keys none", paca ? ret == 0 : (ret == -1 && err == EINVAL),
          ret, err);
    long raw_ret = raw_call((1UL << 32) | (unsigned long)PR_PAC_SET_ENABLED_KEYS, 0, 0, 0, 0,
                            &raw_err);
    same("pac set_enabled_keys none high option bits", ret, err, raw_ret, raw_err);
    unsigned long on = paca && keys > 0 ? (unsigned long)keys : 0;
    ret = call(PR_PAC_SET_ENABLED_KEYS, PAC_ADDRESS_KEYS, on, 0, 0, &err);
    check("pac set_enabled_keys unchanged",
          paca ? ret == 0 : (ret == -1 && err == EINVAL), ret, err);
    raw_ret = raw_call((1UL << 32) | (unsigned long)PR_PAC_SET_ENABLED_KEYS,
                       PAC_ADDRESS_KEYS, on, 0, 0, &raw_err);
    same("pac set_enabled_keys unchanged high option bits", ret, err, raw_ret, raw_err);

    // Invalid arguments: EINVAL with or without HWCAP_PACA. Trailing
    // arguments keep all 64 bits, so a high bit in an unused argument is
    // still non-zero.
    einval("pac get_enabled_keys arg2", PR_PAC_GET_ENABLED_KEYS, 1, 0, 0, 0);
    einval("pac get_enabled_keys arg2 high", PR_PAC_GET_ENABLED_KEYS, 1UL << 32, 0, 0, 0);
    einval("pac get_enabled_keys arg5", PR_PAC_GET_ENABLED_KEYS, 0, 0, 0, 1);
    einval("pac set_enabled_keys ga key", PR_PAC_SET_ENABLED_KEYS, PR_PAC_APGAKEY, 0, 0, 0);
    einval("pac set_enabled_keys unknown key", PR_PAC_SET_ENABLED_KEYS, 1UL << 5, 0, 0, 0);
    einval("pac set_enabled_keys enabled outside keys", PR_PAC_SET_ENABLED_KEYS,
           PR_PAC_APIAKEY, PR_PAC_APIAKEY | PR_PAC_APIBKEY, 0, 0);
    einval("pac set_enabled_keys arg4", PR_PAC_SET_ENABLED_KEYS, 0, 0, 1, 0);
    einval("pac reset_keys unknown key", PR_PAC_RESET_KEYS, 1UL << 5, 0, 0, 0);
    einval("pac reset_keys arg3", PR_PAC_RESET_KEYS, PR_PAC_APIAKEY, 1, 0, 0);
    einval("pac reset_keys arg5", PR_PAC_RESET_KEYS, PR_PAC_APIAKEY, 0, 0, 1);
    einval("pac reset_keys arg5 high", PR_PAC_RESET_KEYS, 0, 0, 0, 1UL << 32);

    // The keys are as they were.
    long after = call(PR_PAC_GET_ENABLED_KEYS, 0, 0, 0, 0, &err);
    check("pac keys kept", after == keys, after, err);
    return failures != 0;
}

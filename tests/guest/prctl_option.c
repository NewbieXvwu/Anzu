// SPDX-License-Identifier: GPL-3.0-or-later
// Calls non-CPU prctl options twice through raw syscall(2): once with the
// plain option and once with the same low 32 bits plus upper option bits
// set. Linux kernel/sys.c declares prctl's option as int and arg2..arg5 as
// unsigned long, so the kernel keeps only the low 32 bits of the option and
// all 64 bits of the trailing arguments; both calls must behave the same.
// Each line says "ok", or "bad" with what came back.

#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define HIGH (1UL << 32)
#define VMA_PAGE 16384

static int failures;

static long raw(unsigned long option, unsigned long a2, unsigned long a3,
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

static void same(const char *name, long plain, int plain_err, long high, int high_err) {
    if (plain == high && plain_err == high_err) {
        printf("%s: ok\n", name);
    } else {
        printf("%s: bad (plain %ld errno %d, high %ld errno %d)\n", name, plain, plain_err,
               high, high_err);
        failures++;
    }
}

// Both the plain and the high-option-bits call fail with EINVAL.
static void einval_both(const char *name, unsigned long option, unsigned long a2,
                        unsigned long a3, unsigned long a4, unsigned long a5) {
    int plain_err, high_err;
    long plain = raw(option, a2, a3, a4, a5, &plain_err);
    long high = raw(option | HIGH, a2, a3, a4, a5, &high_err);
    if (plain == -1 && plain_err == EINVAL && high == -1 && high_err == EINVAL) {
        printf("%s: ok\n", name);
    } else {
        printf("%s: bad (plain %ld errno %d, high %ld errno %d)\n", name, plain, plain_err,
               high, high_err);
        failures++;
    }
}

// PR_GET_NAME returns 0 and fills the 16-byte buffer; the high-option-bits
// call must return the same bytes as the plain one.
static void get_name(const char *name) {
    char plain[16], high[16];
    int plain_err, high_err;
    long plain_ret, high_ret;

    memset(plain, 0x5a, sizeof(plain));
    plain_ret = raw(PR_GET_NAME, (unsigned long)plain, 0, 0, 0, &plain_err);
    memset(high, 0x5a, sizeof(high));
    high_ret = raw(HIGH | (unsigned long)PR_GET_NAME, (unsigned long)high, 0, 0, 0, &high_err);
    if (plain_ret == 0 && plain_err == 0 && high_ret == 0 && high_err == 0 &&
        memcmp(plain, high, sizeof(plain)) == 0) {
        printf("%s: ok\n", name);
    } else {
        printf("%s: bad (plain %ld errno %d, high %ld errno %d, buffers %s)\n", name, plain_ret,
               plain_err, high_ret, high_err,
               memcmp(plain, high, sizeof(plain)) == 0 ? "match" : "differ");
        failures++;
    }
}

// Returns whether /proc/self/maps has a line containing `needle`.
static int maps_contain(const char *needle) {
    char line[512];
    int found = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (f == NULL) {
        return 0;
    }
    while (fgets(line, sizeof(line), f) != NULL) {
        if (strstr(line, needle) != NULL) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

int main(void) {
    int err;
    int plain_err;
    long plain, high, ret;

    get_name("get_name high option bits");

    // PR_SET_NAME: the plain and high-option-bits calls set the same name.
    ret = raw(PR_SET_NAME, (unsigned long)"plain-name", 0, 0, 0, &err);
    check("set_name plain", ret == 0 && err == 0, ret, err);
    get_name("get_name after plain set");
    ret = raw(HIGH | (unsigned long)PR_SET_NAME, (unsigned long)"high-name", 0, 0, 0, &err);
    check("set_name high option bits", ret == 0 && err == 0, ret, err);
    get_name("get_name after high set");

    // PR_GET_DUMPABLE: same return value and errno through both forms.
    plain = raw(PR_GET_DUMPABLE, 0, 0, 0, 0, &plain_err);
    high = raw(HIGH | (unsigned long)PR_GET_DUMPABLE, 0, 0, 0, 0, &err);
    same("get_dumpable high option bits", plain, plain_err, high, err);

    // PR_SET_KEEPCAPS / PR_GET_KEEPCAPS: Darwin's credential path matches the
    // plain option for both the setter and the getter.
    ret = raw(PR_SET_KEEPCAPS, 0, 0, 0, 0, &err);
    check("reset_keepcaps 0", ret == 0 && err == 0, ret, err);
    ret = raw(PR_SET_KEEPCAPS, 1, 0, 0, 0, &err);
    check("set_keepcaps 1", ret == 0 && err == 0, ret, err);
    plain = raw(PR_GET_KEEPCAPS, 0, 0, 0, 0, &plain_err);
    check("get_keepcaps after set", plain == 1 && plain_err == 0, plain, plain_err);
    high = raw(HIGH | (unsigned long)PR_GET_KEEPCAPS, 0, 0, 0, 0, &err);
    same("get_keepcaps high option bits", plain, plain_err, high, err);

    ret = raw(PR_SET_KEEPCAPS, 0, 0, 0, 0, &err);
    check("reset_keepcaps 0 again", ret == 0 && err == 0, ret, err);
    ret = raw(HIGH | (unsigned long)PR_SET_KEEPCAPS, 1, 0, 0, 0, &err);
    check("set_keepcaps 1 high option bits", ret == 0 && err == 0, ret, err);
    plain = raw(PR_GET_KEEPCAPS, 0, 0, 0, 0, &plain_err);
    check("get_keepcaps after high set", plain == 1 && plain_err == 0, plain, plain_err);
    // Trailing arguments keep all 64 bits: a high bit in arg2 is above 1.
    einval_both("set_keepcaps arg2 high", PR_SET_KEEPCAPS, HIGH, 0, 0, 0);
    ret = raw(PR_SET_KEEPCAPS, 0, 0, 0, 0, &err);
    check("reset_keepcaps 0 final", ret == 0 && err == 0, ret, err);

    // PR_CAPBSET_READ: both forms read the bounding set, and a capability
    // number above the limit is EINVAL in both (arg2 keeps all 64 bits).
    plain = raw(PR_CAPBSET_READ, 0, 0, 0, 0, &plain_err);
    check("capbset_read CAP_CHOWN", plain == 1 && plain_err == 0, plain, plain_err);
    high = raw(HIGH | (unsigned long)PR_CAPBSET_READ, 0, 0, 0, 0, &err);
    same("capbset_read high option bits", plain, plain_err, high, err);
    einval_both("capbset_read cap index high", PR_CAPBSET_READ, HIGH, 0, 0, 0);

    // PR_SET_TAGGED_ADDR_CTRL / PR_GET_TAGGED_ADDR_CTRL: bionic enables the
    // tagged-address ABI at startup and its heap pointers are tagged, so pass
    // the current control value back, keeping the ABI as it is. Both option
    // forms must get the same answer (EINVAL on Anzu, and whatever the kernel
    // returns on Linux).
    plain = raw(PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0, &plain_err);
    unsigned long keep = plain > 0 ? (unsigned long)plain : 0;
    plain = raw(PR_SET_TAGGED_ADDR_CTRL, keep, 0, 0, 0, &plain_err);
    high = raw(HIGH | (unsigned long)PR_SET_TAGGED_ADDR_CTRL, keep, 0, 0, 0, &err);
    same("set_tagged_addr_ctrl high option bits", plain, plain_err, high, err);
    plain = raw(PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0, &plain_err);
    high = raw(HIGH | (unsigned long)PR_GET_TAGGED_ADDR_CTRL, 0, 0, 0, 0, &err);
    same("get_tagged_addr_ctrl high option bits", plain, plain_err, high, err);

    // PR_SET_VMA: both option forms must set (or refuse) the anonymous VMA
    // name the same way. A kernel without anonymous VMA names refuses with
    // EINVAL and /proc/self/maps shows no name; a high bit in the subcommand
    // argument is EINVAL.
    char *vma = mmap(NULL, VMA_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (vma == MAP_FAILED) {
        check("mmap for set_vma", 0, -1, errno);
    } else {
        int plain_visible, high_visible;
        plain = raw(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)vma, VMA_PAGE,
                    (unsigned long)"plain-vma", &plain_err);
        plain_visible = maps_contain("plain-vma");
        check("set_vma plain consistent with maps",
              (plain == 0 && plain_err == 0) == plain_visible, plain, plain_err);
        high = raw(HIGH | (unsigned long)PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)vma,
                   VMA_PAGE, (unsigned long)"high-vma", &err);
        high_visible = maps_contain("high-vma");
        same("set_vma high option bits", plain, plain_err, high, err);
        check("set_vma high option bits name visible", high_visible == plain_visible, high, err);
        einval_both("set_vma arg2 high", PR_SET_VMA, HIGH, (unsigned long)vma, VMA_PAGE,
                    (unsigned long)"x");
        munmap(vma, VMA_PAGE);
    }

    // An unknown low word stays unknown with upper bits set: Linux returns
    // EINVAL for both forms; Darwin's dispatch accepts unknown options for
    // now, so both forms must still agree.
    plain = raw(0xdead, 0, 0, 0, 0, &plain_err);
    high = raw(HIGH | 0xdead, 0, 0, 0, 0, &err);
    if (plain == high && plain_err == err && (plain != -1 || plain_err == EINVAL)) {
        printf("unknown option high bits: ok\n");
    } else {
        printf("unknown option high bits: bad (plain %ld errno %d, high %ld errno %d)\n", plain,
               plain_err, high, err);
        failures++;
    }

    return failures != 0;
}

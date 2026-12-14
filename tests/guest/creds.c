// SPDX-License-Identifier: GPL-3.0-or-later
// Credentials as Android's init and its children change them: starting as
// root, setting supplementary groups, dropping to the system user while
// keeping capabilities, trimming them with capset, and ambient
// capabilities. Runs as root (qemu.sh runs it under sudo, check.sh with
// --uid 0).
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <linux/capability.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SYSTEM 1000

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static long sys(long r) { return r < 0 ? -errno : r; }

struct caps {
    uint64_t effective, permitted, inheritable;
};

static long get(struct caps *c) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    long r = sys(syscall(SYS_capget, &h, d));
    c->effective = d[0].effective | (uint64_t)d[1].effective << 32;
    c->permitted = d[0].permitted | (uint64_t)d[1].permitted << 32;
    c->inheritable = d[0].inheritable | (uint64_t)d[1].inheritable << 32;
    return r;
}

static long set(uint64_t e, uint64_t p, uint64_t i) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2] = {
        {(uint32_t)e, (uint32_t)p, (uint32_t)i},
        {(uint32_t)(e >> 32), (uint32_t)(p >> 32), (uint32_t)(i >> 32)},
    };
    return sys(syscall(SYS_capset, &h, d));
}

#define BIT(c) ((uint64_t)1 << (c))

int main(void) {
    uid_t r, e, s;
    struct caps c;

    check("starts as root",
          getresuid(&r, &e, &s) == 0 && r == 0 && e == 0 && s == 0 && getgid() == 0);
    check("root has CAP_SETUID and CAP_SETPCAP",
          get(&c) == 0 && (c.effective & BIT(CAP_SETUID)) && (c.permitted & BIT(CAP_SETPCAP)));

    struct __user_cap_header_struct bad = {0x12345678, 0};
    check("capget with an unknown version gives EINVAL",
          sys(syscall(SYS_capget, &bad, &(struct __user_cap_data_struct[2]){0})) == -EINVAL);
    check("and writes back version 3", bad.version == _LINUX_CAPABILITY_VERSION_3);
    check("PR_CAPBSET_READ", sys(prctl(PR_CAPBSET_READ, CAP_CHOWN)) == 1 &&
                                 sys(prctl(PR_CAPBSET_READ, 63)) == -EINVAL);

    gid_t groups[] = {3003, 1004};
    gid_t got[4] = {0};
    check("setgroups", sys(setgroups(2, groups)) == 0);
    check("getgroups", getgroups(0, NULL) == 2 && getgroups(4, got) == 2 &&
                           ((got[0] == 1004 && got[1] == 3003) ||
                            (got[0] == 3003 && got[1] == 1004)));
    check("getgroups with too small a buffer", sys(getgroups(1, got)) == -EINVAL);

    check("PR_SET_KEEPCAPS", sys(prctl(PR_SET_KEEPCAPS, 1)) == 0 &&
                                 sys(prctl(PR_GET_KEEPCAPS)) == 1);
    check("setresgid to system", sys(setresgid(SYSTEM, SYSTEM, SYSTEM)) == 0 &&
                                     getegid() == SYSTEM);
    check("setresuid to system", sys(setresuid(SYSTEM, SYSTEM, SYSTEM)) == 0 &&
                                     getresuid(&r, &e, &s) == 0 && r == SYSTEM &&
                                     e == SYSTEM && s == SYSTEM);
    check("keep-caps keeps permitted, clears effective",
          get(&c) == 0 && c.effective == 0 && (c.permitted & BIT(CAP_SETUID)));

    uint64_t bind = BIT(CAP_NET_BIND_SERVICE);
    check("capset down to CAP_NET_BIND_SERVICE",
          set(bind, bind, 0) == 0 && get(&c) == 0 && c.effective == bind && c.permitted == bind);
    check("capset cannot add a capability back", set(bind, bind | BIT(CAP_SETUID), 0) == -EPERM);
    check("setuid back to root fails", sys(setuid(0)) == -EPERM);
    check("setgroups without CAP_SETGID fails", sys(setgroups(1, groups)) == -EPERM);

    check("ambient raise needs the inheritable bit",
          sys(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_BIND_SERVICE, 0, 0)) == -EPERM);
    check("ambient raise", set(bind, bind, bind) == 0 &&
                               sys(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE,
                                         CAP_NET_BIND_SERVICE, 0, 0)) == 0 &&
                               sys(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET,
                                         CAP_NET_BIND_SERVICE, 0, 0)) == 1);
    check("dropping inheritable drops ambient",
          set(bind, bind, 0) == 0 &&
              sys(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, CAP_NET_BIND_SERVICE, 0, 0)) == 0);

    check("setfsuid to root is refused",
          syscall(SYS_setfsuid, 0) == SYSTEM && syscall(SYS_setfsuid, -1) == SYSTEM);
    return failures;
}

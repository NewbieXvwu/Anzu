// SPDX-License-Identifier: GPL-3.0-or-later
// userfaultfd conformance test in SIGBUS mode: creation, UFFDIO_API and
// UFFDIO_REGISTER validation, SIGBUS delivery (BUS_ADRERR and exact address),
// UFFDIO_COPY / UFFDIO_ZEROPAGE from the handler and from another thread,
// EEXIST / ENOENT / partial EAGAIN, read/write EFAULT on a missing page,
// MADV_DONTNEED re-arming, and fork isolation.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/userfaultfd.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef UFFD_USER_MODE_ONLY
#define UFFD_USER_MODE_ONLY 1
#endif

#ifndef UFFD_FEATURE_PAGEFAULT_FLAG_WP
#define UFFD_FEATURE_PAGEFAULT_FLAG_WP (1ULL << 0)
#endif

#ifndef UFFD_FEATURE_SIGBUS
#define UFFD_FEATURE_SIGBUS (1ULL << 7)
#endif

#ifndef UFFDIO_REGISTER_MODE_WP
#define UFFDIO_REGISTER_MODE_WP (1ULL << 1)
#endif

#ifndef __NR_userfaultfd
#define __NR_userfaultfd 282
#endif

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static size_t page_size;
static int g_uffd = -1;
static unsigned char *src_handler;
static unsigned char *src_thread;

enum handler_mode {
    MODE_NONE = 0,
    MODE_HANDLER_COPY = 1,
    MODE_HANDLER_ZERO = 2,
    MODE_DELEGATE_COPY = 3,
    MODE_DELEGATE_ZERO = 4,
};

struct helper_req {
    uintptr_t page_addr;
    int op;
    int pad;
};

static int req_pipe[2] = {-1, -1};
static int ack_pipe[2] = {-1, -1};

static volatile sig_atomic_t g_mode = MODE_NONE;
static volatile sig_atomic_t fault_count;
static volatile sig_atomic_t last_code;
static volatile sig_atomic_t last_handler_ok;
static volatile uintptr_t last_addr;

static int write_all_raw(int fd, const void *buf, size_t n) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(fd, p + done, n - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int read_all_raw(int fd, void *buf, size_t n) {
    unsigned char *p = (unsigned char *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t r = read(fd, p + done, n - done);
        if (r == 0) return 0;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (size_t)r;
    }
    return 1;
}

static int do_copy(int uffd, void *dst, const void *src, size_t len, struct uffdio_copy *out) {
    struct uffdio_copy c;
    memset(&c, 0, sizeof c);
    c.dst = (uint64_t)(uintptr_t)dst;
    c.src = (uint64_t)(uintptr_t)src;
    c.len = (uint64_t)len;
    c.mode = 0;
    int r = ioctl(uffd, UFFDIO_COPY, &c);
    if (out) *out = c;
    return r;
}

static int do_zeropage(int uffd, void *start, size_t len, struct uffdio_zeropage *out) {
    struct uffdio_zeropage z;
    memset(&z, 0, sizeof z);
    z.range.start = (uint64_t)(uintptr_t)start;
    z.range.len = (uint64_t)len;
    z.mode = 0;
    int r = ioctl(uffd, UFFDIO_ZEROPAGE, &z);
    if (out) *out = z;
    return r;
}

static void on_sigbus(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)uctx;
    uintptr_t addr = (uintptr_t)info->si_addr;
    uintptr_t page_addr = addr & ~(uintptr_t)(page_size - 1);

    fault_count++;
    last_code = info->si_code;
    last_addr = addr;

    int ok = 0;
    sig_atomic_t mode = g_mode;
    if (mode == MODE_HANDLER_COPY) {
        struct uffdio_copy c;
        if (do_copy(g_uffd, (void *)page_addr, src_handler, page_size, &c) == 0 &&
            c.copy == (int64_t)page_size) {
            ok = 1;
        }
    } else if (mode == MODE_HANDLER_ZERO) {
        struct uffdio_zeropage z;
        if (do_zeropage(g_uffd, (void *)page_addr, page_size, &z) == 0 &&
            z.zeropage == (int64_t)page_size) {
            ok = 1;
        }
    } else if (mode == MODE_DELEGATE_COPY || mode == MODE_DELEGATE_ZERO) {
        struct helper_req req;
        req.page_addr = page_addr;
        req.op = (int)mode;
        req.pad = 0;
        unsigned char reply = 0;
        if (write_all_raw(req_pipe[1], &req, sizeof req) == 0 &&
            read_all_raw(ack_pipe[0], &reply, 1) == 1 && reply == 1) {
            ok = 1;
        }
    }

    last_handler_ok = ok;
    if (!ok) {
        static const char msg[] = "uffd: fatal SIGBUS could not be resolved\n";
        ssize_t ignored = write(STDERR_FILENO, msg, sizeof msg - 1);
        (void)ignored;
        _exit(99);
    }
}

static void *helper_main(void *arg) {
    (void)arg;
    for (;;) {
        struct helper_req req;
        int rr = read_all_raw(req_pipe[0], &req, sizeof req);
        if (rr <= 0) break;
        unsigned char reply = 0;
        if (req.op == MODE_DELEGATE_COPY) {
            struct uffdio_copy c;
            if (do_copy(g_uffd, (void *)req.page_addr, src_thread, page_size, &c) == 0 &&
                c.copy == (int64_t)page_size) {
                reply = 1;
            }
        } else if (req.op == MODE_DELEGATE_ZERO) {
            struct uffdio_zeropage z;
            if (do_zeropage(g_uffd, (void *)req.page_addr, page_size, &z) == 0 &&
                z.zeropage == (int64_t)page_size) {
                reply = 1;
            }
        }
        if (write_all_raw(ack_pipe[1], &reply, 1) != 0) break;
    }
    return NULL;
}

struct direct_install_arg {
    unsigned char *copy_page;
    unsigned char *zero_page;
    int copy_ok;
    int zero_ok;
};

static void *direct_install_main(void *p) {
    struct direct_install_arg *a = (struct direct_install_arg *)p;
    struct uffdio_copy c;
    struct uffdio_zeropage z;
    a->copy_ok = (do_copy(g_uffd, a->copy_page, src_thread, page_size, &c) == 0 &&
                  c.copy == (int64_t)page_size);
    a->zero_ok = (do_zeropage(g_uffd, a->zero_page, page_size, &z) == 0 &&
                  z.zeropage == (int64_t)page_size);
    return NULL;
}

static unsigned char *map_anon(size_t len) {
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) abort();
    return (unsigned char *)p;
}

static int page_all_byte(const volatile unsigned char *p, size_t len, unsigned char expect) {
    for (size_t i = 0; i < len; i++) {
        if (p[i] != expect) return 0;
    }
    return 1;
}

static int register_missing(int uffd, void *addr, size_t len, uint64_t *ioctls_out) {
    struct uffdio_register reg;
    memset(&reg, 0, sizeof reg);
    reg.range.start = (uint64_t)(uintptr_t)addr;
    reg.range.len = (uint64_t)len;
    reg.mode = UFFDIO_REGISTER_MODE_MISSING;
    int r = ioctl(uffd, UFFDIO_REGISTER, &reg);
    if (ioctls_out) *ioctls_out = reg.ioctls;
    return r;
}

static int unregister_range(int uffd, void *addr, size_t len) {
    struct uffdio_range range;
    memset(&range, 0, sizeof range);
    range.start = (uint64_t)(uintptr_t)addr;
    range.len = (uint64_t)len;
    return ioctl(uffd, UFFDIO_UNREGISTER, &range);
}

int main(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) abort();
    page_size = (size_t)ps;

    // 1. Creation and invalid flags.
    int uffd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | UFFD_USER_MODE_ONLY);
    int fd_flags = (uffd >= 0) ? fcntl(uffd, F_GETFD) : -1;
    check("userfaultfd(O_CLOEXEC | UFFD_USER_MODE_ONLY)",
          uffd >= 0 && fd_flags >= 0 && (fd_flags & FD_CLOEXEC) != 0);
    if (uffd < 0) {
        fprintf(stderr, "userfaultfd failed: errno=%d (%s)\n", errno, strerror(errno));
        printf("%d failures\n", failures);
        return failures;
    }
    g_uffd = uffd;

    errno = 0;
    int bad_fd = (int)syscall(__NR_userfaultfd, O_CLOEXEC | UFFD_USER_MODE_ONLY | O_RDWR);
    int bad_err = errno;
    if (!(bad_fd == -1 && bad_err == EINVAL)) {
        fprintf(stderr, "invalid flags: fd=%d errno=%d (%s)\n", bad_fd, bad_err,
                strerror(bad_err));
    }
    check("userfaultfd invalid flags returns EINVAL", bad_fd == -1 && bad_err == EINVAL);
    if (bad_fd >= 0) close(bad_fd);

    // 2. UFFDIO_API and its errors.
    unsigned char *region = map_anon(10 * page_size);
    src_handler = map_anon(page_size);
    src_thread = map_anon(page_size);
    memset(src_handler, 0x5A, page_size);
    memset(src_thread, 0xA5, page_size);

    errno = 0;
    int r = register_missing(uffd, region, page_size, NULL);
    int err = errno;
    check("ioctl before UFFDIO_API returns EINVAL", r == -1 && err == EINVAL);

    struct uffdio_api api;
    memset(&api, 0, sizeof api);
    api.api = UFFD_API + 1;
    api.features = UFFD_FEATURE_SIGBUS;
    errno = 0;
    r = ioctl(uffd, UFFDIO_API, &api);
    err = errno;
    check("UFFDIO_API wrong api returns EINVAL", r == -1 && err == EINVAL);

    memset(&api, 0, sizeof api);
    api.api = UFFD_API;
    api.features = UFFD_FEATURE_SIGBUS;
    errno = 0;
    r = ioctl(uffd, UFFDIO_API, &api);
    uint64_t expected_api_ioctls =
        (1ULL << _UFFDIO_REGISTER) | (1ULL << _UFFDIO_UNREGISTER) | (1ULL << _UFFDIO_API);
    uint64_t advertised_features = api.features;
    check("UFFDIO_API with UFFD_FEATURE_SIGBUS",
          r == 0 && (advertised_features & UFFD_FEATURE_SIGBUS) != 0 &&
              (api.ioctls & expected_api_ioctls) == expected_api_ioctls);

    memset(&api, 0, sizeof api);
    api.api = UFFD_API;
    api.features = UFFD_FEATURE_SIGBUS;
    errno = 0;
    r = ioctl(uffd, UFFDIO_API, &api);
    err = errno;
    check("second UFFDIO_API returns EINVAL", r == -1 && err == EINVAL);

    // 3. UFFDIO_REGISTER errors and missing-mode registration.
    errno = 0;
    r = register_missing(uffd, region + 1, page_size, NULL);
    err = errno;
    check("UFFDIO_REGISTER unaligned start returns EINVAL", r == -1 && err == EINVAL);

    errno = 0;
    r = register_missing(uffd, region, page_size / 2, NULL);
    err = errno;
    check("UFFDIO_REGISTER unaligned len returns EINVAL", r == -1 && err == EINVAL);

    unsigned char *unmapped = map_anon(page_size);
    if (munmap(unmapped, page_size) != 0) abort();
    errno = 0;
    r = register_missing(uffd, unmapped, page_size, NULL);
    err = errno;
    if (!(r == -1 && err == EINVAL)) {
        fprintf(stderr, "register unmapped: r=%d errno=%d (%s)\n", r, err, strerror(err));
    }
    check("UFFDIO_REGISTER unmapped returns EINVAL", r == -1 && err == EINVAL);

    // UFFD_FEATURE_PAGEFAULT_FLAG_WP is an advertised capability bit on Linux:
    // kernels that advertise it allow MODE_WP even if not echoed back in UFFDIO_API,
    // while implementations without WP support reject MODE_WP with EINVAL.
    unsigned char *wp_page = map_anon(page_size);
    struct uffdio_register wp_reg;
    memset(&wp_reg, 0, sizeof wp_reg);
    wp_reg.range.start = (uint64_t)(uintptr_t)wp_page;
    wp_reg.range.len = (uint64_t)page_size;
    wp_reg.mode = UFFDIO_REGISTER_MODE_WP;
    errno = 0;
    r = ioctl(uffd, UFFDIO_REGISTER, &wp_reg);
    err = errno;
    int wp_supported = (advertised_features & UFFD_FEATURE_PAGEFAULT_FLAG_WP) != 0;
    int wp_ok = wp_supported ? (r == 0) : (r == -1 && err == EINVAL);
    if (!wp_ok) {
        fprintf(stderr, "register MODE_WP (supported=%d): r=%d errno=%d (%s)\n", wp_supported, r,
                err, strerror(err));
    }
    if (r == 0) unregister_range(uffd, wp_page, page_size);
    munmap(wp_page, page_size);
    check("UFFDIO_REGISTER MODE_WP matches advertised feature", wp_ok);

    struct uffdio_register bad_mode_reg;
    memset(&bad_mode_reg, 0, sizeof bad_mode_reg);
    bad_mode_reg.range.start = (uint64_t)(uintptr_t)region;
    bad_mode_reg.range.len = (uint64_t)page_size;
    bad_mode_reg.mode = 1ULL << 60;
    errno = 0;
    r = ioctl(uffd, UFFDIO_REGISTER, &bad_mode_reg);
    err = errno;
    check("UFFDIO_REGISTER unknown mode returns EINVAL", r == -1 && err == EINVAL);

    uint64_t reg_ioctls = 0;
    r = register_missing(uffd, region, 10 * page_size, &reg_ioctls);
    uint64_t expected_reg_ioctls = (1ULL << _UFFDIO_COPY) | (1ULL << _UFFDIO_ZEROPAGE);
    check("UFFDIO_REGISTER MODE_MISSING",
          r == 0 && (reg_ioctls & expected_reg_ioctls) == expected_reg_ioctls);

    // 4. SIGBUS handler with BUS_ADRERR, exact si_addr, and UFFDIO_COPY / UFFDIO_ZEROPAGE.
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sigbus;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGBUS, &sa, NULL) != 0) abort();

    // Page 0: touch at an unaligned offset, resolved by UFFDIO_COPY in the handler.
    size_t off0 = 0x123;
    volatile unsigned char *p0 = region + off0;
    g_mode = MODE_HANDLER_COPY;
    unsigned char v0 = *p0;
    g_mode = MODE_NONE;
    check("missing page raises SIGBUS with BUS_ADRERR and exact addr",
          fault_count == 1 && last_code == BUS_ADRERR &&
              last_addr == (uintptr_t)(region + off0));
    check("UFFDIO_COPY from SIGBUS handler",
          last_handler_ok == 1 && v0 == 0x5A && page_all_byte(region, page_size, 0x5A));

    int before_faults = fault_count;
    unsigned char v0_again = *(volatile unsigned char *)(region + page_size - 1);
    check("second touch of copied page does not fault",
          fault_count == before_faults && v0_again == 0x5A);

    // Page 1: touch at an unaligned offset, resolved by UFFDIO_ZEROPAGE in the handler.
    unsigned char *page1 = region + 1 * page_size;
    size_t off1 = 0x234;
    volatile unsigned char *p1 = page1 + off1;
    before_faults = fault_count;
    g_mode = MODE_HANDLER_ZERO;
    unsigned char v1 = *p1;
    g_mode = MODE_NONE;
    check("UFFDIO_ZEROPAGE from SIGBUS handler",
          fault_count == before_faults + 1 && last_code == BUS_ADRERR &&
              last_addr == (uintptr_t)(page1 + off1) && last_handler_ok == 1 && v1 == 0 &&
              page_all_byte(page1, page_size, 0));

    before_faults = fault_count;
    unsigned char v1_again = *(volatile unsigned char *)(page1 + page_size - 1);
    check("second touch of zeroed page does not fault",
          fault_count == before_faults && v1_again == 0);

    // 5. UFFDIO_COPY and UFFDIO_ZEROPAGE from another thread (both proactive and during SIGBUS).
    unsigned char *page2 = region + 2 * page_size;
    unsigned char *page3 = region + 3 * page_size;
    struct direct_install_arg darg = {page2, page3, 0, 0};
    pthread_t dt;
    if (pthread_create(&dt, NULL, direct_install_main, &darg) != 0) abort();
    if (pthread_join(dt, NULL) != 0) abort();

    before_faults = fault_count;
    int page2_ok = darg.copy_ok && page_all_byte(page2, page_size, 0xA5);
    check("UFFDIO_COPY from another thread", page2_ok && fault_count == before_faults);

    before_faults = fault_count;
    int page3_ok = darg.zero_ok && page_all_byte(page3, page_size, 0);
    check("UFFDIO_ZEROPAGE from another thread", page3_ok && fault_count == before_faults);

    if (pipe(req_pipe) != 0 || pipe(ack_pipe) != 0) abort();
    pthread_t ht;
    if (pthread_create(&ht, NULL, helper_main, NULL) != 0) abort();

    unsigned char *page4 = region + 4 * page_size;
    size_t off4 = 0x345;
    before_faults = fault_count;
    g_mode = MODE_DELEGATE_COPY;
    unsigned char v4 = *(volatile unsigned char *)(page4 + off4);
    g_mode = MODE_NONE;
    check("UFFDIO_COPY from another thread during SIGBUS",
          fault_count == before_faults + 1 && last_code == BUS_ADRERR &&
              last_addr == (uintptr_t)(page4 + off4) && last_handler_ok == 1 && v4 == 0xA5 &&
              page_all_byte(page4, page_size, 0xA5));

    unsigned char *page5 = region + 5 * page_size;
    size_t off5 = 0x456;
    before_faults = fault_count;
    g_mode = MODE_DELEGATE_ZERO;
    unsigned char v5 = *(volatile unsigned char *)(page5 + off5);
    g_mode = MODE_NONE;
    check("UFFDIO_ZEROPAGE from another thread during SIGBUS",
          fault_count == before_faults + 1 && last_code == BUS_ADRERR &&
              last_addr == (uintptr_t)(page5 + off5) && last_handler_ok == 1 && v5 == 0 &&
              page_all_byte(page5, page_size, 0));

    close(req_pipe[1]);
    if (pthread_join(ht, NULL) != 0) abort();
    close(req_pipe[0]);
    close(ack_pipe[0]);
    close(ack_pipe[1]);

    // 6. EEXIST, partial EAGAIN on multi-page copy over a present page, and ENOENT after unregister.
    struct uffdio_copy c;
    errno = 0;
    r = do_copy(uffd, region, src_handler, page_size, &c);
    err = errno;
    check("UFFDIO_COPY on present page returns EEXIST",
          r == -1 && err == EEXIST && c.copy == -EEXIST);

    struct uffdio_zeropage z;
    errno = 0;
    r = do_zeropage(uffd, page1, page_size, &z);
    err = errno;
    check("UFFDIO_ZEROPAGE on present page returns EEXIST",
          r == -1 && err == EEXIST && z.zeropage == -EEXIST);

    // Pages 6, 7, 8: install page 7 first, then copy 3 pages starting at page 6.
    unsigned char *page6 = region + 6 * page_size;
    unsigned char *page7 = region + 7 * page_size;
    unsigned char *page8 = region + 8 * page_size;
    if (do_zeropage(uffd, page7, page_size, &z) != 0) abort();

    unsigned char *src3 = map_anon(3 * page_size);
    memset(src3 + 0 * page_size, 0x11, page_size);
    memset(src3 + 1 * page_size, 0x22, page_size);
    memset(src3 + 2 * page_size, 0x33, page_size);

    errno = 0;
    r = do_copy(uffd, page6, src3, 3 * page_size, &c);
    err = errno;
    before_faults = fault_count;
    int partial_ok = (r == -1 && err == EAGAIN && c.copy == (int64_t)page_size &&
                      page_all_byte(page6, page_size, 0x11) &&
                      page_all_byte(page7, page_size, 0x00) && fault_count == before_faults);
    if (!partial_ok) {
        fprintf(stderr, "partial copy: r=%d errno=%d copy=%lld\n", r, err, (long long)c.copy);
    }
    check("multi-page UFFDIO_COPY over present page returns EAGAIN with partial count", partial_ok);
    munmap(src3, 3 * page_size);

    // Unregister a dedicated page and verify ENOENT for both COPY and ZEROPAGE.
    unsigned char *unreg_page = map_anon(page_size);
    if (register_missing(uffd, unreg_page, page_size, NULL) != 0) abort();
    r = unregister_range(uffd, unreg_page, page_size);
    check("UFFDIO_UNREGISTER", r == 0);

    errno = 0;
    r = do_copy(uffd, unreg_page, src_handler, page_size, &c);
    err = errno;
    if (!(r == -1 && err == ENOENT && c.copy == -ENOENT)) {
        fprintf(stderr, "copy after unregister: r=%d errno=%d copy=%lld\n", r, err,
                (long long)c.copy);
    }
    check("UFFDIO_COPY after UFFDIO_UNREGISTER returns ENOENT",
          r == -1 && err == ENOENT && c.copy == -ENOENT);

    errno = 0;
    r = do_zeropage(uffd, unreg_page, page_size, &z);
    err = errno;
    if (!(r == -1 && err == ENOENT && z.zeropage == -ENOENT)) {
        fprintf(stderr, "zeropage after unregister: r=%d errno=%d zeropage=%lld\n", r, err,
                (long long)z.zeropage);
    }
    check("UFFDIO_ZEROPAGE after UFFDIO_UNREGISTER returns ENOENT",
          r == -1 && err == ENOENT && z.zeropage == -ENOENT);
    munmap(unreg_page, page_size);

    // 7. read/write of a missing page by a system call returns EFAULT without SIGBUS.
    // Page 8 is still missing after the partial copy above.
    int pfd[2];
    if (pipe(pfd) != 0) abort();
    unsigned char seed = 'Z';
    if (write(pfd[1], &seed, 1) != 1) abort();

    before_faults = fault_count;
    errno = 0;
    ssize_t sr = read(pfd[0], page8, 1);
    err = errno;
    if (!(sr == -1 && err == EFAULT && fault_count == before_faults)) {
        fprintf(stderr, "read missing: sr=%zd errno=%d faults=%d->%d\n", sr, err, before_faults,
                (int)fault_count);
    }
    check("read into missing page returns EFAULT",
          sr == -1 && err == EFAULT && fault_count == before_faults);

    before_faults = fault_count;
    errno = 0;
    ssize_t sw = write(pfd[1], page8, 1);
    err = errno;
    if (!(sw == -1 && err == EFAULT && fault_count == before_faults)) {
        fprintf(stderr, "write missing: sw=%zd errno=%d faults=%d->%d\n", sw, err, before_faults,
                (int)fault_count);
    }
    check("write from missing page returns EFAULT",
          sw == -1 && err == EFAULT && fault_count == before_faults);
    close(pfd[0]);
    close(pfd[1]);

    // 8. MADV_DONTNEED on a registered present page makes it missing again.
    r = madvise(region, page_size, MADV_DONTNEED);
    size_t off_dn = 0x77;
    before_faults = fault_count;
    g_mode = MODE_HANDLER_ZERO;
    unsigned char v_dn = *(volatile unsigned char *)(region + off_dn);
    g_mode = MODE_NONE;
    check("MADV_DONTNEED makes registered page missing again",
          r == 0 && fault_count == before_faults + 1 && last_code == BUS_ADRERR &&
              last_addr == (uintptr_t)(region + off_dn) && last_handler_ok == 1 && v_dn == 0 &&
              page_all_byte(region, page_size, 0));

    // 9. fork child sees a registered missing page as zero without SIGBUS,
    // while the parent's page remains missing.
    unsigned char *page9 = region + 9 * page_size;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) abort();
    if (pid == 0) {
        int child_before = fault_count;
        int zeroes = page_all_byte(page9, page_size, 0);
        _exit((zeroes && fault_count == child_before) ? 0 : 1);
    }
    int status = 0;
    pid_t w = waitpid(pid, &status, 0);
    check("fork child sees registered missing page as zero without SIGBUS",
          w == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);

    size_t off9 = 0x55;
    before_faults = fault_count;
    g_mode = MODE_HANDLER_COPY;
    unsigned char v9 = *(volatile unsigned char *)(page9 + off9);
    g_mode = MODE_NONE;
    check("parent page remains missing after fork child read",
          fault_count == before_faults + 1 && last_code == BUS_ADRERR &&
              last_addr == (uintptr_t)(page9 + off9) && last_handler_ok == 1 && v9 == 0x5A);

    munmap(region, 10 * page_size);
    munmap(src_handler, page_size);
    munmap(src_thread, page_size);
    close(uffd);

    printf("%d failures\n", failures);
    return failures;
}

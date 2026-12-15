// SPDX-License-Identifier: GPL-3.0-or-later
// Binder from one thread: two opens of /dev/binder are two binder
// processes. One becomes the context manager, the other calls it with data
// and a file descriptor, and gets a reply. Needs the runtime's binder
// device; real Linux needs binderfs mounted in the root.
#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define AREA (128 * 1024)

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

struct got {
    uint32_t cmds[16];
    int n;
    struct binder_transaction_data tr;
    binder_uintptr_t secctx;
};

// One BINDER_WRITE_READ: writes `len` bytes of commands, then reads what
// there is. Returns the ioctl's result, with errno on failure.
static int talk(int fd, const void *cmds, size_t len, struct got *got) {
    uint8_t rbuf[512];
    struct binder_write_read bwr = {
        .write_size = len,
        .write_buffer = (binder_uintptr_t)cmds,
        .read_size = got ? sizeof rbuf : 0,
        .read_buffer = (binder_uintptr_t)rbuf,
    };
    int r = ioctl(fd, BINDER_WRITE_READ, &bwr);
    if (bwr.write_consumed != len) return -2;
    if (!got) return r;
    memset(got, 0, sizeof *got);
    for (size_t at = 0; at + 4 <= bwr.read_consumed && got->n < 16;) {
        uint32_t cmd;
        memcpy(&cmd, rbuf + at, 4);
        got->cmds[got->n++] = cmd;
        at += 4;
        if (cmd == BR_TRANSACTION_SEC_CTX) {
            struct binder_transaction_data_secctx s;
            memcpy(&s, rbuf + at, sizeof s);
            got->tr = s.transaction_data;
            got->secctx = s.secctx;
        } else if (cmd == BR_TRANSACTION || cmd == BR_REPLY) {
            memcpy(&got->tr, rbuf + at, sizeof got->tr);
        }
        at += _IOC_SIZE(cmd);
    }
    return r;
}

// What the client sends: text, then a file descriptor object.
struct parcel {
    char text[8];
    struct binder_fd_object fd;
};

static int has(const struct got *g, uint32_t cmd) {
    for (int i = 0; i < g->n; i++)
        if (g->cmds[i] == cmd) return 1;
    return 0;
}

// A blocking BINDER_WRITE_READ that a signal interrupts: the commands
// written before are consumed, nothing is read, and the call fails with
// EINTR even under SA_RESTART, since the driver's binder_wait_for_work
// (drivers/android/binder.c) returns -EINTR, which is never restarted.
// The sender repeats its signal until the call ends, so a signal that
// lands before the wait begins is no matter; a call that restarts ends
// the program after two seconds.
static pthread_t reader;
static atomic_int read_done;
static volatile sig_atomic_t signals;

static void on_signal(int sig) {
    (void)sig;
    signals++;
}

static void *signal_reader(void *arg) {
    usleep((uintptr_t)arg);
    for (int i = 0; i < 100 && !read_done; i++) {
        pthread_kill(reader, SIGUSR1);
        usleep(20000);
    }
    if (read_done) return NULL;
    puts("blocking read restarted: FAIL");
    fflush(stdout);
    _exit(1);
}

static void interrupted_reads(int restart) {
    struct sigaction sa = {.sa_handler = on_signal, .sa_flags = restart ? SA_RESTART : 0};
    sigemptyset(&sa.sa_mask);
    sigaction(SIGUSR1, &sa, NULL);
    reader = pthread_self();
    int fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    int ok = fd >= 0 && mmap(NULL, AREA, PROT_READ, MAP_PRIVATE, fd, 0) != MAP_FAILED;
    static const uintptr_t delays[] = {0, 100, 1000, 5000, 20000};
    for (int i = 0; ok && i < 5; i++) {
        uint32_t enter = BC_ENTER_LOOPER;
        uint8_t rbuf[512];
        struct binder_write_read bwr = {
            .write_size = sizeof enter,
            .write_buffer = (binder_uintptr_t)&enter,
            .read_size = sizeof rbuf,
            .read_buffer = (binder_uintptr_t)rbuf,
        };
        pthread_t sender;
        read_done = 0;
        signals = 0;
        if (pthread_create(&sender, NULL, signal_reader, (void *)delays[i])) ok = 0;
        int r = ioctl(fd, BINDER_WRITE_READ, &bwr);
        int err = errno;
        read_done = 1;
        pthread_join(sender, NULL);
        ok &= r == -1 && err == EINTR && signals >= 1 && bwr.write_consumed == sizeof enter &&
              bwr.read_consumed == 0;
    }
    if (fd >= 0) close(fd);
    signal(SIGUSR1, SIG_DFL);
    check(restart ? "read interrupted under SA_RESTART" : "read interrupted", ok);
}

static int open_binder(void) {
    int fd = open("/dev/binder", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -1;
    void *area = mmap(NULL, AREA, PROT_READ, MAP_PRIVATE, fd, 0);
    return area == MAP_FAILED ? -1 : fd;
}

int main(void) {
    int sm = open_binder();
    check("open and map", sm >= 0);
    if (sm < 0) return 1;

    struct binder_version v = {0};
    check("version", ioctl(sm, BINDER_VERSION, &v) == 0 &&
                         v.protocol_version == BINDER_CURRENT_PROTOCOL_VERSION);
    check("writable map refused",
          mmap(NULL, AREA, PROT_READ | PROT_WRITE, MAP_PRIVATE, sm, 0) == MAP_FAILED &&
              errno == EPERM);
    uint32_t threads = 0;
    check("max threads", ioctl(sm, BINDER_SET_MAX_THREADS, &threads) == 0);
    // The manager takes descriptors, or a call carrying one fails with EPERM.
    struct flat_binder_object ctx = {
        .flags = FLAT_BINDER_FLAG_TXN_SECURITY_CTX | FLAT_BINDER_FLAG_ACCEPTS_FDS};
    check("context manager", ioctl(sm, BINDER_SET_CONTEXT_MGR_EXT, &ctx) == 0);

    uint32_t enter = BC_ENTER_LOOPER;
    struct got g;
    check("nothing to read", talk(sm, &enter, 4, &g) < 0 && errno == EAGAIN);
    interrupted_reads(0);
    interrupted_reads(1);

    int client = open_binder();
    check("second process", client >= 0);
    check("one context manager",
          ioctl(client, BINDER_SET_CONTEXT_MGR_EXT, &ctx) < 0 && errno == EBUSY);

    // The client calls handle 0 with "ping" and the write end of a pipe.
    int p[2];
    if (pipe(p) != 0) return 1;
    struct parcel data = {.text = "ping", .fd = {.hdr.type = BINDER_TYPE_FD, .fd = p[1]}};
    binder_size_t offsets[] = {offsetof(struct parcel, fd)};
    struct {
        uint32_t cmd;
        struct binder_transaction_data tr;
    } __attribute__((packed)) call = {
        BC_TRANSACTION,
        {.target.handle = 0,
         .code = 1,
         .data_size = sizeof data,
         .offsets_size = sizeof offsets,
         .data.ptr = {(binder_uintptr_t)&data, (binder_uintptr_t)offsets}},
    };
    check("call waits for its reply", talk(client, &call, sizeof call, &g) < 0 && errno == EAGAIN);

    // The context manager gets it, with the caller's security context and
    // a descriptor of its own for the pipe.
    int arrived = talk(sm, NULL, 0, &g) == 0 && has(&g, BR_TRANSACTION_SEC_CTX);
    check("call arrives", arrived);
    if (!arrived) return 1;
    const char *got_data = (const char *)g.tr.data.ptr.buffer;
    check("data", g.tr.code == 1 && g.tr.data_size == sizeof data &&
                      strcmp(got_data, "ping") == 0);
    check("security context", g.secctx && strncmp((const char *)g.secctx, "u:r:", 4) == 0);
    struct binder_fd_object got_fd;
    memcpy(&got_fd, got_data + offsetof(struct parcel, fd), sizeof got_fd);
    char buf[8] = {0};
    check("descriptor", got_fd.fd != (uint32_t)p[1] && write(got_fd.fd, "hi", 2) == 2 &&
                            read(p[0], buf, sizeof buf) == 2 && strcmp(buf, "hi") == 0);
    close(got_fd.fd);

    // It frees the buffer and replies "pong".
    static const char pong[] = "pong";
    struct {
        uint32_t free_cmd;
        binder_uintptr_t buffer;
        uint32_t reply_cmd;
        struct binder_transaction_data tr;
    } __attribute__((packed)) answer = {
        BC_FREE_BUFFER,
        g.tr.data.ptr.buffer,
        BC_REPLY,
        {.data_size = sizeof pong, .data.ptr = {(binder_uintptr_t)pong, 0}},
    };
    check("reply sent", talk(sm, &answer, sizeof answer, &g) == 0 &&
                            has(&g, BR_TRANSACTION_COMPLETE));
    check("reply arrives", talk(client, NULL, 0, &g) == 0 && g.n == 3 &&
                               g.cmds[0] == BR_NOOP && g.cmds[1] == BR_TRANSACTION_COMPLETE &&
                               g.cmds[2] == BR_REPLY &&
                               strcmp((const char *)g.tr.data.ptr.buffer, "pong") == 0);

    // Both sends complete immediately. The second delivery waits for the
    // first buffer to be freed, even across separate nonblocking reads.
    call.tr = (struct binder_transaction_data){.flags = TF_ONE_WAY};
    for (uint32_t code = 2; code <= 3; ++code) {
        call.tr.code = code;
        if (talk(client, &call, sizeof call, &g) || g.n != 2 ||
            g.cmds[0] != BR_NOOP || g.cmds[1] != BR_TRANSACTION_COMPLETE)
            return 1;
    }
    if (talk(sm, NULL, 0, &g) || !has(&g, BR_TRANSACTION_SEC_CTX) || g.tr.code != 2)
        return 1;
    struct {
        uint32_t cmd;
        binder_uintptr_t buffer;
    } __attribute__((packed)) release = {BC_FREE_BUFFER, g.tr.data.ptr.buffer};
    if (talk(sm, NULL, 0, &g) != -1 || errno != EAGAIN) return 1;
    if (talk(sm, &release, sizeof release, &g) || !has(&g, BR_TRANSACTION_SEC_CTX) ||
        g.tr.code != 3)
        return 1;
    release.buffer = g.tr.data.ptr.buffer;
    if (talk(sm, &release, sizeof release, NULL)) return 1;

    check("unknown ioctl", ioctl(sm, _IO('b', 99)) < 0 && errno == EINVAL);
    check("close", close(client) == 0 && close(sm) == 0);
    return failures;
}

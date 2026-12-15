// SPDX-License-Identifier: GPL-3.0-or-later
// Binder from one thread: two opens of /dev/binder are two binder
// processes. One becomes the context manager, the other calls it with data
// and a file descriptor, and gets a reply. Needs the runtime's binder
// device; real Linux needs binderfs mounted in the root.
#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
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
    binder_uintptr_t dead_cookie;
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
        } else if (cmd == BR_DEAD_BINDER) {
            memcpy(&got->dead_cookie, rbuf + at, sizeof got->dead_cookie);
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


    // A forked service registers a binder node with sm, sm hands a handle to
    // client, client requests a death notification, and the service exits.
    int sent[2], die[2];
    if (pipe(sent) != 0 || pipe(die) != 0) return 1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        close(sm);
        close(client);
        close(p[0]);
        close(p[1]);
        close(sent[0]);
        close(die[1]);
        int svc = open_binder();
        if (svc < 0) _exit(2);
        struct flat_binder_object obj = {
            .hdr.type = BINDER_TYPE_BINDER,
            .binder = 0x5000,
            .cookie = 0x5008,
        };
        binder_size_t off = 0;
        struct {
            uint32_t cmd;
            struct binder_transaction_data tr;
        } __attribute__((packed)) reg = {
            BC_TRANSACTION,
            {.target.handle = 0,
             .code = 10,
             .flags = TF_ONE_WAY,
             .data_size = sizeof obj,
             .offsets_size = sizeof off,
             .data.ptr = {(binder_uintptr_t)&obj, (binder_uintptr_t)&off}},
        };
        struct got sg;
        if (talk(svc, &reg, sizeof reg, &sg) != 0 || !has(&sg, BR_TRANSACTION_COMPLETE)) _exit(3);
        char c = 'r';
        if (write(sent[1], &c, 1) != 1) _exit(4);
        if (read(die[0], &c, 1) < 0) _exit(5);
        _exit(0);
    }
    close(sent[1]);
    close(die[0]);
    char ready = 0;
    int death_ok = 0, dead_reply_ok = 0;
    if (read(sent[0], &ready, 1) == 1 && talk(sm, NULL, 0, &g) == 0 &&
        has(&g, BR_TRANSACTION_SEC_CTX) && g.tr.code == 10 &&
        g.tr.data_size >= sizeof(struct flat_binder_object)) {
        struct flat_binder_object sm_obj;
        memcpy(&sm_obj, (const void *)g.tr.data.ptr.buffer, sizeof sm_obj);
        struct {
            uint32_t acq_cmd;
            uint32_t handle;
            uint32_t free_cmd;
            binder_uintptr_t buffer;
        } __attribute__((packed)) keep = {
            BC_ACQUIRE, sm_obj.handle, BC_FREE_BUFFER, g.tr.data.ptr.buffer};
        if (talk(sm, &keep, sizeof keep, NULL) == 0) {
            call.tr = (struct binder_transaction_data){.target.handle = 0, .code = 11};
            if (talk(client, &call, sizeof call, &g) < 0 && errno == EAGAIN &&
                talk(sm, NULL, 0, &g) == 0 && has(&g, BR_TRANSACTION_SEC_CTX) && g.tr.code == 11) {
                struct flat_binder_object fwd = {
                    .hdr.type = BINDER_TYPE_HANDLE,
                    .handle = sm_obj.handle,
                };
                binder_size_t fwd_off = 0;
                struct {
                    uint32_t free_cmd;
                    binder_uintptr_t buffer;
                    uint32_t reply_cmd;
                    struct binder_transaction_data tr;
                } __attribute__((packed)) give = {
                    BC_FREE_BUFFER,
                    g.tr.data.ptr.buffer,
                    BC_REPLY,
                    {.data_size = sizeof fwd,
                     .offsets_size = sizeof fwd_off,
                     .data.ptr = {(binder_uintptr_t)&fwd, (binder_uintptr_t)&fwd_off}},
                };
                if (talk(sm, &give, sizeof give, &g) == 0 && has(&g, BR_TRANSACTION_COMPLETE) &&
                    talk(client, NULL, 0, &g) == 0 && has(&g, BR_REPLY) &&
                    g.tr.data_size >= sizeof(struct flat_binder_object)) {
                    struct flat_binder_object cl_obj;
                    memcpy(&cl_obj, (const void *)g.tr.data.ptr.buffer, sizeof cl_obj);
                    struct {
                        uint32_t acq_cmd;
                        uint32_t handle;
                        uint32_t req_cmd;
                        struct binder_handle_cookie hc;
                        uint32_t free_cmd;
                        binder_uintptr_t buffer;
                    } __attribute__((packed)) watch = {
                        BC_ACQUIRE,
                        cl_obj.handle,
                        BC_REQUEST_DEATH_NOTIFICATION,
                        {.handle = cl_obj.handle, .cookie = 0xdeadbeefULL},
                        BC_FREE_BUFFER,
                        g.tr.data.ptr.buffer,
                    };
                    struct {
                        uint32_t rel_cmd;
                        uint32_t handle;
                    } __attribute__((packed)) drop_sm = {BC_RELEASE, sm_obj.handle};
                    if (talk(client, &watch, sizeof watch, NULL) == 0 &&
                        talk(sm, &drop_sm, sizeof drop_sm, NULL) == 0) {
                        close(die[1]);
                        die[1] = -1;
                        int status = 0;
                        if (waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                            WEXITSTATUS(status) == 0 && talk(client, NULL, 0, &g) == 0 &&
                            has(&g, BR_DEAD_BINDER) && g.dead_cookie == 0xdeadbeefULL) {
                            death_ok = 1;
                            struct {
                                uint32_t done_cmd;
                                binder_uintptr_t cookie;
                                uint32_t call_cmd;
                                struct binder_transaction_data tr;
                            } __attribute__((packed)) after = {
                                BC_DEAD_BINDER_DONE,
                                0xdeadbeefULL,
                                BC_TRANSACTION,
                                {.target.handle = cl_obj.handle, .code = 12},
                            };
                            if (talk(client, &after, sizeof after, &g) == 0 &&
                                has(&g, BR_DEAD_REPLY)) {
                                dead_reply_ok = 1;
                            }
                        }
                        struct {
                            uint32_t rel_cmd;
                            uint32_t handle;
                        } __attribute__((packed)) drop_cl = {BC_RELEASE, cl_obj.handle};
                        (void)talk(client, &drop_cl, sizeof drop_cl, NULL);
                    }
                }
            }
        }
    }
    close(sent[0]);
    if (die[1] >= 0) {
        close(die[1]);
        waitpid(pid, NULL, 0);
    }
    check("service death notification", death_ok);
    check("dead handle reply", dead_reply_ok);

    check("unknown ioctl", ioctl(sm, _IO('b', 99)) < 0 && errno == EINVAL);
    check("close", close(client) == 0 && close(sm) == 0);
    return failures;
}

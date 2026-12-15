// SPDX-License-Identifier: GPL-3.0-or-later
// A file mapping keeps the file it was placed on. A second thread closes or
// replaces the descriptor after the runtime has placed the mapping and
// before it records it: the mapping must keep the bytes of the file it was
// placed on, and /proc/self/maps must keep that file's path, inode and
// offset, and the shared ("s") or private ("p") flag the flags asked for.
//
// Linux reference: mmap(2) says closing the file descriptor does not unmap
// the mapping; proc_pid_maps(5) shows the mapped file's path, inode and
// offset, with "s" for MAP_SHARED and "p" for MAP_PRIVATE. The runtime must
// do what Linux does when the descriptor is closed or replaced while the
// call is between placement and bookkeeping.
//
// check.sh sets ANZU_TEST_MMAP_HOOK_DIR for this program, so the runtime
// holds the call after placement until this program's racing thread has done
// its close or dup3 and written "resumed". On Linux there is no hook: the
// thread waits for mmap to return in the main thread, and the same
// expectations must hold.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

// The guest page size; a multiple of the host's on Linux too.
#define P 16384
#define PAGES 3
#define SCRATCH "mmapfd"

// Page i of alpha, beta and gamma holds TAG + i.
#define ALPHA 0x11
#define BETA 0x21
#define GAMMA 0x31

enum action { CLOSE_FD, DUP3_FD, REUSE_FD };

struct race {
    int action;
    int fd;
    int other;
    const char *reopen;
    atomic_int ready;
    atomic_int go;
    atomic_int mapped;
    int result;
    int err;
};

struct mapping_case {
    const char *name;
    int action;
    const char *action_ok;
    int prot;
    int flags;
    off_t off;
    int page;
    unsigned char tag;
    const char *perms;
};

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

// Writes PAGES pages; page i holds tag + i throughout.
static int make_file(const char *path, unsigned char tag) {
    static unsigned char buf[P * PAGES];
    for (int page = 0; page < PAGES; page++)
        memset(buf + (size_t)page * P, tag + page, P);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    ssize_t n = write(fd, buf, sizeof buf);
    close(fd);
    return n == (ssize_t)sizeof buf ? 0 : -1;
}

static int holds(const void *p, unsigned char want) {
    const unsigned char *b = p;
    for (int i = 0; i < P; i++)
        if (b[i] != want) return 0;
    return 1;
}

static int file_byte(const char *path, off_t at, unsigned char want) {
    unsigned char b = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = pread(fd, &b, 1, at);
    close(fd);
    return n == 1 && b == want;
}

static int ends_with(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

static int read_maps(char *buf, size_t size) {
    int fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0) return 0;
    size_t len = 0;
    while (len + 1 < size) {
        ssize_t n = read(fd, buf + len, size - 1 - len);
        if (n <= 0) break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = 0;
    return 1;
}

// Finds the maps line for start..end and splits it as proc_pid_maps(5)
// lays it out: "start-end perms offset dev inode path".
static int map_line(char *buf, uintptr_t start, uintptr_t end, char *perms, size_t perms_size,
                    unsigned long *offset, unsigned long *inode, char **path) {
    for (char *line = buf; *line;) {
        char *next = strchr(line, '\n');
        if (next) *next++ = 0;
        unsigned long s, e, off, ino;
        int n = 0;
        char pm[8] = {0};
        if (sscanf(line, "%lx-%lx %4s %lx %*s %lu %n", &s, &e, pm, &off, &ino, &n) >= 5 &&
            s == start && e == end) {
            snprintf(perms, perms_size, "%s", pm);
            *offset = off;
            *inode = ino;
            char *p = line + n;
            while (*p == ' ') p++;
            size_t l = strlen(p);
            while (l && (p[l - 1] == ' ' || p[l - 1] == '\n')) p[--l] = 0;
            *path = p;
            return 1;
        }
        if (!next) break;
        line = next;
    }
    return 0;
}

static void *racer(void *arg) {
    struct race *r = arg;
    atomic_store(&r->ready, 1);
    while (!atomic_load(&r->go)) sched_yield();
    // The mapping is placed: the runtime's hook has written "placed", or on
    // Linux mmap has returned to the main thread.
    for (;;) {
        int fd = open(SCRATCH "/placed", O_RDONLY);
        if (fd >= 0) {
            close(fd);
            break;
        }
        if (atomic_load(&r->mapped)) break;
        usleep(1000);
    }
    switch (r->action) {
    case CLOSE_FD:
        r->result = close(r->fd);
        break;
    case DUP3_FD: {
        int fd = dup3(r->other, r->fd, 0);
        r->result = fd == r->fd ? 0 : -1;
        break;
    }
    case REUSE_FD: {
        int closed = close(r->fd);
        int fd = closed == 0 ? open(r->reopen, O_RDONLY) : -1;
        r->result = fd == r->fd ? 0 : -1;
        if (fd >= 0 && fd != r->fd) close(fd);
        break;
    }
    }
    r->err = errno;
    int fd = open(SCRATCH "/resumed", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) close(fd);
    return NULL;
}

static void unlink_scratch(void) {
    unlink(SCRATCH "/placed");
    unlink(SCRATCH "/resumed");
    unlink(SCRATCH "/alpha");
    unlink(SCRATCH "/beta");
    unlink(SCRATCH "/gamma");
}

static void run_case(const struct mapping_case *c) {
    char what[96];
    char alpha[32], beta[32], gamma[32];
    snprintf(alpha, sizeof alpha, SCRATCH "/alpha");
    snprintf(beta, sizeof beta, SCRATCH "/beta");
    snprintf(gamma, sizeof gamma, SCRATCH "/gamma");
    unlink_scratch();
    if (make_file(alpha, ALPHA) != 0 || make_file(beta, BETA) != 0 || make_file(gamma, GAMMA) != 0) {
        check("scratch files", 0);
        return;
    }
    struct stat sa;
    int fd_a = open(alpha, O_RDWR);
    int fd_b = open(beta, O_RDONLY);
    if (fd_a < 0 || fd_b < 0 || stat(alpha, &sa) != 0) {
        fprintf(stderr, "%s: setup: fd_a=%d fd_b=%d errno=%d\n", c->name, fd_a, fd_b, errno);
        if (fd_a >= 0) close(fd_a);
        if (fd_b >= 0) close(fd_b);
        unlink_scratch();
        check("scratch descriptors", 0);
        return;
    }

    struct race r;
    memset(&r, 0, sizeof r);
    r.action = c->action;
    r.fd = fd_a;
    r.other = fd_b;
    r.reopen = gamma;
    atomic_init(&r.ready, 0);
    atomic_init(&r.go, 0);
    atomic_init(&r.mapped, 0);
    pthread_t t;
    if (pthread_create(&t, NULL, racer, &r) != 0) {
        close(fd_a);
        close(fd_b);
        unlink_scratch();
        check("racer thread", 0);
        return;
    }
    while (!atomic_load(&r.ready)) sched_yield();
    unlink(SCRATCH "/placed");
    unlink(SCRATCH "/resumed");
    atomic_store(&r.go, 1);
    void *p = mmap(NULL, (size_t)PAGES * P, c->prot, c->flags, fd_a, c->off);
    atomic_store(&r.mapped, 1);
    pthread_join(t, NULL);

    snprintf(what, sizeof what, "%s: %s", c->name, c->action_ok);
    check(what, r.result == 0);
    if (r.result != 0) fprintf(stderr, "%s: racing action result=%d errno=%d\n", c->name, r.result, r.err);

    if (p == MAP_FAILED) {
        fprintf(stderr, "%s: mmap failed: errno=%d\n", c->name, errno);
        snprintf(what, sizeof what, "%s: mmap", c->name);
        check(what, 0);
        close(fd_b);
        if (c->action != CLOSE_FD) close(fd_a);
        unlink_scratch();
        return;
    }

    snprintf(what, sizeof what, "%s: mapping has alpha bytes", c->name);
    check(what, holds(p, c->tag));

    static char maps[65536];
    char perms[8] = {0};
    unsigned long offset = 0, inode = 0;
    char *path = "";
    int found = read_maps(maps, sizeof maps) &&
                map_line(maps, (uintptr_t)p, (uintptr_t)p + (uintptr_t)PAGES * P, perms,
                         sizeof perms, &offset, &inode, &path);
    if (!found) {
        fprintf(stderr, "%s: no /proc/self/maps line for %p-%p\n", c->name, p,
                (char *)p + (size_t)PAGES * P);
        perms[0] = 0;
        offset = 0;
        inode = 0;
        path = "";
    }
    snprintf(what, sizeof what, "%s: maps perms %s", c->name, c->perms);
    check(what, found && strcmp(perms, c->perms) == 0);
    snprintf(what, sizeof what, "%s: maps offset %lu", c->name, (unsigned long)c->off);
    check(what, found && offset == (unsigned long)c->off);
    snprintf(what, sizeof what, "%s: maps inode is alpha's", c->name);
    check(what, found && inode == (unsigned long)sa.st_ino);
    snprintf(what, sizeof what, "%s: maps path ends in /mmapfd/alpha", c->name);
    check(what, found && ends_with(path, "/mmapfd/alpha"));
    if (!found || strcmp(perms, c->perms) != 0 || offset != (unsigned long)c->off ||
        inode != (unsigned long)sa.st_ino || !ends_with(path, "/mmapfd/alpha"))
        fprintf(stderr, "%s: maps line: perms=%s offset=%lu inode=%lu path=%s (alpha inode %lu)\n",
                c->name, perms, offset, inode, path, (unsigned long)sa.st_ino);

    // A shared mapping reaches the file; a private writable one does not.
    if (c->flags & MAP_SHARED) {
        ((unsigned char *)p)[0] = 0x5a;
        snprintf(what, sizeof what, "%s: shared write reaches the file", c->name);
        check(what, file_byte(alpha, c->off, 0x5a));
    } else if (c->prot & PROT_WRITE) {
        ((unsigned char *)p)[0] = 0x6b;
        snprintf(what, sizeof what, "%s: private write stays in the mapping", c->name);
        check(what, ((unsigned char *)p)[0] == 0x6b);
        snprintf(what, sizeof what, "%s: private write leaves the file alone", c->name);
        check(what, file_byte(alpha, c->off, c->tag));
    }

    munmap(p, (size_t)PAGES * P);
    close(fd_b);
    if (c->action != CLOSE_FD) close(fd_a);
    unlink_scratch();
}

int main(void) {
    static const struct mapping_case cases[] = {
        {"close", CLOSE_FD, "descriptor closed", PROT_READ | PROT_WRITE, MAP_SHARED, 0, 0, ALPHA,
         "rw-s"},
        {"dup3", DUP3_FD, "descriptor replaced", PROT_READ, MAP_PRIVATE, P, 1, ALPHA + 1, "r--p"},
        {"reuse", REUSE_FD, "descriptor reopened at the same number", PROT_READ | PROT_WRITE,
         MAP_PRIVATE, 2 * P, 2, ALPHA + 2, "rw-p"},
    };
    if (mkdir(SCRATCH, 0700) != 0 && errno != EEXIST) {
        check("scratch directory", 0);
        return 1;
    }
    if (make_file(SCRATCH "/alpha", ALPHA) != 0 || make_file(SCRATCH "/beta", BETA) != 0 ||
        make_file(SCRATCH "/gamma", GAMMA) != 0) {
        check("scratch files", 0);
        return 1;
    }
    struct stat a, b, g;
    check("alpha, beta and gamma have different inodes",
          !stat(SCRATCH "/alpha", &a) && !stat(SCRATCH "/beta", &b) && !stat(SCRATCH "/gamma", &g) &&
              a.st_ino != b.st_ino && a.st_ino != g.st_ino && b.st_ino != g.st_ino);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) run_case(&cases[i]);
    unlink_scratch();
    check("scratch directory removed", rmdir(SCRATCH) == 0);
    return failures;
}

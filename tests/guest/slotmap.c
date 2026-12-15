// SPDX-License-Identifier: GPL-3.0-or-later
// File-backed views of the program's slot page. A shared view must behave
// as mmap(2) does on an ordinary file, with a read-only or a read-write
// descriptor and with or without write protection, and must leave the
// file untouched. A private view still carries the loader's values, and
// mapping it read-only does not change the file either.
//
// On Linux the program is the original ELF and its slot page is page 0; on
// an Apple host the program is translated, and the slot page is the extra
// writable PT_LOAD the translator adds. Both print the same lines.

#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define P 16384

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static int read_at(int fd, off_t off, void *buf, size_t len) {
    return pread(fd, buf, len, off) == (ssize_t)len;
}

// FNV-1a over the whole file; 0 when a read fails.
static uint64_t hash_file(int fd, off_t size) {
    uint64_t h = 1469598103934665603ULL;
    unsigned char buf[65536];
    for (off_t off = 0; off < size;) {
        ssize_t n = pread(fd, buf, sizeof buf, off);
        if (n <= 0) return 0;
        for (ssize_t i = 0; i < n; i++) {
            h ^= buf[i];
            h *= 1099511628211ULL;
        }
        off += n;
    }
    return h;
}

// Opens the running program: through /proc/self/exe, the way a guest finds
// its own file on both Linux and a translated host, or argv[0] if the
// kernel has no such link.
static int open_self(const char *argv0, int flags) {
    int fd = open("/proc/self/exe", flags);
    if (fd >= 0) return fd;
    return open(argv0, flags);
}

// Opens the running program for writing. Linux refuses to open an executing
// file for writing (ETXTBSY), while qemu-user and a translated host open the
// guest image; when it is refused, the writable-descriptor cases use a
// private copy with the same bytes.
static int open_rw(const char *argv0, int ro, off_t size) {
    int fd = open_self(argv0, O_RDWR);
    if (fd >= 0) return fd;
    fd = memfd_create("slotmap", 0);
    if (fd < 0) return -1;
    char buf[65536];
    off_t off = 0;
    while (off < size) {
        ssize_t n = pread(ro, buf, sizeof buf, off);
        if (n <= 0 || pwrite(fd, buf, (size_t)n, off) != n) break;
        off += n;
    }
    if (off == size) return fd;
    close(fd);
    return -1;
}

// The file offset of the slot page: the translator's slot segment when the
// program is a translated ELF, else page 0.
static off_t slot_page(int fd) {
    Elf64_Ehdr eh;
    if (!read_at(fd, 0, &eh, sizeof eh) || memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_AARCH64)
        return -1;
    if (eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 64) return -1;
    Elf64_Phdr ph[64];
    if (!read_at(fd, (off_t)eh.e_phoff, ph, (size_t)eh.e_phnum * sizeof ph[0])) return -1;
    for (int i = 0; i < eh.e_phnum; i++) {
        const Elf64_Phdr *h = &ph[i];
        // The slot segment is one page of zeros, page-aligned, with equal
        // file and memory sizes, which no data segment of the original is.
        if (h->p_type != PT_LOAD || h->p_flags != (PF_R | PF_W)) continue;
        if (h->p_offset % P != 0 || h->p_vaddr % P != 0) continue;
        if (h->p_filesz != h->p_memsz || h->p_filesz == 0 || h->p_filesz >= P) continue;
        unsigned char page[P];
        int zero = read_at(fd, (off_t)h->p_offset, page, h->p_filesz);
        for (uint32_t j = 0; zero && j < h->p_filesz; j++)
            if (page[j]) zero = 0;
        if (zero) return (off_t)h->p_offset;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *self = argc > 0 ? argv[0] : "/proc/self/exe";
    int fd = open_self(self, O_RDONLY);
    struct stat before;
    if (fd < 0 || fstat(fd, &before) != 0) {
        check("program opens", 0);
        printf("%d failures\n", failures);
        return 1;
    }
    check("program opens", 1);
    off_t at = slot_page(fd);
    check("slot page located", at >= 0);
    if (at < 0) {
        printf("%d failures\n", failures);
        return 1;
    }
    unsigned char head[64], slot[64];
    if (!read_at(fd, 0, head, sizeof head) || !read_at(fd, at, slot, sizeof slot)) {
        check("file bytes read", 0);
        printf("%d failures\n", failures);
        return 1;
    }
    uint64_t hash = hash_file(fd, before.st_size);

    // Page 0 as a shared read view: the plain file mapping every program
    // relies on, and the control for the slot page below.
    void *p = mmap(NULL, P, PROT_READ, MAP_SHARED, fd, 0);
    check("file page 0, MAP_SHARED read view maps", p != MAP_FAILED);
    check("file page 0, MAP_SHARED read view sees the file",
          p != MAP_FAILED && memcmp(p, head, sizeof head) == 0);
    if (p != MAP_FAILED) munmap(p, P);

    int rw = open_rw(self, fd, before.st_size);
    check("program opens read-write", rw >= 0);
    if (rw < 0) {
        printf("%d failures\n", failures);
        return 1;
    }
    uint64_t rw_hash = hash_file(rw, before.st_size);

    // The slot page through a read-only descriptor: mmap(2) allows a
    // shared read view, and the view is file memory, not loader values.
    p = mmap(NULL, P, PROT_READ, MAP_SHARED, fd, at);
    check("read-only fd, slot page MAP_SHARED read view maps", p != MAP_FAILED);
    check("read-only fd, slot page MAP_SHARED read view sees the file",
          p != MAP_FAILED && memcmp(p, slot, sizeof slot) == 0);
    if (p != MAP_FAILED) munmap(p, P);

    // A writable descriptor allows the same read view; it must not be
    // written to behind the guest's back.
    p = mmap(NULL, P, PROT_READ, MAP_SHARED, rw, at);
    check("read-write fd, slot page MAP_SHARED read view maps", p != MAP_FAILED);
    check("read-write fd, slot page MAP_SHARED read view sees the file",
          p != MAP_FAILED && memcmp(p, slot, sizeof slot) == 0);
    if (p != MAP_FAILED) munmap(p, P);

    // A shared writable view is the guest's own file page; nothing in it
    // is rewritten just because the page is the slot page.
    p = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_SHARED, rw, at);
    check("read-write fd, slot page MAP_SHARED write view maps", p != MAP_FAILED);
    check("read-write fd, slot page MAP_SHARED write view sees the file",
          p != MAP_FAILED && memcmp(p, slot, sizeof slot) == 0);
    if (p != MAP_FAILED) munmap(p, P);

    // A read-only descriptor cannot back a shared writable view.
    errno = 0;
    p = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_SHARED, fd, at);
    check("read-only fd, slot page MAP_SHARED write view is refused",
          p == MAP_FAILED && errno == EACCES);
    if (p != MAP_FAILED) munmap(p, P);

    // A private read view of the slot page gets the loader's values; the
    // values sit in the process's copy, not in the file.
    p = mmap(NULL, P, PROT_READ, MAP_PRIVATE, fd, at);
    check("read-only fd, slot page MAP_PRIVATE read view maps", p != MAP_FAILED);
    static const unsigned char zero[8];
    check("private view over the slot page is populated",
          p != MAP_FAILED && memcmp(p, zero, sizeof zero) != 0);
    if (p != MAP_FAILED) munmap(p, P);

    // A private writable view can be written by the guest.
    p = mmap(NULL, P, PROT_READ | PROT_WRITE, MAP_PRIVATE, rw, at);
    check("read-write fd, slot page MAP_PRIVATE write view maps", p != MAP_FAILED);
    int wrote = 0;
    if (p != MAP_FAILED) {
        unsigned char *q = p;
        memset(q, 0x5a, 16);
        wrote = q[0] == 0x5a && q[15] == 0x5a;
        munmap(p, P);
    }
    check("private write view is writable", wrote);

    struct stat after;
    int same = fstat(fd, &after) == 0 && after.st_mode == before.st_mode &&
               after.st_size == before.st_size;
    uint64_t hash2 = hash_file(fd, before.st_size);
    uint64_t rw_hash2 = hash_file(rw, before.st_size);
    check("file bytes and mode unchanged", same && hash2 != 0 && hash2 == hash &&
          rw_hash != 0 && rw_hash2 == rw_hash);

    close(rw);
    close(fd);
    printf("%d failures\n", failures);
    return failures != 0;
}

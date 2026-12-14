// SPDX-License-Identifier: GPL-3.0-or-later
// EFAULT, EINVAL and partial-count checks for vectored file and socket I/O (#177).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

static int failures;

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

#define ERR(call, code) ((call) == -1 && errno == (code))

int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return 2;

    char *p = mmap(NULL, 2 * (size_t)page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) return 2;
    if (mprotect(p, (size_t)page, PROT_READ | PROT_WRITE)) return 2;
    char *bad = p + page;

    char *ro = mmap(NULL, (size_t)page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ro == MAP_FAILED) return 2;

    int fd = open("efault_iov.tmp", O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return 2;
    if (unlink("efault_iov.tmp")) return 2;
    if (write(fd, "0123456789abcdef", 16) != 16 || lseek(fd, 0, SEEK_SET)) return 2;

    // iovcnt bounds and zero count
    check("readv iovcnt=-1", ERR(syscall(SYS_readv, fd, bad, -1), EINVAL));
    check("readv iovcnt=1025", ERR(readv(fd, (const struct iovec *)bad, 1025), EINVAL));
    check("writev iovcnt=1025", ERR(writev(fd, (const struct iovec *)bad, 1025), EINVAL));
    check("preadv iovcnt=1025", ERR(preadv(fd, (const struct iovec *)bad, 1025, 0), EINVAL));
    check("pwritev iovcnt=1025", ERR(pwritev(fd, (const struct iovec *)bad, 1025, 0), EINVAL));
    check("readv iovcnt=0", readv(fd, (const struct iovec *)bad, 0) == 0);
    check("writev iovcnt=0", writev(fd, (const struct iovec *)bad, 0) == 0);

    // Bad iov array pointer
    check("readv bad iov", ERR(readv(fd, (const struct iovec *)bad, 1), EFAULT));
    check("writev bad iov", ERR(writev(fd, (const struct iovec *)bad, 1), EFAULT));
    check("preadv bad iov", ERR(preadv(fd, (const struct iovec *)bad, 1, 0), EFAULT));
    check("pwritev bad iov", ERR(pwritev(fd, (const struct iovec *)bad, 1, 0), EFAULT));

    // Length overflow rejected with EINVAL before touching buffers
    struct iovec ov[1] = { { bad, (size_t)SSIZE_MAX + 1 } };
    check("readv len overflow", ERR(readv(fd, ov, 1), EINVAL));
    check("writev len overflow", ERR(writev(fd, ov, 1), EINVAL));
    check("preadv len overflow", ERR(preadv(fd, ov, 1, 0), EINVAL));
    check("pwritev len overflow", ERR(pwritev(fd, ov, 1, 0), EINVAL));

    // Negative offset on preadv/pwritev
    check("preadv neg off", ERR(preadv(fd, (const struct iovec *)bad, 0, -1), EINVAL));
    check("pwritev neg off", ERR(pwritev(fd, (const struct iovec *)bad, 0, -1), EINVAL));

    // readv: zero-len bad skipped, bad first -> EFAULT, mid-vector & split-page -> partial count
    struct iovec z[2] = { { bad, 0 }, { p, 4 } };
    check("readv zero-len bad", readv(fd, z, 2) == 4 && !memcmp(p, "0123", 4));
    struct iovec r1[2] = { { bad, 4 }, { p, 4 } };
    check("readv bad first", ERR(readv(fd, r1, 2), EFAULT));
    struct iovec r2[2] = { { p, 4 }, { bad, 4 } };
    check("readv good then bad", readv(fd, r2, 2) == 4 && !memcmp(p, "4567", 4));
    struct iovec r3[2] = { { p, 4 }, { ro, 4 } };
    check("readv good then ro", readv(fd, r3, 2) == 4 && !memcmp(p, "89ab", 4));
    struct iovec r4[1] = { { bad - 4, 8 } };
    check("readv split page", readv(fd, r4, 1) == 4 && !memcmp(bad - 4, "cdef", 4));

    // writev: bad first -> EFAULT, mid-vector & split-page -> partial count
    if (lseek(fd, 0, SEEK_SET) != 0) return 2;
    memcpy(p, "ABCD", 4);
    memcpy(bad - 4, "WXYZ", 4);
    struct iovec w1[2] = { { bad, 4 }, { p, 4 } };
    check("writev bad first", ERR(writev(fd, w1, 2), EFAULT));
    struct iovec w2[2] = { { p, 4 }, { bad, 4 } };
    check("writev good then bad", writev(fd, w2, 2) == 4);
    struct iovec w3[1] = { { bad - 4, 8 } };
    check("writev split page", writev(fd, w3, 1) == 4);

    // preadv / pwritev: bad first -> EFAULT, mid-vector & split-page -> partial count
    check("preadv bad first", ERR(preadv(fd, r1, 2, 0), EFAULT));
    check("preadv good then bad", preadv(fd, r2, 2, 0) == 4 && !memcmp(p, "ABCD", 4));
    check("preadv split page", preadv(fd, r4, 1, 4) == 4 && !memcmp(bad - 4, "WXYZ", 4));

    memcpy(p, "IJKL", 4);
    memcpy(bad - 4, "MNOP", 4);
    check("pwritev bad first", ERR(pwritev(fd, w1, 2, 8), EFAULT));
    check("pwritev good then bad", pwritev(fd, w2, 2, 8) == 4);
    check("pwritev split page", pwritev(fd, w3, 1, 12) == 4);
    check("file contents", pread(fd, p, 16, 0) == 16 && !memcmp(p, "ABCDWXYZIJKLMNOP", 16));
    close(fd);

    // Socket syscalls on AF_UNIX SOCK_STREAM
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return 2;

    check("connect bad addr", ERR(connect(s, (const struct sockaddr *)bad, sizeof(struct sockaddr_un)), EFAULT));
    check("sendto bad buf", ERR(sendto(s, bad, 4, MSG_NOSIGNAL, NULL, 0), EFAULT));
    check("sendto bad dest", ERR(sendto(s, p, 4, MSG_NOSIGNAL, (const struct sockaddr *)bad, 16), EFAULT));
    check("recvfrom bad buf", ERR(recvfrom(s, bad, 4, 0, NULL, 0), EFAULT));
    check("recvfrom ro buf", ERR(recvfrom(s, ro, 4, 0, NULL, 0), EFAULT));

    check("sendmsg bad msg", ERR(sendmsg(s, (const struct msghdr *)bad, MSG_NOSIGNAL), EFAULT));
    check("recvmsg bad msg", ERR(recvmsg(s, (struct msghdr *)bad, 0), EFAULT));

    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = (struct iovec *)bad;
    m.msg_iovlen = 1025;
    check("sendmsg iovlen=1025", ERR(sendmsg(s, &m, MSG_NOSIGNAL), EMSGSIZE));
    check("recvmsg iovlen=1025", ERR(recvmsg(s, &m, 0), EMSGSIZE));

    m.msg_iov = (struct iovec *)bad;
    m.msg_iovlen = 1;
    check("sendmsg bad iov", ERR(sendmsg(s, &m, MSG_NOSIGNAL), EFAULT));
    check("recvmsg bad iov", ERR(recvmsg(s, &m, 0), EFAULT));

    m.msg_iov = ov;
    m.msg_iovlen = 1;
    check("sendmsg len overflow", ERR(sendmsg(s, &m, MSG_NOSIGNAL), EINVAL));
    check("recvmsg len overflow", ERR(recvmsg(s, &m, 0), EINVAL));

    memset(&m, 0, sizeof(m));
    m.msg_name = bad;
    m.msg_namelen = 16;
    check("sendmsg bad msg_name", ERR(sendmsg(s, &m, MSG_NOSIGNAL), EFAULT));

    memset(&m, 0, sizeof(m));
    m.msg_control = bad;
    m.msg_controllen = 16;
    check("sendmsg bad msg_control", ERR(sendmsg(s, &m, MSG_NOSIGNAL), EFAULT));

    memset(&m, 0, sizeof(m));
    struct iovec sb = { bad, 4 };
    m.msg_iov = &sb;
    m.msg_iovlen = 1;
    check("sendmsg bad iov_base", ERR(sendmsg(s, &m, MSG_NOSIGNAL), EFAULT));
    check("recvmsg bad iov_base", ERR(recvmsg(s, &m, 0), EFAULT));

    struct iovec sr = { ro, 4 };
    m.msg_iov = &sr;
    m.msg_iovlen = 1;
    check("recvmsg ro iov_base", ERR(recvmsg(s, &m, 0), EFAULT));

    close(s);
    return failures != 0;
}

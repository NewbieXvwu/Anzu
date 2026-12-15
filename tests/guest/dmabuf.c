// SPDX-License-Identifier: GPL-3.0-or-later
//
// dma-buf and `/dev/dma_heap/system` conformance test: allocation, page
// rounding, flag validation, `lseek(SEEK_END)` sizing, shared mappings, fork
// visibility, `dup` and `SCM_RIGHTS` descriptor passing, `DMA_BUF_IOCTL_SYNC`,
// `DMA_BUF_SET_NAME` + `/proc/self/fdinfo/<fd>`, and mapping lifetime after
// closing the fd.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static int send_fd(int sock, int fd) {
    char byte = 'B';
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = ctrl.buf,
        .msg_controllen = sizeof(ctrl.buf),
    };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0) == 1 ? 0 : -1;
}

static int count_open_fds(void) {
    int saved_errno = errno;
    int count = 0;
    for (int i = 0; i < 256; i++) {
        if (fcntl(i, F_GETFD) != -1) count++;
    }
    errno = saved_errno;
    return count;
}

static int recv_fd(int sock) {
    char byte = 0;
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = ctrl.buf,
        .msg_controllen = sizeof(ctrl.buf),
    };
    if (recvmsg(sock, &msg, 0) != 1 || byte != 'B') return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

int main(void) {
    long page_l = sysconf(_SC_PAGESIZE);
    size_t page = page_l > 0 ? (size_t)page_l : 4096;

    int heap = open("/dev/dma_heap/system", O_RDONLY | O_CLOEXEC);
    check("open dma_heap/system", heap >= 0);
    if (heap < 0) return 1;

    // Allocate 3 pages with O_RDWR | O_CLOEXEC.
    struct dma_heap_allocation_data alloc = {
        .len = 3 * page,
        .fd = 0,
        .fd_flags = O_RDWR | O_CLOEXEC,
        .heap_flags = 0,
    };
    int r = ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &alloc);
    int fd = (int)alloc.fd;
    int fd_fl = fd >= 0 ? fcntl(fd, F_GETFL) : -1;
    int fd_fd = fd >= 0 ? fcntl(fd, F_GETFD) : -1;
    check("alloc 3 pages and flags",
          r == 0 && fd >= 0 && (fd_fl & O_ACCMODE) == O_RDWR && (fd_fd & FD_CLOEXEC) != 0);
    if (r != 0 || fd < 0) return 1;

    // lseek(fd, 0, SEEK_END) returns the buffer size.
    off_t sz = lseek(fd, 0, SEEK_END);
    check("lseek SEEK_END size", sz == (off_t)(3 * page));

    // Non-page-multiple length rounds up to page boundary.
    struct dma_heap_allocation_data unaligned = {
        .len = page + 1,
        .fd = 0,
        .fd_flags = O_RDWR | O_CLOEXEC,
        .heap_flags = 0,
    };
    int ur = ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &unaligned);
    off_t usz = ur == 0 ? lseek((int)unaligned.fd, 0, SEEK_END) : -1;
    check("unaligned len rounded up", ur == 0 && usz == (off_t)(2 * page));
    if (ur == 0) close((int)unaligned.fd);

    // Invalid fd_flags and non-zero heap_flags fail with EINVAL.
    struct dma_heap_allocation_data bad_fd_flags = {
        .len = page,
        .fd = 0,
        .fd_flags = O_RDWR | O_NONBLOCK,
        .heap_flags = 0,
    };
    errno = 0;
    check("bad fd_flags EINVAL",
          ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &bad_fd_flags) < 0 && errno == EINVAL);

    struct dma_heap_allocation_data bad_heap_flags = {
        .len = page,
        .fd = 0,
        .fd_flags = O_RDWR | O_CLOEXEC,
        .heap_flags = 1,
    };
    errno = 0;
    check("nonzero heap_flags EINVAL",
          ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &bad_heap_flags) < 0 && errno == EINVAL);

    // Two MAP_SHARED mappings see each other's writes.
    uint32_t *m1 = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    uint32_t *m2 = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    int shared_ok = m1 != MAP_FAILED && m2 != MAP_FAILED;
    if (shared_ok) {
        m1[0] = 0x11223344u;
        m2[page / sizeof(uint32_t)] = 0x55667788u;
        shared_ok = m2[0] == 0x11223344u && m1[page / sizeof(uint32_t)] == 0x55667788u;
    }
    check("two MAP_SHARED mappings share writes", shared_ok);
    if (!shared_ok) return 1;

    // Fork child sees parent writes and writes back.
    m1[1] = 0xCAFEBABEu;
    pid_t pid = fork();
    if (pid == 0) {
        int ok = (m1[1] == 0xCAFEBABEu);
        m1[2] = 0xDEADBEEFu;
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    int fork_ok = pid > 0 && waitpid(pid, &status, 0) == pid &&
                  WIFEXITED(status) && WEXITSTATUS(status) == 0 && m1[2] == 0xDEADBEEFu;
    check("fork child sees parent writes", fork_ok);

    // dup keeps the same buffer.
    int dup_fd = dup(fd);
    uint32_t *md = dup_fd >= 0
                       ? mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_SHARED, dup_fd, 0)
                       : MAP_FAILED;
    int dup_ok = dup_fd >= 0 && md != MAP_FAILED && md[0] == 0x11223344u;
    if (dup_ok) {
        md[3] = 0xA1B2C3D4u;
        dup_ok = m1[3] == 0xA1B2C3D4u;
    }
    check("dup keeps same buffer", dup_ok);
    if (md != MAP_FAILED) munmap(md, 3 * page);
    if (dup_fd >= 0) close(dup_fd);

    // Passing fd via SCM_RIGHTS keeps the same buffer.
    int sv[2] = {-1, -1};
    int scm_ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) == 0) {
        if (send_fd(sv[0], fd) == 0) {
            int rfd = recv_fd(sv[1]);
            if (rfd >= 0) {
                uint32_t *mr = mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
                if (mr != MAP_FAILED) {
                    mr[4] = 0x42424242u;
                    scm_ok = mr[0] == 0x11223344u && m1[4] == 0x42424242u;
                    munmap(mr, 3 * page);
                }
                close(rfd);
            }
        }
        close(sv[0]);
        close(sv[1]);
    }
    check("SCM_RIGHTS keeps same buffer", scm_ok);

    // DMA_BUF_IOCTL_SYNC: valid flags succeed, invalid flags fail with EINVAL.
    struct dma_buf_sync s_start = {.flags = DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW};
    struct dma_buf_sync s_end = {.flags = DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW};
    check("DMA_BUF_IOCTL_SYNC valid",
          ioctl(fd, DMA_BUF_IOCTL_SYNC, &s_start) == 0 &&
              ioctl(fd, DMA_BUF_IOCTL_SYNC, &s_end) == 0);

    struct dma_buf_sync s_zero = {.flags = 0};
    struct dma_buf_sync s_bad = {.flags = 0x100 | DMA_BUF_SYNC_RW};
    errno = 0;
    int bad1 = ioctl(fd, DMA_BUF_IOCTL_SYNC, &s_zero) < 0 && errno == EINVAL;
    errno = 0;
    int bad2 = ioctl(fd, DMA_BUF_IOCTL_SYNC, &s_bad) < 0 && errno == EINVAL;
    check("DMA_BUF_IOCTL_SYNC invalid EINVAL", bad1 && bad2);

    // DMA_BUF_SET_NAME then /proc/self/fdinfo/<fd> reports the name.
    int name_ok = ioctl(fd, DMA_BUF_SET_NAME, "anzu-dmabuf-test") == 0;
    if (name_ok) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
        int infofd = open(path, O_RDONLY | O_CLOEXEC);
        char info[512] = {0};
        ssize_t n = infofd >= 0 ? read(infofd, info, sizeof(info) - 1) : -1;
        if (infofd >= 0) close(infofd);
        name_ok = n > 0 && strstr(info, "name:\tanzu-dmabuf-test\n") != NULL;
    }
    check("DMA_BUF_SET_NAME and fdinfo", name_ok);

    // Opening /dev/dma_heap/system with O_DIRECTORY fails with ENOTDIR.
    errno = 0;
    int dir_heap = open("/dev/dma_heap/system", O_RDONLY | O_DIRECTORY);
    check("open dma_heap O_DIRECTORY ENOTDIR", dir_heap < 0 && errno == ENOTDIR);
    if (dir_heap >= 0) close(dir_heap);

    // mmap access mode checks across O_RDONLY, O_WRONLY, and O_RDWR.
    struct dma_heap_allocation_data ro_alloc = {
        .len = page, .fd = 0, .fd_flags = O_RDONLY | O_CLOEXEC, .heap_flags = 0};
    struct dma_heap_allocation_data wo_alloc = {
        .len = page, .fd = 0, .fd_flags = O_WRONLY | O_CLOEXEC, .heap_flags = 0};
    int ro_ok = ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &ro_alloc) == 0;
    int wo_ok = ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &wo_alloc) == 0;
    int ro_fd = ro_ok ? (int)ro_alloc.fd : -1;
    int wo_fd = wo_ok ? (int)wo_alloc.fd : -1;

    void *ro_r = ro_fd >= 0 ? mmap(NULL, page, PROT_READ, MAP_SHARED, ro_fd, 0) : MAP_FAILED;
    errno = 0;
    void *ro_w = ro_fd >= 0 ? mmap(NULL, page, PROT_WRITE, MAP_SHARED, ro_fd, 0) : MAP_FAILED;
    int ro_w_eacces = ro_w == MAP_FAILED && errno == EACCES;
    void *ro_priv = ro_fd >= 0 ? mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE, ro_fd, 0)
                               : MAP_FAILED;
    check("O_RDONLY mmap permissions",
          ro_ok && ro_r != MAP_FAILED && ro_w_eacces && ro_priv != MAP_FAILED);
    if (ro_r != MAP_FAILED) munmap(ro_r, page);
    if (ro_w != MAP_FAILED) munmap(ro_w, page);
    if (ro_priv != MAP_FAILED) munmap(ro_priv, page);
    if (ro_fd >= 0) close(ro_fd);

    errno = 0;
    void *wo_r = wo_fd >= 0 ? mmap(NULL, page, PROT_READ, MAP_SHARED, wo_fd, 0) : MAP_FAILED;
    int wo_r_eacces = wo_r == MAP_FAILED && errno == EACCES;
    errno = 0;
    void *wo_w = wo_fd >= 0 ? mmap(NULL, page, PROT_WRITE, MAP_SHARED, wo_fd, 0) : MAP_FAILED;
    int wo_w_eacces = wo_w == MAP_FAILED && errno == EACCES;
    errno = 0;
    void *wo_priv = wo_fd >= 0 ? mmap(NULL, page, PROT_READ, MAP_PRIVATE, wo_fd, 0) : MAP_FAILED;
    int wo_priv_eacces = wo_priv == MAP_FAILED && errno == EACCES;
    check("O_WRONLY mmap EACCES", wo_ok && wo_r_eacces && wo_w_eacces && wo_priv_eacces);
    if (wo_r != MAP_FAILED) munmap(wo_r, page);
    if (wo_w != MAP_FAILED) munmap(wo_w, page);
    if (wo_priv != MAP_FAILED) munmap(wo_priv, page);
    if (wo_fd >= 0) close(wo_fd);

    // AF_UNIX length overflow / oversized control and staged SCM_RIGHTS checks.
    int u_sv[2] = {-1, -1};
    int ovf_ok = 0;
    int big_ctrl_ok = 0;
    int ro_ctrl_ok = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, u_sv) == 0) {
        char dummy = 'X';
        struct iovec ovf_iov[2] = {
            {.iov_base = &dummy, .iov_len = (SIZE_MAX / 2) + 16},
            {.iov_base = &dummy, .iov_len = (SIZE_MAX / 2) + 16},
        };
        struct msghdr ovf_msg = {.msg_iov = ovf_iov, .msg_iovlen = 2};
        errno = 0;
        ovf_ok = sendmsg(u_sv[0], &ovf_msg, 0) < 0 && errno == EINVAL;

        struct iovec ok_iov = {.iov_base = &dummy, .iov_len = 1};
        struct msghdr big_ctrl = {
            .msg_iov = &ok_iov,
            .msg_iovlen = 1,
            .msg_control = &dummy,
            .msg_controllen = 1UL << 20,
        };
        errno = 0;
        ssize_t bc = sendmsg(u_sv[0], &big_ctrl, 0);
        big_ctrl_ok = bc < 0 && (errno == ENOBUFS || errno == EINVAL || errno == ENOMEM);

        void *ro_page = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (ro_page != MAP_FAILED) {
            int before_fds = count_open_fds();
            if (send_fd(u_sv[0], fd) == 0) {
                char byte = 0;
                struct iovec r_iov = {.iov_base = &byte, .iov_len = 1};
                struct msghdr r_msg = {
                    .msg_iov = &r_iov,
                    .msg_iovlen = 1,
                    .msg_control = ro_page,
                    .msg_controllen = CMSG_SPACE(sizeof(int)),
                };
                errno = 0;
                ssize_t rr = recvmsg(u_sv[1], &r_msg, 0);
                int saved_errno = errno;
                int after_fds = count_open_fds();
                ro_ctrl_ok = rr < 0 && saved_errno == EFAULT && before_fds == after_fds;
            }
            munmap(ro_page, page);
        }
        close(u_sv[0]);
        close(u_sv[1]);
    }
    check("sendmsg iovec overflow EINVAL", ovf_ok);
    check("sendmsg oversized control error", big_ctrl_ok);
    check("recvmsg EFAULT control leaks no fds", ro_ctrl_ok);

    // Closing the fd keeps active mappings valid.
    munmap(m2, 3 * page);
    close(fd);
    close(heap);
    m1[5] = 0x99887766u;
    check("mapping valid after close", m1[0] == 0x11223344u && m1[5] == 0x99887766u);
    munmap(m1, 3 * page);

    return failures;
}

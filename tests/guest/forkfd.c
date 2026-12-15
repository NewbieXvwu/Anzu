// SPDX-License-Identifier: GPL-3.0-or-later
// Descriptor tables, open file descriptions, close-on-exec, close_range,
// epoll, eventfd, timerfd and CLONE_CHILD_CLEARTID across fork and execve.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_close_range
#define SYS_close_range 436
#endif
#ifndef CLOSE_RANGE_UNSHARE
#define CLOSE_RANGE_UNSHARE (1U << 1)
#endif
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static void pause_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

// Descriptor checks: open without FD_CLOEXEC, open with it, or EBADF.
static int fd_open(int fd) { return fcntl(fd, F_GETFD) == 0; }
static int fd_cloexec(int fd) { return fcntl(fd, F_GETFD) == FD_CLOEXEC; }
static int fd_closed(int fd) {
    errno = 0;
    return fcntl(fd, F_GETFD) == -1 && errno == EBADF;
}

static int run_fork_wait(int (*child_fn)(void)) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        failures = 0;
        int rc = child_fn();
        _exit((rc != 0 || failures != 0) ? 1 : 0);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int g_fd;
static int g_pipe[2];
static int g_nb_pipe[2];

static int child_shared_ofd(void) {
    char buf[8] = {0};
    if (lseek(g_fd, 0, SEEK_CUR) != 6) return 1;
    if (read(g_fd, buf, 4) != 4 || strcmp(buf, "from") != 0) return 1;
    if (fcntl(g_fd, F_SETFD, FD_CLOEXEC) != 0) return 1;
    if (fcntl(g_nb_pipe[0], F_SETFL, O_NONBLOCK) != 0) return 1;
    if (close(g_pipe[1]) != 0) return 1;
    return 0;
}

static int g_unshare_fd;
static int child_close_range_unshare(void) {
    if (syscall(SYS_close_range, (unsigned int)g_unshare_fd, (unsigned int)g_unshare_fd,
                CLOSE_RANGE_UNSHARE) != 0)
        return 1;
    errno = 0;
    if (fcntl(g_unshare_fd, F_GETFD) != -1 || errno != EBADF) return 1;
    return 0;
}

static int g_ep;
static int g_ev;

static int child_epoll_write_and_close(void) {
    uint64_t one = 1;
    if (write(g_ev, &one, 8) != 8) return 1;
    struct epoll_event out;
    if (epoll_wait(g_ep, &out, 1, 0) != 1 || out.data.u64 != 77) return 1;
    if (close(g_ev) != 0) return 1;
    // Parent still holds g_ev open, so the shared epoll entry remains armed.
    if (epoll_wait(g_ep, &out, 1, 0) != 1 || out.data.u64 != 77) return 1;
    return 0;
}

static int g_ev2;

static int child_epoll_reads_parent_write(void) {
    struct epoll_event out;
    if (epoll_wait(g_ep, &out, 1, 0) != 1 || out.data.u64 != 88) return 1;
    uint64_t val = 0;
    if (read(g_ev2, &val, 8) != 8 || val != 3) return 1;
    return 0;
}

static int g_efd;
static int child_eventfd(void) {
    uint64_t val = 0;
    if (read(g_efd, &val, 8) != 8 || val != 10) return 1;
    val = 5;
    if (write(g_efd, &val, 8) != 8) return 1;
    return 0;
}

static int g_tfd;
static int child_timerfd(void) {
    pause_ms(40);
    uint64_t exp = 0;
    if (read(g_tfd, &exp, 8) != 8 || exp < 1) return 1;
    struct itimerspec rearm = {{0, 0}, {0, 30 * 1000000L}};
    if (timerfd_settime(g_tfd, 0, &rearm, NULL) != 0) return 1;
    return 0;
}

// The next two checks observe the original descriptor table being released
// through a pipe reaching EOF. qemu-user keeps an extra host thread on the
// descriptor table, so CLOSE_RANGE_UNSHARE always copies there; both checks
// run on the real-kernel arm64 job (tests/guest/run.sh, GUEST_TESTS in
// .github/workflows/guest.yml).
static int child_unshare_sole_writer_eof(void) {
    int pfd[2];
    if (pipe2(pfd, O_NONBLOCK) != 0) return 1;
    int w = dup3(pfd[1], 60, 0);
    close(pfd[1]);
    if (w != 60) {
        close(pfd[0]);
        return 1;
    }
    if (syscall(SYS_close_range, 60U, 60U, CLOSE_RANGE_UNSHARE) != 0) {
        close(pfd[0]);
        return 1;
    }
    char c = 0;
    ssize_t n = read(pfd[0], &c, 1);
    close(pfd[0]);
    return n == 0 ? 0 : 1;
}

static atomic_int g_orig_ready, g_orig_exit;

static void *thread_keep_orig_table(void *arg) {
    (void)arg;
    atomic_store(&g_orig_ready, 1);
    while (!atomic_load(&g_orig_exit)) pause_ms(1);
    return NULL;
}

// Runs in the main process: a fork child on Anzu runs on its parent's host
// thread and cannot start threads before execve (clone returns EAGAIN),
// while Linux allows it. The main process is where both kernels can show
// the original table stays alive until the last task using it leaves.
static int last_sibling_leaves_orig_table(void) {
    int pfd[2];
    if (pipe2(pfd, O_NONBLOCK) != 0) return 0;
    int w = dup3(pfd[1], 61, 0);
    close(pfd[1]);
    if (w != 61) {
        close(pfd[0]);
        return 0;
    }
    atomic_store(&g_orig_ready, 0);
    atomic_store(&g_orig_exit, 0);
    pthread_t sib;
    if (pthread_create(&sib, NULL, thread_keep_orig_table, NULL) != 0) {
        close(pfd[0]);
        close(61);
        return 0;
    }
    while (!atomic_load(&g_orig_ready)) pause_ms(1);
    int unshared = syscall(SYS_close_range, 61U, 61U, CLOSE_RANGE_UNSHARE) == 0 && fd_closed(61);
    char c = 0;
    errno = 0;
    int alive_while_sib = read(pfd[0], &c, 1) == -1 && errno == EAGAIN;
    atomic_store(&g_orig_exit, 1);
    pthread_join(sib, NULL);
    ssize_t eof_after_sib = read(pfd[0], &c, 1);
    close(pfd[0]);
    return unshared && alive_while_sib && eof_after_sib == 0;
}

static int child_noop(void) { return 0; }

// Threads share a descriptor table until one unshares it with
// CLOSE_RANGE_UNSHARE: the sibling keeps the old table, the unsharing
// thread's new threads share its table (CLONE_FILES), and a child it forks
// copies its table (Linux fs/file.c unshare_fd(), kernel/fork.c copy_files()).
static atomic_int g_threads_go;

static int child_unshare_table(void) {
    return fd_closed(56) && fd_open(57) && fd_open(58) && fd_open(59) ? 0 : 1;
}

static atomic_int g_unshare_done, g_unshare_a_ok, g_unshare_b_ok;

static void *thread_unshare_a(void *arg) {
    (void)arg;
    while (!atomic_load(&g_threads_go)) pause_ms(1);
    int ok = syscall(SYS_close_range, 56U, 56U, CLOSE_RANGE_UNSHARE) == 0 &&
             fd_closed(56) && fd_open(57) && fd_open(58) && fd_open(59) &&
             run_fork_wait(child_unshare_table);
    atomic_store(&g_unshare_a_ok, ok);
    atomic_store(&g_unshare_done, 1);
    return NULL;
}

static void *thread_unshare_b(void *arg) {
    (void)arg;
    while (!atomic_load(&g_threads_go)) pause_ms(1);
    while (!atomic_load(&g_unshare_done)) pause_ms(1);
    atomic_store(&g_unshare_b_ok, fd_open(56) && fd_open(57) && fd_open(58) && fd_open(59));
    return NULL;
}

static atomic_int g_cloexec_done, g_cloexec_a_ok, g_cloexec_b_ok, g_cloexec_c_ok;

static void *thread_cloexec_c(void *arg) {
    (void)arg;
    atomic_store(&g_cloexec_c_ok,
                 fd_closed(56) && fd_open(57) && fd_cloexec(58) && fd_cloexec(59));
    return NULL;
}

static void *thread_cloexec_a(void *arg) {
    (void)arg;
    while (!atomic_load(&g_threads_go)) pause_ms(1);
    int ok = syscall(SYS_close_range, 56U, 56U, CLOSE_RANGE_UNSHARE) == 0 &&
             syscall(SYS_close_range, 58U, 59U, CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) == 0 &&
             fd_closed(56) && fd_open(57) && fd_cloexec(58) && fd_cloexec(59);
    pthread_t c;
    int created = pthread_create(&c, NULL, thread_cloexec_c, NULL) == 0;
    if (created) pthread_join(c, NULL);
    atomic_store(&g_cloexec_a_ok, ok && created && atomic_load(&g_cloexec_c_ok));
    atomic_store(&g_cloexec_done, 1);
    return NULL;
}

static void *thread_cloexec_b(void *arg) {
    (void)arg;
    while (!atomic_load(&g_threads_go)) pause_ms(1);
    while (!atomic_load(&g_cloexec_done)) pause_ms(1);
    atomic_store(&g_cloexec_b_ok, fd_open(56) && fd_open(57) && fd_open(58) && fd_open(59));
    return NULL;
}

static void test_main(void) {
    char buf[16] = {0};

    // 1. Open file descriptions shared across fork; FD_CLOEXEC per table.
    g_fd = open("/etc/greeting.txt", O_RDONLY);
    check("open greeting", g_fd >= 0 && lseek(g_fd, 6, SEEK_SET) == 6);
    check("pipes for fork", pipe2(g_pipe, 0) == 0 && pipe2(g_nb_pipe, 0) == 0);
    check("child shared offset and flags", run_fork_wait(child_shared_ofd));
    check("parent sees child read offset",
          lseek(g_fd, 0, SEEK_CUR) == 10 && read(g_fd, buf, 4) == 4 && strcmp(buf, " the") == 0);
    check("parent FD_CLOEXEC unaffected by child", fcntl(g_fd, F_GETFD) == 0);
    errno = 0;
    check("parent shares O_NONBLOCK status flag",
          (fcntl(g_nb_pipe[0], F_GETFL) & O_NONBLOCK) != 0 &&
              read(g_nb_pipe[0], buf, 1) == -1 && errno == EAGAIN);
    check("parent write pipe still open after child close",
          write(g_pipe[1], "x", 1) == 1 && read(g_pipe[0], buf, 1) == 1 && buf[0] == 'x');
    close(g_fd);
    close(g_pipe[0]);
    close(g_pipe[1]);
    close(g_nb_pipe[0]);
    close(g_nb_pipe[1]);

    // 2. close_range: invalid args, CLOEXEC, gaps, ~0U and UNSHARE.
    errno = 0;
    check("close_range inverted range gives EINVAL",
          syscall(SYS_close_range, 10U, 5U, 0U) == -1 && errno == EINVAL);
    errno = 0;
    check("close_range bad flags gives EINVAL",
          syscall(SYS_close_range, 10U, 20U, 1U << 30) == -1 && errno == EINVAL);

    int base = open("/etc/greeting.txt", O_RDONLY);
    int fd50 = dup3(base, 50, 0);
    int fd52 = dup3(base, 52, 0);
    int fd53 = dup3(base, 53, O_CLOEXEC);
    int fd54 = dup3(base, 54, 0);
    close(base);
    check("setup descriptors for close_range",
          fd50 == 50 && fd52 == 52 && fd53 == 53 && fd54 == 54 &&
              fcntl(50, F_GETFD) == 0 && fcntl(53, F_GETFD) == FD_CLOEXEC);
    check("close_range CLOSE_RANGE_CLOEXEC",
          syscall(SYS_close_range, 50U, 52U, CLOSE_RANGE_CLOEXEC) == 0 &&
              fcntl(50, F_GETFD) == FD_CLOEXEC && fcntl(52, F_GETFD) == FD_CLOEXEC &&
              fcntl(51, F_GETFD) == -1 && fcntl(54, F_GETFD) == 0);
    check("close_range closes open fds with gaps",
          syscall(SYS_close_range, 50U, 52U, 0U) == 0 &&
              fcntl(50, F_GETFD) == -1 && fcntl(52, F_GETFD) == -1 &&
              fcntl(53, F_GETFD) == FD_CLOEXEC && fcntl(54, F_GETFD) == 0);
    check("close_range ~0U with CLOSE_RANGE_UNSHARE",
          syscall(SYS_close_range, 53U, ~0U, CLOSE_RANGE_UNSHARE) == 0 &&
              fcntl(53, F_GETFD) == -1 && fcntl(54, F_GETFD) == -1 &&
              fcntl(1, F_GETFD) == 0);

    g_unshare_fd = dup3(1, 55, 0);
    check("close_range CLOSE_RANGE_UNSHARE across fork",
          g_unshare_fd == 55 && run_fork_wait(child_close_range_unshare) &&
              fcntl(55, F_GETFD) == 0);
    close(55);

    // 2b. CLOSE_RANGE_UNSHARE isolates the calling thread's table: threads
    // that shared it keep their descriptors, a new thread of the caller
    // shares the unshared table, and a fork child copies it.
    base = open("/dev/null", O_RDONLY);
    int fd56 = dup3(base, 56, 0), fd57 = dup3(base, 57, 0);
    int fd58 = dup3(base, 58, 0), fd59 = dup3(base, 59, 0);
    close(base);
    check("setup descriptors for per-thread close_range",
          fd56 == 56 && fd57 == 57 && fd58 == 58 && fd59 == 59 &&
              fd_open(56) && fd_open(57) && fd_open(58) && fd_open(59));

    pthread_t a, b;
    atomic_store(&g_threads_go, 0);
    atomic_store(&g_unshare_done, 0);
    atomic_store(&g_unshare_a_ok, 0);
    atomic_store(&g_unshare_b_ok, 0);
    int started = pthread_create(&a, NULL, thread_unshare_a, NULL) == 0 &&
                  pthread_create(&b, NULL, thread_unshare_b, NULL) == 0;
    atomic_store(&g_threads_go, 1);
    if (started) {
        pthread_join(a, NULL);
        pthread_join(b, NULL);
    }
    check("close_range CLOSE_RANGE_UNSHARE is per-thread",
          started && atomic_load(&g_unshare_a_ok) && atomic_load(&g_unshare_b_ok) &&
              fd_open(56) && fd_open(57) && fd_open(58) && fd_open(59));

    atomic_store(&g_threads_go, 0);
    atomic_store(&g_cloexec_done, 0);
    atomic_store(&g_cloexec_a_ok, 0);
    atomic_store(&g_cloexec_b_ok, 0);
    atomic_store(&g_cloexec_c_ok, 0);
    started = pthread_create(&a, NULL, thread_cloexec_a, NULL) == 0 &&
              pthread_create(&b, NULL, thread_cloexec_b, NULL) == 0;
    atomic_store(&g_threads_go, 1);
    if (started) {
        pthread_join(a, NULL);
        pthread_join(b, NULL);
    }
    check("close_range CLOSE_RANGE_UNSHARE with CLOEXEC stays on the caller's table",
          started && atomic_load(&g_cloexec_a_ok) && atomic_load(&g_cloexec_b_ok) &&
              fd_open(56) && fd_open(57) && fd_open(58) && fd_open(59));
    close(56);
    close(57);
    close(58);
    close(59);

    check("close_range CLOSE_RANGE_UNSHARE single-thread releases sole pipe writer",
          run_fork_wait(child_unshare_sole_writer_eof));
    check("close_range CLOSE_RANGE_UNSHARE releases original table when last sibling exits",
          last_sibling_leaves_orig_table());

    // 3. epoll across fork: shared instance, shared open file descriptions.
    g_ep = epoll_create1(EPOLL_CLOEXEC);
    g_ev = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 77};
    check("epoll setup", g_ep >= 0 && g_ev >= 0 && epoll_ctl(g_ep, EPOLL_CTL_ADD, g_ev, &ev) == 0);
    check("child writes eventfd and keeps shared epoll entry alive after child close",
          run_fork_wait(child_epoll_write_and_close));
    struct epoll_event out;
    uint64_t val = 0;
    check("parent sees child event through shared epoll",
          epoll_wait(g_ep, &out, 1, 0) == 1 && out.data.u64 == 77 &&
              read(g_ev, &val, 8) == 8 && val == 1 && epoll_wait(g_ep, &out, 1, 0) == 0);

    g_ev2 = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    ev.data.u64 = 88;
    epoll_ctl(g_ep, EPOLL_CTL_ADD, g_ev2, &ev);
    val = 3;
    check("parent eventfd write reaches child epoll waiter",
          write(g_ev2, &val, 8) == 8 && run_fork_wait(child_epoll_reads_parent_write) &&
              epoll_wait(g_ep, &out, 1, 0) == 0);
    close(g_ev);
    close(g_ev2);
    close(g_ep);

    // 4. eventfd and timerfd share counter and timer across fork.
    g_efd = eventfd(10, EFD_NONBLOCK | EFD_CLOEXEC);
    check("eventfd counter shared across fork",
          g_efd >= 0 && run_fork_wait(child_eventfd) &&
              read(g_efd, &val, 8) == 8 && val == 5);
    close(g_efd);

    g_tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    struct itimerspec its = {{0, 0}, {0, 20 * 1000000L}};
    check("timerfd armed", g_tfd >= 0 && timerfd_settime(g_tfd, 0, &its, NULL) == 0);
    int child_tfd_ok = run_fork_wait(child_timerfd);
    // The child's 30 ms rearm may expire before the parent resumes, so wait
    // for the timerfd to become readable (it is already readable then)
    // instead of requiring it to still be armed.
    struct pollfd pfd = {.fd = g_tfd, .events = POLLIN};
    int ready = g_tfd >= 0 ? poll(&pfd, 1, 1000) : -1;
    uint64_t exp = 0;
    check("timerfd timer shared across fork",
          child_tfd_ok && ready == 1 && (pfd.revents & POLLIN) != 0 &&
              read(g_tfd, &exp, 8) == 8 && exp >= 1);
    close(g_tfd);

    // 5. CLONE_CHILD_CLEARTID across fork (set_robust_list is in robust.c,
    // since qemu-user does not emulate it).
    int *shared_tid = mmap(NULL, 16384, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_ANON, -1, 0);
    if (shared_tid == MAP_FAILED) {
        check("shared page for clear_tid", 0);
        return;
    }
    *shared_tid = getpid();
    pid_t tid = (pid_t)syscall(SYS_set_tid_address, shared_tid);
    check("clear_tid not inherited across fork",
          tid == getpid() && run_fork_wait(child_noop) && *shared_tid == getpid());
    syscall(SYS_set_tid_address, NULL);
    munmap(shared_tid, 16384);
}

static atomic_int exec_watcher_ready;
static volatile int *exec_watch_word;

static void *exec_child_watcher(void *arg) {
    (void)arg;
    atomic_store(&exec_watcher_ready, 1);
    pause_ms(30);
    check("clear_tid cleared by execve", *exec_watch_word == 999);
    fflush(stdout);
    _exit(failures ? 1 : 0);
    return NULL;
}

static int run_exec(char *self) {
    int base = open("/dev/null", O_RDONLY);
    if (base < 0) return 1;
    int fd30 = dup3(base, 30, 0);
    int fd_oclo = open("/dev/null", O_RDONLY | O_CLOEXEC);
    int fd32 = dup3(base, 32, 0);
    fcntl(fd32, F_SETFD, FD_CLOEXEC);
    int fd33 = dup3(base, 33, O_CLOEXEC);
    int fd34 = dup3(base, 34, 0);
    int fd35 = dup3(base, 35, 0);
    close(base);
    if (fd30 != 30 || fd_oclo < 0 || fd32 != 32 || fd33 != 33 || fd34 != 34 || fd35 != 35)
        return 1;
    if (syscall(SYS_close_range, 34U, 34U, CLOSE_RANGE_CLOEXEC) != 0) return 1;
    // A pipe in the process table whose write end is closed only after the
    // unshare: the old table still holds it, and execve must release that
    // table so the reader sees EOF in the new program.
    int oldpipe[2];
    if (pipe2(oldpipe, O_NONBLOCK) != 0) return 1;
    int fd48 = dup3(oldpipe[0], 48, 0), fd49 = dup3(oldpipe[1], 49, 0);
    close(oldpipe[0]);
    close(oldpipe[1]);
    if (fd48 != 48 || fd49 != 49) return 1;
    // Unshare first, then close 35 only in this thread's private table:
    // execve must act on that table, so 35 is closed and 34 (CLOEXEC in
    // both tables) is closed too.
    if (syscall(SYS_close_range, 35U, 35U, CLOSE_RANGE_UNSHARE) != 0) return 1;
    close(49);

    uintptr_t probe = 0x10010000000ULL;
    void *p = MAP_FAILED;
    for (int i = 0; i < 16; i++, probe += 0x100000ULL) {
        p = mmap((void *)probe, 16384, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != MAP_FAILED) break;
    }
    if (p == MAP_FAILED) return 1;
    syscall(SYS_set_tid_address, p);

    char addr_buf[32], fd_buf[16];
    snprintf(addr_buf, sizeof addr_buf, "%llx", (unsigned long long)(uintptr_t)p);
    snprintf(fd_buf, sizeof fd_buf, "%d", fd_oclo);
    char *argv[] = {self, "exec-child", addr_buf, fd_buf, NULL};
    char *envp[] = {NULL};
    execve(self, argv, envp);
    fprintf(stderr, "execve: %s\n", strerror(errno));
    return 1;
}

static int run_exec_child(const char *addr_str, const char *fd_str) {
    check("non-cloexec descriptor kept across execve", fcntl(30, F_GETFD) == 0);
    int fd_oclo = atoi(fd_str);
    errno = 0;
    int c31 = fcntl(fd_oclo, F_GETFD) == -1 && errno == EBADF;
    errno = 0;
    int c32 = fcntl(32, F_GETFD) == -1 && errno == EBADF;
    errno = 0;
    int c33 = fcntl(33, F_GETFD) == -1 && errno == EBADF;
    errno = 0;
    int c34 = fcntl(34, F_GETFD) == -1 && errno == EBADF;
    errno = 0;
    int c35 = fcntl(35, F_GETFD) == -1 && errno == EBADF;
    check("cloexec descriptors closed by execve", c31 && c32 && c33 && c34 && c35);
    close(30);
    char c;
    check("old descriptor table released by execve", read(48, &c, 1) == 0);
    close(48);

    uintptr_t addr = (uintptr_t)strtoull(addr_str, NULL, 16);
    void *p = mmap((void *)addr, 16384, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) {
        check("remap clear_tid probe after execve", 0);
        return 1;
    }
    exec_watch_word = (volatile int *)p;
    *exec_watch_word = 999;
    pthread_t t;
    if (pthread_create(&t, NULL, exec_child_watcher, NULL) != 0) return 1;
    while (!atomic_load(&exec_watcher_ready)) pause_ms(1);
    syscall(SYS_exit, 0);
    return 1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 2 && strcmp(argv[1], "exec") == 0) {
        return run_exec(argv[0]);
    }
    if (argc == 4 && strcmp(argv[1], "exec-child") == 0) {
        return run_exec_child(argv[2], argv[3]);
    }
    test_main();
    return failures ? 1 : 0;
}

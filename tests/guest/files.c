// SPDX-License-Identifier: GPL-3.0-or-later
// File-system calls in the guest root (tests/guest/root): paths and links
// resolve inside it, directories list, files are created and removed, and
// descriptors keep their numbers and flags.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <linux/magic.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static int reads_greeting(const char *path) {
    char buf[64] = {0};
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int ok = fgets(buf, sizeof buf, f) && strcmp(buf, "hello from the guest root\n") == 0;
    fclose(f);
    return ok;
}

static int same_metadata(const char *path, unsigned long magic) {
    struct stat by_path, by_fd, by_dup, empty;
    struct statfs fs, fd_fs, dup_fs;
    if (stat(path, &by_path) || statfs(path, &fs)) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    int other = dup(fd);
    int ok = other >= 0 && !syscall(SYS_fstat, fd, &by_fd) && !fstatfs(fd, &fd_fs);
    close(fd);
    ok = ok && !fstat(other, &by_dup) && !fstatfs(other, &dup_fs) &&
         !syscall(SYS_newfstatat, other, "", &empty, AT_EMPTY_PATH) &&
         by_path.st_mode == by_fd.st_mode && by_path.st_size == by_fd.st_size &&
         by_path.st_mode == by_dup.st_mode && by_path.st_size == by_dup.st_size &&
         by_path.st_mode == empty.st_mode && by_path.st_size == empty.st_size &&
         (!magic || (unsigned long)fs.f_type == magic) &&
         fs.f_type == fd_fs.f_type && fs.f_type == dup_fs.f_type;
    if (other >= 0) close(other);
    return ok;
}

static void check_metadata(const char *regular) {
    // qemu-user synthesizes /proc/cpuinfo in a temporary file on open.
    // boot_id is synthetic in Anzu but remains a procfs file on Linux and qemu-user.
    check("procfs metadata after dup",
          same_metadata("/proc/sys/kernel/random/boot_id", PROC_SUPER_MAGIC));
    const char *selinux = "/sys/fs/selinux/enforce";
    struct stat st;
    check("selinuxfs metadata when present", (stat(selinux, &st) && errno == ENOENT) ||
          same_metadata(selinux, SELINUX_MAGIC));
    check("ordinary file metadata after dup", same_metadata(regular, 0));
}

static int cmp(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static int proc_link(const char *path, const char *want) {
    struct stat st;
    char link[80];
    ssize_t n = readlink(path, link, sizeof link);
    return n == (ssize_t)strlen(want) && !memcmp(link, want, n) &&
           !lstat(path, &st) && S_ISLNK(st.st_mode) &&
           !stat(path, &st) && S_ISDIR(st.st_mode);
}

static int proc_aliases(void) {
    char want[80], path[100];
    int pid = getpid();
    long tid = syscall(SYS_gettid);
    snprintf(want, sizeof want, "%d", pid);
    if (!proc_link("/proc/self", want)) return 0;
    snprintf(want, sizeof want, "%d/task/%ld", pid, tid);
    if (!proc_link("/proc/thread-self", want)) return 0;
    snprintf(path, sizeof path, "/proc/%s/comm", want);
    struct stat st;
    if (stat(path, &st) || !S_ISREG(st.st_mode)) return 0;
    if (stat("/proc/thread-self/comm", &st) || !S_ISREG(st.st_mode)) return 0;
    FILE *f = fopen("/proc/thread-self/stat", "r");
    if (!f) return 0;
    long reported = 0;
    int ok = fscanf(f, "%ld", &reported) == 1 && reported == tid;
    fclose(f);
    return ok;
}

static void *proc_worker(void *arg) {
    *(int *)arg = proc_aliases();
    return NULL;
}

static void check_proc(void) {
    check("proc aliases", proc_aliases());
    pthread_t worker;
    int ok = 0;
    check("proc aliases in worker", !pthread_create(&worker, NULL, proc_worker, &ok) &&
          !pthread_join(worker, NULL) && ok);
    struct stat st;
    check("invalid proc tasks", stat("/proc/self/task/na/comm", &st) == -1 &&
          errno == ENOENT && stat("/proc/self/task/0/comm", &st) == -1 && errno == ENOENT);
}

int main(void) {
    char buf[256];
    check("absolute path", reads_greeting("/etc/greeting.txt"));
    check("dot-dot stops at the root", reads_greeting("/../../etc/./greeting.txt"));
    check("absolute link", reads_greeting("/etc/link-abs"));
    check("relative link", reads_greeting("/etc/link-rel"));
    check("link to a directory", reads_greeting("/bin/greeting.txt"));

    ssize_t n = readlink("/etc/link-abs", buf, sizeof buf - 1);
    buf[n > 0 ? n : 0] = 0;
    check("readlink", strcmp(buf, "/etc/greeting.txt") == 0);

    check("chdir", chdir("/bin") == 0);
    check("getcwd follows the link", getcwd(buf, sizeof buf) && strcmp(buf, "/etc") == 0);
    check("relative path", reads_greeting("greeting.txt"));

    int fd = open("/etc/link-rel", O_RDONLY | O_CLOEXEC);
    snprintf(buf, sizeof buf, "/proc/self/fd/%d", fd);
    char target[256] = {0};
    n = readlink(buf, target, sizeof target - 1);
    check("/proc/self/fd names the file", n > 0 && strcmp(target, "/etc/greeting.txt") == 0);
    int dirfd = open("/etc", O_RDONLY | O_DIRECTORY);
    int fd2 = openat(dirfd, "greeting.txt", O_RDONLY);
    check("openat relative to a directory", fd2 >= 0);
    struct stat st;
    check("fstat size", fstat(fd2, &st) == 0 && st.st_size == 26 && S_ISREG(st.st_mode));
    close(fd2);
    close(fd);

    DIR *d = fdopendir(dirfd);
    char *names[16];
    int count = 0;
    struct dirent *e;
    while (d && (e = readdir(d)) && count < 16)
        if (e->d_name[0] != '.') names[count++] = strdup(e->d_name);
    qsort(names, count, sizeof names[0], cmp);
    printf("/etc:");
    for (int i = 0; i < count; i++) printf(" %s", names[i]);
    printf("\n");
    if (d) closedir(d);

    errno = 0;
    check("missing file gives ENOENT", open("/etc/nope", O_RDONLY) < 0 && errno == ENOENT);
    errno = 0;
    check("file as directory gives ENOTDIR",
          open("/etc/greeting.txt/x", O_RDONLY) < 0 && errno == ENOTDIR);
    errno = 0;
    check("link loop gives ELOOP", open("/etc/loop", O_RDONLY) < 0 && errno == ELOOP);
    check("lstat sees the link", lstat("/etc/link-abs", &st) == 0 && S_ISLNK(st.st_mode));
    check("stat follows it", stat("/etc/link-abs", &st) == 0 && S_ISREG(st.st_mode));

    check_metadata("/etc/greeting.txt");
    check("mkdir", mkdir("/scratch", 0755) == 0);
    fd = open("/scratch/a.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    check("create and write", fd >= 0 && write(fd, "abc", 3) == 3);
    close(fd);
    check("rename", rename("/scratch/a.txt", "/scratch/b.txt") == 0);
    fd = open("/scratch/b.txt", O_RDONLY);
    memset(buf, 0, sizeof buf);
    check("read back", fd >= 0 && pread(fd, buf, 3, 0) == 3 && strcmp(buf, "abc") == 0);
    check("lseek end", lseek(fd, 0, SEEK_END) == 3);
    close(fd);
    check("unlink", unlink("/scratch/b.txt") == 0);
    check("rmdir", rmdir("/scratch") == 0);

    fd = open("/dev/null", O_WRONLY);
    check("/dev/null", fd >= 0 && write(fd, "x", 1) == 1);
    close(fd);

    // Descriptor numbers and flags, which the runtime keeps itself.
    int lowest = open("/etc/greeting.txt", O_RDONLY);
    close(lowest);
    fd = open("/etc/greeting.txt", O_RDONLY | O_CLOEXEC);
    check("lowest free descriptor", fd == lowest);
    check("O_CLOEXEC sets FD_CLOEXEC", fcntl(fd, F_GETFD) == FD_CLOEXEC);
    check("F_SETFD clears it", fcntl(fd, F_SETFD, 0) == 0 && fcntl(fd, F_GETFD) == 0);
    int high = fcntl(fd, F_DUPFD_CLOEXEC, 40);
    check("F_DUPFD_CLOEXEC from 40", high == 40 && fcntl(high, F_GETFD) == FD_CLOEXEC);
    check("dup shares the offset", lseek(fd, 6, SEEK_SET) == 6 && lseek(high, 0, SEEK_CUR) == 6);
    memset(buf, 0, sizeof buf);
    check("read through the copy", read(high, buf, 4) == 4 && strcmp(buf, "from") == 0);
    close(fd);
    memset(buf, 0, sizeof buf);
    check("copy outlives the original", read(high, buf, 4) == 4 && strcmp(buf, " the") == 0);
    check("dup3 onto a chosen number", dup3(high, 60, 0) == 60 && fcntl(60, F_GETFD) == 0);
    close(high);
    close(60);
    errno = 0;
    check("closed descriptor gives EBADF", read(60, buf, 1) < 0 && errno == EBADF);
    errno = 0;
    check("close twice gives EBADF", close(60) < 0 && errno == EBADF);
    int p[2];
    check("pipe", pipe2(p, O_CLOEXEC) == 0 && fcntl(p[0], F_GETFD) == FD_CLOEXEC);
    check("pipe carries bytes", write(p[1], "pq", 2) == 2 && read(p[0], buf, 2) == 2 &&
                                    memcmp(buf, "pq", 2) == 0);
    close(p[0]);
    close(p[1]);
    fflush(stdout);
    int out = dup(1);
    check("standard output survives being closed", close(1) == 0 && dup2(out, 1) == 1);
    close(out);
    check_proc();
    return failures;
}

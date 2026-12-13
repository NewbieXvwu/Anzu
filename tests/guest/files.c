// SPDX-License-Identifier: GPL-3.0-or-later
// File-system calls in the guest root (tests/guest/root): paths and links
// resolve inside it, directories list, files are created and removed.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

static int cmp(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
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
    return failures;
}

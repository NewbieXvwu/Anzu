// SPDX-License-Identifier: Apache-2.0
// Scoped to native libcore TUs, never placed ahead of the SDK as system headers.
#pragma once
#ifndef __APPLE__
#error "Darwin libcore adapter used on another OS"
#endif
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#ifdef __cplusplus
static_assert(sizeof(off_t) == 8, "libcore requires 64-bit Darwin file offsets");
#else
_Static_assert(sizeof(off_t) == 8, "libcore requires 64-bit Darwin file offsets");
#endif
#define open64 open
#define stat64 stat
#define fstat64 fstat
#define lstat64 lstat
#define fstatat64 fstatat
#define statvfs64 statvfs
#define fstatvfs64 fstatvfs
#define lseek64 lseek
#define pread64 pread
#define pwrite64 pwrite
#define ftruncate64 ftruncate
#define mmap64 mmap
#define dirent64 dirent
#define readdir64 readdir
#ifndef TEMP_FAILURE_RETRY
#define TEMP_FAILURE_RETRY(expr) ({ __typeof__(expr) _r; do { _r = (expr); } while (_r == -1 && errno == EINTR); _r; })
#endif
// Not fork-atomic: this experiment has one VM and does not support fork. Failure
// closes both FDs and preserves errno; unsupported flag bits never succeed.
static inline int art_apple_pipe2(int fds[2], int flags) {
  if (flags & ~(O_CLOEXEC | O_NONBLOCK)) { errno = EINVAL; return -1; }
  if (pipe(fds) != 0) return -1;
  for (int i = 0; i < 2; ++i) {
    if (((flags & O_CLOEXEC) && fcntl(fds[i], F_SETFD, FD_CLOEXEC) == -1) ||
        ((flags & O_NONBLOCK) && fcntl(fds[i], F_SETFL, O_NONBLOCK) == -1)) {
      int saved = errno; close(fds[0]); close(fds[1]); errno = saved; return -1;
    }
  }
  return 0;
}
#define pipe2 art_apple_pipe2

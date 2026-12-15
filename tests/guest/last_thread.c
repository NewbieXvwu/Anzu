// SPDX-License-Identifier: GPL-3.0-or-later
// Raw exit(2) ends only the caller. The process must wait for the worker.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <sys/syscall.h>
#include <unistd.h>

static atomic_int ready;
static void *worker(void *unused) {
    while (!ready) {}
    usleep(10000);
    if (write(1, "worker ran\n", 11) != 11) _exit(1);
    syscall(SYS_exit, 0);
    return NULL;
}
int main(void) {
    pthread_t child;
    if (pthread_create(&child, NULL, worker, NULL)) return 1;
    ready = 1;
    syscall(SYS_exit, 0);
    return 1;
}

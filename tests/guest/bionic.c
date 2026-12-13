// SPDX-License-Identifier: GPL-3.0-or-later
// A static program against bionic (the NDK's libc.a): libc start-up, TLS,
// stdio, malloc, the stack protector and errno all run before main returns.

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

static __thread int tls_counter = 41;

int main(int argc, char **argv) {
    printf("hello from bionic\n");
    for (int i = 0; i < argc; i++) printf("argv[%d] = %s\n", i, argv[i]);

    tls_counter++;
    printf("tls %d\n", tls_counter);

    char *p = malloc(100000);
    strcpy(p, "malloc works");
    puts(p);
    free(p);

    struct utsname u;
    uname(&u);
    printf("%s %s\n", u.sysname, u.machine);

    errno = 0;
    if (write(99, "x", 1) == -1) printf("errno %s\n", strerror(errno));

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    printf("clock %s\n", ts.tv_sec >= 0 ? "ok" : "bad");

    printf("page size %ld\n", sysconf(_SC_PAGESIZE));
    printf("self %s\n", pthread_self() != 0 ? "ok" : "bad");
    fflush(stdout);
    return 3;
}

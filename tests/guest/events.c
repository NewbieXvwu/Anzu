// SPDX-License-Identifier: GPL-3.0-or-later
// eventfd, timerfd and epoll: counters and semaphores, a timer that fires
// and one that repeats, epoll on both, edge triggering, a nested epoll,
// epoll_pwait woken from another thread, and one that a signal interrupts,
// with and without a signal mask.
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static void pause_ms(long ms) {
    struct timespec ts = {0, ms * 1000000};
    nanosleep(&ts, NULL);
}

static int efd;
static volatile int caught, caught2;
static pthread_t main_thread;

static void *write_later(void *arg) {
    (void)arg;
    pause_ms(50);
    uint64_t one = 1;
    if (write(efd, &one, 8) != 8) return (void *)1;
    return NULL;
}

static void *signal_later(void *arg) {
    pause_ms(50);
    pthread_kill(main_thread, (int)(intptr_t)arg);
    return NULL;
}

static void on_signal(int s) {
    if (s == SIGUSR2)
        caught2++;
    else
        caught++;
}

int main(void) {
    uint64_t v = 0;
    int e = eventfd(3, EFD_CLOEXEC);
    check("eventfd", e >= 0);
    check("eventfd read takes the counter", read(e, &v, 8) == 8 && v == 3);
    int nb = eventfd(0, EFD_NONBLOCK);
    check("empty non-blocking eventfd gives EAGAIN", read(nb, &v, 8) == -1 && errno == EAGAIN);
    check("short eventfd read gives EINVAL", read(e, &v, 4) == -1 && errno == EINVAL);

    // Linux fs/eventfd.c eventfd_write() requires exactly 8 bytes and
    // eventfd_read() needs room for 8; other lengths give EINVAL and leave
    // the counter alone. Reads given more than 8 bytes still transfer 8.
    int lw = eventfd(5, EFD_NONBLOCK);
    uint64_t seven = 7;
    unsigned char w7[7], w9[9], w16[16];
    memset(w7, 0, sizeof w7);
    memset(w9, 0, sizeof w9);
    memset(w16, 0, sizeof w16);
    memcpy(w7, &seven, 7);
    memcpy(w9, &seven, 8);
    memcpy(w16, &seven, 8);
    check("eventfd 7-byte write gives EINVAL", write(lw, w7, 7) == -1 && errno == EINVAL);
    check("eventfd 9-byte write gives EINVAL", write(lw, w9, 9) == -1 && errno == EINVAL);
    check("eventfd 16-byte write gives EINVAL", write(lw, w16, 16) == -1 && errno == EINVAL);
    check("failed eventfd writes leave the count", read(lw, &v, 8) == 8 && v == 5);
    int lw2 = eventfd(5, EFD_NONBLOCK);
    uint64_t eight = 8;
    check("eventfd 8-byte write adds the value",
          write(lw2, &eight, 8) == 8 && read(lw2, &v, 8) == 8 && v == 13);

    int lr = eventfd(9, EFD_NONBLOCK);
    unsigned char r7[7], r9[9], r16[16];
    uint64_t got = 0;
    memset(r7, 0xaa, sizeof r7);
    check("eventfd 7-byte read gives EINVAL",
          read(lr, r7, 7) == -1 && errno == EINVAL && r7[0] == 0xaa);
    memset(r16, 0xaa, sizeof r16);
    check("eventfd 16-byte read returns 8", read(lr, r16, 16) == 8);
    memcpy(&got, r16, 8);
    check("eventfd 16-byte read delivers the count and writes only 8 bytes",
          got == 9 && r16[8] == 0xaa && r16[15] == 0xaa);
    if (write(lr, &got, 8) != 8) return 1;
    memset(r9, 0xaa, sizeof r9);
    check("eventfd 9-byte read returns 8", read(lr, r9, 9) == 8);
    got = 0;
    memcpy(&got, r9, 8);
    check("eventfd 9-byte read delivers the count and writes only 8 bytes",
          got == 9 && r9[8] == 0xaa);
    if (write(lr, &got, 8) != 8) return 1;
    check("eventfd 8-byte read returns the count", read(lr, &got, 8) == 8 && got == 9);

    int sem = eventfd(2, EFD_SEMAPHORE | EFD_NONBLOCK);
    int s1 = read(sem, &v, 8) == 8 && v == 1;
    int s2 = read(sem, &v, 8) == 8 && v == 1;
    check("semaphore eventfd counts down by one", s1 && s2 && read(sem, &v, 8) == -1);

    int ep = epoll_create1(EPOLL_CLOEXEC);
    check("epoll_create1", ep >= 0);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 7};
    check("epoll_ctl add", epoll_ctl(ep, EPOLL_CTL_ADD, nb, &ev) == 0);
    struct epoll_event out[4];
    check("nothing ready times out", epoll_wait(ep, out, 4, 10) == 0);
    v = 5;
    if (write(nb, &v, 8) != 8) return 1;
    int n = epoll_wait(ep, out, 4, 0);
    check("eventfd becomes readable", n == 1 && out[0].events == EPOLLIN && out[0].data.u64 == 7);
    check("level-triggered stays ready", epoll_wait(ep, out, 4, 0) == 1);
    ev.events = EPOLLIN | EPOLLET;
    epoll_ctl(ep, EPOLL_CTL_MOD, nb, &ev);
    int first = epoll_wait(ep, out, 4, 0);
    check("edge-triggered reports once", first == 1 && epoll_wait(ep, out, 4, 0) == 0);
    if (read(nb, &v, 8) != 8) return 1;

    int inner = epoll_create1(0);
    struct epoll_event iev = {.events = EPOLLIN, .data.u64 = 9};
    epoll_ctl(inner, EPOLL_CTL_ADD, nb, &iev);
    ev.events = EPOLLIN;
    ev.data.u64 = 8;
    epoll_ctl(ep, EPOLL_CTL_DEL, nb, NULL);
    check("epoll inside epoll", epoll_ctl(ep, EPOLL_CTL_ADD, inner, &ev) == 0);
    v = 1;
    if (write(nb, &v, 8) != 8) return 1;
    n = epoll_wait(ep, out, 4, 0);
    check("the outer epoll sees the inner one ready", n == 1 && out[0].data.u64 == 8);
    if (read(nb, &v, 8) != 8) return 1;
    epoll_ctl(ep, EPOLL_CTL_DEL, inner, NULL);
    close(inner);

    int tf = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
    check("timerfd_create", tf >= 0);
    struct itimerspec its = {{0, 0}, {0, 30 * 1000000}};
    check("timerfd_settime", timerfd_settime(tf, 0, &its, NULL) == 0);
    struct itimerspec cur;
    check("timerfd_gettime while armed",
          timerfd_gettime(tf, &cur) == 0 && cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec > 0);
    ev.events = EPOLLIN;
    ev.data.u64 = 10;
    epoll_ctl(ep, EPOLL_CTL_ADD, tf, &ev);
    n = epoll_wait(ep, out, 4, 1000);
    check("the timer fires through epoll", n == 1 && out[0].data.u64 == 10);
    check("timerfd read counts one expiry", read(tf, &v, 8) == 8 && v == 1);
    struct itimerspec rep = {{0, 10 * 1000000}, {0, 10 * 1000000}};
    timerfd_settime(tf, 0, &rep, NULL);
    pause_ms(55);
    check("a repeating timer counts its expiries", read(tf, &v, 8) == 8 && v >= 3);
    struct itimerspec off = {{0, 0}, {0, 0}};
    timerfd_settime(tf, 0, &off, NULL);
    epoll_ctl(ep, EPOLL_CTL_DEL, tf, NULL);

    efd = e;
    ev.data.u64 = 11;
    epoll_ctl(ep, EPOLL_CTL_ADD, e, &ev);
    pthread_t t;
    pthread_create(&t, NULL, write_later, NULL);
    n = epoll_wait(ep, out, 4, -1);
    pthread_join(t, NULL);
    check("a write from another thread wakes epoll_wait", n == 1 && out[0].data.u64 == 11);
    if (read(e, &v, 8) != 8) return 1;

    main_thread = pthread_self();
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);
    pthread_create(&t, NULL, signal_later, (void *)(intptr_t)SIGUSR1);
    n = epoll_wait(ep, out, 4, -1);
    pthread_join(t, NULL);
    check("a signal ends epoll_wait with EINTR, SA_RESTART or not",
          n == -1 && errno == EINTR && caught == 1);

    // SIGUSR1 blocked during the wait: the wait runs to its timeout. Linux
    // delivers the signal as the call returns; qemu-user holds it until
    // another signal comes and does not report it as pending meanwhile.
    sigset_t block, none;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    sigemptyset(&none);
    pthread_create(&t, NULL, signal_later, (void *)(intptr_t)SIGUSR1);
    n = epoll_pwait(ep, out, 4, 150, &block);
    pthread_join(t, NULL);
    sigset_t pending;
    sigpending(&pending);
    int held = n == 0 && (caught == 2 || caught == 1);
    if (!held)
        fprintf(stderr, "epoll_pwait gave %d (errno %d), caught %d, pending %d\n", n, errno,
                caught, sigismember(&pending, SIGUSR1));
    check("epoll_pwait's mask holds a signal back", held);

    // SIGUSR2 blocked otherwise, unblocked for the wait.
    sigaction(SIGUSR2, &sa, NULL);
    sigprocmask(SIG_BLOCK, (sigaddset(&block, SIGUSR2), &block), NULL);
    pthread_create(&t, NULL, signal_later, (void *)(intptr_t)SIGUSR2);
    n = epoll_pwait(ep, out, 4, -1, &none);
    pthread_join(t, NULL);
    sigset_t now;
    sigprocmask(SIG_SETMASK, NULL, &now);
    check("epoll_pwait's mask lets a blocked signal in",
          n == -1 && errno == EINTR && caught2 == 1 && sigismember(&now, SIGUSR2));

    // poll on runtime objects, host descriptors and both at once.
    int pfd[2];
    if (pipe(pfd) != 0) return 1;
    struct pollfd pf[3] = {{.fd = e, .events = POLLIN}, {.fd = pfd[0], .events = POLLIN},
                           {.fd = pfd[1], .events = POLLOUT}};
    check("poll times out with nothing ready", poll(pf, 2, 50) == 0 && pf[0].revents == 0);
    check("poll sees a writable pipe", poll(&pf[2], 1, 0) == 1 && pf[2].revents == POLLOUT);
    if (write(pfd[1], "x", 1) != 1) return 1;
    check("poll sees a readable pipe",
          poll(pf, 2, -1) == 1 && pf[0].revents == 0 && pf[1].revents == POLLIN);
    char c;
    if (read(pfd[0], &c, 1) != 1) return 1;
    pthread_create(&t, NULL, write_later, NULL);
    n = poll(pf, 2, -1);
    pthread_join(t, NULL);
    check("a write from another thread wakes poll on an eventfd and a pipe",
          n == 1 && pf[0].revents == POLLIN && pf[1].revents == 0);
    check("poll on the eventfd alone",
          poll(pf, 1, -1) == 1 && pf[0].revents == POLLIN && read(e, &v, 8) == 8);
    struct pollfd gone = {.fd = 999, .events = POLLIN};
    check("poll on a closed descriptor gives POLLNVAL", poll(&gone, 1, 0) == 1 && gone.revents == POLLNVAL);
    close(pfd[0]);
    close(pfd[1]);

    close(ep);
    check("close after epoll", close(e) == 0 && close(nb) == 0 && close(tf) == 0);
    return failures;
}

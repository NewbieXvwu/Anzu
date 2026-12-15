// SPDX-License-Identifier: GPL-3.0-or-later
// rt_sigqueueinfo(2), signal(7): retain full records across directed sends.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

static int send_value(int sig, int value) {
    siginfo_t info = {.si_signo = sig, .si_code = SI_QUEUE};
    info.si_pid = getpid();
    info.si_uid = getuid();
    info.si_value.sival_int = value;
    return syscall(SYS_rt_tgsigqueueinfo, getpid(), gettid(), sig, &info);
}

static int drain(int sig, int count) {
    uint64_t mask = UINT64_C(1) << (sig - 1);
    struct timespec zero = {0};
    siginfo_t info;
    if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, &mask, NULL, 8)) return 0;
    for (int i = 1; i <= 3; i++)
        if (send_value(sig, i)) return 0;
    for (int i = 1; i <= count; i++) {
        if (syscall(SYS_rt_sigtimedwait, &mask, &info, &zero, 8) != sig ||
            info.si_signo != sig || info.si_code != SI_QUEUE ||
            info.si_pid != getpid() || info.si_uid != getuid() ||
            info.si_value.sival_int != i) return 0;
    }
    return syscall(SYS_rt_sigtimedwait, &mask, &info, &zero, 8) == -1 && errno == EAGAIN;
}

int main(void) {
    int rt = drain(SIGRTMIN, 3), standard = drain(SIGUSR1, 1);
    int fault = syscall(SYS_rt_tgsigqueueinfo, getpid(), gettid(), SIGUSR1, NULL) == -1 &&
                errno == EFAULT;
    printf("RT FIFO: %s\nstandard first: %s\ninvalid info: %s\n",
           rt ? "ok" : "FAIL", standard ? "ok" : "FAIL", fault ? "ok" : "FAIL");
    return !(rt && standard && fault);
}

// SPDX-License-Identifier: GPL-3.0-or-later
// EFAULT from guest pointers nested in system call arguments: execve(2)'s
// argument and environment arrays and the strings in them; credential lists
// and result pointers (getgroups, setgroups, getresuid, getresgid); and futex
// words and timeouts. Runs as root (qemu.sh runs it under sudo, check.sh with
// --uid 0), in a writable root.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int failures;
static volatile int marker = 42;

static void check(const char *name, int ok) {
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

#define FAULT(call) ((call) == -1 && errno == EFAULT)
#define ERRNO(call, e) ((call) == -1 && errno == (e))

static int pipefd[2];

static void *waiter(void *arg) {
    char c;
    return read(pipefd[0], &c, 1) == 1 ? arg : NULL;
}

// execve(2): a bad argv or envp array, or a bad string in one, is EFAULT,
// with the calling process, its other threads included, unchanged.
static void exec_checks(char *bad) {
    static const char script[] = "/faultargs-script";
    static const char text[] = "#!/no-such-interpreter\n";
    int fd = open(script, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (fd < 0 || write(fd, text, sizeof(text) - 1) != sizeof(text) - 1 || close(fd)) {
        check("execve script", 0);
        return;
    }
    pthread_t thread;
    if (pipe(pipefd) || pthread_create(&thread, NULL, waiter, &thread)) {
        check("execve thread", 0);
        return;
    }
    char *good[] = {"faultargs", NULL};
    char *bad_string[] = {"faultargs", bad, NULL};
    check("execve path", FAULT(execve(bad, good, good + 1)));
    check("execve argv array", FAULT(execve(script, (char **)bad, good + 1)));
    check("execve argv string", FAULT(execve(script, bad_string, good + 1)));
    // A string running into the inaccessible page without a NUL.
    memset(bad - 4, 'x', 4);
    char *split_string[] = {"faultargs", bad - 4, NULL};
    check("execve argv split string", FAULT(execve(script, split_string, good + 1)));
    // An array whose terminating NULL would be on the inaccessible page.
    char **split_array = (char **)(bad - 2 * sizeof(char *));
    split_array[0] = "faultargs";
    split_array[1] = "more";
    check("execve argv split array", FAULT(execve(script, split_array, good + 1)));
    check("execve envp array", FAULT(execve(script, good, (char **)bad)));
    check("execve envp string", FAULT(execve(script, good, bad_string + 1)));
    check("execve envp split array", FAULT(execve(script, good, split_array)));
    check("execveat argv array",
          FAULT(syscall(SYS_execveat, AT_FDCWD, script, bad, good + 1, 0)));
    check("execveat envp string",
          FAULT(syscall(SYS_execveat, AT_FDCWD, script, good, bad_string + 1, 0)));
    // The same call with good arguments gets past them, to the script's
    // missing interpreter.
    check("execve good arguments", execve(script, good, good + 1) == -1 && errno == ENOENT);
    void *result = NULL;
    check("execve leaves the process unchanged",
          marker == 42 && write(pipefd[1], "x", 1) == 1 &&
          pthread_join(thread, &result) == 0 && result == &thread);
    close(pipefd[0]);
    close(pipefd[1]);
    // The script is tracked in tests/guest/root and check.sh runs against that
    // directory, so leave it in place: the test wrote the same bytes back.
}

// getgroups(2), setgroups(2), getresuid(2), getresgid(2): a bad list or
// result pointer is EFAULT. The group list is unchanged by a bad setgroups
// list, and the id results up to the bad pointer are still written, as
// kernel/sys.c and kernel/groups.c do.
static void ids_checks(char *bad) {
    gid_t saved[16];
    int n0 = getgroups(16, saved);
    if (n0 < 0 || n0 > 16) {
        check("getgroups read", 0);
        return;
    }
    gid_t g = getgid();
    gid_t one = 0xdeadbeef;
    check("setgroups one group", setgroups(1, &g) == 0 && getgroups(0, NULL) == 1 &&
                                     getgroups(1, &one) == 1 && one == g);
    check("getgroups zero size ignores bad list", getgroups(0, (gid_t *)bad) == 1);
    check("getgroups bad list", FAULT(getgroups(1, (gid_t *)bad)));
    check("getgroups bad list with extra room", FAULT(getgroups(2, (gid_t *)bad)));
    one = 0xdeadbeef;
    check("setgroups bad list",
          FAULT(setgroups(1, (gid_t *)bad)) && getgroups(1, &one) == 1 && one == g);

    // A split list reaches into the inaccessible page only when more than one
    // group is involved: Linux copies entries in order and faults on the
    // second one, leaving the previous credentials in place.
    gid_t two[2] = { g, g };
    check("setgroups two groups", setgroups(2, two) == 0 && getgroups(0, NULL) == 2);
    check("getgroups bad split list", FAULT(getgroups(2, (gid_t *)(bad - 4))));
    check("setgroups bad split list",
          FAULT(setgroups(2, (gid_t *)(bad - 4))) && getgroups(0, NULL) == 2);
    check("setgroups restores one group", setgroups(1, &g) == 0 && getgroups(0, NULL) == 1);
    check("setgroups empty list ignores bad list",
          setgroups(0, (gid_t *)bad) == 0 && getgroups(0, NULL) == 0);
    check("setgroups restores", setgroups(n0, saved) == 0 && getgroups(0, NULL) == n0);

    uid_t er, ee, es;
    if (getresuid(&er, &ee, &es) != 0) {
        check("getresuid read", 0);
        return;
    }
#define SENT ((uid_t)0xdeadbeef)
    uid_t r = SENT, e = SENT, s = SENT;
    check("getresuid bad first",
          FAULT(getresuid((uid_t *)bad, &e, &s)) && e == SENT && s == SENT);
    r = e = s = SENT;
    check("getresuid bad second",
          FAULT(getresuid(&r, (uid_t *)bad, &s)) && r == er && s == SENT);
    r = e = s = SENT;
    check("getresuid bad third",
          FAULT(getresuid(&r, &e, (uid_t *)bad)) && r == er && e == ee && s == SENT);
    r = e = s = SENT;
    check("getresuid bad null",
          FAULT(syscall(SYS_getresuid, &r, (uid_t *)0, &s)) && r == er && s == SENT);
    r = e = s = SENT;
    check("getresuid good after faults",
          getresuid(&r, &e, &s) == 0 && r == er && e == ee && s == es);

    gid_t gr, ge, gs;
    if (getresgid(&gr, &ge, &gs) != 0) {
        check("getresgid read", 0);
        return;
    }
    gid_t rf = SENT, ef = SENT, sf = SENT;
    check("getresgid bad first",
          FAULT(getresgid((gid_t *)bad, &ef, &sf)) && ef == SENT && sf == SENT);
    rf = ef = sf = SENT;
    check("getresgid bad second",
          FAULT(getresgid(&rf, (gid_t *)bad, &sf)) && rf == gr && sf == SENT);
    rf = ef = sf = SENT;
    check("getresgid bad third",
          FAULT(getresgid(&rf, &ef, (gid_t *)bad)) && rf == gr && ef == ge && sf == SENT);
    rf = ef = sf = SENT;
    check("getresgid bad null",
          FAULT(syscall(SYS_getresgid, &rf, (gid_t *)0, &sf)) && rf == gr && sf == SENT);
    rf = ef = sf = SENT;
    check("getresgid good after faults",
          getresgid(&rf, &ef, &sf) == 0 && rf == gr && ef == ge && sf == gs);
#undef SENT
}

static long futex_call(void *uaddr, int op, unsigned val, void *arg4, void *uaddr2,
                       unsigned val3) {
    return syscall(SYS_futex, uaddr, op, val, arg4, uaddr2, val3);
}

// futex(2): a bad word, second word or timeout is EFAULT. The access needed
// is the one get_futex_key() in kernel/futex/core.c asks for: private WAKE and
// REQUEUE never touch the word, while a shared read-only anonymous page
// faults and a read-only file mapping (bionic's property area) may be waited
// on or woken. A zero bitset or a negative requeue count is EINVAL before the
// word is looked at, and the timeout is copied before either.
static void futex_checks(char *p, char *bad, size_t page) {
    unsigned *u = (unsigned *)p;
    unsigned *b = (unsigned *)bad;
    const unsigned any = FUTEX_BITSET_MATCH_ANY;
    struct timespec zero = {0, 0};
    void *one = (void *)(intptr_t)1;

    *u = 0;
    check("FUTEX_WAIT_PRIVATE bad uaddr",
          FAULT(futex_call(b, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0)));
    check("FUTEX_WAIT_PRIVATE bad timeout",
          FAULT(futex_call(u, FUTEX_WAIT_PRIVATE, 1, bad, NULL, 0)));
    check("FUTEX_WAIT_PRIVATE bad uaddr and timeout",
          FAULT(futex_call(b, FUTEX_WAIT_PRIVATE, 0, bad, NULL, 0)));
    check("FUTEX_WAIT_PRIVATE split timeout",
          FAULT(futex_call(u, FUTEX_WAIT_PRIVATE, 1, bad - 8, NULL, 0)));
    check("FUTEX_WAIT_PRIVATE misaligned bad uaddr",
          ERRNO(futex_call((void *)(bad + 1), FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0), EINVAL));
    check("FUTEX_WAIT bad uaddr", FAULT(futex_call(b, FUTEX_WAIT, 0, NULL, NULL, 0)));
    check("FUTEX_WAIT_BITSET_PRIVATE bad uaddr",
          FAULT(futex_call(b, FUTEX_WAIT_BITSET_PRIVATE, 0, NULL, NULL, any)));
    check("FUTEX_WAIT_BITSET_PRIVATE bad timeout",
          FAULT(futex_call(u, FUTEX_WAIT_BITSET_PRIVATE, 1, bad, NULL, any)));
    check("FUTEX_WAIT_BITSET_PRIVATE bad uaddr and timeout",
          FAULT(futex_call(b, FUTEX_WAIT_BITSET_PRIVATE, 0, bad, NULL, any)));
    check("FUTEX_WAIT_BITSET_PRIVATE zero bitset and bad uaddr",
          ERRNO(futex_call(b, FUTEX_WAIT_BITSET_PRIVATE, 0, NULL, NULL, 0), EINVAL));
    check("FUTEX_WAIT_BITSET_PRIVATE zero bitset and bad timeout",
          FAULT(futex_call(u, FUTEX_WAIT_BITSET_PRIVATE, 0, bad, NULL, 0)));

    // Private WAKE only checks alignment; shared WAKE takes a read key.
    check("FUTEX_WAKE_PRIVATE bad uaddr",
          futex_call(b, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0);
    check("FUTEX_WAKE bad uaddr", FAULT(futex_call(b, FUTEX_WAKE, 1, NULL, NULL, 0)));
    check("FUTEX_WAKE_BITSET_PRIVATE bad uaddr",
          futex_call(b, FUTEX_WAKE_BITSET_PRIVATE, 1, NULL, NULL, any) == 0);
    check("FUTEX_WAKE_BITSET bad uaddr",
          FAULT(futex_call(b, FUTEX_WAKE_BITSET, 1, NULL, NULL, any)));

    // WAKE_OP reads and writes uaddr2; private WAKE_OP leaves uaddr alone.
    *u = 0;
    check("FUTEX_WAKE_OP_PRIVATE bad uaddr2",
          FAULT(futex_call(u, FUTEX_WAKE_OP_PRIVATE, 1, one, (void *)b, 0)));
    *u = 0;
    check("FUTEX_WAKE_OP_PRIVATE bad uaddr",
          futex_call(b, FUTEX_WAKE_OP_PRIVATE, 1, one, (void *)u, 0) == 0);
    check("FUTEX_WAKE_OP shared bad uaddr",
          FAULT(futex_call(b, FUTEX_WAKE_OP, 0, one, (void *)u, 0)));
    check("FUTEX_WAKE_OP shared bad uaddr2",
          FAULT(futex_call(u, FUTEX_WAKE_OP, 0, one, (void *)b, 0)));

    // CMP_REQUEUE compares uaddr with val3; REQUEUE does not read either word.
    *u = 0;
    check("FUTEX_CMP_REQUEUE_PRIVATE bad uaddr",
          FAULT(futex_call(b, FUTEX_CMP_REQUEUE_PRIVATE, 0, one, (void *)u, 0)));
    check("FUTEX_CMP_REQUEUE_PRIVATE bad uaddr2",
          futex_call(u, FUTEX_CMP_REQUEUE_PRIVATE, 0, one, (void *)b, 0) == 0);
    check("FUTEX_CMP_REQUEUE shared bad uaddr2",
          FAULT(futex_call(u, FUTEX_CMP_REQUEUE, 0, one, (void *)b, 0)));
    // Negative requeue counts are EINVAL before alignment, memory or the
    // compare word is looked at.
    check("FUTEX_REQUEUE shared negative nr_requeue and bad uaddr",
          ERRNO(futex_call(b, FUTEX_REQUEUE, 0, (void *)(intptr_t)-1, (void *)u, 0), EINVAL));
    check("FUTEX_CMP_REQUEUE_PRIVATE negative nr_wake and bad uaddr2",
          ERRNO(futex_call(u, FUTEX_CMP_REQUEUE_PRIVATE, (unsigned)-1, one, (void *)b, 0),
                EINVAL));
    check("FUTEX_CMP_REQUEUE_PRIVATE negative nr_requeue and null uaddr",
          ERRNO(futex_call(NULL, FUTEX_CMP_REQUEUE_PRIVATE, 0, (void *)(intptr_t)-1, (void *)u, 0),
                EINVAL));
    check("FUTEX_REQUEUE_PRIVATE bad uaddr",
          futex_call(b, FUTEX_REQUEUE_PRIVATE, 0, one, (void *)u, 0) == 0);
    check("FUTEX_REQUEUE_PRIVATE bad uaddr2",
          futex_call(u, FUTEX_REQUEUE_PRIVATE, 0, one, (void *)b, 0) == 0);
    check("FUTEX_REQUEUE bad uaddr",
          FAULT(futex_call(b, FUTEX_REQUEUE, 0, one, (void *)u, 0)));
    check("FUTEX_REQUEUE bad uaddr2",
          FAULT(futex_call(u, FUTEX_REQUEUE, 0, one, (void *)b, 0)));

    // A read-only anonymous page still serves private reads (WAIT compares
    // the word, CMP_REQUEUE compares it), but faults for shared keys and for
    // the WAKE_OP write.
    int fd = open("/faultargs-script", O_RDONLY);
    void *file = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, 0);
    if (fd < 0 || file == MAP_FAILED) {
        check("futex script mapping", 0);
        return;
    }
    close(fd);
    unsigned word = 0;
    memcpy(&word, file, sizeof(word));

    *u = 0;
    if (mprotect(p, page, PROT_READ)) {
        check("futex read-only page", 0);
        return;
    }
    check("FUTEX_WAIT_PRIVATE read-only mismatch",
          ERRNO(futex_call(u, FUTEX_WAIT_PRIVATE, 1, NULL, NULL, 0), EAGAIN));
    check("FUTEX_WAIT_PRIVATE read-only timeout",
          ERRNO(futex_call(u, FUTEX_WAIT_PRIVATE, 0, &zero, NULL, 0), ETIMEDOUT));
    check("FUTEX_WAKE_PRIVATE read-only",
          futex_call(u, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0);
    check("FUTEX_CMP_REQUEUE_PRIVATE read-only",
          futex_call(u, FUTEX_CMP_REQUEUE_PRIVATE, 0, one, (void *)u, 0) == 0);
    check("FUTEX_WAIT shared read-only anon",
          FAULT(futex_call(u, FUTEX_WAIT, 1, NULL, NULL, 0)));
    check("FUTEX_WAIT_BITSET shared read-only anon",
          FAULT(futex_call(u, FUTEX_WAIT_BITSET, 1, NULL, NULL, any)));
    check("FUTEX_WAKE shared read-only anon",
          FAULT(futex_call(u, FUTEX_WAKE, 1, NULL, NULL, 0)));
    check("FUTEX_WAKE_BITSET shared read-only anon",
          FAULT(futex_call(u, FUTEX_WAKE_BITSET, 1, NULL, NULL, any)));
    check("FUTEX_WAKE_OP_PRIVATE read-only anon uaddr2",
          FAULT(futex_call(b, FUTEX_WAKE_OP_PRIVATE, 0, one, (void *)u, 0)));
    check("FUTEX_WAKE_OP shared read-only anon uaddr",
          FAULT(futex_call(u, FUTEX_WAKE_OP, 0, one, (void *)u, 0)));
    check("FUTEX_REQUEUE shared read-only anon",
          FAULT(futex_call(u, FUTEX_REQUEUE, 0, one, (void *)u, 0)));

    // A read-only file mapping is a valid shared futex key for reads and
    // wakes; an anonymous read-only page is not (get_futex_key()).
    check("FUTEX_WAIT shared read-only file",
          ERRNO(futex_call(file, FUTEX_WAIT, word + 1, NULL, NULL, 0), EAGAIN));
    check("FUTEX_WAIT_BITSET shared read-only file",
          ERRNO(futex_call(file, FUTEX_WAIT_BITSET, word + 1, NULL, NULL, any), EAGAIN));
    check("FUTEX_WAKE shared read-only file",
          futex_call(file, FUTEX_WAKE, 1, NULL, NULL, 0) == 0);
    check("FUTEX_WAKE_BITSET shared read-only file",
          futex_call(file, FUTEX_WAKE_BITSET, 1, NULL, NULL, any) == 0);
    check("FUTEX_WAKE_OP shared read-only file bad uaddr2",
          FAULT(futex_call(file, FUTEX_WAKE_OP, 0, one, (void *)b, 0)));

    // The read-only file mapping is a valid first key, but the second key is
    // read too (requeue.c takes FUTEX_READ on both), so the read-only
    // anonymous page still faults as uaddr2.
    unsigned anon = 0;
    check("FUTEX_CMP_REQUEUE shared read-only file bad uaddr2",
          FAULT(futex_call(file, FUTEX_CMP_REQUEUE, 0, one, (void *)u, word)));
    // With a writable second key, CMP_REQUEUE compares the file word with
    // val3: equal means success, unequal means EAGAIN.
    check("FUTEX_CMP_REQUEUE shared read-only file",
          futex_call(file, FUTEX_CMP_REQUEUE, 0, one, (void *)&anon, word) == 0);
    check("FUTEX_CMP_REQUEUE shared read-only file mismatch",
          ERRNO(futex_call(file, FUTEX_CMP_REQUEUE, 0, one, (void *)&anon, word + 1), EAGAIN));
}

int main(void) {
    const size_t page = 16384;
    char *p = mmap(NULL, page * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    // An inaccessible page rather than an unmapped one, which later mappings
    // (a thread's stack, or the runtime's own memory) could reuse.
    if (p == MAP_FAILED || mprotect(p + page, page, PROT_NONE)) return 2;
    char *bad = p + page;
    exec_checks(bad);
    ids_checks(bad);
    futex_checks(p, bad, page);
    return failures != 0;
}

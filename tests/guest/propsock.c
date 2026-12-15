// SPDX-License-Identifier: GPL-3.0-or-later
// The property service socket: a client peeks at the four-byte status word
// with MSG_PEEK, as recv(2) describes, before it reads the word. A peek must
// leave the reply for the following peeks and the normal read; the read
// after the reply is EOF. On Linux, where /dev/__properties__ is absent, the
// same read sequence runs on a stream socket pair holding the same word.
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/un.h>
#include <unistd.h>

// The property service socket and the request the test sends: setting an
// already-set `ro.` property, which init answers with a read-only error.
#define SERVICE "/dev/socket/property_service"
#define NAME "ro.build.version.sdk"
#define VALUE "37"

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    fflush(stdout);
    if (!ok) failures++;
}

static void short_read(const char *what, ssize_t got, size_t want) {
    if (got < 0)
        fprintf(stderr, "%s: recvfrom = %zd (%s), want %zu\n", what, got, strerror(errno), want);
    else
        fprintf(stderr, "%s: recvfrom = %zd, want %zu\n", what, got, want);
}

// A SETPROP2 request as bionic writes it: the command, then the name and
// the value, each a u32 length and that many bytes.
static size_t request(unsigned char *out, const char *name, const char *value) {
    uint32_t cmd = PROP_MSG_SETPROP2;
    memcpy(out, &cmd, 4);
    size_t at = 4;
    const char *fields[2] = {name, value};
    for (int i = 0; i < 2; i++) {
        uint32_t len = (uint32_t)strlen(fields[i]);
        memcpy(out + at, &len, 4);
        memcpy(out + at + 4, fields[i], len);
        at += 4 + len;
    }
    return at;
}

// Connects to the property service and sends the request, leaving the
// four-byte reply for the caller to read.
static int service_reply(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fprintf(stderr, "socket: %s\n", strerror(errno));
        return -1;
    }
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, SERVICE);
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(SERVICE) + 1);
    if (connect(fd, (struct sockaddr *)&sa, len) != 0) {
        fprintf(stderr, "connect: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    unsigned char req[128];
    size_t n = request(req, NAME, VALUE);
    if (send(fd, req, n, 0) != (ssize_t)n) {
        fprintf(stderr, "send: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

// A stream socket pair whose peer wrote the four-byte reply and closed.
static int pair_reply(uint32_t word) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
        fprintf(stderr, "socketpair: %s\n", strerror(errno));
        return -1;
    }
    if (send(sv[0], &word, sizeof word, 0) != (ssize_t)sizeof word) {
        fprintf(stderr, "socketpair send: %s\n", strerror(errno));
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    close(sv[0]);
    return sv[1];
}

int main(void) {
    uint32_t word = PROP_ERROR_READ_ONLY_PROPERTY;
    struct stat st;
    int fd = stat(PROP_DIRNAME, &st) == 0 ? service_reply() : pair_reply(word);
    if (fd < 0) {
        check("a reply to peek at", 0);
        return failures;
    }
    unsigned char buf[8];
    ssize_t n;

    memset(buf, 0, sizeof buf);
    n = recvfrom(fd, buf, 1, MSG_PEEK, NULL, NULL);
    int prefix = n == 1 && buf[0] == (unsigned char)word;
    if (!prefix) short_read("peek one byte", n, 1);
    check("peek one byte gives the first byte of the reply", prefix);

    memset(buf, 0, sizeof buf);
    n = recvfrom(fd, buf, 4, MSG_PEEK, NULL, NULL);
    int first = n == 4 && memcmp(buf, &word, 4) == 0;
    if (!first) short_read("peek four bytes", n, 4);
    check("peek four bytes gives the reply word", first);

    memset(buf, 0, sizeof buf);
    n = recvfrom(fd, buf, 4, MSG_PEEK, NULL, NULL);
    int second = n == 4 && memcmp(buf, &word, 4) == 0;
    if (!second) short_read("second peek of four bytes", n, 4);
    check("a second peek gives the same word", second);

    memset(buf, 0, sizeof buf);
    n = recvfrom(fd, buf, 4, 0, NULL, NULL);
    int whole = n == 4 && memcmp(buf, &word, 4) == 0;
    if (!whole) short_read("normal read of four bytes", n, 4);
    check("a normal read gets the reply word", whole);

    n = recvfrom(fd, buf, 4, 0, NULL, NULL);
    check("the read after the reply is EOF", n == 0 && whole);

    close(fd);
    return failures;
}

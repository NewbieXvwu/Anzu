// SPDX-License-Identifier: GPL-3.0-or-later
// A service and its client over the image's own libbinder_ndk, as an AIDL
// NDK backend would generate them: `binderndk serve NAME` registers an echo
// service with servicemanager and serves it; `binderndk call NAME TEXT`
// finds it, pings it and makes one call. libbinder_ndk is loaded with dlopen,
// so the program needs no NDK stub for the platform-only service manager
// calls.
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef int32_t status_t;
typedef bool (*string_alloc)(void *data, int32_t length, char **buffer);

#define FIRST_CALL 1
#define DESCRIPTOR "anzu.test.IEcho"

static AIBinder_Class *(*class_define)(const char *, void *(*)(void *), void (*)(void *),
                                       status_t (*)(AIBinder *, uint32_t, const AParcel *,
                                                    AParcel *));
static AIBinder *(*binder_new)(const AIBinder_Class *, void *);
static bool (*associate)(AIBinder *, const AIBinder_Class *);
static status_t (*prepare)(AIBinder *, AParcel **);
static status_t (*transact)(AIBinder *, uint32_t, AParcel **, AParcel **, uint32_t);
static status_t (*ping)(AIBinder *);
static void (*parcel_delete)(AParcel *);
static status_t (*write_i32)(AParcel *, int32_t);
static status_t (*read_i32)(const AParcel *, int32_t *);
static status_t (*write_str)(AParcel *, const char *, int32_t);
static status_t (*read_str)(const AParcel *, void *, string_alloc);
static int32_t (*add_service)(AIBinder *, const char *);
static AIBinder *(*check_service)(const char *);
static void (*join_pool)(void);

static void *sym(void *lib, const char *name) {
    void *p = dlsym(lib, name);
    if (!p) {
        fprintf(stderr, "binderndk: no %s\n", name);
        exit(1);
    }
    return p;
}

static void load(void) {
    void *lib = dlopen("libbinder_ndk.so", RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "binderndk: %s\n", dlerror());
        exit(1);
    }
    class_define = sym(lib, "AIBinder_Class_define");
    binder_new = sym(lib, "AIBinder_new");
    associate = sym(lib, "AIBinder_associateClass");
    prepare = sym(lib, "AIBinder_prepareTransaction");
    transact = sym(lib, "AIBinder_transact");
    ping = sym(lib, "AIBinder_ping");
    parcel_delete = sym(lib, "AParcel_delete");
    write_i32 = sym(lib, "AParcel_writeInt32");
    read_i32 = sym(lib, "AParcel_readInt32");
    write_str = sym(lib, "AParcel_writeString");
    read_str = sym(lib, "AParcel_readString");
    add_service = sym(lib, "AServiceManager_addService");
    check_service = sym(lib, "AServiceManager_checkService");
    join_pool = sym(lib, "ABinderProcess_joinThreadPool");
}

static void *on_create(void *args) { return args; }
static void on_destroy(void *data) { (void)data; }

// Stores a string read from a parcel into a malloc'd buffer.
static bool alloc_string(void *data, int32_t length, char **buffer) {
    char **out = data;
    if (length < 0) {
        *out = NULL;
        return true;
    }
    *out = malloc((size_t)length);
    *buffer = *out;
    return *out != NULL;
}

// Call FIRST_CALL: (int32 n, string s) -> (int32 n + 1, "echo: " s).
static status_t on_transact(AIBinder *b, uint32_t code, const AParcel *in, AParcel *out) {
    (void)b;
    if (code != FIRST_CALL)
        return -74; // STATUS_UNKNOWN_TRANSACTION
    int32_t n;
    char *s = NULL;
    status_t st = read_i32(in, &n);
    if (st == 0)
        st = read_str(in, &s, alloc_string);
    if (st != 0)
        return st;
    char reply[256];
    snprintf(reply, sizeof reply, "echo: %s", s ? s : "(null)");
    free(s);
    st = write_i32(out, n + 1);
    if (st == 0)
        st = write_str(out, reply, (int32_t)strlen(reply));
    return st;
}

static int serve(AIBinder_Class *cls, const char *name) {
    AIBinder *b = binder_new(cls, NULL);
    int32_t ex = add_service(b, name);
    if (ex != 0) {
        fprintf(stderr, "binderndk: addService: exception %d\n", ex);
        return 1;
    }
    join_pool();
    return 0;
}

static int call(AIBinder_Class *cls, const char *name, const char *text) {
    AIBinder *b = NULL;
    // The service may still be starting.
    for (int i = 0; i < 100 && !b; i++) {
        b = check_service(name);
        if (!b)
            nanosleep(&(struct timespec){0, 100000000}, NULL);
    }
    if (!b) {
        printf("no service %s\n", name);
        return 1;
    }
    printf("ping: %d\n", ping(b));
    printf("associated: %s\n", associate(b, cls) ? "yes" : "no");
    AParcel *in = NULL, *out = NULL;
    status_t st = prepare(b, &in);
    if (st == 0)
        st = write_i32(in, 41);
    if (st == 0)
        st = write_str(in, text, (int32_t)strlen(text));
    if (st == 0)
        st = transact(b, FIRST_CALL, &in, &out, 0);
    if (st != 0) {
        printf("transact: status %d\n", st);
        return 1;
    }
    int32_t n;
    char *s = NULL;
    st = read_i32(out, &n);
    if (st == 0)
        st = read_str(out, &s, alloc_string);
    printf("reply: %d %d \"%s\"\n", st, n, s ? s : "(null)");
    free(s);
    parcel_delete(out);
    return st != 0;
}

int main(int argc, char **argv) {
    if (argc < 3 || (strcmp(argv[1], "serve") && strcmp(argv[1], "call")) ||
        (!strcmp(argv[1], "call") && argc < 4)) {
        fprintf(stderr, "usage: binderndk serve NAME | call NAME TEXT\n");
        return 2;
    }
    load();
    AIBinder_Class *cls = class_define(DESCRIPTOR, on_create, on_destroy, on_transact);
    if (!strcmp(argv[1], "serve"))
        return serve(cls, argv[2]);
    return call(cls, argv[2], argv[3]);
}

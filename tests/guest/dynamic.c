// SPDX-License-Identifier: GPL-3.0-or-later
// A dynamically linked bionic program: started through linker64, it uses
// libc and libm, and loads a library with dlopen.
#include <dlfcn.h>
#include <link.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int count_objects(struct dl_phdr_info *info, size_t size, void *data) {
    (void)info;
    (void)size;
    ++*(int *)data;
    return 0;
}

int main(int argc, char **argv) {
    printf("hello from a dynamic program, argc %d\n", argc);
    for (int i = 1; i < argc; i++) {
        printf("argv[%d] = %s\n", i, argv[i]);
    }
    char *s = malloc(64);
    snprintf(s, 64, "%.3f", sqrt(2.0));
    printf("sqrt(2) = %s\n", s);
    free(s);
    void *m = dlopen("libm.so", RTLD_NOW);
    double (*cosine)(double) = m ? (double (*)(double))dlsym(m, "cos") : NULL;
    printf("dlopen libm: %s\n", m ? "ok" : dlerror());
    if (cosine) {
        printf("cos(0) = %.1f\n", cosine(0.0));
    }
    int objects = 0;
    dl_iterate_phdr(count_objects, &objects);
    printf("loaded objects: %s\n", objects >= 4 ? "4 or more" : "fewer than 4");
    void *missing = dlopen("libdoes-not-exist.so", RTLD_NOW);
    printf("dlopen of a missing library: %s\n", missing ? "loaded?" : "fails");
    return 5;
}

// SPDX-License-Identifier: GPL-3.0-or-later
//
// Virtio-gpu DRM device test: exercises `/dev/dri/renderD128` and
// `/dev/dri/card0`, their character device major/minor numbers,
// `DRM_IOCTL_VERSION`, `DRM_IOCTL_VIRTGPU_GETPARAM`,
// `DRM_IOCTL_VIRTGPU_CONTEXT_INIT`, per-open file isolation, non-DRM ioctl
// rejection, closed-fd `EBADF`, and the virtio sysfs links libdrm's
// `drmGetDevice2` inspects.

#define _GNU_SOURCE
#include <dirent.h>
#include <drm/drm.h>
#include <drm/virtgpu_drm.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef VIRTGPU_PARAM_RESOURCE_BLOB
#define VIRTGPU_PARAM_RESOURCE_BLOB 5
#endif
#ifndef VIRTGPU_PARAM_CONTEXT_INIT
#define VIRTGPU_PARAM_CONTEXT_INIT 7
#endif

static int failures;

static void check(const char *what, int ok) {
    printf("%s: %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}

static int ends_with(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suffix);
    return slen >= suflen && strcmp(s + slen - suflen, suffix) == 0;
}

static int get_param(int fd, uint64_t param, uint64_t *out) {
    uint64_t val = 0;
    struct drm_virtgpu_getparam gp = {
        .param = param,
        .value = (uint64_t)(uintptr_t)&val,
    };
    if (ioctl(fd, DRM_IOCTL_VIRTGPU_GETPARAM, &gp) != 0) return -1;
    *out = val;
    return 0;
}

int main(void) {
    int render = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    int card = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    check("open nodes", render >= 0 && card >= 0);
    if (render < 0 || card < 0) return 1;

    struct stat rst = {0}, cst = {0};
    check("fstat renderD128",
          fstat(render, &rst) == 0 && S_ISCHR(rst.st_mode) &&
              major(rst.st_rdev) == 226 && minor(rst.st_rdev) == 128);
    check("fstat card0",
          fstat(card, &cst) == 0 && S_ISCHR(cst.st_mode) &&
              major(cst.st_rdev) == 226 && minor(cst.st_rdev) == 0);

    // Two-pass DRM_IOCTL_VERSION: query lengths, then fill strings.
    struct drm_version ver = {0};
    int v_ok = ioctl(render, DRM_IOCTL_VERSION, &ver) == 0 && ver.name_len > 0;
    char name[64] = {0}, date[64] = {0}, desc[128] = {0};
    if (v_ok) {
        ver.name = name;
        ver.name_len = sizeof(name) - 1;
        ver.date = date;
        ver.date_len = sizeof(date) - 1;
        ver.desc = desc;
        ver.desc_len = sizeof(desc) - 1;
        v_ok = ioctl(render, DRM_IOCTL_VERSION, &ver) == 0 &&
               strcmp(name, "virtio_gpu") == 0;
    }
    check("version virtio_gpu", v_ok);

    uint64_t p_ctx = 0, p_blob = 0;
    check("getparam CONTEXT_INIT",
          get_param(render, VIRTGPU_PARAM_CONTEXT_INIT, &p_ctx) == 0 && p_ctx == 1);
    check("getparam RESOURCE_BLOB",
          get_param(render, VIRTGPU_PARAM_RESOURCE_BLOB, &p_blob) == 0 && p_blob == 1);

    // Context init succeeds once per open file, then returns EEXIST.
    struct drm_virtgpu_context_set_param params[2] = {
        {.param = VIRTGPU_CONTEXT_PARAM_CAPSET_ID, .value = 5},
        {.param = VIRTGPU_CONTEXT_PARAM_NUM_RINGS, .value = 1},
    };
    struct drm_virtgpu_context_init init = {
        .num_params = 2,
        .pad = 0,
        .ctx_set_params = (uint64_t)(uintptr_t)params,
    };
    check("context init first",
          ioctl(render, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &init) == 0);
    errno = 0;
    check("context init second EEXIST",
          ioctl(render, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &init) < 0 && errno == EEXIST);

    // Second open of renderD128 is an independent drm_file.
    int render2 = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    check("separate open context init",
          render2 >= 0 &&
              ioctl(render2, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &init) == 0);

    // Non-'d' ioctl fails with ENOTTY.
    errno = 0;
    check("non-drm ioctl ENOTTY",
          ioctl(render, _IO('x', 1)) < 0 && errno == ENOTTY);

    // Closing the fd makes subsequent ioctl fail with EBADF.
    int closed_fd = render2;
    check("close render2", close(closed_fd) == 0);
    errno = 0;
    check("closed fd ioctl EBADF",
          ioctl(closed_fd, DRM_IOCTL_VERSION, &ver) < 0 && errno == EBADF);

    // Sysfs virtio subsystem link and parent PCI link for libdrm.
    char link[PATH_MAX] = {0};
    ssize_t n = readlink("/sys/dev/char/226:128/device/subsystem", link, sizeof(link) - 1);
    if (n > 0) link[n] = '\0';
    check("sysfs subsystem virtio", n > 0 && ends_with(link, "virtio"));

    char parent[PATH_MAX] = {0};
    ssize_t pn = readlink("/sys/dev/char/226:128/device/../subsystem", parent, sizeof(parent) - 1);
    if (pn > 0) parent[pn] = '\0';
    check("sysfs parent pci", pn > 0 && ends_with(parent, "pci"));

    // /dev/dri directory lists both card0 and renderD128.
    int saw_card0 = 0, saw_render = 0;
    DIR *d = opendir("/dev/dri");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, "card0") == 0) saw_card0 = 1;
            if (strcmp(de->d_name, "renderD128") == 0) saw_render = 1;
        }
        closedir(d);
    }
    check("readdir /dev/dri", saw_card0 && saw_render);

    // Opening /dev/dri/* with O_DIRECTORY fails with ENOTDIR (`open(2)`).
    errno = 0;
    int dir_render = open("/dev/dri/renderD128", O_RDONLY | O_DIRECTORY);
    check("open renderD128 O_DIRECTORY ENOTDIR",
          dir_render < 0 && errno == ENOTDIR);
    if (dir_render >= 0) close(dir_render);

    errno = 0;
    int dir_card = open("/dev/dri/card0", O_RDONLY | O_DIRECTORY);
    check("open card0 O_DIRECTORY ENOTDIR",
          dir_card < 0 && errno == ENOTDIR);
    if (dir_card >= 0) close(dir_card);

    // Requested access mode is preserved for fcntl(F_GETFL).
    int ro = open("/dev/dri/renderD128", O_RDONLY | O_CLOEXEC);
    int wo = open("/dev/dri/renderD128", O_WRONLY | O_CLOEXEC);
    int rw = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    int ro_fl = (ro >= 0) ? fcntl(ro, F_GETFL) : -1;
    int wo_fl = (wo >= 0) ? fcntl(wo, F_GETFL) : -1;
    int rw_fl = (rw >= 0) ? fcntl(rw, F_GETFL) : -1;
    check("drm F_GETFL access modes",
          ro >= 0 && wo >= 0 && rw >= 0 &&
              (ro_fl & O_ACCMODE) == O_RDONLY &&
              (wo_fl & O_ACCMODE) == O_WRONLY &&
              (rw_fl & O_ACCMODE) == O_RDWR);
    if (ro >= 0) close(ro);
    if (wo >= 0) close(wo);
    if (rw >= 0) close(rw);

    // Opening a symlinked sysfs directory preserves the resolved target for openat.
    int pci_dir = open("/sys/dev/char/226:128/device/..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    char vendor[32] = {0};
    ssize_t vn = -1;
    if (pci_dir >= 0) {
        int vfd = openat(pci_dir, "vendor", O_RDONLY | O_CLOEXEC);
        if (vfd >= 0) {
            vn = read(vfd, vendor, sizeof(vendor) - 1);
            if (vn > 0) vendor[vn] = '\0';
            close(vfd);
        }
        close(pci_dir);
    }
    check("sysfs resolved dirfd openat vendor",
          vn > 0 && strncmp(vendor, "0x1af4", 6) == 0);

    close(card);
    close(render);
    return failures;
}

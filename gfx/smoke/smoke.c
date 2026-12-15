// SPDX-License-Identifier: GPL-3.0-or-later
//
// Headless smoke test for libgfxstream_backend.dylib on macOS / MoltenVK.
//
// Loads the built gfxstream shared library via dlopen, initialises it with the
// gfxstream_guest_angle flags (Vulkan decoder, surfaceless, no GLES), verifies
// the Vulkan capset is non-zero, creates and destroys one Vulkan context,
// reports the Vulkan physical device selected by the renderer (or a single
// unambiguous MoltenVK candidate), and tears down.
//
// Reference:
// - gfxstream host/include/gfxstream/virtio-gpu-gfxstream-renderer.h (Apache-2.0)
// - gfxstream host/virtgpu_gfxstream_protocol.h (VIRTGPU_CAPSET_GFXSTREAM_VULKAN = 3)
// - crosvm / rutabaga_gfx stream_renderer_init usage (BSD-3-Clause)

#define _POSIX_C_SOURCE 200809L

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <gfxstream/virtio-gpu-gfxstream-renderer.h>
#include <vulkan/vulkan.h>

#include "device_select.h"

/* From gfxstream host/virtgpu_gfxstream_protocol.h and virtio-gpu spec. */
#define VIRTGPU_CAPSET_GFXSTREAM_VULKAN 3u
#define SMOKE_MAX_CANDIDATES 16u

typedef int (*pfn_stream_renderer_init)(struct stream_renderer_param *params,
                                        uint64_t num_params);
typedef void (*pfn_stream_renderer_teardown)(void);
typedef void (*pfn_stream_renderer_get_cap_set)(uint32_t set,
                                                uint32_t *max_ver,
                                                uint32_t *max_size);
typedef void (*pfn_stream_renderer_fill_caps)(uint32_t set, uint32_t version,
                                              void *caps);
typedef int (*pfn_stream_renderer_context_create)(uint32_t ctx_id,
                                                  uint32_t nlen,
                                                  const char *name,
                                                  uint32_t context_init);
typedef void (*pfn_stream_renderer_context_destroy)(uint32_t handle);

struct smoke_state {
    char selected_device[SMOKE_DEVICE_NAME_MAX];
};

static void on_fence(void *user_data, struct stream_renderer_fence *fence) {
    (void)user_data;
    (void)fence;
}

static void on_debug(void *user_data, struct stream_renderer_debug *debug) {
    struct smoke_state *state = (struct smoke_state *)user_data;
    if (!debug || !debug->message) {
        return;
    }
    if (state) {
        smoke_parse_debug_device(debug->message, state->selected_device,
                                 sizeof(state->selected_device));
    }
    if (debug->debug_type == STREAM_RENDERER_DEBUG_ERROR ||
        debug->debug_type == STREAM_RENDERER_DEBUG_WARN) {
        fprintf(stderr, "[gfxstream] %s\n", debug->message);
    }
}

static void *load_sym(void *lib, const char *name) {
    void *sym = dlsym(lib, name);
    if (!sym) {
        fprintf(stderr, "smoke: missing symbol %s: %s\n", name, dlerror());
    }
    return sym;
}

/* Enumerate all MoltenVK physical devices into `candidates` without guessing a
 * default when multiple physical devices exist. */
static int query_moltenvk_candidates(
    const char *mvk_path,
    char candidates[SMOKE_MAX_CANDIDATES][SMOKE_DEVICE_NAME_MAX],
    uint32_t *out_count) {
    *out_count = 0;
    void *vk = dlopen(mvk_path, RTLD_NOW | RTLD_LOCAL);
    if (!vk) {
        fprintf(stderr, "smoke: dlopen(%s) failed: %s\n", mvk_path, dlerror());
        return -1;
    }

    PFN_vkCreateInstance create_inst =
        (PFN_vkCreateInstance)load_sym(vk, "vkCreateInstance");
    PFN_vkDestroyInstance destroy_inst =
        (PFN_vkDestroyInstance)load_sym(vk, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices enum_devs =
        (PFN_vkEnumeratePhysicalDevices)load_sym(vk,
                                                 "vkEnumeratePhysicalDevices");
    PFN_vkGetPhysicalDeviceProperties get_props =
        (PFN_vkGetPhysicalDeviceProperties)load_sym(
            vk, "vkGetPhysicalDeviceProperties");
    if (!create_inst || !destroy_inst || !enum_devs || !get_props) {
        dlclose(vk);
        return -1;
    }

    const char *exts[] = {VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME};
    VkApplicationInfo app = {0};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "anzu-gfx-smoke";
    app.apiVersion = VK_API_VERSION_1_1;

    VkInstanceCreateInfo ci = {0};
    ci.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ci.flags = VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR;
    ci.pApplicationInfo = &app;
    ci.enabledExtensionCount = 1;
    ci.ppEnabledExtensionNames = exts;

    VkInstance inst = VK_NULL_HANDLE;
    VkResult res = create_inst(&ci, NULL, &inst);
    if (res != VK_SUCCESS) {
        fprintf(stderr, "smoke: vkCreateInstance failed: %d\n", (int)res);
        dlclose(vk);
        return -1;
    }

    uint32_t count = 0;
    res = enum_devs(inst, &count, NULL);
    if (res != VK_SUCCESS || count == 0) {
        fprintf(stderr,
                "smoke: vkEnumeratePhysicalDevices failed (res=%d, count=%u)\n",
                (int)res, count);
        destroy_inst(inst, NULL);
        dlclose(vk);
        return -1;
    }

    VkPhysicalDevice *devs = calloc(count, sizeof(*devs));
    if (!devs) {
        destroy_inst(inst, NULL);
        dlclose(vk);
        return -1;
    }
    res = enum_devs(inst, &count, devs);
    if (res != VK_SUCCESS || count == 0) {
        fprintf(stderr, "smoke: vkEnumeratePhysicalDevices(list) failed: %d\n",
                (int)res);
        free(devs);
        destroy_inst(inst, NULL);
        dlclose(vk);
        return -1;
    }

    uint32_t stored = count < SMOKE_MAX_CANDIDATES ? count : SMOKE_MAX_CANDIDATES;
    for (uint32_t i = 0; i < stored; i++) {
        VkPhysicalDeviceProperties props;
        memset(&props, 0, sizeof(props));
        get_props(devs[i], &props);
        snprintf(candidates[i], SMOKE_DEVICE_NAME_MAX, "%s (Vulkan %u.%u.%u)",
                 props.deviceName, VK_API_VERSION_MAJOR(props.apiVersion),
                 VK_API_VERSION_MINOR(props.apiVersion),
                 VK_API_VERSION_PATCH(props.apiVersion));
    }
    *out_count = count;

    free(devs);
    destroy_inst(inst, NULL);
    dlclose(vk);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr,
                "usage: %s <path/to/libgfxstream_backend.dylib> "
                "[path/to/libMoltenVK.dylib]\n",
                argv[0]);
        return 2;
    }

    const char *gfx_path = argv[1];
    const char *mvk_path =
        argc >= 3 ? argv[2] : getenv("ANDROID_EMU_VK_LOADER_PATH");
    if (mvk_path && mvk_path[0] != '\0') {
        if (setenv("ANDROID_EMU_VK_LOADER_PATH", mvk_path, 1) != 0) {
            perror("setenv(ANDROID_EMU_VK_LOADER_PATH)");
            return 1;
        }
    }

    char mvk_candidates[SMOKE_MAX_CANDIDATES][SMOKE_DEVICE_NAME_MAX];
    const char *candidate_ptrs[SMOKE_MAX_CANDIDATES] = {0};
    uint32_t candidate_count = 0;
    memset(mvk_candidates, 0, sizeof(mvk_candidates));
    if (mvk_path && mvk_path[0] != '\0') {
        if (query_moltenvk_candidates(mvk_path, mvk_candidates,
                                      &candidate_count) != 0) {
            return 1;
        }
        uint32_t stored = candidate_count < SMOKE_MAX_CANDIDATES
                              ? candidate_count
                              : SMOKE_MAX_CANDIDATES;
        for (uint32_t i = 0; i < stored; i++) {
            candidate_ptrs[i] = mvk_candidates[i];
        }
    }

    void *lib = dlopen(gfx_path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "smoke: dlopen(%s) failed: %s\n", gfx_path, dlerror());
        return 1;
    }

    pfn_stream_renderer_init fn_init =
        (pfn_stream_renderer_init)load_sym(lib, "stream_renderer_init");
    pfn_stream_renderer_teardown fn_teardown =
        (pfn_stream_renderer_teardown)load_sym(lib, "stream_renderer_teardown");
    pfn_stream_renderer_get_cap_set fn_get_cap_set =
        (pfn_stream_renderer_get_cap_set)load_sym(
            lib, "stream_renderer_get_cap_set");
    pfn_stream_renderer_fill_caps fn_fill_caps =
        (pfn_stream_renderer_fill_caps)load_sym(lib,
                                                "stream_renderer_fill_caps");
    pfn_stream_renderer_context_create fn_ctx_create =
        (pfn_stream_renderer_context_create)load_sym(
            lib, "stream_renderer_context_create");
    pfn_stream_renderer_context_destroy fn_ctx_destroy =
        (pfn_stream_renderer_context_destroy)load_sym(
            lib, "stream_renderer_context_destroy");

    if (!fn_init || !fn_teardown || !fn_get_cap_set || !fn_fill_caps ||
        !fn_ctx_create || !fn_ctx_destroy) {
        dlclose(lib);
        return 1;
    }

    struct smoke_state state;
    memset(&state, 0, sizeof(state));

    /* gfxstream_guest_angle mode: Vulkan decoder, surfaceless, no GLES. */
    const uint64_t flags = (uint64_t)(STREAM_RENDERER_FLAGS_USE_VK_BIT |
                                      STREAM_RENDERER_FLAGS_USE_SURFACELESS_BIT);

    struct stream_renderer_param params[] = {
        {STREAM_RENDERER_PARAM_USER_DATA, (uint64_t)(uintptr_t)&state},
        {STREAM_RENDERER_PARAM_RENDERER_FLAGS, flags},
        {STREAM_RENDERER_PARAM_FENCE_CALLBACK, (uint64_t)(uintptr_t)&on_fence},
        {STREAM_RENDERER_PARAM_DEBUG_CALLBACK, (uint64_t)(uintptr_t)&on_debug},
        {STREAM_RENDERER_PARAM_WIN0_WIDTH, 1280},
        {STREAM_RENDERER_PARAM_WIN0_HEIGHT, 720},
    };

    int ret = fn_init(params, sizeof(params) / sizeof(params[0]));
    if (ret != 0) {
        fprintf(stderr, "smoke: stream_renderer_init failed: %d\n", ret);
        dlclose(lib);
        return 1;
    }

    uint32_t max_ver = 0;
    uint32_t max_size = 0;
    fn_get_cap_set(VIRTGPU_CAPSET_GFXSTREAM_VULKAN, &max_ver, &max_size);
    if (max_size == 0) {
        fprintf(stderr,
                "smoke: stream_renderer_get_cap_set(VULKAN) returned size 0\n");
        fn_teardown();
        dlclose(lib);
        return 1;
    }

    void *caps = calloc(1, max_size);
    if (!caps) {
        fprintf(stderr, "smoke: out of memory allocating %u capset bytes\n",
                max_size);
        fn_teardown();
        dlclose(lib);
        return 1;
    }
    fn_fill_caps(VIRTGPU_CAPSET_GFXSTREAM_VULKAN, max_ver, caps);
    free(caps);

    const char *ctx_name = "anzu-smoke";
    ret = fn_ctx_create(1, (uint32_t)strlen(ctx_name), ctx_name,
                        VIRTGPU_CAPSET_GFXSTREAM_VULKAN);
    if (ret != 0) {
        fprintf(stderr, "smoke: stream_renderer_context_create failed: %d\n",
                ret);
        fn_teardown();
        dlclose(lib);
        return 1;
    }
    fn_ctx_destroy(1);

    char device[SMOKE_DEVICE_NAME_MAX] = {0};
    int dev_status = smoke_resolve_device(state.selected_device, candidate_ptrs,
                                          candidate_count, device,
                                          sizeof(device));
    if (dev_status == SMOKE_DEV_AMBIGUOUS) {
        fprintf(stderr,
                "smoke: ambiguous MoltenVK enumeration (%u devices) and "
                "backend did not report selected device\n",
                candidate_count);
        fn_teardown();
        dlclose(lib);
        return 1;
    }
    if (dev_status != SMOKE_DEV_OK) {
        fprintf(stderr, "smoke: failed to determine Vulkan device name\n");
        fn_teardown();
        dlclose(lib);
        return 1;
    }

    printf("Vulkan device: %s\n", device);
    if (candidate_count == 1 && state.selected_device[0] != '\0') {
        printf("MoltenVK query: %s\n", mvk_candidates[0]);
    }
    printf("gfxstream Vulkan capset: max_ver=%u max_size=%u bytes\n", max_ver,
           max_size);
    printf("gfx-smoke: OK\n");
    fflush(stdout);

    fn_teardown();
    dlclose(lib);
    return 0;
}

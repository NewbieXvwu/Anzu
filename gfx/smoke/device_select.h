/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Pure C helpers for parsing gfxstream's selected Vulkan device log line and
 * refusing to guess a device when a separate VkInstance sees multiple candidates.
 */
#ifndef ANZU_GFX_SMOKE_DEVICE_SELECT_H
#define ANZU_GFX_SMOKE_DEVICE_SELECT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SMOKE_DEVICE_NAME_MAX 320

enum smoke_resolve_status {
    SMOKE_DEV_OK = 0,
    SMOKE_DEV_MISSING = -1,
    SMOKE_DEV_AMBIGUOUS = -2,
};

static inline void smoke_parse_debug_device(const char *msg, char *out,
                                            size_t out_len) {
    if (!msg || !out || out_len == 0) {
        return;
    }
    const char *needle = "Selecting Vulkan device: ";
    const char *found = strstr(msg, needle);
    if (!found) {
        return;
    }
    const char *start = found + strlen(needle);
    const char *end = strstr(start, ", Version:");
    size_t len = end ? (size_t)(end - start) : strcspn(start, "\r\n");
    if (len >= out_len) {
        len = out_len - 1;
    }
    memcpy(out, start, len);
    out[len] = '\0';
}

/*
 * Attributes the Vulkan physical device used by the renderer:
 * 1. If `backend_device` was reported directly by libgfxstream_backend, use it.
 * 2. Otherwise, accept `candidates[0]` only when enumeration produced a single
 *    unambiguous physical device (`candidate_count == 1`).
 * 3. Reject multiple or zero candidates so we never misattribute `devs[0]` of
 *    an unrelated VkInstance as the renderer's choice.
 */
static inline int smoke_resolve_device(const char *backend_device,
                                       const char *const *candidates,
                                       uint32_t candidate_count, char *out,
                                       size_t out_len) {
    if (!out || out_len == 0) {
        return SMOKE_DEV_MISSING;
    }
    if (backend_device && backend_device[0] != '\0') {
        snprintf(out, out_len, "%s", backend_device);
        return SMOKE_DEV_OK;
    }
    if (candidate_count == 1 && candidates && candidates[0] &&
        candidates[0][0] != '\0') {
        snprintf(out, out_len, "%s", candidates[0]);
        return SMOKE_DEV_OK;
    }
    if (candidate_count > 1) {
        return SMOKE_DEV_AMBIGUOUS;
    }
    return SMOKE_DEV_MISSING;
}

#endif

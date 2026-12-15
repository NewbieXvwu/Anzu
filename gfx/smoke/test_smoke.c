// SPDX-License-Identifier: GPL-3.0-or-later
// Unit tests for gfx/smoke/device_select.h (ambiguous vs unique enumeration).

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "device_select.h"

int main(void) {
    char out[SMOKE_DEVICE_NAME_MAX];

    // 1. Parse backend debug log line.
    memset(out, 0, sizeof(out));
    smoke_parse_debug_device(
        "I: Selecting Vulkan device: Apple M5 Pro, Version: 1.4.2\n", out,
        sizeof(out));
    assert(strcmp(out, "Apple M5 Pro") == 0);

    // 2. Backend choice wins even when MoltenVK enumerates multiple devices.
    const char *two[] = {"GPU A (Vulkan 1.2.0)", "GPU B (Vulkan 1.2.0)"};
    memset(out, 0, sizeof(out));
    assert(smoke_resolve_device("GPU B", two, 2, out, sizeof(out)) ==
           SMOKE_DEV_OK);
    assert(strcmp(out, "GPU B") == 0);

    // 3. Unique MoltenVK candidate is accepted when backend didn't log one.
    const char *one[] = {"Apple Paravirtual device (Vulkan 1.2.301)"};
    memset(out, 0, sizeof(out));
    assert(smoke_resolve_device("", one, 1, out, sizeof(out)) == SMOKE_DEV_OK);
    assert(strcmp(out, "Apple Paravirtual device (Vulkan 1.2.301)") == 0);

    // 4. Ambiguous enumeration (>1 candidates, no backend report) MUST fail
    //    rather than blindly reporting candidates[0].
    memset(out, 0, sizeof(out));
    assert(smoke_resolve_device("", two, 2, out, sizeof(out)) ==
           SMOKE_DEV_AMBIGUOUS);
    assert(out[0] == '\0');

    // 5. Zero candidates and no backend report fails cleanly.
    memset(out, 0, sizeof(out));
    assert(smoke_resolve_device("", NULL, 0, out, sizeof(out)) ==
           SMOKE_DEV_MISSING);

    printf("smoke device_select tests: ok\n");
    return 0;
}

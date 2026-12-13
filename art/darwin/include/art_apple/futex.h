// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <time.h>

// ART's private, process-local wait protocol constants, from the public Linux
// futex ABI. These are not guest syscall emulation or a Linux header overlay.
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_REQUEUE 3
#define FUTEX_WAIT_BITSET 9
#define FUTEX_WAKE_BITSET 10
#define FUTEX_PRIVATE_FLAG 128
#define FUTEX_CLOCK_REALTIME 256
#define FUTEX_WAIT_PRIVATE (FUTEX_WAIT | FUTEX_PRIVATE_FLAG)
#define FUTEX_WAKE_PRIVATE (FUTEX_WAKE | FUTEX_PRIVATE_FLAG)
#define FUTEX_REQUEUE_PRIVATE (FUTEX_REQUEUE | FUTEX_PRIVATE_FLAG)
#define FUTEX_WAIT_BITSET_PRIVATE (FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG)
#define FUTEX_WAKE_BITSET_PRIVATE (FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG)
#define FUTEX_BITSET_MATCH_ANY UINT32_MAX

namespace art::apple {
// Supports private WAIT(relative monotonic), WAIT_BITSET(absolute monotonic or
// realtime), WAKE, WAKE_BITSET and REQUEUE with exact affected-waiter counts.
// Other operations fail ENOSYS, malformed inputs EINVAL. Host pointers only.
// Not async-signal-safe; ART must not invoke blocking locks in a signal handler.
int Futex(volatile int* address, int operation, int value, const timespec* timeout,
          volatile int* destination, int mask);
#ifdef ART_APPLE_FUTEX_TESTING
size_t QueuedWaitersForTesting(volatile int* address);
#endif
}  // namespace art::apple

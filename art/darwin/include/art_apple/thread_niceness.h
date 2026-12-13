// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstdint>

namespace art::apple {
// Linux gives every thread its own nice value, addressed by tid through
// getpriority/setpriority(PRIO_PROCESS, tid). Darwin keeps nice per process,
// so ART's per-thread niceness is recorded here instead. A thread starts at
// the process's nice value. Recording a value does not change scheduling.
int GetThreadNiceness(int32_t tid);
// 0, or -1 with errno EINVAL for a value outside [-20, 19].
int SetThreadNiceness(int32_t tid, int niceness);
}  // namespace art::apple

// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <string>
#include <vector>

// Darwin builds have no libunwindstack. ART only creates a local unwinder to
// hand it to DumpNativeStack, whose Darwin branch walks the calling thread's
// stack with backtrace() and ignores the unwinder.
namespace unwindstack {

class AndroidLocalUnwinder {
 public:
  AndroidLocalUnwinder() = default;
  AndroidLocalUnwinder(const std::vector<std::string>&, const std::vector<std::string>&) {}
  void set_use_global_elf_cache(bool) {}
};

}  // namespace unwindstack

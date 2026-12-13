// SPDX-License-Identifier: Apache-2.0
#include "art_apple/thread_niceness.h"

#include <cerrno>
#include <mutex>
#include <sys/resource.h>
#include <unordered_map>

namespace art::apple {
namespace {
std::mutex lock;
// Darwin thread ids (pthread_threadid_np) only grow, so an entry can go stale
// but is not picked up by a later thread.
std::unordered_map<int32_t, int>& Table() {
  static auto* table = new std::unordered_map<int32_t, int>();
  return *table;
}
int ProcessNiceness() {
  errno = 0;
  int niceness = getpriority(PRIO_PROCESS, 0);
  return (niceness == -1 && errno != 0) ? 0 : niceness;
}
}  // namespace

int GetThreadNiceness(int32_t tid) {
  std::lock_guard<std::mutex> guard(lock);
  auto entry = Table().find(tid);
  return entry != Table().end() ? entry->second : ProcessNiceness();
}

int SetThreadNiceness(int32_t tid, int niceness) {
  if (niceness < -20 || niceness > 19) {
    errno = EINVAL;
    return -1;
  }
  std::lock_guard<std::mutex> guard(lock);
  Table()[tid] = niceness;
  return 0;
}
}  // namespace art::apple

// SPDX-License-Identifier: Apache-2.0
#include "art_apple/futex.h"
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <pthread.h>

namespace art::apple {
namespace {
struct Waiter {
  volatile int* address;
  uint32_t mask;
  pthread_cond_t condition;
  bool woken = false;
  Waiter* next = nullptr;
};
// No dependency on ART locks, thread attachment, malloc or the managed heap.
pthread_mutex_t registry_lock = PTHREAD_MUTEX_INITIALIZER;
Waiter* head = nullptr;

void CheckPthread(int result) {
  if (result != 0) {
    std::fprintf(stderr, "ART_APPLE_FUTEX pthread failure=%d\n", result);
    std::abort();
  }
}
int Error(int error) { errno = error; return -1; }
bool ValidAddress(volatile int* address) {
  return address != nullptr && reinterpret_cast<uintptr_t>(address) % alignof(int) == 0;
}
bool ValidTime(const timespec& value) {
  return value.tv_sec >= 0 && value.tv_nsec >= 0 && value.tv_nsec < 1000000000;
}
void Remove(Waiter* waiter) {
  Waiter** slot = &head;
  while (*slot != nullptr && *slot != waiter) slot = &(*slot)->next;
  if (*slot == waiter) *slot = waiter->next;
}
timespec AddSaturated(timespec a, const timespec& b) {
  constexpr auto max_seconds = std::numeric_limits<time_t>::max();
  const long nanoseconds = a.tv_nsec + b.tv_nsec;
  const time_t carry = nanoseconds / 1000000000;
  if (b.tv_sec > max_seconds - a.tv_sec ||
      carry > max_seconds - a.tv_sec - b.tv_sec) return {max_seconds, 999999999};
  return {a.tv_sec + b.tv_sec + carry, nanoseconds % 1000000000};
}
bool Remaining(const timespec& deadline, timespec* remaining) {
  timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) std::abort();
  if (now.tv_sec > deadline.tv_sec ||
      (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) return false;
  *remaining = {deadline.tv_sec - now.tv_sec, deadline.tv_nsec - now.tv_nsec};
  if (remaining->tv_nsec < 0) { --remaining->tv_sec; remaining->tv_nsec += 1000000000; }
  return true;
}

int Wait(volatile int* address, int expected, uint32_t mask,
         const timespec* timeout, bool absolute, bool realtime) {
  if (timeout != nullptr && !ValidTime(*timeout)) return Error(EINVAL);
  timespec deadline{};
  if (timeout != nullptr) {
    if (absolute) deadline = *timeout;
    else {
      if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) return -1;
      deadline = AddSaturated(deadline, *timeout);
    }
  }
  // ART does not cancel native threads. Nevertheless, a POSIX cancellation must
  // not leave a linked stack waiter or a locked registry behind.
  int old_cancel_state;
  CheckPthread(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel_state));
  CheckPthread(pthread_mutex_lock(&registry_lock));
  int result = 0;
  if (__atomic_load_n(address, __ATOMIC_RELAXED) != expected) result = EAGAIN;
  else {
    Waiter waiter{address, mask, {}, false, head};
    CheckPthread(pthread_cond_init(&waiter.condition, nullptr));
    head = &waiter;
    while (!waiter.woken) {
      int rc;
      if (timeout == nullptr) rc = pthread_cond_wait(&waiter.condition, &registry_lock);
      else if (realtime) rc = pthread_cond_timedwait(&waiter.condition, &registry_lock, &deadline);
      else {
        timespec remaining;
        if (!Remaining(deadline, &remaining)) rc = ETIMEDOUT;
        else rc = pthread_cond_timedwait_relative_np(&waiter.condition, &registry_lock, &remaining);
      }
      // A wake that won the registry lock wins even if the condition wait also
      // reports timeout. Spurious wakeups recheck the original fixed deadline.
      if (waiter.woken) break;
      if (rc != 0) { result = rc; break; }
    }
    Remove(&waiter);  // Wakers already unlink; timeout also follows requeued key.
    CheckPthread(pthread_cond_destroy(&waiter.condition));
  }
  CheckPthread(pthread_mutex_unlock(&registry_lock));
  CheckPthread(pthread_setcancelstate(old_cancel_state, nullptr));
  return result == 0 ? 0 : Error(result);
}

int WakeOrRequeue(volatile int* address, int wake_count, uint32_t mask,
                  volatile int* destination, int requeue_count) {
  CheckPthread(pthread_mutex_lock(&registry_lock));
  int affected = 0, woken = 0, moved = 0;
  Waiter** link = &head;
  while (*link != nullptr) {
    Waiter* waiter = *link;
    if (waiter->address != address || (waiter->mask & mask) == 0) {
      link = &waiter->next;
      continue;
    }
    if (woken < wake_count) {
      *link = waiter->next;
      waiter->woken = true;
      CheckPthread(pthread_cond_signal(&waiter->condition));
      ++woken; ++affected;
    } else {
      if (moved < requeue_count) { waiter->address = destination; ++moved; ++affected; }
      link = &waiter->next;
    }
  }
  CheckPthread(pthread_mutex_unlock(&registry_lock));
  return affected;
}
}  // namespace

int Futex(volatile int* address, int operation, int value, const timespec* timeout,
          volatile int* destination, int mask) {
  if (!ValidAddress(address)) return Error(EINVAL);
  if ((operation & FUTEX_PRIVATE_FLAG) == 0 ||
      (operation & ~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME | 0x7f)) != 0)
    return Error(ENOSYS);
  const int command = operation & 0x7f;
  const bool realtime = (operation & FUTEX_CLOCK_REALTIME) != 0;
  if (realtime && command != FUTEX_WAIT_BITSET) return Error(ENOSYS);
  switch (command) {
    case FUTEX_WAIT:
      return Wait(address, value, FUTEX_BITSET_MATCH_ANY, timeout, false, false);
    case FUTEX_WAIT_BITSET:
      if (mask == 0) return Error(EINVAL);
      return Wait(address, value, static_cast<uint32_t>(mask), timeout, true, realtime);
    case FUTEX_WAKE:
    case FUTEX_WAKE_BITSET:
      if (value < 0 || (command == FUTEX_WAKE_BITSET && mask == 0)) return Error(EINVAL);
      return WakeOrRequeue(address, value,
          command == FUTEX_WAKE ? FUTEX_BITSET_MATCH_ANY : static_cast<uint32_t>(mask), nullptr, 0);
    case FUTEX_REQUEUE: {
      // Linux repurposes the fourth ABI slot as a count, not a timespec pointer.
      const auto count = reinterpret_cast<uintptr_t>(timeout);
      if (value < 0 || count > INT_MAX || !ValidAddress(destination) || address == destination)
        return Error(EINVAL);
      return WakeOrRequeue(address, value, FUTEX_BITSET_MATCH_ANY, destination, static_cast<int>(count));
    }
    default: return Error(ENOSYS);
  }
}
#ifdef ART_APPLE_FUTEX_TESTING
size_t QueuedWaitersForTesting(volatile int* address) {
  CheckPthread(pthread_mutex_lock(&registry_lock));
  size_t count = 0;
  for (Waiter* w = head; w != nullptr; w = w->next) if (w->address == address) ++count;
  CheckPthread(pthread_mutex_unlock(&registry_lock));
  return count;
}
#endif
}  // namespace art::apple

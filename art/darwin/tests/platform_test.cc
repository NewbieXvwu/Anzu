// SPDX-License-Identifier: Apache-2.0
#include "art_apple/futex.h"
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <vector>
#include <unistd.h>
using namespace art::apple;
using Clock = std::chrono::steady_clock;
#define REQUIRE(x) do { if (!(x)) { std::fprintf(stderr, "FAIL %s:%d %s errno=%d\n", __FILE__, __LINE__, #x, errno); std::abort(); } } while (false)
static void Queued(volatile int* a, size_t n) {
  auto limit = Clock::now() + std::chrono::seconds(2);
  while (QueuedWaitersForTesting(a) != n) {
    REQUIRE(Clock::now() < limit); std::this_thread::yield();
  }
}
static timespec After(clockid_t clock, long ns) {
  timespec t; REQUIRE(clock_gettime(clock, &t) == 0);
  t.tv_nsec += ns; t.tv_sec += t.tv_nsec / 1000000000; t.tv_nsec %= 1000000000; return t;
}
static void Basic() {
  alignas(4) int word = 7;
  REQUIRE(Futex(&word, FUTEX_WAIT_PRIVATE, 8, nullptr, nullptr, 0) == -1 && errno == EAGAIN);
  REQUIRE(Futex(&word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0) == 0);
  REQUIRE(Futex(&word, FUTEX_WAIT, 7, nullptr, nullptr, 0) == -1 && errno == ENOSYS);
  REQUIRE(Futex(&word, FUTEX_PRIVATE_FLAG | 127, 7, nullptr, nullptr, 0) == -1 && errno == ENOSYS);
  timespec bad{0, 1000000000};
  REQUIRE(Futex(&word, FUTEX_WAIT_PRIVATE, 7, &bad, nullptr, 0) == -1 && errno == EINVAL);
  REQUIRE(Futex(&word, FUTEX_WAIT_BITSET_PRIVATE, 7, nullptr, nullptr, 0) == -1 && errno == EINVAL);
  REQUIRE(Futex(&word, FUTEX_WAKE_PRIVATE, -1, nullptr, nullptr, 0) == -1 && errno == EINVAL);
  REQUIRE(Futex(nullptr, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0) == -1 && errno == EINVAL);
  std::puts("HOST_PLATFORM_PASS basic_errors execution_test=false");
}
static void Deadlines() {
  alignas(4) int word = 0;
  for (int mode = 0; mode < 3; ++mode) {
    timespec t = mode == 0 ? timespec{0, 20000000} : After(mode == 1 ? CLOCK_MONOTONIC : CLOCK_REALTIME, 20000000);
    const int op = mode == 0 ? FUTEX_WAIT_PRIVATE : FUTEX_WAIT_BITSET_PRIVATE | (mode == 2 ? FUTEX_CLOCK_REALTIME : 0);
    auto begin = Clock::now();
    REQUIRE(Futex(&word, op, 0, &t, nullptr, -1) == -1 && errno == ETIMEDOUT);
    REQUIRE(Clock::now() - begin >= std::chrono::milliseconds(15));
    REQUIRE(QueuedWaitersForTesting(&word) == 0);
  }
  timespec past{1, 0};
  REQUIRE(Futex(&word, FUTEX_WAIT_BITSET_PRIVATE | FUTEX_CLOCK_REALTIME, 0, &past, nullptr, -1) == -1 && errno == ETIMEDOUT);
  std::puts("HOST_PLATFORM_PASS relative_absolute_deadlines execution_test=false");
}
static void WakeAndRequeue() {
  alignas(4) int a = 0, b = 0;
  std::atomic<int> returned{0};
  std::vector<std::thread> threads;
  for (int i=0; i<4; ++i) threads.emplace_back([&] {
    REQUIRE(Futex(&a, FUTEX_WAIT_PRIVATE, 0, nullptr, nullptr, 0) == 0); ++returned;
  });
  Queued(&a, 4);
  REQUIRE(Futex(&a, FUTEX_WAKE_PRIVATE, 0, nullptr, nullptr, 0) == 0);
  REQUIRE(Futex(&a, FUTEX_REQUEUE_PRIVATE, 1, reinterpret_cast<const timespec*>(2), &b, 0) == 3);
  Queued(&a, 1); Queued(&b, 2);
  REQUIRE(Futex(&a, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0) == 1);
  REQUIRE(Futex(&b, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0) == 1);
  REQUIRE(Futex(&b, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0) == 1);
  for (auto& t : threads) t.join();
  REQUIRE(returned == 4); Queued(&a, 0); Queued(&b, 0);
  std::puts("HOST_PLATFORM_PASS exact_counts_requeue execution_test=false");
}
static void BitsetAndRequeueTimeout() {
  alignas(4) int a = 0, b = 0;
  std::thread one([&] { REQUIRE(Futex(&a, FUTEX_WAIT_BITSET_PRIVATE, 0, nullptr, nullptr, 1) == 0); });
  std::thread two([&] { REQUIRE(Futex(&a, FUTEX_WAIT_BITSET_PRIVATE, 0, nullptr, nullptr, 2) == 0); });
  Queued(&a, 2);
  REQUIRE(Futex(&a, FUTEX_WAKE_BITSET_PRIVATE, INT_MAX, nullptr, nullptr, 4) == 0);
  REQUIRE(Futex(&a, FUTEX_WAKE_BITSET_PRIVATE, INT_MAX, nullptr, nullptr, 1) == 1);
  REQUIRE(Futex(&a, FUTEX_WAKE_BITSET_PRIVATE, INT_MAX, nullptr, nullptr, 2) == 1);
  one.join(); two.join();
  std::thread timed([&] {
    timespec t{0, 100000000};
    REQUIRE(Futex(&a, FUTEX_WAIT_PRIVATE, 0, &t, nullptr, 0) == -1 && errno == ETIMEDOUT);
  });
  Queued(&a, 1);
  REQUIRE(Futex(&a, FUTEX_REQUEUE_PRIVATE, 0, reinterpret_cast<const timespec*>(1), &b, 0) == 1);
  timed.join(); Queued(&a, 0); Queued(&b, 0);
  REQUIRE(Futex(&b, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0) == 0);
  std::puts("HOST_PLATFORM_PASS mask_requeue_timeout_cleanup execution_test=false");
}
static void Races() {
  // Waker store can precede compare, enqueue, or the actual pthread sleep.
  for (int i=0; i<400; ++i) {
    alignas(4) int word = 0;
    std::atomic<bool> started{false};
    std::thread waiter([&] {
      started.store(true, std::memory_order_release);
      timespec timeout{1,0};
      int rc=Futex(&word, FUTEX_WAIT_PRIVATE, 0, &timeout, nullptr, 0);
      REQUIRE(rc == 0 || (rc == -1 && errno == EAGAIN));
    });
    while (!started.load(std::memory_order_acquire)) std::this_thread::yield();
    __atomic_store_n(&word, 1, __ATOMIC_RELAXED);
    const int woken = Futex(&word, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
    REQUIRE(woken == 0 || woken == 1);
    waiter.join(); Queued(&word, 0);
  }
  // Timeout/wake cleanup must never retain a pointer to a departed stack frame.
  for (int i=0; i<100; ++i) {
    alignas(4) int word=0;
    std::thread waiter([&] {
      timespec timeout{0, 100000};
      int rc=Futex(&word, FUTEX_WAIT_PRIVATE, 0, &timeout, nullptr, 0);
      REQUIRE(rc == 0 || (rc == -1 && errno == ETIMEDOUT));
    });
    std::this_thread::sleep_for(std::chrono::microseconds(100));
    int woke=Futex(&word, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
    REQUIRE(woke==0 || woke==1); waiter.join(); Queued(&word,0);
  }
  std::puts("HOST_PLATFORM_PASS lost_wake_timeout_races execution_test=false");
}
int main() {
  REQUIRE(sysconf(_SC_PAGESIZE) == 16384);
  Basic(); Deadlines(); WakeAndRequeue(); BitsetAndRequeueTimeout(); Races();
  std::puts("HOST_PLATFORM_COMPLETE tests=5 host_page_size=16384 execution_test=false");
}

/*
 * Copyright (C) 2019 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "palette/palette.h"

#include <map>
#include <mutex>
#include <stdbool.h>

#include <android-base/logging.h>
#include <android-base/macros.h>  // For ATTRIBUTE_UNUSED

#include "palette_system.h"
#include "art_apple/futex.h"
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <pthread.h>
#include <cerrno>
#include <cstdio>
#include <algorithm>

// Darwin adapter derived from the pinned AOSP host palette API. Scheduling
// changes apply to actual Mach threads; there is no simulated priority cache.
namespace {
mach_port_t FindThread(int32_t tid) {
  if (tid <= 0) { errno = EINVAL; return MACH_PORT_NULL; }
  thread_act_array_t threads = nullptr;
  mach_msg_type_number_t count = 0;
  if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) {
    errno = EPERM; return MACH_PORT_NULL;
  }
  mach_port_t found = MACH_PORT_NULL;
  for (mach_msg_type_number_t i = 0; i < count; ++i) {
    thread_identifier_info_data_t info;
    mach_msg_type_number_t size = THREAD_IDENTIFIER_INFO_COUNT;
    if (found == MACH_PORT_NULL &&
        thread_info(threads[i], THREAD_IDENTIFIER_INFO,
                    reinterpret_cast<thread_info_t>(&info), &size) == KERN_SUCCESS &&
        info.thread_id == static_cast<uint32_t>(tid)) found = threads[i];
    else mach_port_deallocate(mach_task_self(), threads[i]);
  }
  vm_deallocate(mach_task_self(), reinterpret_cast<vm_address_t>(threads),
                count * sizeof(thread_t));
  if (found == MACH_PORT_NULL) errno = ESRCH;
  return found;
}
}

palette_status_t PaletteSchedSetPriority(int32_t tid, int32_t priority) {
  if (priority < 1 || priority > 10) return PALETTE_STATUS_INVALID_ARGUMENT;
  mach_port_t thread = FindThread(tid);
  if (thread == MACH_PORT_NULL) return PALETTE_STATUS_CHECK_ERRNO;
  thread_precedence_policy_data_t policy{priority - 5};
  kern_return_t kr = thread_policy_set(thread, THREAD_PRECEDENCE_POLICY,
      reinterpret_cast<thread_policy_t>(&policy), THREAD_PRECEDENCE_POLICY_COUNT);
  mach_port_deallocate(mach_task_self(), thread);
  if (kr != KERN_SUCCESS) { errno = EPERM; return PALETTE_STATUS_CHECK_ERRNO; }
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteSchedGetPriority(int32_t tid, int32_t* priority) {
  if (priority == nullptr) return PALETTE_STATUS_INVALID_ARGUMENT;
  mach_port_t thread = FindThread(tid);
  if (thread == MACH_PORT_NULL) return PALETTE_STATUS_CHECK_ERRNO;
  thread_precedence_policy_data_t policy{};
  mach_msg_type_number_t count = THREAD_PRECEDENCE_POLICY_COUNT;
  boolean_t default_policy = false;
  kern_return_t kr = thread_policy_get(thread, THREAD_PRECEDENCE_POLICY,
      reinterpret_cast<thread_policy_t>(&policy), &count, &default_policy);
  mach_port_deallocate(mach_task_self(), thread);
  if (kr != KERN_SUCCESS) { errno = EIO; return PALETTE_STATUS_CHECK_ERRNO; }
  *priority = std::clamp(policy.importance + 5, 1, 10);
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteWriteCrashThreadStacks(/*in*/ const char* stacks, size_t stacks_len) {
  LOG(INFO) << std::string_view(stacks, stacks_len);
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteTraceEnabled(/*out*/bool* enabled) {
  *enabled = false;
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteTraceBegin(const char* name ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteTraceEnd() {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteTraceIntegerValue(const char* name ATTRIBUTE_UNUSED,
                                          int32_t value ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteAshmemCreateRegion(const char* name ATTRIBUTE_UNUSED,
                                           size_t size ATTRIBUTE_UNUSED,
                                           int* fd) {
  *fd = -1;
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteAshmemSetProtRegion(int fd ATTRIBUTE_UNUSED,
                                            int prot ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteCreateOdrefreshStagingDirectory(const char** staging_dir) {
  *staging_dir = nullptr;
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteShouldReportDex2oatCompilation(bool* value) {
  *value = false;
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyStartDex2oatCompilation(int source_fd ATTRIBUTE_UNUSED,
                                                      int art_fd ATTRIBUTE_UNUSED,
                                                      int oat_fd ATTRIBUTE_UNUSED,
                                                      int vdex_fd ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteNotifyEndDex2oatCompilation(int source_fd ATTRIBUTE_UNUSED,
                                                    int art_fd ATTRIBUTE_UNUSED,
                                                    int oat_fd ATTRIBUTE_UNUSED,
                                                    int vdex_fd ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteNotifyDexFileLoaded(const char* path ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteNotifyOatFileLoaded(const char* path ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteShouldReportJniInvocations(bool* value) {
  *value = false;
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteNotifyBeginJniInvocation(JNIEnv* env ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteNotifyEndJniInvocation(JNIEnv* env ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteReportLockContention(JNIEnv* env ATTRIBUTE_UNUSED,
                                             int32_t wait_ms ATTRIBUTE_UNUSED,
                                             const char* filename ATTRIBUTE_UNUSED,
                                             int32_t line_number ATTRIBUTE_UNUSED,
                                             const char* method_name ATTRIBUTE_UNUSED,
                                             const char* owner_filename ATTRIBUTE_UNUSED,
                                             int32_t owner_line_number ATTRIBUTE_UNUSED,
                                             const char* owner_method_name ATTRIBUTE_UNUSED,
                                             const char* proc_name ATTRIBUTE_UNUSED,
                                             const char* thread_name ATTRIBUTE_UNUSED) {
  return PALETTE_STATUS_NOT_SUPPORTED;
}

palette_status_t PaletteDebugStoreGetString(char* result, size_t max_size) {
  if (result == nullptr || max_size == 0) return PALETTE_STATUS_INVALID_ARGUMENT;
  result[0] = '\0';  // Darwin has no debug store.
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteMapPriority(int32_t managed_priority, /*out*/ int* result) {
  if (managed_priority < art::palette::kMinManagedThreadPriority ||
      managed_priority > art::palette::kMaxManagedThreadPriority) {
    return PALETTE_STATUS_INVALID_ARGUMENT;
  }
  // The same monotonically decreasing niceness as the upstream host palette.
  *result = 10 - 2 * managed_priority;
  return PALETTE_STATUS_OK;
}

palette_status_t PaletteWaitPrivateWithBlockerHint(uint32_t* uaddr,
                                                   uint32_t val,
                                                   const struct timespec* timeout,
                                                   _Atomic(pid_t)* blocker_hint ATTRIBUTE_UNUSED) {
  // Darwin cannot raise another thread's priority on request, so the hint is
  // ignored; the wait itself uses ART's process-local futex emulation.
  int result = art::apple::Futex(reinterpret_cast<volatile int*>(uaddr), FUTEX_WAIT_PRIVATE,
                                 static_cast<int>(val), timeout, nullptr, 0);
  return result == 0 ? PALETTE_STATUS_OK : PALETTE_STATUS_CHECK_ERRNO;
}

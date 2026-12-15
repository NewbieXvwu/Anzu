// SPDX-License-Identifier: Apache-2.0
// Android-only pieces that the bionic build of ART references from code
// built for __ANDROID__ but leaves out with its host-style configuration:
// statsd metrics, the JIT compiler, linker namespaces, and two platform
// functions the NDK does not export. Each behaves as the feature being absent.
#include <stddef.h>
#include <stdint.h>

#include <memory>

#include "jni.h"
#include "jit_create.h"
#include "metrics/statsd.h"
#include "nativeloader/native_loader.h"

namespace art {
namespace metrics {
std::unique_ptr<MetricsBackend> CreateStatsdBackend() { return nullptr; }
void SetupCallbackForDeviceStatus() {}
}  // namespace metrics

namespace jit {
// Anzu runs no JIT: iOS gives an app no writable executable memory.
JitCompilerInterface* jit_create() { return nullptr; }
}  // namespace jit
}  // namespace art

namespace android {
// Without linker namespaces every library loads into the default one.
NativeLoaderNamespace* FindNativeLoaderNamespaceByClassLoader(JNIEnv*, jobject) {
  return nullptr;
}
}  // namespace android

// Kept inside libart, so other libraries still reach libc's and liblog's.
extern "C" __attribute__((visibility("hidden"))) bool android_mallopt(int, void*, size_t) {
  return false;
}
extern "C" __attribute__((visibility("hidden"))) int __android_log_error_write(
    int, const char*, int32_t, const char*, uint32_t) {
  return 0;
}

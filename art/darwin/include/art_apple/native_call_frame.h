// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace art::apple {
// Apple arm64 *fixed-prototype* C/JNI ABI, not the ART managed quick ABI.
// Eight integer and eight FP registers, independently exhausted. Stack arguments
// occupy their natural size/alignment (not AAPCS64's minimum eight-byte slots).
// JNI varargs API calls are compiled C/C++ and use the compiler's native va_list;
// this state machine is only for the fixed native method signature in a shorty.
template<class Delegate> class NativeCallFrame {
 public:
  static constexpr size_t kNumNativeGprArgs = 8;
  static constexpr size_t kNumNativeFprArgs = 8;
  explicit NativeCallFrame(Delegate* delegate) : delegate_(delegate) {}
  void AdvancePointer(const void* value) { Integer(reinterpret_cast<uintptr_t>(value), 8); }
  void AdvanceInt(uint32_t value, size_t width = 4) { Integer(value, width); }
  void AdvanceLong(uint64_t value) { Integer(value, 8); }
  // Takes the float's bits, as the upstream state machine does.
  void AdvanceFloat(uint32_t bits) { Floating(bits, 4); }
  void AdvanceDouble(uint64_t bits) { Floating(bits, 8); }
  // Upstream frame allocator measures capacity in uintptr_t units and rounds
  // SP to 16B. Returning ceil(bytes/8) reserves enough space without introducing
  // holes between the actually packed stack arguments.
  uint32_t GetStackEntries() const { return static_cast<uint32_t>((stack_bytes_ + 7) / 8); }
  uint32_t GetNumberOfUsedGprs() const { return gprs_; }
  uint32_t GetNumberOfUsedFprs() const { return fprs_; }
  size_t StackBytes() const { return stack_bytes_; }
 private:
  void Stack(uint64_t bits, size_t width) {
    const size_t offset = (stack_bytes_ + width - 1) & ~(width - 1);
    delegate_->PushStackAt(bits, offset, width);
    stack_bytes_ = offset + width;
  }
  void Integer(uint64_t bits, size_t width) {
    if (gprs_ < 8) { delegate_->PushGpr(bits); ++gprs_; }
    else Stack(bits, width);
  }
  void Floating(uint64_t bits, size_t width) {
    if (fprs_ < 8) { delegate_->PushFpr8(bits); ++fprs_; }
    else Stack(bits, width);
  }
  Delegate* delegate_;
  uint32_t gprs_ = 0, fprs_ = 0;
  size_t stack_bytes_ = 0;
};
}  // namespace art::apple

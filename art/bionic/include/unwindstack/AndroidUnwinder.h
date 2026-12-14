// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <memory>
#include <string>
#include <vector>

// A stand-in for libunwindstack in the bionic build of ART. Under Anzu the
// guest's code runs translated, so a guest unwinder would walk host frames it
// cannot read; every unwind here fails cleanly instead, and ART prints that
// in place of a native stack. Only the declarations ART uses are provided.
namespace unwindstack {

enum ArchEnum : uint8_t { ARCH_UNKNOWN = 0, ARCH_ARM, ARCH_ARM64, ARCH_RISCV64, ARCH_X86, ARCH_X86_64 };

enum ErrorCode : uint8_t {
  ERROR_NONE,
  ERROR_MEMORY_INVALID,
  ERROR_UNWIND_INFO,
  ERROR_UNSUPPORTED,
  ERROR_INVALID_MAP,
  ERROR_MAX_FRAMES_EXCEEDED,
};

class MapInfo {
 public:
  const std::string& name() const { return name_; }
  uint64_t start() const { return 0; }
  uint64_t elf_start_offset() const { return 0; }
  std::string GetFullName() const { return name_; }
  std::string GetPrintableBuildID() const { return {}; }

 private:
  std::string name_;
};

struct FrameData {
  size_t num = 0;
  uint64_t rel_pc = 0;
  uint64_t pc = 0;
  uint64_t sp = 0;
  std::string function_name;
  uint64_t function_offset = 0;
  std::shared_ptr<MapInfo> map_info;
};

struct AndroidUnwinderData {
  AndroidUnwinderData() = default;
  explicit AndroidUnwinderData(bool) {}
  std::string GetErrorString() const { return "no native unwinder in this build"; }
  void DemangleFunctionNames() {}
  std::vector<FrameData> frames;
};

class AndroidLocalUnwinder {
 public:
  AndroidLocalUnwinder() = default;
  AndroidLocalUnwinder(const std::vector<std::string>&, const std::vector<std::string>&) {}
  void set_use_global_elf_cache(bool) {}
  bool Unwind(AndroidUnwinderData&) { return false; }
  bool Unwind(void*, AndroidUnwinderData&) { return false; }
  bool Unwind(pid_t, AndroidUnwinderData&) { return false; }
};

class Regs {
 public:
  static ArchEnum CurrentArch() { return ARCH_ARM64; }
  static Regs* CreateFromLocal() { return new Regs; }
};

inline void RegsGetLocal(Regs*) {}

class Memory {
 public:
  static std::shared_ptr<Memory> CreateProcessMemoryThreadCached(pid_t) {
    return std::make_shared<Memory>();
  }
};

class JitDebug {};
class DexFiles {};
inline std::unique_ptr<JitDebug> CreateJitDebug(ArchEnum, std::shared_ptr<Memory>&) {
  return std::make_unique<JitDebug>();
}
inline std::unique_ptr<DexFiles> CreateDexFiles(ArchEnum, std::shared_ptr<Memory>&) {
  return std::make_unique<DexFiles>();
}

class Elf {
 public:
  static void SetCachingEnabled(bool) {}
};

class LocalUpdatableMaps {
 public:
  bool Parse() { return true; }
  bool Reparse(bool* any_changed) {
    *any_changed = false;
    return true;
  }
};

class Unwinder {
 public:
  Unwinder(size_t, LocalUpdatableMaps*, std::shared_ptr<Memory>) {}
  void SetArch(ArchEnum) {}
  void SetJitDebug(JitDebug*) {}
  void SetDexFiles(DexFiles*) {}
  void SetResolveNames(bool) {}
  void SetRegs(Regs*) {}
  void Unwind() {}
  size_t NumFrames() const { return frames_.size(); }
  std::vector<FrameData>& frames() { return frames_; }
  ErrorCode LastErrorCode() const { return ERROR_UNSUPPORTED; }
  const char* LastErrorCodeString() const { return "unsupported"; }

 private:
  std::vector<FrameData> frames_;
};

}  // namespace unwindstack

// SPDX-License-Identifier: Apache-2.0
#include "art_apple/native_call_frame.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <vector>
#define REQUIRE(x) do { if (!(x)) { std::fprintf(stderr,"ABI_FAIL line=%d %s\n",__LINE__,#x); std::abort(); } } while(false)
struct Frame {
  uintptr_t gpr[8]{};
  uint64_t fpr[8]{};
  uint8_t stack[256]{};
  size_t g = 0, f = 0;
  std::vector<size_t> offsets;
  void PushGpr(uintptr_t v) { REQUIRE(g<8); gpr[g++]=v; }
  void PushFpr8(uint64_t v) { REQUIRE(f<8); fpr[f++]=v; }
  void PushStackAt(uint64_t v, size_t off, size_t width) {
    REQUIRE(off+width<=sizeof(stack)); std::memcpy(stack+off,&v,width); offsets.push_back(off);
  }
};
extern "C" uint64_t ArtAppleCallNativeFixture(const void*, const uintptr_t*, const uint64_t*, const uint8_t*, size_t);
__attribute__((noinline)) uint64_t Native(void* env, void* object,
    int a, int b, int c, int d, int e, int f,
    int8_t byte, uint16_t character, int16_t small, int i, int j, int64_t wide, void* ptr,
    float f0,float f1,float f2,float f3,float f4,float f5,float f6,float f7,float f8,double dbl) {
  REQUIRE(env == reinterpret_cast<void*>(0x111100001111ULL));
  REQUIRE(object == reinterpret_cast<void*>(0x222200002222ULL));
  REQUIRE(a == -11 && b == 22 && c == -33 && d == 44 && e == -55 && f == 66);
  REQUIRE(byte == -97 && character == 0xef31 && small == -23451);
  REQUIRE(i == -1234567 && j == 7654321 && wide == -0x123456789abLL);
  REQUIRE(ptr == reinterpret_cast<void*>(0x777700007777ULL));
  REQUIRE(f0==0.5 && f1==1.5 && f2==2.5 && f3==3.5 && f4==4.5 && f5==5.5 && f6==6.5 && f7==7.5 && f8==8.5);
  REQUIRE(dbl == -19.25);
  return 0xcafedecafbad1234ULL;
}
int main() {
  Frame f; art::apple::NativeCallFrame<Frame> sm(&f);
  sm.AdvancePointer(reinterpret_cast<void*>(0x111100001111ULL));
  sm.AdvancePointer(reinterpret_cast<void*>(0x222200002222ULL));
  for (int v : {-11,22,-33,44,-55,66}) sm.AdvanceInt(v);
  sm.AdvanceInt(static_cast<uint32_t>(-97),1);
  sm.AdvanceInt(0xef31,2);
  sm.AdvanceInt(static_cast<uint32_t>(-23451),2);
  sm.AdvanceInt(static_cast<uint32_t>(-1234567));
  sm.AdvanceInt(7654321);
  sm.AdvanceLong(static_cast<uint64_t>(-0x123456789abLL));
  sm.AdvancePointer(reinterpret_cast<void*>(0x777700007777ULL));
  for (int i=0;i<9;++i) { float v=i+0.5f; uint32_t bits; std::memcpy(&bits,&v,4); sm.AdvanceFloat(bits); }
  double d=-19.25; uint64_t bits; std::memcpy(&bits,&d,8); sm.AdvanceDouble(bits);
  REQUIRE(f.offsets == std::vector<size_t>({0,2,4,8,12,16,24,32,40}));
  REQUIRE(sm.StackBytes()==48 && sm.GetStackEntries()==6);
  REQUIRE(ArtAppleCallNativeFixture(reinterpret_cast<const void*>(Native),f.gpr,f.fpr,f.stack,sm.StackBytes()) == 0xcafedecafbad1234ULL);
  std::puts("HOST_NATIVE_ABI_PASS packed_narrow_stack_mixed_gpr_fpr execution_test=false");
}

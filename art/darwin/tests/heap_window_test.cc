// SPDX-License-Identifier: Apache-2.0
#include "base/heap_reference.h"
#include "base/logging.h"
#include "base/mem_map.h"
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#define REQUIRE(x) do { if (!(x)) { std::fprintf(stderr,"WINDOW_FAIL line=%d %s\n",__LINE__,#x); std::abort(); } } while(false)
static vm_prot_t Protection(uintptr_t pointer) {
  mach_vm_address_t address=pointer; mach_vm_size_t size=0;
  vm_region_basic_info_data_64_t info;
  mach_msg_type_number_t count=VM_REGION_BASIC_INFO_COUNT_64; mach_port_t object=MACH_PORT_NULL;
  auto kr=mach_vm_region(mach_task_self(),&address,&size,VM_REGION_BASIC_INFO_64,
      reinterpret_cast<vm_region_info_t>(&info),&count,&object);
  if(object!=MACH_PORT_NULL) mach_port_deallocate(mach_task_self(),object);
  REQUIRE(kr==KERN_SUCCESS && address<=pointer && pointer<address+size);
  return info.protection;
}
int main(int,char**argv) {
  art::InitLogging(argv,android::base::DefaultAborter); art::MemMap::Init();
  const auto base=art::HeapReferenceBase(); const auto page=art::HeapReferencePageSize();
  REQUIRE(base>UINT32_MAX && page==16384 && page==art::GetPageSizeSlow());
  REQUIRE(Protection(base)==VM_PROT_NONE);
  // Aligned to its size: a reference is the low 32 bits of its address.
  REQUIRE((base&0xffffffffULL)==0);
  std::string error;
  auto small=art::MemMap::MapAnonymous("native-window-test",page+1,PROT_READ|PROT_WRITE,true,&error);
  REQUIRE(small.IsValid()); REQUIRE(small.Size()==page+1 && small.BaseSize()==2*page);
  auto begin=reinterpret_cast<uintptr_t>(small.Begin()); REQUIRE(begin>=base+page && begin+small.BaseSize()<=base+(1ULL<<32));
  REQUIRE(art::DecodeHeapReference<uint8_t>(art::EncodeHeapReference(small.Begin()))==small.Begin());
  REQUIRE(art::EncodeHeapReference(small.Begin())==static_cast<uint32_t>(begin));
  REQUIRE(art::EncodeHeapReference(nullptr)==0 && art::DecodeHeapReference<void>(0)==nullptr);
  std::memset(small.Begin(),0x71,small.Size()); small.Reset();
  REQUIRE(Protection(begin)==VM_PROT_NONE);
  auto reservation=art::MemMap::MapAnonymous("reservation-test",3*page,PROT_NONE,true,&error);
  REQUIRE(reservation.IsValid()); auto start=reservation.Begin();
  auto committed=art::MemMap::MapAnonymous("reservation-commit",page,PROT_READ|PROT_WRITE,true,&reservation,&error);
  REQUIRE(committed.IsValid() && committed.Begin()==start && reservation.Size()==2*page);
  committed.Begin()[page-1]=42; REQUIRE(committed.Begin()[page-1]==42);
  REQUIRE(reservation.Begin()==start+page); committed.Reset(); reservation.Reset();
  REQUIRE(Protection(reinterpret_cast<uintptr_t>(start))==VM_PROT_NONE);
  char path[]="artapple-window-XXXXXX"; int fd=mkstemp(path); REQUIRE(fd>=0); REQUIRE(unlink(path)==0);
  std::vector<uint8_t> bytes(3*page); for(size_t i=0;i<bytes.size();++i) bytes[i]=i%251;
  REQUIRE(write(fd,bytes.data(),bytes.size())==static_cast<ssize_t>(bytes.size()));
  auto file=art::MemMap::MapFile(page+17,PROT_READ,MAP_PRIVATE,fd,page+123,true,"window-fixture",&error);
  REQUIRE(file.IsValid()); REQUIRE(std::memcmp(file.Begin(),bytes.data()+page+123,page+17)==0);
  auto filebase=reinterpret_cast<uintptr_t>(file.BaseBegin()); REQUIRE(filebase%page==0);
  REQUIRE(file.Begin()-reinterpret_cast<uint8_t*>(filebase)==123);
  file.Reset(); REQUIRE(Protection(filebase)==VM_PROT_NONE); REQUIRE(close(fd)==0);
  // Exclusion of the first page is observed, not just configured.
  REQUIRE(Protection(base)==VM_PROT_NONE);
  art::MemMap::Shutdown();
  std::printf("HOST_HEAP_WINDOW_PASS base=%#lx page=%zu anon_file_reservation_release=true execution_test=false\n",base,page);
}

// SPDX-License-Identifier: Apache-2.0
#include <dlfcn.h>
#include <cstdio>
#include "jni.h"
int main(int argc,char**argv) {
  if(argc!=2) return 2;
  void* handle=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
  if(!handle) { std::fprintf(stderr,"ART_LOAD_FAIL %s\n",dlerror()); return 1; }
  auto get=reinterpret_cast<jint(*)(JavaVM**,jsize,jsize*)>(dlsym(handle,"JNI_GetCreatedJavaVMs"));
  if(!get) { std::fprintf(stderr,"JNI_SYMBOL_FAIL %s\n",dlerror()); return 1; }
  jsize count=-1;
  if(get(nullptr,0,&count)!=JNI_OK || count!=0) return 1;
  std::puts("ART_DYLD_LOAD_PASS created_vms=0 execution_test=false");
  // Process teardown unloads the library; don't dlclose a signal interposer.
  return 0;
}

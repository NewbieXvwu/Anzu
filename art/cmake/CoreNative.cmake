# SPDX-License-Identifier: Apache-2.0
# Adapted from art-darwin (https://github.com/tiann/art-darwin).
# The core native libraries the runtime loads at startup, built for Darwin
# from the pinned Android.bp source sets.
set(ICU_ROOT "${AOSP_ROOT}/external/icu")
add_library(icu_headers INTERFACE)
target_include_directories(icu_headers INTERFACE
  "${ICU_ROOT}/android_icu4c/include"
  "${ICU_ROOT}/icu4c/source/common"
  "${ICU_ROOT}/icu4c/source/i18n")

bp_sources(icu_common_sources external/icu/icu4c/source/common libicuuc_defaults)
bp_sources(icu_init_sources external/icu/libandroidicuinit libandroidicuinit)
bp_sources(icu_stub_sources external/icu/icu4c/source libicuuc_stubdata)
# Directly including these objects is the equivalent of whole-static
# androidicuinit plus stubdata; do not discard the data-initialization closure.
add_library(icuuc SHARED ${icu_common_sources} ${icu_init_sources} ${icu_stub_sources})
target_link_libraries(icuuc PUBLIC icu_headers)
target_include_directories(icuuc PRIVATE "${ICU_ROOT}/libandroidicuinit/include")
target_compile_definitions(icuuc PRIVATE _REENTRANT U_COMMON_IMPLEMENTATION AOSP_ICU_INIT=1)
# AOSP udata.cpp enables this host initializer only for Linux by default;
# explicitly select the same real initialization on Darwin (not __ANDROID__).
# ICU needs RTTI. Keep ART's -fno-rtti interface out of these two targets.
target_compile_options(icuuc PRIVATE -frtti -fno-exceptions -fvisibility=hidden)

bp_sources(icu_i18n_sources external/icu/icu4c/source/i18n libicui18n_defaults)
add_library(icui18n SHARED ${icu_i18n_sources})
target_link_libraries(icui18n PUBLIC icuuc)
target_compile_definitions(icui18n PRIVATE _REENTRANT U_I18N_IMPLEMENTATION)
target_compile_options(icui18n PRIVATE -frtti -fno-exceptions -fvisibility=hidden)

bp_sources(icu_shim_sources external/icu/libicu/src libicu_static)
add_library(icu SHARED ${icu_shim_sources})
target_compile_definitions(icu PRIVATE U_SHOW_CPLUSPLUS_API=0)
target_link_libraries(icu PRIVATE icui18n icuuc)
# The NDK shim headers collide with internal ICU headers: export only, do not
# add them to the shim's own compile command.
target_include_directories(icu INTERFACE "${ICU_ROOT}/libicu/ndk_headers")

bp_sources(icu_jni_sources external/icu/android_icu4j/libcore_bridge/src/native libicu_defaults)
add_library(icu_jni SHARED ${icu_jni_sources})
target_compile_definitions(icu_jni PRIVATE U_USING_ICU_NAMESPACE=0)
# libcutils' host tracing stubs; ART itself traces through the palette.
add_library(cutils_trace STATIC "${AOSP_ROOT}/system/core/libcutils/trace-host.cpp")
target_include_directories(cutils_trace PUBLIC "${AOSP_ROOT}/system/core/libcutils/include")
set_target_properties(cutils_trace PROPERTIES POSITION_INDEPENDENT_CODE ON)

target_link_libraries(icu_jni PRIVATE icui18n icuuc nativehelper android_base android_log
  cutils_trace)
target_include_directories(icu_jni PRIVATE "${DARWIN}/include")
# ART's fixed bootstrap names end in .so. This is a native arm64 Mach-O dylib,
# not a guest ELF. dyld supports these names and CMake supplies @rpath IDs.
set_target_properties(icu_jni PROPERTIES SUFFIX .so)

# Shared native dependencies keep their original implementation and licenses.
# BoringSSL builds as portable C, without its assembly or FIPS module checks.
bp_sources(crypto_sources external/boringssl/sources.bp libcrypto_sources)
bp_sources(bcm_sources external/boringssl/sources.bp libcrypto_bcm_sources)
add_library(crypto SHARED ${crypto_sources} ${bcm_sources})
target_include_directories(crypto PUBLIC "${AOSP_ROOT}/external/boringssl/src/include"
  PRIVATE "${AOSP_ROOT}/external/boringssl/src/crypto")
target_compile_definitions(crypto PRIVATE BORINGSSL_SHARED_LIBRARY BORINGSSL_ANDROID_SYSTEM
  OPENSSL_SMALL BORINGSSL_IMPLEMENTATION OPENSSL_NO_ASM)
target_compile_options(crypto PRIVATE -fvisibility=hidden)

bp_sources(expat_sources external/expat libexpat)
add_library(expat SHARED ${expat_sources})
target_include_directories(expat PUBLIC "${AOSP_ROOT}/external/expat/lib"
  PRIVATE "${AOSP_ROOT}/external/expat")
target_compile_definitions(expat PRIVATE HAVE_EXPAT_CONFIG_H)
target_compile_options(expat PRIVATE -include stdio.h -fno-common)

bp_sources(fdlibm_sources external/fdlibm libfdlibm)
add_library(fdlibm STATIC ${fdlibm_sources})
set_target_properties(fdlibm PROPERTIES C_STANDARD 99)
target_compile_definitions(fdlibm PRIVATE _IEEE_LIBM __LITTLE_ENDIAN)
target_compile_options(fdlibm PRIVATE -fno-strict-aliasing -ffp-contract=off)

set(LUNI_NATIVE "${AOSP_ROOT}/libcore/luni/src/main/native")
set(OJLUNI_NATIVE "${AOSP_ROOT}/libcore/ojluni/src/main/native")
bp_sources(androidio_sources libcore/luni/src/main/native libandroidio_srcs)
add_library(androidio SHARED ${androidio_sources})
target_link_libraries(androidio PRIVATE android_log)

bp_sources(javacore_sources libcore/luni/src/main/native luni_native_srcs)
add_library(javacore SHARED ${javacore_sources})
target_compile_definitions(javacore PRIVATE U_USING_ICU_NAMESPACE=0)
target_include_directories(javacore PRIVATE "${AOSP_ROOT}/libcore" "${DARWIN}/include")
target_link_libraries(javacore PRIVATE nativehelper android_base android_log ziparchive
  androidio crypto icu expat art_z)
set_target_properties(javacore PROPERTIES SUFFIX .so)

bp_sources(openjdkjvm_sources art/openjdkjvm libopenjdkjvm_defaults)
add_library(openjdkjvm SHARED ${openjdkjvm_sources})
# This is the ART-private ABI component: exactly the VM's configuration/headers.
target_link_libraries(openjdkjvm PRIVATE art_config art_runtime)
set_target_properties(openjdkjvm PROPERTIES DEBUG_POSTFIX d)

bp_sources(openjdk_sources libcore/ojluni/src/main/native libopenjdk_native_srcs)
list(FILTER openjdk_sources EXCLUDE REGEX "/(EPoll|LinuxNativeDispatcher|LinuxWatchService)\\.c$")
add_library(openjdk SHARED ${openjdk_sources} "${DARWIN}/platform/ojluni_linux_unavailable.c")
target_compile_definitions(openjdk PRIVATE U_USING_ICU_NAMESPACE=0 _ALLBSD_SOURCE MACOSX)
target_include_directories(openjdk PRIVATE "${DARWIN}/include" "${LUNI_NATIVE}" "${OJLUNI_NATIVE}"
  "${AOSP_ROOT}/external/fdlibm")
target_link_libraries(openjdk PRIVATE nativehelper android_base android_log
  androidio crypto icu art_z fdlibm openjdkjvm)
set_target_properties(openjdk PROPERTIES SUFFIX .so DEBUG_POSTFIX d)

# Activate the checked-in NDK shim header configuration, not Android OS macros.
target_compile_definitions(icu INTERFACE UCONFIG_USE_LOCAL=1)
foreach(target javacore openjdk)
  target_compile_options(${target} PRIVATE -include "${DARWIN}/include/art_apple/libcore_darwin.h")
endforeach()

target_link_libraries(openjdk PRIVATE "-framework CoreFoundation")

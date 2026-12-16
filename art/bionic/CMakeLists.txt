# SPDX-License-Identifier: Apache-2.0
# Builds ART for bionic with the NDK, from the same sources and patches as the
# Darwin build in ../CMakeLists.txt: libart.so and libopenjdkjvm.so take the
# place of the image's copies in its ART APEX, and Anzu translates them like
# the image's other guest libraries.
#
# This is a host-style configuration (no ART_TARGET), as on Darwin, with the
# same heap window, so it can be compared with the native build. The collector
# is Android 17's default, CMC, with no read barrier, so the concurrent
# copying collector is not compiled in (docs/gc.md).
cmake_minimum_required(VERSION 3.24)
project(anzu_art_bionic LANGUAGES C CXX ASM)
if(NOT ANDROID OR NOT ANDROID_ABI STREQUAL "arm64-v8a")
  message(FATAL_ERROR "Configure with the NDK's toolchain file and -DANDROID_ABI=arm64-v8a.")
endif()
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(ART_DIR "${PROJECT_SOURCE_DIR}/..")
set(AOSP_ROOT "${ART_DIR}/../work/art-src" CACHE PATH
  "Sources prepared by tools/fetch-art-sources.py")
set(ANDROID_RELEASE cp4a CACHE STRING "Release configuration of the pinned build")
set(ANDROID_VARIANT userdebug CACHE STRING "Build variant of the pinned build")
if(NOT EXISTS "${AOSP_ROOT}/art/runtime/runtime.cc")
  message(FATAL_ERROR "No ART sources at ${AOSP_ROOT}; run tools/fetch-art-sources.py fetch")
endif()
find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
set(GENERATED "${CMAKE_BINARY_DIR}/generated")
set(DARWIN "${ART_DIR}/darwin")
set(TOOLS "${ART_DIR}/tools")
include("${ART_DIR}/cmake/Blueprint.cmake")
file(MAKE_DIRECTORY "${GENERATED}")
set(ART_GC_TYPE CMC CACHE STRING "Default collector: CMC, or SS to compare")
set_property(CACHE ART_GC_TYPE PROPERTY STRINGS CMC SS)

add_library(art_config INTERFACE)
target_compile_definitions(art_config INTERFACE
  ART_HEAP_BASE_RELATIVE=1 ART_DEFAULT_GC_TYPE_IS_${ART_GC_TYPE}=1 ART_USE_CXX_INTERPRETER=1
  ART_PAGE_SIZE_AGNOSTIC=1 ART_STATIC_LIBARTBASE=1
  ART_STACK_OVERFLOW_GAP_arm=16384 ART_STACK_OVERFLOW_GAP_arm64=16384
  ART_STACK_OVERFLOW_GAP_riscv64=16384 ART_STACK_OVERFLOW_GAP_x86=16384
  ART_STACK_OVERFLOW_GAP_x86_64=20480
  ART_FRAME_SIZE_LIMIT=1736 ART_BASE_ADDRESS=0x70000000
  ART_BASE_ADDRESS_MIN_DELTA=-0x1000000 ART_BASE_ADDRESS_MAX_DELTA=0x1000000
  USE_D8_DESUGAR=1 _LIBCPP_ENABLE_THREAD_SAFETY_ANNOTATIONS
  # platform/android_hooks.cc links no JIT compiler.
  ART_WITHOUT_JIT_COMPILER=1)
# No read barrier: leave ART_USE_READ_BARRIER undefined, since several
# upstream paths test only whether it is defined.
# Protected visibility, as upstream: the assembly addresses the runtime's
# globals directly, which needs them bound within libart.
target_compile_options(art_config INTERFACE
  "$<$<COMPILE_LANGUAGE:CXX>:-fno-rtti;-fno-exceptions;-Wno-invalid-offsetof>"
  "$<$<COMPILE_LANGUAGE:C,CXX>:-fvisibility=protected>" -fno-omit-frame-pointer)
target_include_directories(art_config INTERFACE
  "${PROJECT_SOURCE_DIR}/include" "${GENERATED}" "${AOSP_ROOT}/bionic/libc/platform"
  "${AOSP_ROOT}/art" "${AOSP_ROOT}/art/runtime" "${AOSP_ROOT}/art/libartbase"
  "${AOSP_ROOT}/art/libdexfile" "${AOSP_ROOT}/art/libdexfile/external/include"
  "${AOSP_ROOT}/art/libelffile" "${AOSP_ROOT}/art/libprofile"
  "${AOSP_ROOT}/art/libartpalette/include" "${AOSP_ROOT}/art/libnativebridge/include"
  "${AOSP_ROOT}/art/libnativeloader/include" "${AOSP_ROOT}/art/sigchainlib"
  "${AOSP_ROOT}/art/cmdline" "${AOSP_ROOT}/art/tools/cpp-define-generator"
  "${AOSP_ROOT}/art/odrefresh/include" "${AOSP_ROOT}/art/compiler/export"
  "${AOSP_ROOT}/libnativehelper/header_only_include"
  "${AOSP_ROOT}/libnativehelper/include_jni" "${AOSP_ROOT}/libnativehelper/include"
  "${AOSP_ROOT}/libnativehelper/include_platform_header_only"
  "${AOSP_ROOT}/system/libbase/include" "${AOSP_ROOT}/system/logging/liblog/include"
  "${AOSP_ROOT}/system/libziparchive/include" "${AOSP_ROOT}/system/core/libcutils/include"
  "${AOSP_ROOT}/system/core/libutils/include"
  "${AOSP_ROOT}/external/fmtlib/include" "${AOSP_ROOT}/external/lz4/lib"
  "${AOSP_ROOT}/external/cpu_features/include" "${AOSP_ROOT}/external/dlmalloc"
  "${AOSP_ROOT}/external/googletest/googletest/include" "${AOSP_ROOT}/external/tinyxml2")
find_library(LOG_LIBRARY log REQUIRED)
find_library(Z_LIBRARY z REQUIRED)

# aconfig flags, with the values of the pinned build's release configuration.
set(flag_declarations
  "${AOSP_ROOT}/art/build/flags/art-flags.aconfig"
  "${AOSP_ROOT}/art/build/flags/art-rw-flags.aconfig"
  "${AOSP_ROOT}/libcore/libcore.aconfig")
execute_process(COMMAND "${Python3_EXECUTABLE}" "${TOOLS}/gen-aconfig.py"
  --release-root "${AOSP_ROOT}/build/release" --release "${ANDROID_RELEASE}"
  --variant "${ANDROID_VARIANT}" --out "${GENERATED}" ${flag_declarations}
  COMMAND_ERROR_IS_FATAL ANY)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${flag_declarations})
add_library(art_flags STATIC "${GENERATED}/com_android_art_flags.cc"
  "${GENERATED}/com_android_art_rw_flags.cc" "${GENERATED}/com_android_libcore.cc")
target_include_directories(art_flags PUBLIC "${GENERATED}")

add_library(fmtlib STATIC "${AOSP_ROOT}/external/fmtlib/src/format.cc"
  "${AOSP_ROOT}/external/fmtlib/src/os.cc")
target_include_directories(fmtlib PUBLIC "${AOSP_ROOT}/external/fmtlib/include")

bp_sources(android_base_sources system/libbase libbase_defaults target.linux)
add_library(android_base STATIC ${android_base_sources})
target_link_libraries(android_base PUBLIC art_config fmtlib ${LOG_LIBRARY})
target_compile_definitions(android_base PRIVATE _FILE_OFFSET_BITS=64)

add_library(tinyxml2 STATIC "${AOSP_ROOT}/external/tinyxml2/tinyxml2.cpp")
target_include_directories(tinyxml2 PUBLIC "${AOSP_ROOT}/external/tinyxml2")

add_library(art_lz4 STATIC "${AOSP_ROOT}/external/lz4/lib/lz4.c"
  "${AOSP_ROOT}/external/lz4/lib/lz4hc.c" "${AOSP_ROOT}/external/lz4/lib/lz4frame.c"
  "${AOSP_ROOT}/external/lz4/lib/xxhash.c")

bp_sources(zip_sources system/libziparchive libziparchive_defaults)
add_library(ziparchive STATIC ${zip_sources})
target_include_directories(ziparchive PUBLIC
  "${AOSP_ROOT}/system/libziparchive/incfs_support/include")
target_compile_definitions(ziparchive PRIVATE ZLIB_CONST INCFS_SUPPORT_DISABLED=1
  _FILE_OFFSET_BITS=64)
target_link_libraries(ziparchive PUBLIC art_config android_base ${Z_LIBRARY})

# The palette loads the image's libartpalette-system.so, as on Android.
add_library(artpalette STATIC "${AOSP_ROOT}/art/libartpalette/apex/palette.cc")
target_link_libraries(artpalette PUBLIC art_config android_base ${CMAKE_DL_LIBS})

bp_sources(base_sources art/libartbase libartbase_defaults target.not_windows)
art_enum_source(base_enums art/libartbase art_libartbase_operator_srcs)
add_library(artbase STATIC ${base_sources} ${base_enums})
target_link_libraries(artbase PUBLIC art_config art_flags android_base ziparchive
  artpalette tinyxml2)

bp_sources(dex_sources art/libdexfile libdexfile_defaults target.not_windows)
art_enum_source(dex_enums art/libdexfile dexfile_operator_srcs)
add_library(dexfile STATIC ${dex_sources} ${dex_enums})
target_link_libraries(dexfile PUBLIC artbase)

bp_sources(profile_sources art/libprofile libprofile_defaults)
add_library(artprofile STATIC ${profile_sources})
target_link_libraries(artprofile PUBLIC dexfile)

bp_sources(lzma_sources external/lzma liblzma)
add_library(art_lzma STATIC ${lzma_sources})
target_compile_definitions(art_lzma PUBLIC Z7_ST)
target_include_directories(art_lzma PUBLIC "${AOSP_ROOT}/external/lzma/C")
bp_sources(elf_sources art/libelffile libelffile-defaults)
add_library(artelf STATIC ${elf_sources})
target_link_libraries(artelf PUBLIC artbase art_lzma)

bp_sources(native_bridge_sources art/libnativebridge libnativebridge)
add_library(nativebridge STATIC ${native_bridge_sources})
target_link_libraries(nativebridge PUBLIC art_config android_base)
bp_sources(native_loader_sources art/libnativeloader libnativeloader-defaults)
add_library(nativeloader STATIC ${native_loader_sources})
target_link_libraries(nativeloader PUBLIC art_config android_base nativebridge)

# Built only to link against: at run time libart uses the image's
# libnativehelper.so and libsigchain.so, which dalvikvm has already loaded.
bp_sources(native_helper_sources libnativehelper libnativehelper)
bp_sources(native_helper_any_vm_sources libnativehelper libnativehelper_any_vm)
add_library(nativehelper SHARED ${native_helper_sources} ${native_helper_any_vm_sources})
target_link_libraries(nativehelper PUBLIC art_config PRIVATE ${LOG_LIBRARY} ${CMAKE_DL_LIBS})
target_include_directories(nativehelper PUBLIC "${AOSP_ROOT}/libnativehelper/include_platform")
add_library(async_safe STATIC "${AOSP_ROOT}/bionic/libc/async_safe/async_safe_log.cpp")
target_include_directories(async_safe PUBLIC "${AOSP_ROOT}/bionic/libc/async_safe/include"
  PRIVATE "${AOSP_ROOT}/bionic/libc")
add_library(sigchain SHARED "${AOSP_ROOT}/art/sigchainlib/sigchain.cc")
target_link_libraries(sigchain PRIVATE art_config async_safe ${LOG_LIBRARY} ${CMAKE_DL_LIBS})

# Target-ABI constants for the assembly, from compiling asm_defines.cc to
# assembly rather than running a generator.
add_library(art_asm_layout OBJECT "${AOSP_ROOT}/art/tools/cpp-define-generator/asm_defines.cc")
target_link_libraries(art_asm_layout PRIVATE art_config)
target_compile_options(art_asm_layout PRIVATE -S)
add_custom_command(OUTPUT "${GENERATED}/asm_defines.h"
  COMMAND "${Python3_EXECUTABLE}" "${TOOLS}/run_generator.py"
    "${GENERATED}/asm_defines.h" "${Python3_EXECUTABLE}"
    "${AOSP_ROOT}/art/tools/cpp-define-generator/make_header.py" $<TARGET_OBJECTS:art_asm_layout>
  DEPENDS art_asm_layout $<TARGET_OBJECTS:art_asm_layout> VERBATIM COMMAND_EXPAND_LISTS)
add_custom_target(art_asm_header DEPENDS "${GENERATED}/asm_defines.h")

# nterp's handlers, generated from their templates as upstream does.
set(mterp "${AOSP_ROOT}/art/runtime/interpreter/mterp")
file(GLOB mterp_templates "${mterp}/arm64ng/*.S")
add_custom_command(OUTPUT "${GENERATED}/mterp/mterp_arm64ng.S"
  COMMAND "${CMAKE_COMMAND}" -E make_directory "${GENERATED}/mterp"
  COMMAND "${Python3_EXECUTABLE}" "${mterp}/gen_mterp.py"
    "${GENERATED}/mterp/mterp_arm64ng.S" ${mterp_templates}
  DEPENDS "${mterp}/gen_mterp.py" "${mterp}/common/gen_setup.py" ${mterp_templates}
    "${AOSP_ROOT}/art/libdexfile/dex/dex_instruction_list.h"
  VERBATIM)

bp_sources(runtime_sources art/runtime libart-runtime_common_defaults target.host arch.arm64)
list(FILTER runtime_sources EXCLUDE REGEX "^:")
art_enum_source(runtime_enums art/runtime art_operator_srcs)
add_library(art_runtime_objects OBJECT ${runtime_sources} ${runtime_enums}
  "${GENERATED}/mterp/mterp_arm64ng.S" "${AOSP_ROOT}/art/odrefresh/odr_statslog_host.cc"
  # dex2oat gets this operator from the optimizing compiler instead.
  "${DARWIN}/platform/intrinsics_names.cc" "${PROJECT_SOURCE_DIR}/platform/android_hooks.cc")
add_dependencies(art_runtime_objects art_asm_header)
# Where a host build finds llvm-addr2line for native stack dumps, which have
# no frames here.
target_compile_definitions(art_runtime_objects PRIVATE ART_CLANG_PATH="prebuilts/clang/host"
  BUILDING_LIBART)
# As upstream: Clang otherwise drops a null check that ART relies on.
target_compile_options(art_runtime_objects PRIVATE -fno-delete-null-pointer-checks)
target_link_libraries(art_runtime_objects PRIVATE art_config artprofile artelf nativeloader)

# Linked strictly, as the NDK does by default: no undefined symbols.
add_library(art_runtime SHARED $<TARGET_OBJECTS:art_runtime_objects>)
target_link_libraries(art_runtime PRIVATE art_config artprofile artelf nativeloader
  nativehelper art_lz4 sigchain ${Z_LIBRARY} ${LOG_LIBRARY} ${CMAKE_DL_LIBS})
set_target_properties(art_runtime PROPERTIES OUTPUT_NAME art)

bp_sources(openjdkjvm_sources art/openjdkjvm libopenjdkjvm_defaults)
add_library(openjdkjvm SHARED ${openjdkjvm_sources})
target_link_libraries(openjdkjvm PRIVATE art_config art_runtime android_base nativehelper)

# What goes into the image's ART APEX: ART's two libraries and the NDK's C++
# library they share.
install(TARGETS art_runtime openjdkjvm LIBRARY DESTINATION lib64)
file(GLOB cxx_shared "${CMAKE_SYSROOT}/usr/lib/aarch64-linux-android/libc++_shared.so")
install(FILES ${cxx_shared} DESTINATION lib64)

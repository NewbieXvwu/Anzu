# SPDX-License-Identifier: Apache-2.0
# Builds Android's runtime (ART) as a native Apple arm64 library from the
# sources tools/fetch-art-sources.py prepares. Source lists come from the
# pinned Android.bp files; configuration is chosen here for Darwin.
#
# Adapted from art-darwin (https://github.com/tiann/art-darwin) for Android 17.
cmake_minimum_required(VERSION 3.24)
project(anzu_art LANGUAGES C CXX ASM)
if(NOT APPLE OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "arm64|aarch64")
  message(FATAL_ERROR "ART builds for Apple arm64 only.")
endif()
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(AOSP_ROOT "${PROJECT_SOURCE_DIR}/../work/art-src" CACHE PATH
  "Sources prepared by tools/fetch-art-sources.py")
set(ANDROID_RELEASE cp4a CACHE STRING "Release configuration of the pinned build")
set(ANDROID_VARIANT userdebug CACHE STRING "Build variant of the pinned build")
set(ART_ASM_CLANG "${CMAKE_C_COMPILER}" CACHE FILEPATH
  "Clang that runs -cc1as to rewrite ART's assembly for Apple's assembler")
if(NOT EXISTS "${AOSP_ROOT}/art/runtime/runtime.cc")
  message(FATAL_ERROR "No ART sources at ${AOSP_ROOT}; run tools/fetch-art-sources.py fetch")
endif()
find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
set(GENERATED "${CMAKE_BINARY_DIR}/generated")
set(DARWIN "${PROJECT_SOURCE_DIR}/darwin")
set(TOOLS "${PROJECT_SOURCE_DIR}/tools")
include(cmake/Blueprint.cmake)
file(MAKE_DIRECTORY "${GENERATED}")

# Keep the M3 test runtime on SS. The guest image writer uses bionic's CMC.
set(ART_GC_TYPE SS CACHE STRING "Default collector for the runtime and dex2oat")
set_property(CACHE ART_GC_TYPE PROPERTY STRINGS SS CMC)
add_library(art_config INTERFACE)
target_compile_definitions(art_config INTERFACE
  ART_HEAP_BASE_RELATIVE=1 ART_DEFAULT_GC_TYPE_IS_${ART_GC_TYPE}=1 ART_USE_CXX_INTERPRETER=1
  ART_PAGE_SIZE_AGNOSTIC=1 ART_STATIC_LIBARTBASE=1
  ART_STACK_OVERFLOW_GAP_arm=16384 ART_STACK_OVERFLOW_GAP_arm64=16384
  ART_STACK_OVERFLOW_GAP_riscv64=16384 ART_STACK_OVERFLOW_GAP_x86=16384
  ART_STACK_OVERFLOW_GAP_x86_64=20480
  ART_FRAME_SIZE_LIMIT=1736 ART_BASE_ADDRESS=0x70000000
  ART_BASE_ADDRESS_MIN_DELTA=-0x1000000 ART_BASE_ADDRESS_MAX_DELTA=0x1000000
  USE_D8_DESUGAR=1 _LIBCPP_ENABLE_THREAD_SAFETY_ANNOTATIONS)
# No read barrier: leave ART_USE_READ_BARRIER undefined, since several
# upstream paths test only whether it is defined.
target_compile_options(art_config INTERFACE
  "$<$<COMPILE_LANGUAGE:CXX>:-fno-rtti;-fno-exceptions;-Wno-invalid-offsetof>"
  -fno-omit-frame-pointer)
target_include_directories(art_config INTERFACE
  "${DARWIN}/include" "${GENERATED}"
  "${AOSP_ROOT}/art" "${AOSP_ROOT}/art/runtime" "${AOSP_ROOT}/art/libartbase"
  "${AOSP_ROOT}/art/libdexfile" "${AOSP_ROOT}/art/libdexfile/external/include"
  "${AOSP_ROOT}/art/libelffile" "${AOSP_ROOT}/art/libprofile"
  "${AOSP_ROOT}/art/libartpalette/include" "${AOSP_ROOT}/art/libnativebridge/include"
  "${AOSP_ROOT}/art/libnativeloader/include" "${AOSP_ROOT}/art/sigchainlib"
  "${AOSP_ROOT}/art/cmdline" "${AOSP_ROOT}/art/tools/cpp-define-generator"
  "${AOSP_ROOT}/art/odrefresh/include" "${AOSP_ROOT}/art/compiler/export"
  # header_only_include comes first: on a case-insensitive file system
  # include/nativehelper/Utils.h would otherwise shadow utils.h.
  "${AOSP_ROOT}/libnativehelper/header_only_include"
  "${AOSP_ROOT}/libnativehelper/include_jni" "${AOSP_ROOT}/libnativehelper/include"
  "${AOSP_ROOT}/libnativehelper/include_platform_header_only"
  "${AOSP_ROOT}/system/libbase/include" "${AOSP_ROOT}/system/logging/liblog/include"
  "${AOSP_ROOT}/system/libziparchive/include" "${AOSP_ROOT}/system/core/libcutils/include"
  "${AOSP_ROOT}/system/core/libutils/include" "${AOSP_ROOT}/system/unwinding/libunwindstack/include"
  "${AOSP_ROOT}/external/fmtlib/include" "${AOSP_ROOT}/external/lz4/lib"
  "${AOSP_ROOT}/external/cpu_features/include" "${AOSP_ROOT}/external/dlmalloc"
  "${AOSP_ROOT}/external/googletest/googletest/include" "${AOSP_ROOT}/external/tinyxml2")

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

execute_process(COMMAND "${Python3_EXECUTABLE}" "${TOOLS}/prepare_bionic_headers.py"
  "${AOSP_ROOT}/bionic" "${GENERATED}" COMMAND_ERROR_IS_FATAL ANY)

include(cmake/Dependencies.cmake)

bp_sources(base_sources art/libartbase libartbase_defaults target.not_windows)
art_enum_source(base_enums art/libartbase art_libartbase_operator_srcs)
add_library(artbase STATIC ${base_sources} ${base_enums})
target_link_libraries(artbase PUBLIC art_config art_flags android_base android_log
  ziparchive artpalette art_z tinyxml2)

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
target_link_libraries(nativebridge PUBLIC art_config android_log)
bp_sources(native_loader_sources art/libnativeloader libnativeloader-defaults)
add_library(nativeloader STATIC ${native_loader_sources})
target_link_libraries(nativeloader PUBLIC art_config android_base nativebridge)

# libnativehelper is shared, as on Android, so libart and the core native
# libraries share one JNI helper state.
bp_sources(native_helper_sources libnativehelper libnativehelper)
bp_sources(native_helper_any_vm_sources libnativehelper libnativehelper_any_vm target.host)
add_library(nativehelper SHARED ${native_helper_sources} ${native_helper_any_vm_sources})
target_link_libraries(nativehelper PUBLIC art_config PRIVATE android_log)
target_include_directories(nativehelper PUBLIC "${AOSP_ROOT}/libnativehelper/include_platform")

add_library(sigchain STATIC "${AOSP_ROOT}/art/sigchainlib/sigchain.cc")
target_link_libraries(sigchain PUBLIC art_config)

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

bp_sources(runtime_sources art/runtime libart-runtime_common_defaults target.host arch.arm64)
list(FILTER runtime_sources EXCLUDE REGEX "^:")
list(FILTER runtime_sources EXCLUDE REGEX "\\.S$")
list(FILTER runtime_sources EXCLUDE REGEX "/exec_utils\\.cc$")
art_enum_source(runtime_enums art/runtime art_operator_srcs)
add_library(art_runtime_cpp OBJECT ${runtime_sources} ${runtime_enums}
  "${DARWIN}/platform/exec_utils_darwin.cc" "${DARWIN}/platform/odr_statslog_darwin.cc")
add_dependencies(art_runtime_cpp art_asm_header)
target_link_libraries(art_runtime_cpp PRIVATE art_config artprofile artelf nativeloader)
# dex2oat gets this operator from the optimizing compiler instead.
add_library(art_runtime_intrinsic_names OBJECT "${DARWIN}/platform/intrinsics_names.cc")
target_link_libraries(art_runtime_intrinsic_names PRIVATE art_config)

add_library(art_darwin_platform STATIC "${DARWIN}/platform/futex_darwin.cc"
  "${DARWIN}/platform/thread_niceness_darwin.cc")
target_include_directories(art_darwin_platform PUBLIC "${DARWIN}/include")

# ELF-style upstream assembly, expanded by Clang's assembler and respelled
# for Mach-O.
set(apple_asm)
function(art_apple_asm stem source)
  set(output "${GENERATED}/apple-asm/${stem}.S")
  add_custom_command(OUTPUT "${output}"
    COMMAND "${Python3_EXECUTABLE}" "${TOOLS}/prepare_apple_asm.py"
      --clang "${ART_ASM_CLANG}"
      --source "${source}" --output "${output}"
      --define ART_HEAP_BASE_RELATIVE=1 --define ART_DEFAULT_GC_TYPE_IS_${ART_GC_TYPE}=1
      --define ART_USE_CXX_INTERPRETER=1 --define ART_PAGE_SIZE_AGNOSTIC=1
      "--define=$<$<NOT:$<CONFIG:Debug>>:NDEBUG>"
      --include "${GENERATED}" --include "${AOSP_ROOT}/art/runtime"
      --include "${AOSP_ROOT}/art/libartbase"
    DEPENDS art_asm_header "${source}"
      "${AOSP_ROOT}/art/runtime/arch/arm64/asm_support_arm64.S"
      "${AOSP_ROOT}/art/runtime/arch/arm64/asm_support_arm64.h"
      "${GENERATED}/asm_defines.h" "${TOOLS}/prepare_apple_asm.py"
    VERBATIM)
  set(apple_asm ${apple_asm} "${output}" PARENT_SCOPE)
endfunction()
foreach(stem quick_entrypoints_arm64 jni_entrypoints_arm64 native_entrypoints_arm64 memcmp16_arm64)
  art_apple_asm(${stem} "${AOSP_ROOT}/art/runtime/arch/arm64/${stem}.S")
endforeach()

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
art_apple_asm(mterp_arm64ng "${GENERATED}/mterp/mterp_arm64ng.S")
add_library(art_runtime_asm OBJECT ${apple_asm})

# Linked strictly: never -undefined dynamic_lookup, which would hide missing
# runtime pieces until a call reaches them.
add_library(art_runtime SHARED
  $<TARGET_OBJECTS:art_runtime_cpp> $<TARGET_OBJECTS:art_runtime_asm>
  $<TARGET_OBJECTS:art_runtime_intrinsic_names>)
target_link_libraries(art_runtime PRIVATE art_config artprofile artelf nativeloader
  nativehelper art_darwin_platform art_lz4 sigchain)
set_target_properties(art_runtime PROPERTIES OUTPUT_NAME art)
# Weak references that stay null on Darwin: HWASan's hooks and libdl's
# android_handle_signal.
target_link_options(art_runtime PRIVATE "LINKER:-U,___hwasan_tag_pointer"
  "LINKER:-U,___hwasan_handle_longjmp" "LINKER:-U,_android_handle_signal")

include(cmake/CoreNative.cmake)
include(cmake/Dex2oat.cmake)

# Upstream dalvikvm: loads libart through JniInvocation (-XXlib:) and runs a
# class's main method.
add_executable(dalvikvm "${AOSP_ROOT}/art/dalvikvm/dalvikvm.cc")
target_link_libraries(dalvikvm PRIVATE art_config nativehelper)
add_dependencies(dalvikvm art_runtime icuuc icui18n icu icu_jni crypto expat androidio
  javacore openjdkjvm openjdk)

enable_testing()
add_executable(art-platform-test "${DARWIN}/tests/platform_test.cc" "${DARWIN}/platform/futex_darwin.cc")
target_compile_definitions(art-platform-test PRIVATE ART_APPLE_FUTEX_TESTING=1)
target_include_directories(art-platform-test PRIVATE "${DARWIN}/include")
add_test(NAME darwin-platform COMMAND art-platform-test)
add_executable(art-native-abi-test "${DARWIN}/tests/native_call_test.cc" "${DARWIN}/tests/native_call_arm64.S")
target_include_directories(art-native-abi-test PRIVATE "${DARWIN}/include")
add_test(NAME darwin-native-call-abi COMMAND art-native-abi-test)
add_executable(art-heap-window-test "${DARWIN}/tests/heap_window_test.cc")
target_link_libraries(art-heap-window-test PRIVATE artbase)
add_test(NAME darwin-heap-window COMMAND art-heap-window-test)
add_executable(art-load-test "${DARWIN}/tests/load_art_test.cc")
target_include_directories(art-load-test PRIVATE "${AOSP_ROOT}/libnativehelper/include_jni")
add_dependencies(art-load-test art_runtime)
add_test(NAME darwin-art-load COMMAND art-load-test $<TARGET_FILE:art_runtime>)
set_tests_properties(darwin-platform darwin-native-call-abi darwin-heap-window darwin-art-load
  PROPERTIES TIMEOUT 30)

# Java programs on the image's boot classpath, in the switch interpreter and in
# nterp. Each skips without an unpacked image (ANZU_IMAGE_ROOTFS), a JDK or d8.
# The tests named -image start from a boot image without compiled code that
# the Darwin dex2oat makes from those jars.
set(boot_image "${CMAKE_CURRENT_BINARY_DIR}/boot-image")
add_test(NAME darwin-dex2oat-boot-image
  COMMAND "${Python3_EXECUTABLE}" "${DARWIN}/tests/make_boot_image.py"
    --dex2oat $<TARGET_FILE:dex2oat> --out "${boot_image}")
set_tests_properties(darwin-dex2oat-boot-image PROPERTIES TIMEOUT 900 SKIP_RETURN_CODE 77
  FIXTURES_SETUP boot_image)

foreach(program Hello Opcodes)
  foreach(interpreter switch nterp)
    foreach(start jars image)
      set(test "darwin-dalvikvm-${program}-${interpreter}")
      set(image_args)
      if(start STREQUAL "image")
        set(test "${test}-image")
        set(image_args --image "${boot_image}/boot.art")
      endif()
      string(TOLOWER "${test}" test)
      add_test(NAME ${test}
        COMMAND "${Python3_EXECUTABLE}" "${DARWIN}/tests/run_dalvikvm.py"
          --dalvikvm $<TARGET_FILE:dalvikvm> --libart $<TARGET_FILE:art_runtime>
          --lib-dir $<TARGET_FILE_DIR:art_runtime> --interpreter ${interpreter}
          --source "${DARWIN}/tests/java/${program}.java"
          --work "${CMAKE_CURRENT_BINARY_DIR}/${test}" ${image_args})
      set_tests_properties(${test} PROPERTIES TIMEOUT 180 SKIP_RETURN_CODE 77)
      if(start STREQUAL "image")
        set_tests_properties(${test} PROPERTIES FIXTURES_REQUIRED boot_image)
      endif()
    endforeach()
  endforeach()
endforeach()

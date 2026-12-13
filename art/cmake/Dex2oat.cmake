# SPDX-License-Identifier: Apache-2.0
# dex2oat, with the arm64 backend only, for generating boot images on the
# host. It links the runtime's own objects, as upstream's static host dex2oat
# does, so there is one copy of the runtime's globals.

file(GLOB vixl_sources "${AOSP_ROOT}/external/vixl/src/*.cc"
  "${AOSP_ROOT}/external/vixl/src/aarch64/*.cc")
add_library(vixl STATIC ${vixl_sources})
target_include_directories(vixl PUBLIC "${AOSP_ROOT}/external/vixl/src")
target_compile_definitions(vixl PUBLIC VIXL_INCLUDE_TARGET_A64 VIXL_CODE_BUFFER_MALLOC
  VIXL_GENERATE_SIMULATOR_INSTRUCTIONS_VALUE=0)
target_compile_definitions(vixl PRIVATE VIXL_INCLUDE_SIMULATOR_AARCH64)
target_compile_options(vixl PRIVATE -fvisibility=hidden -Wno-missing-noreturn)

add_library(art_codegen_arm64 INTERFACE)
target_compile_definitions(art_codegen_arm64 INTERFACE ART_ENABLE_CODEGEN_arm64=1)
target_include_directories(art_codegen_arm64 INTERFACE
  "${AOSP_ROOT}/art/compiler" "${AOSP_ROOT}/art/dex2oat" "${AOSP_ROOT}/art/disassembler")

# The compiler's graph visualiser links the disassembler directly in a static
# dex2oat.
bp_sources(disassembler_sources art/disassembler libart-disassembler-defaults codegen.arm64)
add_library(art_disassembler STATIC ${disassembler_sources})
target_link_libraries(art_disassembler PUBLIC art_config art_codegen_arm64 vixl)

bp_sources(compiler_sources art/compiler libart-compiler-defaults codegen.arm64)
list(FILTER compiler_sources EXCLUDE REGEX "^:")
# arm64 shares these with the 32-bit backend, which Android.bp lists them under.
list(APPEND compiler_sources
  ${AOSP_ROOT}/art/compiler/optimizing/instruction_simplifier_shared.cc
  ${AOSP_ROOT}/art/compiler/optimizing/nodes_shared.cc)
art_enum_source(compiler_enums art/compiler art_compiler_operator_srcs)
add_library(art_compiler STATIC ${compiler_sources} ${compiler_enums})
add_dependencies(art_compiler art_asm_header)
target_link_libraries(art_compiler PUBLIC art_config art_codegen_arm64 art_disassembler vixl
  artprofile artelf)

bp_sources(dex2oat_lib_sources art/dex2oat libart-dex2oat-defaults codegen.arm64)
list(FILTER dex2oat_lib_sources EXCLUDE REGEX "^:")
list(APPEND dex2oat_lib_sources ${AOSP_ROOT}/art/dex2oat/linker/arm/relative_patcher_arm_base.cc)
art_enum_source(dex2oat_enums art/dex2oat art_dex2oat_operator_srcs)
add_library(art_dex2oat STATIC ${dex2oat_lib_sources} ${dex2oat_enums})
add_dependencies(art_dex2oat art_asm_header)
target_link_libraries(art_dex2oat PUBLIC art_config art_codegen_arm64 art_compiler crypto)

bp_sources(dex2oat_sources art/dex2oat dex2oat-defaults)
add_executable(dex2oat ${dex2oat_sources}
  $<TARGET_OBJECTS:art_runtime_cpp> $<TARGET_OBJECTS:art_runtime_asm>)
target_link_libraries(dex2oat PRIVATE art_config art_codegen_arm64 art_dex2oat art_compiler
  artprofile artelf nativeloader nativehelper art_darwin_platform art_lz4 sigchain crypto)
target_link_options(dex2oat PRIVATE "LINKER:-U,___hwasan_tag_pointer"
  "LINKER:-U,___hwasan_handle_longjmp" "LINKER:-U,_android_handle_signal")

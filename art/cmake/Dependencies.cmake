# SPDX-License-Identifier: Apache-2.0
# The Android libraries ART links against, built from the pinned sources.
# Adapted from art-darwin (https://github.com/tiann/art-darwin).

bp_sources(log_sources system/logging/liblog liblog.defaults target.not_windows)
add_library(android_log STATIC ${log_sources})
target_link_libraries(android_log PUBLIC art_config)
target_compile_definitions(android_log PRIVATE LIBLOG_LOG_TAG=1006
  SNET_EVENT_LOG_TAG=1397638484 ANDROID_DEBUGGABLE=0)

add_library(fmtlib STATIC "${AOSP_ROOT}/external/fmtlib/src/format.cc"
  "${AOSP_ROOT}/external/fmtlib/src/os.cc")
target_include_directories(fmtlib PUBLIC "${AOSP_ROOT}/external/fmtlib/include")

bp_sources(android_base_sources system/libbase libbase_defaults target.darwin)
add_library(android_base STATIC ${android_base_sources})
target_link_libraries(android_base PUBLIC art_config android_log fmtlib)
target_compile_definitions(android_base PRIVATE _FILE_OFFSET_BITS=64)

bp_sources(z_sources external/zlib libz_stable)
add_library(art_z STATIC ${z_sources})
target_include_directories(art_z PUBLIC "${AOSP_ROOT}/external/zlib")
target_compile_definitions(art_z PRIVATE HAVE_HIDDEN ZLIB_CONST CHROMIUM_ZLIB_NO_CASTAGNOLI
  ADLER32_SIMD_NEON DEFLATE_SLIDE_HASH_NEON INFLATE_CHUNK_SIMD_NEON CRC32_ARMV8_CRC32
  DEFLATE_CHUNK_WRITE_64LE INFLATE_CHUNK_READ_64LE ARMV8_OS_MACOS)
target_compile_options(art_z PRIVATE -Wno-deprecated-non-prototype)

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
target_link_libraries(ziparchive PUBLIC art_config android_base android_log art_z)

# Thread priorities through Mach; optional Android services report unsupported.
add_library(artpalette STATIC "${DARWIN}/platform/palette_darwin.cc")
target_include_directories(artpalette PRIVATE "${AOSP_ROOT}/art/libartpalette/system")
target_link_libraries(artpalette PUBLIC art_config android_base art_darwin_platform)

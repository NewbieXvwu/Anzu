#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build the pinned gfxstream host renderer (libgfxstream_backend.dylib, Vulkan
# decoder only) for arm64 macOS against MoltenVK, plus the headless smoke binary.
#
# Build layout and caching env vars (all optional):
#   GFX_SRC_DIR        where pinned sources are fetched (default: work/gfx-src)
#   GFX_DOWNLOAD_CACHE archive download cache (default: work/gfx-downloads)
#   GFX_BUILD_DIR      CMake/Meson build directory (default: build/gfx)
#   GFX_PREFIX         staged install prefix (default: <GFX_BUILD_DIR>/prefix)
#   MACOSX_DEPLOYMENT_TARGET (default: 13.0)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SRC_DIR="${GFX_SRC_DIR:-$REPO/work/gfx-src}"
DL_CACHE="${GFX_DOWNLOAD_CACHE:-$REPO/work/gfx-downloads}"
BUILD_DIR="${GFX_BUILD_DIR:-$REPO/build/gfx}"
PREFIX="${GFX_PREFIX:-$BUILD_DIR/prefix}"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "gfx/build.sh targets arm64 macOS (host is $(uname -s))" >&2
  exit 1
fi

START_TS="$(date +%s)"

python3 "$REPO/gfx/fetch.py" --out "$SRC_DIR" --download-cache "$DL_CACHE"

mkdir -p "$BUILD_DIR" "$PREFIX/lib" "$PREFIX/share/licenses"

CMAKE_CCACHE=()
if command -v ccache >/dev/null 2>&1; then
  CMAKE_CCACHE+=(
    -DCMAKE_C_COMPILER_LAUNCHER=ccache
    -DCMAKE_CXX_COMPILER_LAUNCHER=ccache
    -DCMAKE_OBJC_COMPILER_LAUNCHER=ccache
    -DCMAKE_OBJCXX_COMPILER_LAUNCHER=ccache
  )
fi

JOBS="$(sysctl -n hw.logicalcpu 2>/dev/null || echo 4)"

echo "==> Building aemu (static libs + pkg-config)"
cmake -S "$SRC_DIR/aemu" -B "$BUILD_DIR/aemu" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DCMAKE_OSX_ARCHITECTURES=arm64 \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET" \
  -DAEMU_COMMON_GEN_PKGCONFIG=ON \
  -DAEMU_COMMON_BUILD_CONFIG=gfxstream \
  -DENABLE_VKCEREAL_TESTS=OFF \
  -DBUILD_SHARED_LIBS=OFF \
  "${CMAKE_CCACHE[@]}"
cmake --build "$BUILD_DIR/aemu" -j "$JOBS"
cmake --install "$BUILD_DIR/aemu"

echo "==> Building gfxstream host renderer (Vulkan decoder only, shared dylib)"
export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig"
export PKG_CONFIG_LIBDIR="$PREFIX/lib/pkgconfig"

MESON_FLAGS=(
  --prefix="$PREFIX"
  --buildtype=release
  -Db_ndebug=true
  -Ddefault_library=shared
  -Dgfxstream-build=host
  -Ddecoders=vulkan
  -Dlog-level=info
)

# Explicitly select ccache (or raw clang) for Meson so it does not auto-wrap
# compilers with a host sccache daemon that may run under a different user on
# self-hosted macOS runners and fail with EACCES writing .o.d files.
if command -v ccache >/dev/null 2>&1; then
  MESON_COMPILER_ENV=(
    CC="ccache cc"
    CXX="ccache c++"
    OBJC="ccache clang"
    OBJCXX="ccache clang++"
  )
else
  MESON_COMPILER_ENV=(
    CC="${CC:-cc}"
    CXX="${CXX:-c++}"
    OBJC="${OBJC:-clang}"
    OBJCXX="${OBJCXX:-clang++}"
  )
fi

if [ -f "$BUILD_DIR/gfxstream/build.ninja" ] && grep -q 'sccache' "$BUILD_DIR/gfxstream/build.ninja"; then
  rm -rf "$BUILD_DIR/gfxstream"
fi

if [ ! -f "$BUILD_DIR/gfxstream/build.ninja" ]; then
  rm -rf "$BUILD_DIR/gfxstream"
  env "${MESON_COMPILER_ENV[@]}" meson setup "$BUILD_DIR/gfxstream" "$SRC_DIR/gfxstream" "${MESON_FLAGS[@]}"
else
  env "${MESON_COMPILER_ENV[@]}" meson configure "$BUILD_DIR/gfxstream" "${MESON_FLAGS[@]}" || {
    rm -rf "$BUILD_DIR/gfxstream"
    env "${MESON_COMPILER_ENV[@]}" meson setup "$BUILD_DIR/gfxstream" "$SRC_DIR/gfxstream" "${MESON_FLAGS[@]}"
  }
fi
meson compile -C "$BUILD_DIR/gfxstream" -j "$JOBS"
meson install -C "$BUILD_DIR/gfxstream"

# Normalise the installed dylib name and install_name so callers (and #201) can
# load libgfxstream_backend.dylib via @rpath regardless of build directory.
GFX_DYLIB="$PREFIX/lib/libgfxstream_backend.dylib"
if [ ! -e "$GFX_DYLIB" ]; then
  echo "expected $GFX_DYLIB was not produced" >&2
  ls -la "$PREFIX/lib" >&2
  exit 1
fi
REAL_DYLIB="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$GFX_DYLIB")"
install_name_tool -id "@rpath/libgfxstream_backend.dylib" "$REAL_DYLIB"
if [ "$REAL_DYLIB" != "$GFX_DYLIB" ]; then
  rm -f "$GFX_DYLIB"
  cp -p "$REAL_DYLIB" "$GFX_DYLIB"
fi

echo "==> Staging MoltenVK and Apache-2.0 notices"
MVK_ROOT="$SRC_DIR/moltenvk/MoltenVK"
cp -p "$MVK_ROOT/MoltenVK/dynamic/dylib/macOS/libMoltenVK.dylib" "$PREFIX/lib/"
cp -p "$MVK_ROOT/MoltenVK/dynamic/dylib/macOS/MoltenVK_icd.json" "$PREFIX/lib/"
cp -p "$MVK_ROOT/LICENSE" "$PREFIX/share/licenses/LICENSE.MoltenVK"
for comp in gfxstream aemu; do
  if [ -f "$SRC_DIR/$comp/LICENSE" ]; then
    cp -p "$SRC_DIR/$comp/LICENSE" "$PREFIX/share/licenses/LICENSE.$comp"
  fi
done

echo "==> Building gfx/smoke/smoke.c"
cc -std=c11 -Wall -Wextra -Werror -O2 \
  -I"$PREFIX/include" \
  -I"$MVK_ROOT/MoltenVK/include" \
  "$REPO/gfx/smoke/smoke.c" \
  -o "$BUILD_DIR/gfx-smoke"

END_TS="$(date +%s)"
ELAPSED="$((END_TS - START_TS))"
echo "==> Build finished in ${ELAPSED}s"
echo "    dylib: $GFX_DYLIB"
echo "    mvk:   $PREFIX/lib/libMoltenVK.dylib"
echo "    smoke: $BUILD_DIR/gfx-smoke"

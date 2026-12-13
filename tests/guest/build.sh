#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the guest test programs into OUT (default: target/guest).
#   tests/guest/build.sh [OUT]
# CLANG names a clang that can target aarch64 Linux and link with lld
# (the NDK's works; so does a distribution clang with lld).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-target/guest}
cc=${CLANG:-clang}
mkdir -p "$out"
"$cc" --target=aarch64-linux-gnu -O2 -ffreestanding -fno-stack-protector \
    -nostdlib -static -fuse-ld=lld -Wall -Werror \
    -Wl,--image-base=0x6000000000 -Wl,-z,max-page-size=16384 \
    "$here/start.S" "$here/hello.c" -o "$out/hello"
echo "built $out/hello"

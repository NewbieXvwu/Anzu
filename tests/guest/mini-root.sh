#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copies what a dynamically linked bionic program needs out of an unpacked
# system image (tools/fetch-system-image.py) into a small guest root.
#   tests/guest/mini-root.sh ROOTFS OUT
# Nothing under OUT may be committed: the image is not redistributable.
set -eu
src=$1
out=$2
mkdir -p "$out/apex" "$out/system/bin" "$out/system/lib64" "$out/data/local/tmp"
cp -a "$src/apex/com.android.runtime" "$out/apex/"
cp -a "$src/system/bin/linker64" "$out/system/bin/"
for lib in ld-android libc libdl libdl_android libm; do
    cp -a "$src/system/lib64/$lib.so" "$out/system/lib64/"
done
echo "$out: $(du -sh "$out" | cut -f1)"

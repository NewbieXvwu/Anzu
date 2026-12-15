#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs the image's dalvikvm64 on a guest root made by mini-root.sh and
# art-root.py, with DEX's Hello class, the switch interpreter and no boot
# image, and checks what it prints.
#   tests/guest/check-art.sh [--libs DIR] ANZU DEX ROOT
#   tests/guest/check-art.sh [--libs DIR] [--image DIR] --native DEX ROOT
# --libs copies DIR's libraries over the ART APEX's own, as for the bionic
# build of art/bionic. ANZU runs the root translated on an Apple host;
# --native runs it in a chroot on a Linux arm64 host as the reference, with
# strace when it is installed. Output goes to art.out, art.err and, natively,
# art.strace beside DEX.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
libs_dir=
if [ "$1" = --libs ]; then
    libs_dir=$(cd "$2" && pwd)
    shift 2
fi
boot_dir=
image=/data/none/boot.art
if [ "$1" = --image ]; then
    boot_dir=$(cd "$2" && pwd)
    image=/data/boot/boot.art
    shift 2
fi
anzu=
if [ "$1" != --native ]; then
    anzu=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
fi
dex=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
root=$(cd "$3" && pwd)
dir=$(dirname "$dex")
if [ -n "$boot_dir" ]; then
    mkdir -p "$root/data/boot/arm64"
    for ext in art oat vdex; do
        cp "$boot_dir/boot.$ext" "$root/data/boot/arm64/"
    done
fi
cp "$dex" "$root/data/local/tmp/hello.dex"
if [ -n "$libs_dir" ]; then
    for lib in "$libs_dir"/*.so; do
        echo "using $(basename "$lib") from $libs_dir"
        cp "$lib" "$root/apex/com.android.art/lib64/"
    done
fi
a=/apex/com.android.art/javalib
jars=$a/core-oj.jar:$a/core-libart.jar:$a/okhttp.jar:$a/bouncycastle.jar:$a/apache-xml.jar
jars=$jars:/apex/com.android.i18n/javalib/core-icu4j.jar:/apex/com.android.conscrypt/javalib/conscrypt.jar
libs=/apex/com.android.art/lib64:/apex/com.android.i18n/lib64:/apex/com.android.conscrypt/lib64
libs=$libs:/apex/com.android.os.statsd/lib64:/system/lib64
script="export ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_ART_ROOT=/apex/com.android.art"
script="$script ANDROID_I18N_ROOT=/apex/com.android.i18n ANDROID_TZDATA_ROOT=/apex/com.android.tzdata"
script="$script LD_LIBRARY_PATH=$libs"
script="$script; exec /apex/com.android.art/bin/dalvikvm64 -Xbootclasspath:$jars"
script="$script -Ximage:$image -Xnoimage-dex2oat -Xint -Xusejit:false"
script="$script -Xms16m -Xmx128m -cp /data/local/tmp/hello.dex Hello"
status=0
if [ -n "$anzu" ]; then
    out=$dir/art-translated
    rm -rf "$out"
    "$anzu" translate --tree "$root" -o "$out"
    find "$out/image" -name '*.anzu' -exec codesign -s - -f {} +
    ANZU_STRACE=1 "$here/timeout.pl" 120 "$anzu" run --root "$root" --translated "$out" \
        /system/bin/sh -c "$script" > "$dir/art.out" 2> "$dir/art.err" < /dev/null || status=$?
else
    mkdir -p "$root/dev" "$root/proc"
    sudo mount --bind /dev "$root/dev"
    sudo mount -t proc proc "$root/proc"
    trace=
    if command -v strace > /dev/null; then
        trace="strace -f -qq -o $dir/art.strace"
    fi
    sudo timeout 120 $trace chroot "$root" /system/bin/sh -c "$script" \
        > "$dir/art.out" 2> "$dir/art.err" < /dev/null || status=$?
    sudo umount "$root/proc" "$root/dev"
fi
echo "dalvikvm64 exited $status"
cat "$dir/art.out"
grep -v '^anzu: ' "$dir/art.err" | tail -n 60 || true
if [ -n "$anzu" ]; then
    echo "last system calls:"
    grep '^anzu: ' "$dir/art.err" | tail -n 60 || true
elif [ -f "$dir/art.strace" ]; then
    echo "system calls: $(wc -l < "$dir/art.strace")"
    tail -n 60 "$dir/art.strace"
fi
if [ -n "$boot_dir" ] && grep -Eq 'Attempting to fall back to imageless|Could not create image space' "$dir/art.err"; then
    echo "ART rejected $image" >&2
    exit 1
fi
expected="Hello from ART on Linux: 2 3 5 7 11 13 17 19 23 29"
[ "$status" = 0 ] && [ "$(cat "$dir/art.out")" = "$expected" ]

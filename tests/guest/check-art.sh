#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs the image's own dalvikvm64 translated on an Apple host, on a guest
# root made by mini-root.sh and art-root.py: translates and signs the root,
# then runs DEX's Hello class with the switch interpreter and no boot image.
#   tests/guest/check-art.sh ANZU DEX ROOT
# Output goes to art.out and art.err beside DEX.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
anzu=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
dex=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
root=$(cd "$3" && pwd)
dir=$(dirname "$dex")
cp "$dex" "$root/data/local/tmp/hello.dex"
out=$dir/art-translated
rm -rf "$out"
"$anzu" translate --tree "$root" -o "$out"
find "$out/image" -name '*.anzu' -exec codesign -s - -f {} +
a=/apex/com.android.art/javalib
jars=$a/core-oj.jar:$a/core-libart.jar:$a/okhttp.jar:$a/bouncycastle.jar:$a/apache-xml.jar
jars=$jars:/apex/com.android.i18n/javalib/core-icu4j.jar:/apex/com.android.conscrypt/javalib/conscrypt.jar
libs=/apex/com.android.art/lib64:/apex/com.android.i18n/lib64:/apex/com.android.conscrypt/lib64
libs=$libs:/apex/com.android.os.statsd/lib64:/system/lib64
script="export ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_ART_ROOT=/apex/com.android.art"
script="$script ANDROID_I18N_ROOT=/apex/com.android.i18n LD_LIBRARY_PATH=$libs"
script="$script; exec /apex/com.android.art/bin/dalvikvm64 -Xbootclasspath:$jars"
script="$script -Ximage:/data/none/boot.art -Xnoimage-dex2oat -Xint -Xusejit:false"
script="$script -Xms16m -Xmx128m -cp /data/local/tmp/hello.dex Hello"
status=0
ANZU_STRACE=1 "$here/timeout.pl" 120 "$anzu" run --root "$root" --translated "$out" \
    /system/bin/sh -c "$script" > "$dir/art.out" 2> "$dir/art.err" < /dev/null || status=$?
echo "dalvikvm64 exited $status"
cat "$dir/art.out"
grep -v '^anzu: ' "$dir/art.err" | tail -n 60 || true
echo "last system calls:"
grep '^anzu: ' "$dir/art.err" | tail -n 60 || true
expected="Hello from ART on Linux: 2 3 5 7 11 13 17 19 23 29"
[ "$status" = 0 ] && [ "$(cat "$dir/art.out")" = "$expected" ]

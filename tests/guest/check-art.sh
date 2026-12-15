#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs the image's dalvikvm64 or app_process64 on a guest root made by
# mini-root.sh and art-root.py, with DEX's Hello (or --app-process MAIN)
# class, the switch interpreter and no boot image (or --image DIR), and checks
# what it prints.
#   tests/guest/check-art.sh [--libs DIR] [--image DIR] [--app-process MAIN] [--anzu BIN] ANZU DEX ROOT
#   tests/guest/check-art.sh [--libs DIR] [--image DIR] [--app-process MAIN] [--anzu BIN] --native DEX ROOT
# --libs copies DIR's libraries over the ART APEX's own, as for the bionic
# build of art/bionic. --app-process runs /system/bin/app_process64 /system/bin
# MAIN with BOOTCLASSPATH from bootclasspath.pb and VM options via
# /dev/__properties__ (built by ANZU props). ANZU runs the root translated on
# an Apple host; --native runs it in a chroot on a Linux arm64 host as the
# reference, with strace when it is installed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
libs_dir=
boot_dir=
image=/data/none/boot.art
app_process=
anzu_bin=
while [ $# -gt 0 ]; do
    case "$1" in
        --libs)
            libs_dir=$(cd "$2" && pwd)
            shift 2
            ;;
        --image)
            boot_dir=$(cd "$2" && pwd)
            image=/data/boot/boot.art
            shift 2
            ;;
        --app-process)
            app_process=$2
            shift 2
            ;;
        --anzu)
            anzu_bin=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
            shift 2
            ;;
        --)
            shift
            break
            ;;
        --native)
            break
            ;;
        -*)
            echo "unknown option: $1" >&2
            exit 2
            ;;
        *)
            break
            ;;
    esac
done
anzu=
if [ "$1" != --native ]; then
    anzu=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
    [ -n "$anzu_bin" ] || anzu_bin=$anzu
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
dex_name=$(basename "$dex")
cp "$dex" "$root/data/local/tmp/$dex_name"
if [ -n "$libs_dir" ]; then
    for lib in "$libs_dir"/*.so; do
        echo "using $(basename "$lib") from $libs_dir"
        cp "$lib" "$root/apex/com.android.art/lib64/"
    done
fi
libs=/apex/com.android.art/lib64:/apex/com.android.i18n/lib64:/apex/com.android.conscrypt/lib64
# The tethering APEX last: it only has to provide what libandroid.so needs,
# not its own copies of libc++, libbase and libcrypto.
libs=$libs:/apex/com.android.os.statsd/lib64:/system/lib64:/apex/com.android.tethering/lib64
script="export ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_ART_ROOT=/apex/com.android.art"
script="$script ANDROID_I18N_ROOT=/apex/com.android.i18n ANDROID_TZDATA_ROOT=/apex/com.android.tzdata"
script="$script LD_LIBRARY_PATH=$libs"
tmp_stage=
mounted_native=0
cleanup() {
    if [ "$mounted_native" -eq 1 ]; then
        sudo umount -R "$root/proc" "$root/dev" 2>/dev/null || true
    fi
    if [ -n "$tmp_stage" ]; then
        rm -rf "$tmp_stage"
    fi
}
trap cleanup EXIT INT TERM

if [ -n "$app_process" ]; then
    if [ -z "$anzu_bin" ]; then
        echo "--app-process requires --anzu BIN when --native is used" >&2
        exit 2
    fi
    jars=$(python3 -I "$here/art-root.py" --bootclasspath "$root")
    if [ -z "$jars" ]; then
        echo "empty BOOTCLASSPATH from $root" >&2
        exit 1
    fi
    tmp_stage=$(mktemp -d)
    props_root=$tmp_stage/props-root
    mkdir -p "$props_root/system/etc/selinux" "$props_root/vendor"
    cp "$root/system/etc/selinux/plat_property_contexts" "$props_root/system/etc/selinux/"
    cp "$root/system/build.prop" "$props_root/system/build.prop"
    cat > "$props_root/vendor/build.prop" <<'PROPS'
ro.product.cpu.abilist64=arm64-v8a
dalvik.vm.boot-image=/data/none/boot.art
dalvik.vm.usejit=false
dalvik.vm.extra-opts=-Xnoimage-dex2oat -Xint -Xusejit:false -Xms16m -Xmx128m
persist.sys.timezone=UTC
PROPS
    "$anzu_bin" props "$props_root" -o "$tmp_stage/properties"
    script="$script BOOTCLASSPATH=$jars CLASSPATH=/data/local/tmp/$dex_name"
    script="$script; exec /system/bin/app_process64 /system/bin $app_process"
    out_prefix=$dir/app-process
    bin_name=app_process64
    expected="Hello from app_process64 on Linux: abi=arm64-v8a binder=true pid_ok=true"
else
    a=/apex/com.android.art/javalib
    jars=$a/core-oj.jar:$a/core-libart.jar:$a/okhttp.jar:$a/bouncycastle.jar:$a/apache-xml.jar
    jars=$jars:/apex/com.android.i18n/javalib/core-icu4j.jar:/apex/com.android.conscrypt/javalib/conscrypt.jar
    script="$script; exec /apex/com.android.art/bin/dalvikvm64 -Xbootclasspath:$jars"
    script="$script -Ximage:$image -Xnoimage-dex2oat -Xint -Xusejit:false"
    script="$script -Xms16m -Xmx128m -cp /data/local/tmp/$dex_name Hello"
    out_prefix=$dir/art
    bin_name=dalvikvm64
    expected="Hello from ART on Linux: 2 3 5 7 11 13 17 19 23 29"
fi
status=0
if [ -n "$anzu" ]; then
    out=$dir/art-translated
    rm -rf "$out"
    "$anzu" translate --tree "$root" -o "$out"
    find "$out/image" -name '*.anzu' -exec codesign -s - -f {} +
    ANZU_STRACE=1 "$here/timeout.pl" 120 "$anzu" run --root "$root" --translated "$out" \
        /system/bin/sh -c "$script" > "$out_prefix.out" 2> "$out_prefix.err" < /dev/null || status=$?
else
    mkdir -p "$root/dev" "$root/proc" "$root/data/dalvik-cache/arm64"
    mounted_native=1
    if [ -n "$app_process" ]; then
        sudo modprobe binder_linux 2>/dev/null || true
        sudo mount -t tmpfs tmpfs "$root/dev"
        for dev in null zero full random urandom tty binder hwbinder vndbinder; do
            if [ -e "/dev/$dev" ]; then
                sudo touch "$root/dev/$dev"
                sudo mount --bind "/dev/$dev" "$root/dev/$dev"
            fi
        done
        sudo cp -a "$tmp_stage/properties" "$root/dev/__properties__"
        sudo chown -R 0:0 "$root/dev/__properties__"
        sudo chmod 0755 "$root/dev/__properties__"
        sudo chmod 0644 "$root/dev/__properties__"/*
    else
        sudo mount --bind /dev "$root/dev"
    fi
    sudo mount -t proc proc "$root/proc"
    trace=
    if command -v strace > /dev/null; then
        trace="strace -f -qq -o $out_prefix.strace"
    fi
    sudo timeout 120 $trace chroot "$root" /system/bin/sh -c "$script" \
        > "$out_prefix.out" 2> "$out_prefix.err" < /dev/null || status=$?
    sudo umount -R "$root/proc" "$root/dev"
    mounted_native=0
fi
echo "$bin_name exited $status"
cat "$out_prefix.out"
grep -v '^anzu: ' "$out_prefix.err" | tail -n 60 || true
if [ -n "$anzu" ]; then
    echo "last system calls:"
    grep '^anzu: ' "$out_prefix.err" | tail -n 60 || true
elif [ -f "$out_prefix.strace" ]; then
    echo "system calls: $(wc -l < "$out_prefix.strace")"
    tail -n 60 "$out_prefix.strace"
fi
if [ -z "$app_process" ] && [ -n "$boot_dir" ] && grep -Eq 'Attempting to fall back to imageless|Could not create image space' "$out_prefix.err"; then
    echo "ART rejected $image" >&2
    exit 1
fi
[ "$status" = 0 ] && [ "$(cat "$out_prefix.out")" = "$expected" ]

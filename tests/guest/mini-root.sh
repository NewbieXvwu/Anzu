#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copies what the guest tests need out of an unpacked system image
# (tools/fetch-system-image.py) into a small guest root: linker64, the
# runtime APEX, the programs below, every interpreter and library they
# need, the service contexts servicemanager reads and the files the
# runtime builds system properties from.
#   tests/guest/mini-root.sh ROOTFS OUT
# READELF names a readelf (default: readelf). Nothing under OUT is
# committed.
set -eu
src=$1
out=$2
readelf=${READELF:-readelf}
programs="system/bin/toybox system/bin/sh system/bin/servicemanager system/bin/service
    system/bin/getprop system/bin/setprop"
mkdir -p "$out/apex" "$out/system/bin" "$out/system/lib64" "$out/data/local/tmp" \
    "$out/etc" "$out/system/etc/selinux"
cp -a "$src/apex/com.android.runtime" "$out/apex/"
cp -a "$src/system/bin/linker64" "$out/system/bin/"
# servicemanager labels services from these.
cp -a "$src/system/etc/selinux/plat_service_contexts" "$out/system/etc/selinux/"
# The runtime builds /dev/__properties__ from these.
cp -a "$src/system/etc/selinux/plat_property_contexts" "$out/system/etc/selinux/"
cp -a "$src/system/build.prop" "$out/system/"
printf 'one\ntwo\nthree\n' > "$out/data/local/tmp/lines.txt"
printf '#!/system/bin/sh\necho "script $0 got $1"\n' > "$out/data/local/tmp/script.sh"
chmod +x "$out/data/local/tmp/script.sh"
# Copies one path, and the file a symbolic link names inside the image;
# sets $file to the path of that file.
copy() {
    p=$1
    while :; do
        file=$p
        if [ ! -e "$out/$p" ] && [ ! -L "$out/$p" ]; then
            mkdir -p "$out/$(dirname "$p")"
            cp -a "$src/$p" "$out/$p"
        fi
        [ -L "$src/$p" ] || return 0
        t=$(readlink "$src/$p")
        case "$t" in
            /*) p=${t#/} ;;
            *) p=$(dirname "$p")/$t ;;
        esac
    done
}
# Check the scanner separately: POSIX pipelines report only sed's status.
scan() {
    LC_ALL=C "$readelf" "$1" "$src/$file" || {
        status=$?
        printf '%s %s failed for %s (exit %s)\n' "$readelf" "$1" "$src/$file" "$status" >&2
        return "$status"
    }
}
todo="$programs"
# binderndk loads libbinder_ndk with dlopen.
for lib in ld-android libc libdl libdl_android libm libbinder_ndk; do
    todo="$todo system/lib64/$lib.so"
done
seen=" "
while [ -n "$todo" ]; do
    set -- $todo
    p=$1
    shift
    todo="$*"
    case "$seen" in *" $p "*) continue ;; esac
    seen="$seen$p "
    copy "$p"
    headers=$(scan -lW)
    interp=$(printf '%s\n' "$headers" | sed -n 's/.*interpreter: \(.*\)\]/\1/p')
    [ -z "$interp" ] || todo="$todo ${interp#/}"
    dynamic=$(scan -dW)
    for n in $(printf '%s\n' "$dynamic" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
        if [ -e "$src/system/lib64/$n" ] || [ -L "$src/system/lib64/$n" ]; then
            todo="$todo system/lib64/$n"
        else
            echo "$p needs $n, which is not in system/lib64" >&2
            exit 1
        fi
    done
done
for applet in ls cat echo head sort seq sleep wc; do
    ln -sf toybox "$out/system/bin/$applet"
done
echo "$out: $(du -sh "$out" | cut -f1)"

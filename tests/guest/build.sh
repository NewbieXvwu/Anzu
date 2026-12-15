#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the guest test programs into OUT (default: target/guest).
#   tests/guest/build.sh [OUT]
# NDK names an Android NDK (r27 or later); its clang builds both the
# freestanding program and the static bionic one.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-target/guest}
: "${NDK:?set NDK to an Android NDK}"
cc=$(echo "$NDK"/toolchains/llvm/prebuilt/*/bin/clang)
# Guest executables link at 1 TiB, clear of the host's mappings (docs/loader.md).
ld="-Wl,--image-base=0x10000000000 -Wl,-z,max-page-size=16384"
mkdir -p "$out"
"$cc" --target=aarch64-linux-gnu -O2 -ffreestanding -fno-stack-protector \
    -nostdlib -static -fuse-ld=lld -Wall -Werror $ld \
    "$here/start.S" "$here/hello.c" -o "$out/hello"
# The same program as a position-independent executable (ET_DYN).
"$cc" --target=aarch64-linux-gnu -O2 -ffreestanding -fno-stack-protector \
    -nostdlib -static-pie -fuse-ld=lld -Wall -Werror -Wl,-z,max-page-size=16384 \
    "$here/start.S" "$here/hello.c" -o "$out/hello-pie"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/bionic.c" -o "$out/bionic"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/files.c" -o "$out/files"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/signals.c" -o "$out/signals"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld "$here/sigwait.c" -o "$out/sigwait"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/binder.c" -o "$out/binder"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/threads.c" -o "$out/threads"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/pthreads.c" -o "$out/pthreads"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/forks.c" -o "$out/forks"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/creds.c" -o "$out/creds"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/events.c" -o "$out/events"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/memory.c" -o "$out/memory"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/faults.c" -o "$out/faults"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/efault.c" -o "$out/efault"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/uffd.c" -o "$out/uffd"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Werror $ld \
    "$here/sysregs.c" -o "$out/sysregs"
# Two executables: the child re-execs itself at its own image base so its
# mappings do not collide with the driver's fork image.
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Wextra -Werror $ld \
    -DPROCSIG_DRIVER "$here/procsig.c" -o "$out/procsig"
"$cc" --target=aarch64-linux-android35 -O2 -static -Wall -Wextra -Werror \
    -Wl,--image-base=0x11000000000 -Wl,-z,max-page-size=16384 \
    "$here/procsig.c" -o "$out/procsig-child"
# Dynamically linked, started through the image's linker64.
"$cc" --target=aarch64-linux-android35 -O2 -Wall -Werror -Wl,-z,max-page-size=16384 \
    "$here/dynamic.c" -o "$out/dynamic"
"$cc" --target=aarch64-linux-android35 -O2 -Wall -Werror -Wl,-z,max-page-size=16384 \
    "$here/exec.c" -o "$out/exec"
"$cc" --target=aarch64-linux-android35 -O2 -Wall -Werror -Wl,-z,max-page-size=16384 \
    "$here/binderndk.c" -o "$out/binderndk"
echo "built $out/hello $out/hello-pie $out/bionic $out/files $out/signals $out/binder $out/threads $out/pthreads $out/forks $out/creds $out/events $out/memory $out/faults $out/efault $out/uffd $out/sysregs $out/procsig $out/procsig-child $out/dynamic $out/exec $out/binderndk"

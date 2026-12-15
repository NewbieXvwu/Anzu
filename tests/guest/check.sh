#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Translates and signs the guest test programs on an Apple host, then runs
# them as guest root, as qemu.sh runs them, and compares their output with
# the expected files.
#   tests/guest/check.sh ANZU GUEST_DIR [--tp stub|sme]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
anzu=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
dir=$2
shift 2
# binder needs the runtime's device, which qemu-user has no counterpart of.
tests="hello:7 hello-pie:7 bionic:3 files:0 signals:0 binder:0 threads:0 pthreads:0 forks:0 creds:0 events:0 memory:0 faults:0 efault:0 uffd:0 sysregs:0"
for name in hello hello-pie bionic files signals binder threads pthreads forks creds events memory faults efault uffd sysregs; do
    "$anzu" translate "$@" "$dir/$name" -o "$dir/$name.anzu"
    codesign -s - -f "$dir/$name.anzu"
done
runner=$(mktemp)
root=$(mktemp -d)
tree=$(mktemp -d)
trap 'rm -rf "$runner" "$root" "$tree"' EXIT
printf '#!/bin/sh\np=$1; shift; ANZU_STRACE=1 exec "%s" run --root "%s" --uid 0 "$p.anzu" "$@"\n' \
    "$anzu" "$here/root" > "$runner"
chmod +x "$runner"
GUEST_TESTS=${GUEST_TESTS:-$tests} "$here/run.sh" "$dir" "$runner"
# The slot segment exists only in a translated ELF, so slotmap runs from a
# small translated tree whose /proc/self/exe is the shadow ELF.
cp "$dir/slotmap" "$root/slotmap"
chmod +x "$root/slotmap"
"$anzu" translate "$@" --tree "$root" -o "$tree"
codesign -s - -f "$tree/image/slotmap.anzu"
printf '#!/bin/sh\np=$1; shift; ANZU_STRACE=1 exec "%s" run --root "%s" --translated "%s" /slotmap "$@"\n' \
    "$anzu" "$root" "$tree" > "$runner"
GUEST_TESTS=slotmap:0 "$here/run.sh" "$dir" "$runner"

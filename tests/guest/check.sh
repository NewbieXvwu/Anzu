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
trap 'rm -f "$runner"' EXIT
printf '#!/bin/sh\np=$1; shift; ANZU_STRACE=1 exec "%s" run --root "%s" --uid 0 "$p.anzu" "$@"\n' \
    "$anzu" "$here/root" > "$runner"
chmod +x "$runner"
GUEST_TESTS=${GUEST_TESTS:-$tests} "$here/run.sh" "$dir" "$runner"
# procsig signals a later process by process id, and that process execs its
# own image, so it needs a translated tree: execve needs one.
procsig=$(mktemp -d)
trap 'rm -f "$runner"; rm -rf "$procsig"' EXIT
mkdir -p "$procsig/root"
cp "$dir/procsig" "$dir/procsig-child" "$procsig/root/"
"$anzu" translate "$@" --tree "$procsig/root" -o "$procsig/tree"
find "$procsig/tree/image" -name '*.anzu' -exec codesign -s - -f {} +
printf '#!/bin/sh\np=$1; shift; n=$(basename "$p"); ANZU_STRACE=1 exec "%s" run --root "%s" --translated "%s" --uid 0 "/$n" "$@"\n' \
    "$anzu" "$procsig/root" "$procsig/tree" > "$runner"
GUEST_TESTS="procsig:0" "$here/run.sh" "$dir" "$runner"

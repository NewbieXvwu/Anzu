#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs programs from a guest root made by mini-root.sh translated on an Apple
# host: copies the dynamic test programs into the root, translates and signs
# the whole root, then runs that program and commands.list through the
# root's linker64, then services.list.
#   tests/guest/check-root.sh ANZU GUEST_DIR ROOT [--tp stub|sme]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
anzu=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
dir=$(cd "$2" && pwd)
root=$(cd "$3" && pwd)
shift 3
cp "$dir/dynamic" "$dir/exec" "$dir/binderndk" "$dir/sigwait" "$root/data/local/tmp/"
out=$dir/translated
rm -rf "$out"
"$anzu" translate "$@" --tree "$root" -o "$out"
find "$out/image" -name '*.anzu' -exec codesign -s - -f {} +
runner=$(mktemp)
trap 'rm -f "$runner"' EXIT
printf '#!/bin/sh\np=$1; shift; ANZU_STRACE=1 exec "%s" run --root "%s" --translated "%s" "/data/local/tmp/$(basename "$p")" "$@"\n' \
    "$anzu" "$root" "$out" > "$runner"
chmod +x "$runner"
status=0
GUEST_TESTS="dynamic:5 sigwait:0" "$here/run.sh" "$dir" "$runner" || status=1
printf '#!/bin/sh\nANZU_STRACE=1 exec "%s" run --root "%s" --translated "%s" "$@"\n' \
    "$anzu" "$root" "$out" > "$runner"
"$here/commands.sh" "$dir" "$runner" || status=1
# Only the debug runtime injects this post-commit loader error.
ANZU_TEST_LATE_EXEC=1 "$here/timeout.pl" 30 "$runner" /data/local/tmp/exec late > "$dir/late.out" || status=1
grep -qx 'late exec contained: ok' "$dir/late.out" || status=1
# servicemanager needs the runtime's binder device and getprop its
# /dev/__properties__, which qemu-user lacks.
COMMANDS=services "$here/commands.sh" "$dir" "$runner" || status=1
# Verify --cpu-profile conservative exposes only Armv8.0 plus always-advertised CRC32 and LSE.
cons_features=$("$here/timeout.pl" 30 "$anzu" run --root "$root" --translated "$out" \
    --cpu-profile conservative /system/bin/cat /proc/cpuinfo \
    | grep '^Features' | sort -u)
if [ "$cons_features" != "$(printf 'Features\t: fp asimd crc32 atomics')" ]; then
    printf 'conservative cpuinfo mismatch: got %s\n' "$cons_features" >&2
    status=1
else
    echo "cpu-profile conservative: ok"
fi

exit $status

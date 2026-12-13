#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs the dynamically linked test program translated on an Apple host:
# copies it into a guest root made by mini-root.sh, translates and signs the
# whole root, and starts the program through the root's linker64.
#   tests/guest/check-dynamic.sh ANZU GUEST_DIR ROOT [--tp stub|sme]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
anzu=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
dir=$(cd "$2" && pwd)
root=$(cd "$3" && pwd)
shift 3
cp "$dir/dynamic" "$root/data/local/tmp/dynamic"
out=$dir/translated
rm -rf "$out"
"$anzu" translate "$@" --tree "$root" -o "$out"
find "$out/image" -name '*.anzu' -exec codesign -s - -f {} +
runner=$(mktemp)
trap 'rm -f "$runner"' EXIT
printf '#!/bin/sh\np=$1; shift; ANZU_STRACE=1 exec "%s" run --root "%s" --translated "%s" "/data/local/tmp/$(basename "$p")" "$@"\n' \
    "$anzu" "$root" "$out" > "$runner"
chmod +x "$runner"
GUEST_TESTS=dynamic:5 "$here/run.sh" "$dir" "$runner"

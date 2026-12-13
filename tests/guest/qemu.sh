#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs the guest test programs under qemu-user with 16 KiB pages, as a
# reference for real Linux behaviour.
#   tests/guest/qemu.sh GUEST_DIR
set -eu
here=$(cd "$(dirname "$0")" && pwd)
runner=$(mktemp)
trap 'rm -f "$runner"' EXIT
printf '#!/bin/sh\np=$1; shift; exec qemu-aarch64 -p 16384 -0 "$(basename "$p")" "$p" "$@"\n' > "$runner"
chmod +x "$runner"
"$here/run.sh" "$1" "$runner"

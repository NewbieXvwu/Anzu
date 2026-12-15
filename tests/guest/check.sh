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
tests="hello:7 hello-pie:7 bionic:3 files:0 signals:0 binder:0 threads:0 pthreads:0 stub_signals:0 forks:0 creds:0 events:0 memory:0 faults:0 efault:0 uffd:0 sysregs:0"
for name in hello hello-pie bionic files signals binder threads pthreads stub_signals forks creds events memory faults efault uffd sysregs; do
    "$anzu" translate "$@" "$dir/$name" -o "$dir/$name.anzu"
    codesign -s - -f "$dir/$name.anzu"
done
runner=$(mktemp)
trap 'rm -f "$runner"' EXIT
printf '#!/bin/sh\np=$1; shift; case "$p" in */stub_signals) export ANZU_TRACE_STUB_SIGNALS=1;; esac; ANZU_STRACE=1 exec "%s" run --root "%s" --uid 0 "$p.anzu" "$@"\n' \
    "$anzu" "$here/root" > "$runner"
chmod +x "$runner"
selected=${GUEST_TESTS:-$tests}
status=0
GUEST_TESTS="$selected" "$here/run.sh" "$dir" "$runner" || status=$?
case " $selected " in
    *" stub_signals:"*)
        # The guest separately rejects a leaked stub PC. Only a raw
        # host sample can prove coverage once delivery normalises the PC.
        if ! grep -E '^anzu: SIGUSR1 stub samples: [1-9][0-9]*$' "$dir/stub_signals.err"; then
            grep "stub samples" "$dir/stub_signals.err" >&2 || true
            echo "stub_signals: no interrupted PC in __ANZU_STUBS" >&2
            status=1
        fi ;;
esac
exit "$status"

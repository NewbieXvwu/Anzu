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
tests="hello:7 hello-pie:7 bionic:3 files:0 signals:0 binder:0 threads:0 pthreads:0 forks:0 locks:0 creds:0 events:0 memory:0 faults:0 efault:0 uffd:0 sysregs:0"
for name in hello hello-pie bionic files signals binder threads pthreads forks locks creds events memory faults efault uffd sysregs; do
    "$anzu" translate "$@" "$dir/$name" -o "$dir/$name.anzu"
    codesign -s - -f "$dir/$name.anzu"
done
runner=$(mktemp)
# The lock helper execs itself so the fork parent can run concurrently.
out=$(mktemp -d)
trap 'rm -f "$runner"; rm -rf "$out"' EXIT
mkdir -p "$out/image" "$out/root"
cp "$dir/locks" "$out/root/locks"
chmod +x "$out/root/locks"
cp "$dir/locks.anzu" "$out/image/locks.anzu"
cat > "$runner" <<EOF
#!/bin/sh
p=\$1; shift
export ANZU_STRACE=1
if [ "\${p##*/}" = locks ]; then
    exec "$anzu" run --root "$out/root" --translated "$out" --uid 0 /locks --exec
fi
exec "$anzu" run --root "$here/root" --uid 0 "\$p.anzu" "\$@"
EOF
chmod +x "$runner"
GUEST_TESTS=${GUEST_TESTS:-$tests} "$here/run.sh" "$dir" "$runner"

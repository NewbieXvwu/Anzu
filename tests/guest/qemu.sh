#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Runs the guest test programs under qemu-user with 16 KiB pages, as a
# reference for real Linux behaviour, chrooted into a copy of
# tests/guest/root, or of GUEST_ROOT if set. With GUEST_COMMANDS set, runs
# commands.list instead (commands.sh). Needs root or sudo.
#   tests/guest/qemu.sh GUEST_DIR [QEMU]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=$(cd "$1" && pwd)
qemu=${2:-$(command -v qemu-aarch64-static || command -v qemu-aarch64)}
sudo=
[ "$(id -u)" = 0 ] || sudo=sudo
root=$(mktemp -d)
cleanup() {
    $sudo umount "$root/proc" "$root/dev/null" 2>/dev/null || true
    $sudo rm -rf "$root"
}
trap cleanup EXIT
cp -a "${GUEST_ROOT:-$here/root}/." "$root/"
mkdir -p "$root/proc" "$root/dev" "$root/qemu"
touch "$root/dev/null"
$sudo mount --bind /proc "$root/proc"
$sudo mount --bind /dev/null "$root/dev/null"
# qemu and, if it is dynamically linked, its libraries.
for f in "$qemu" $(ldd "$qemu" 2>/dev/null | grep -o '/[^ ]*' || true); do
    mkdir -p "$root/qemu$(dirname "$f")" "$root$(dirname "$f")"
    cp -L "$f" "$root/qemu$f"
    case "$f" in */ld-linux*) cp -L "$f" "$root$f" ;; esac
done
for f in $(ldd "$qemu" 2>/dev/null | grep -o '/[^ ]*' || true); do
    cp -L "$f" "$root$f"
done
runner=$(mktemp)
trap 'rm -f "$runner"; cleanup' EXIT
if [ -n "${GUEST_COMMANDS:-}" ]; then
    cat > "$runner" <<EOS
#!/bin/sh
exec $sudo env QEMU_PAGESIZE=16384 chroot "$root" "/qemu$qemu" -p 16384 "\$@"
EOS
    chmod +x "$runner"
    exec "$here/commands.sh" "$dir" "$runner"
fi
cat > "$runner" <<EOS
#!/bin/sh
p=\$1; shift
n=\$(basename "\$p")
cp "\$p" "$root/\$n"
exec $sudo chroot "$root" "/qemu$qemu" -p 16384 -0 "\$n" "/\$n" "\$@"
EOS
chmod +x "$runner"
"$here/run.sh" "$dir" "$runner"

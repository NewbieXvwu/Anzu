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
    # sh starts other programs, so the kernel has to run arm64 executables
    # under qemu inside the chroot: binfmt_misc with the F flag.
    reg=/proc/sys/fs/binfmt_misc
    [ -e "$reg/register" ] || $sudo mount -t binfmt_misc binfmt_misc "$reg"
    if ! grep -qs '^flags: .*F' "$reg/qemu-aarch64" && [ ! -e "$reg/anzu-aarch64" ]; then
        printf '%s:%s:OCF\n' \
            ':anzu-aarch64:M::\x7f\x45\x4c\x46\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff' \
            "$qemu" | $sudo tee "$reg/register" > /dev/null
    fi
    cat > "$runner" <<EOS
#!/bin/sh
exec $sudo env QEMU_PAGESIZE=16384 chroot "$root" "/qemu$qemu" -p 16384 "\$@"
EOS
    chmod +x "$runner"
    cp "$dir/exec" "$dir/forkfd" "$root/data/local/tmp/"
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

#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds small synthetic ext4 and/or EROFS images containing regular files,
# symbolic links, character and block device nodes, nested directories, custom
# numeric owners/modes and xattrs (including security.selinux).
#
# Usage:
#   make-images.sh --ext4 <out.ext4>
#   make-images.sh --erofs <out.erofs>

set -eu

MODE=""
OUT=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --ext4)
            MODE="ext4"
            OUT="$2"
            shift 2
            ;;
        --erofs)
            MODE="erofs"
            OUT="$2"
            shift 2
            ;;
        --erofs-lz4)
            MODE="erofs-lz4"
            OUT="$2"
            shift 2
            ;;
        *)
            echo "usage: $0 (--ext4 <out> | --erofs <out>)" >&2
            exit 2
            ;;
    esac
done

if [ -z "$MODE" ] || [ -z "$OUT" ]; then
    echo "usage: $0 (--ext4 <out> | --erofs <out>)" >&2
    exit 2
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

TREE="$WORK/tree"
mkdir -p "$TREE/dir/sub" "$TREE/dev"

printf 'hello from imagefs\n' > "$TREE/hello.txt"

# 9000-byte deterministic file spanning >2 4 KiB blocks for offset read checks.
python3 - "$TREE/dir/sub/binary.bin" <<'PY'
import sys
data = bytes((i * 31 + 7) & 0xff for i in range(9000))
with open(sys.argv[1], "wb") as f:
    f.write(data)
PY

ln -s ../../hello.txt "$TREE/dir/sub/link_hello"
ln -s sub "$TREE/dir/link_dir"

chmod 0755 "$TREE" "$TREE/dir" "$TREE/dir/sub" "$TREE/dev"
chmod 0644 "$TREE/hello.txt"
chmod 0750 "$TREE/dir/sub/binary.bin"

if [ "$MODE" = "ext4" ]; then
    rm -f "$OUT"
    # mke2fs -d populates files, directories and symlinks without root;
    # debugfs -w adds device nodes, numeric uid/gid/setuid and xattrs.
    mke2fs -q -t ext4 -b 4096 -I 256 -d "$TREE" "$OUT" 2M

    LARGE_XATTR=$(python3 -c 'print("X" * 300)')
    CMD="$WORK/debugfs.cmd"
    cat <<CMDS > "$CMD"
set_inode_field /hello.txt uid 1000
set_inode_field /hello.txt gid 2000
set_inode_field /hello.txt mode 0100644
set_inode_field /hello.txt mtime @1700000000
ea_set /hello.txt security.selinux u:object_r:system_file:s0\000
ea_set /hello.txt user.tag v1
set_inode_field /dir/sub/binary.bin uid 1000
set_inode_field /dir/sub/binary.bin gid 2000
set_inode_field /dir/sub/binary.bin mode 0104750
set_inode_field /dir/sub/binary.bin mtime @1700000000
ea_set /dir/sub/binary.bin security.selinux u:object_r:system_file:s0\000
ea_set /dir/sub/binary.bin user.large ${LARGE_XATTR}
ea_set /dir/sub/link_hello security.selinux u:object_r:system_file:s0\000
cd /dev
mknod null c 1 3
mknod blk b 8 1
set_inode_field /dev/null mode 0020666
set_inode_field /dev/blk mode 0060660
ea_set /dev/null security.selinux u:object_r:null_device:s0\000
ea_set /dev/blk security.selinux u:object_r:block_device:s0\000
CMDS
    debugfs -w -f "$CMD" "$OUT" >/dev/null 2>&1
    exit 0
fi

if [ "$MODE" = "erofs" ] || [ "$MODE" = "erofs-lz4" ]; then
    rm -f "$OUT"
    FC="$WORK/file_contexts"
    cat <<'FC' > "$FC"
/                           u:object_r:rootfs:s0
/hello\.txt                 u:object_r:system_file:s0
/dir/sub/binary\.bin        u:object_r:system_file:s0
/dir/sub/link_hello         u:object_r:system_file:s0
/dev/null                   u:object_r:null_device:s0
/dev/blk                    u:object_r:block_device:s0
FC

    BUILD_EROFS="$WORK/build-erofs.sh"
    cat <<'SH' > "$BUILD_EROFS"
#!/bin/sh
set -eu
TREE="$1"
FC="$2"
OUT="$3"
mknod "$TREE/dev/null" c 1 3
mknod "$TREE/dev/blk" b 8 1
chmod 0666 "$TREE/dev/null"
chmod 0660 "$TREE/dev/blk"
chown 1000:2000 "$TREE/hello.txt" "$TREE/dir/sub/binary.bin"
chmod 0644 "$TREE/hello.txt"
chmod 04750 "$TREE/dir/sub/binary.bin"
COMPRESS=""
if [ "${4:-}" = "lz4" ]; then
    COMPRESS="-zlz4"
fi
# shellcheck disable=SC2086
mkfs.erofs --quiet $COMPRESS -T 1700000000 --file-contexts="$FC" "$OUT" "$TREE"
SH
    chmod +x "$BUILD_EROFS"

    LZ4_ARG=""
    if [ "$MODE" = "erofs-lz4" ]; then
        LZ4_ARG="lz4"
    fi
    if [ "$(id -u)" -eq 0 ]; then
        "$BUILD_EROFS" "$TREE" "$FC" "$OUT" "$LZ4_ARG"
    elif command -v fakeroot >/dev/null 2>&1; then
        fakeroot "$BUILD_EROFS" "$TREE" "$FC" "$OUT" "$LZ4_ARG"
    else
        echo "fakeroot is required when running mkfs.erofs as non-root" >&2
        exit 77
    fi
    exit 0
fi

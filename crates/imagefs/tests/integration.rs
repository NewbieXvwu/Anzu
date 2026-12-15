// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::{Path, PathBuf};
use std::process::Command;

use anzu_abi::errno::{EINVAL, EISDIR, ENODATA, ENOENT, ENOTDIR};
use anzu_imagefs::{ErofsImage, Ext4Image, FileType, Image, ImageFs};

fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/make-images.sh")
}

fn has_tool(name: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {name} >/dev/null 2>&1"))
        .status()
        .is_ok_and(|s| s.success())
}

fn expected_binary() -> Vec<u8> {
    (0..9000usize)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect()
}

fn verify_common_image(fs: &dyn ImageFs, check_ext4_extra_xattrs: bool) {
    // 1. Root & directory tree lookup + readdir
    let root = fs.lookup("/").unwrap();
    assert_eq!(root.file_type, FileType::Directory);

    let root_entries = fs.readdir("/").unwrap();
    let root_names: Vec<&str> = root_entries.iter().filter_map(|e| e.name_str()).collect();
    assert!(
        root_names.contains(&"hello.txt"),
        "root entries: {root_names:?}"
    );
    assert!(root_names.contains(&"dir"), "root entries: {root_names:?}");
    assert!(root_names.contains(&"dev"), "root entries: {root_names:?}");

    let sub_entries = fs.readdir("/dir/sub").unwrap();
    let sub_names: Vec<&str> = sub_entries.iter().filter_map(|e| e.name_str()).collect();
    assert!(sub_names.contains(&"binary.bin"));
    assert!(sub_names.contains(&"link_hello"));

    // lookup_child by inode
    let dir_node = fs.lookup_child(root.ino, "dir").unwrap();
    assert_eq!(dir_node.file_type, FileType::Directory);
    let sub_node = fs.lookup_child(dir_node.ino, "sub").unwrap();
    assert_eq!(sub_node.file_type, FileType::Directory);

    // 2. Regular file metadata, owners, modes, times, nlink, inode
    let st_hello = fs.stat("/hello.txt").unwrap();
    assert_eq!(st_hello.file_type, FileType::Regular);
    assert_eq!(fs.lookup_child(st_hello.ino, "child"), Err(ENOTDIR));
    assert_eq!(fs.readdir_inode(st_hello.ino), Err(ENOTDIR));
    assert_eq!(fs.lookup_child(dir_node.ino, "absent"), Err(ENOENT));
    assert_eq!(
        fs.lookup_child(root.ino, "hello.txt").unwrap().ino,
        st_hello.ino
    );
    assert_eq!(st_hello.permissions(), 0o644);
    assert_eq!(st_hello.mode, FileType::Regular.mode_bits() | 0o644);
    assert_eq!(st_hello.uid, 1000);
    assert_eq!(st_hello.gid, 2000);
    assert_eq!(st_hello.size, 19);
    assert_eq!(st_hello.nlink, 1);
    assert_eq!(st_hello.rdev, None);
    assert!(st_hello.ino > 0);
    assert_eq!(st_hello.mtime.sec, 1_700_000_000);

    // Special mode bits (setuid 0o4750) and multi-block offset reads
    let st_bin = fs.stat("/dir/sub/binary.bin").unwrap();
    assert_eq!(st_bin.file_type, FileType::Regular);
    assert_eq!(st_bin.permissions(), 0o4750);
    assert_eq!(st_bin.uid, 1000);
    assert_eq!(st_bin.gid, 2000);
    assert_eq!(st_bin.size, 9000);

    let expected = expected_binary();
    let mut full = vec![0u8; 9000];
    assert_eq!(fs.read_at("/dir/sub/binary.bin", 0, &mut full), Ok(9000));
    assert_eq!(full, expected);

    // Read across 4 KiB block boundary at an arbitrary offset
    let mut slice = vec![0u8; 257];
    assert_eq!(fs.read_at("/dir/sub/binary.bin", 4000, &mut slice), Ok(257));
    assert_eq!(slice, expected[4000..4257]);

    // Partial read near EOF and read at/past EOF
    let mut tail = vec![0u8; 64];
    assert_eq!(fs.read_at("/dir/sub/binary.bin", 8980, &mut tail), Ok(20));
    assert_eq!(&tail[..20], &expected[8980..9000]);
    assert_eq!(fs.read_at("/dir/sub/binary.bin", 9000, &mut tail), Ok(0));
    assert_eq!(fs.read_at("/dir/sub/binary.bin", 9999, &mut tail), Ok(0));

    // Inode-based read matches path-based read
    let mut via_ino = vec![0u8; 19];
    assert_eq!(fs.read_at_inode(st_hello.ino, 0, &mut via_ino), Ok(19));
    assert_eq!(&via_ino, b"hello from imagefs\n");

    // 3. Symbolic links returned, NOT followed
    let link_node = fs.lookup("/dir/sub/link_hello").unwrap();
    assert_eq!(link_node.file_type, FileType::Symlink);
    let st_link = fs.stat("/dir/sub/link_hello").unwrap();
    assert_eq!(st_link.file_type, FileType::Symlink);
    assert_eq!(
        fs.readlink("/dir/sub/link_hello").unwrap(),
        b"../../hello.txt"
    );

    // Traversing through a symlink does not follow it -> ENOTDIR
    assert_eq!(fs.lookup("/dir/link_dir/binary.bin"), Err(ENOTDIR));
    assert_eq!(fs.lookup("/dir/link_dir/"), Err(ENOTDIR));
    assert_eq!(fs.readlink("/dir/link_dir").unwrap(), b"sub");

    // 4. Character and block device nodes with major/minor numbers
    let st_null = fs.stat("/dev/null").unwrap();
    assert_eq!(st_null.file_type, FileType::CharDevice);
    assert_eq!(st_null.permissions(), 0o666);
    assert_eq!(st_null.rdev, Some((1, 3)));

    let st_blk = fs.stat("/dev/blk").unwrap();
    assert_eq!(st_blk.file_type, FileType::BlockDevice);
    assert_eq!(st_blk.permissions(), 0o660);
    assert_eq!(st_blk.rdev, Some((8, 1)));

    // 5. Extended attributes including security.selinux
    let xlist = fs.listxattr("/hello.txt").unwrap();
    assert!(
        xlist.iter().any(|n| n == "security.selinux"),
        "expected security.selinux in {xlist:?}"
    );
    let selinux = fs.getxattr("/hello.txt", "security.selinux").unwrap();
    assert!(
        selinux == b"u:object_r:system_file:s0\0" || selinux == b"u:object_r:system_file:s0",
        "unexpected security.selinux: {:?}",
        String::from_utf8_lossy(&selinux)
    );
    let dev_selinux = fs.getxattr("/dev/null", "security.selinux").unwrap();
    assert!(
        dev_selinux == b"u:object_r:null_device:s0\0"
            || dev_selinux == b"u:object_r:null_device:s0",
        "unexpected /dev/null security.selinux: {:?}",
        String::from_utf8_lossy(&dev_selinux)
    );
    assert_eq!(fs.getxattr("/hello.txt", "user.nonexistent"), Err(ENODATA));

    if check_ext4_extra_xattrs {
        // Inline xattr on /hello.txt
        assert_eq!(fs.getxattr("/hello.txt", "user.tag").unwrap(), b"v1");
        // External i_file_acl block xattr on /dir/sub/binary.bin
        let large = fs.getxattr("/dir/sub/binary.bin", "user.large").unwrap();
        assert_eq!(large, vec![b'X'; 300]);
    }

    // 6. Error mapping to Linux errno values
    assert_eq!(fs.lookup("/does/not/exist"), Err(ENOENT));
    assert_eq!(fs.lookup("/hello.txt/child"), Err(ENOTDIR));
    assert_eq!(fs.lookup("/hello.txt/."), Err(ENOTDIR));
    assert_eq!(fs.lookup("/hello.txt/./."), Err(ENOTDIR));
    assert_eq!(fs.lookup("/dir/."), Ok(dir_node));
    assert_eq!(fs.lookup("/dir/./sub"), Ok(sub_node));
    assert_eq!(fs.lookup("/."), Ok(root));
    assert_eq!(fs.lookup("."), Ok(root));
    assert_eq!(fs.readdir("/hello.txt"), Err(ENOTDIR));
    assert_eq!(fs.readlink("/hello.txt"), Err(EINVAL));
    let mut tmp = [0u8; 8];
    assert_eq!(fs.read_at("/dir", 0, &mut tmp), Err(EISDIR));
    assert_eq!(fs.read_at("/dev/null", 0, &mut tmp), Err(EINVAL));
}

#[test]
fn synthetic_ext4_image() {
    if !has_tool("mke2fs") || !has_tool("debugfs") || !has_tool("python3") {
        eprintln!("skipping synthetic_ext4_image: mke2fs/debugfs/python3 not installed");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("test.ext4");
    let status = Command::new(script_path())
        .args(["--ext4", img_path.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success(), "make-images.sh --ext4 failed");

    // File-backed Ext4Image
    let fs_file = Ext4Image::open(&img_path).unwrap();
    verify_common_image(&fs_file, true);

    // In-memory byte-source Ext4Image
    let bytes = std::fs::read(&img_path).unwrap();
    let fs_bytes = Ext4Image::from_bytes(bytes.clone()).unwrap();
    verify_common_image(&fs_bytes, true);

    // Auto-detected Image::open & Image::from_bytes
    let auto_file = Image::open(&img_path).unwrap();
    verify_common_image(&auto_file, true);
    let auto_bytes = Image::from_bytes(bytes).unwrap();
    verify_common_image(&auto_bytes, true);
}

#[test]
fn synthetic_erofs_image() {
    if !has_tool("mkfs.erofs") || !has_tool("python3") {
        eprintln!("skipping synthetic_erofs_image: mkfs.erofs/python3 not installed");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let img_path = dir.path().join("test.erofs");
    let status = Command::new(script_path())
        .args(["--erofs", img_path.to_str().unwrap()])
        .status()
        .unwrap();
    if status.code() == Some(77) {
        eprintln!("skipping synthetic_erofs_image: non-root and fakeroot not installed");
        return;
    }
    assert!(status.success(), "make-images.sh --erofs failed");

    // File-backed (mmap) ErofsImage
    let fs_file = ErofsImage::open(&img_path).unwrap();
    verify_common_image(&fs_file, false);

    // In-memory byte-source ErofsImage
    let bytes = std::fs::read(&img_path).unwrap();
    let fs_bytes = ErofsImage::from_bytes(bytes.clone()).unwrap();
    verify_common_image(&fs_bytes, false);

    // Auto-detected Image::open & Image::from_bytes
    let auto_file = Image::open(&img_path).unwrap();
    verify_common_image(&auto_file, false);
    let auto_bytes = Image::from_bytes(bytes).unwrap();
    verify_common_image(&auto_bytes, false);

    // LZ4-compressed EROFS image (as used by Android system_dlkm)
    let lz4_path = dir.path().join("test-lz4.erofs");
    let lz4_status = Command::new(script_path())
        .args(["--erofs-lz4", lz4_path.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(lz4_status.success(), "make-images.sh --erofs-lz4 failed");
    let fs_lz4 = ErofsImage::open(&lz4_path).unwrap();
    verify_common_image(&fs_lz4, false);
}

#[test]
fn rejects_non_filesystem_bytes() {
    assert_eq!(Image::from_bytes(vec![0u8; 4096]).err(), Some(EINVAL));
    assert_eq!(Image::from_bytes(vec![0u8; 16]).err(), Some(EINVAL));
}

/// Optional test: when a real ext4 or EROFS system partition image is present
/// under `work/` (or pointed to by `ANZU_SYSTEM_IMG`), verify that
/// `/system/bin/linker64` carries a valid `security.selinux` label. Skips
/// cleanly otherwise.
#[test]
fn optional_real_image_linker64_selinux() {
    let candidate = std::env::var_os("ANZU_SYSTEM_IMG")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(find_work_system_image);

    let Some(img_path) = candidate else {
        eprintln!(
            "skipping optional_real_image_linker64_selinux: no system partition image under work/"
        );
        return;
    };

    let Ok(fs) = Image::open(&img_path) else {
        eprintln!(
            "skipping optional_real_image_linker64_selinux: {} is not a raw ext4/EROFS partition image",
            img_path.display()
        );
        return;
    };

    let label = fs
        .getxattr("/system/bin/linker64", "security.selinux")
        .expect("expected security.selinux on /system/bin/linker64");
    let text = String::from_utf8_lossy(&label);
    let trimmed = text.trim_end_matches('\0');
    assert!(
        trimmed.starts_with("u:object_r:"),
        "unexpected SELinux context on /system/bin/linker64: {trimmed:?}"
    );
}

fn find_work_system_image() -> Option<PathBuf> {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let work_dir = repo_root.join("work");
    if !work_dir.is_dir() {
        return None;
    }
    let mut stack = vec![work_dir];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "system.img" || n == "system_a.img" || n == "system.raw.img")
                && Image::open(&path).is_ok()
            {
                return Some(path);
            }
        }
    }
    None
}

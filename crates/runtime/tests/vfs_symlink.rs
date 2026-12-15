// SPDX-License-Identifier: GPL-3.0-or-later

#![cfg(unix)]

use anzu_abi::errno::ENOTDIR;
use anzu_runtime::vfs::Root;
use std::fs;
use std::os::unix::fs::symlink;

#[test]
fn directory_suffix_in_link() {
    let d = tempfile::tempdir().unwrap();
    let root = Root::new(d.path(), None);
    fs::write(d.path().join("leaf"), b"x").unwrap();
    fs::create_dir(d.path().join("dir")).unwrap();
    fs::write(d.path().join("dir/file"), b"x").unwrap();
    for (name, target) in [
        ("alias", "leaf/"),
        ("nested", "alias"),
        ("plain", "leaf"),
        ("outer", "plain/"),
        ("directory", "dir/"),
        ("absolute", "/leaf/"),
    ] {
        symlink(target, d.path().join(name)).unwrap();
    }
    let resolve = |path, follow| root.resolve("/", path, follow).map(|r| r.guest);
    for name in ["alias", "nested", "outer"] {
        let link = d.path().join(name);
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(resolve(name, false).unwrap(), format!("/{name}"));
        #[cfg(target_os = "linux")]
        assert_eq!(fs::metadata(link).unwrap_err().raw_os_error(), Some(20));
        assert_eq!(resolve(name, true), Err(ENOTDIR));
    }
    assert_eq!(resolve("absolute", true), Err(ENOTDIR));
    assert_eq!(resolve("alias/", false), Err(ENOTDIR));
    assert_eq!(resolve("plain", true).unwrap(), "/leaf");
    assert_eq!(resolve("directory", true).unwrap(), "/dir");
    assert_eq!(resolve("directory/file", true).unwrap(), "/dir/file");
    assert!(fs::metadata(d.path().join("directory")).unwrap().is_dir());
}

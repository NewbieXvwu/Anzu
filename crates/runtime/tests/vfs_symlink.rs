// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_abi::errno::ENOTDIR;
use anzu_runtime::vfs::Root;
use std::os::unix::fs::symlink;

#[test]
fn directory_suffix_in_link() {
    let d = tempfile::tempdir().unwrap();
    let root = Root::new(d.path(), None);
    std::fs::write(d.path().join("leaf"), b"x").unwrap();
    symlink("leaf/", d.path().join("alias")).unwrap();
    assert_eq!(root.resolve("/", "alias", false).unwrap().guest, "/alias");
    assert_eq!(
        std::fs::metadata(d.path().join("alias"))
            .unwrap_err()
            .raw_os_error(),
        Some(20)
    );
    assert_eq!(
        root.resolve("/", "alias", true).map(|r| r.guest),
        Err(ENOTDIR)
    );
}

// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_abi::errno::ENAMETOOLONG;
use anzu_runtime::vfs::Root;

#[test]
fn component_length() {
    let d = tempfile::tempdir().unwrap();
    let root = Root::new(d.path(), None);
    let n = "a".repeat(256);
    assert_eq!(
        std::fs::metadata(d.path().join(&n))
            .unwrap_err()
            .raw_os_error(),
        Some(36)
    );
    assert!(root.resolve("/", &"a".repeat(255), true).is_ok());
    let err = |p: &str| root.resolve("/", p, true).err();
    assert_eq!([err(&n), err(&format!("{n}/x"))], [Some(ENAMETOOLONG); 2]);
}

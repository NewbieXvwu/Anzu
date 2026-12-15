// SPDX-License-Identifier: GPL-3.0-or-later

#![cfg(unix)]

use anzu_abi::errno::{ENAMETOOLONG, ENOENT};
use anzu_runtime::vfs::Root;
use std::fs;
use std::os::unix::fs::symlink;

#[test]
fn component_length() {
    let d = tempfile::tempdir().unwrap();
    let root = Root::new(d.path(), None);
    let resolve = |p: &str| root.resolve("/", p, true).map(|r| r.guest);
    for (i, valid) in ["a".repeat(255), "界".repeat(85)].iter().enumerate() {
        let long = format!("{valid}x");
        assert_eq!((valid.len(), long.len()), (255, 256));
        // A missing last component can still be created.
        assert_eq!(resolve(valid), Ok(format!("/{valid}")));
        fs::create_dir(d.path().join(valid)).unwrap();
        fs::write(d.path().join(valid).join("file"), b"x").unwrap();
        let short = format!("{valid}/file");
        assert_eq!(resolve(&short), Ok(format!("/{short}")));
        let link = format!("alias{i}");
        symlink(&long, d.path().join(&link)).unwrap();
        for path in [
            &long,
            &format!("{long}/file"),
            &link,
            &format!("{link}/file"),
        ] {
            assert_eq!(resolve(path), Err(ENAMETOOLONG));
            #[cfg(target_os = "linux")]
            assert_eq!(
                fs::metadata(d.path().join(path))
                    .unwrap_err()
                    .raw_os_error(),
                Some(36)
            );
        }
        assert_eq!(resolve(&format!("missing/{long}")), Err(ENOENT));
        assert_eq!(
            root.resolve("/", &link, false).unwrap().guest,
            format!("/{link}")
        );
    }
}

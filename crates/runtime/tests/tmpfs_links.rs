// SPDX-License-Identifier: GPL-3.0-or-later

use anzu_abi::errno::ELOOP;
use anzu_runtime::{
    cred::Creds,
    tmpfs::{Tmpfs, ZeroClock},
};
use std::sync::Arc;

#[test]
fn total_link_count() {
    let fs = Tmpfs::new(Default::default(), Arc::new(ZeroClock));
    let c = Creds::new(1000, 1000);
    let root = fs.root();
    fs.symlink(root, "here", ".", &c).unwrap();
    let here = fs.lookup(root, "here", &c).unwrap();
    let resolve = |path: &str, follow| fs.resolve_path(root, path, follow, &c);

    assert_eq!(resolve(&"here/".repeat(40), true), Ok(root));
    assert_eq!(resolve(&"here/".repeat(41), true), Err(ELOOP));
    let final_link = format!("{}here", "here/".repeat(40));
    assert_eq!(resolve(&final_link, false), Ok(here));
    assert_eq!(resolve(&format!("{final_link}/"), false), Err(ELOOP));

    let mut previous = ".".to_owned();
    for i in 1..=41 {
        let name = format!("link{i}");
        fs.symlink(root, &name, &previous, &c).unwrap();
        previous = name;
    }
    assert_eq!(resolve("link40", true), Ok(root));
    assert_eq!(resolve("link41", true), Err(ELOOP));
    assert_eq!(resolve("here/link38/here", true), Ok(root));
    assert_eq!(resolve("here/link39/here", true), Err(ELOOP));
    // Every new lookup gets a fresh budget.
    assert_eq!(resolve("link39/here", true), Ok(root));
}

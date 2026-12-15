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
    let walk = |n| fs.resolve_path(root, &"here/".repeat(n), true, &c);
    assert_eq!(walk(40), Ok(root));
    assert_eq!(walk(41), Err(ELOOP));
}

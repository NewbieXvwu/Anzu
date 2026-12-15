// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_runtime::cgroupfs::CgroupFs;

#[test]
fn removing_last_threaded_child_restores_domain() {
    let fs = CgroupFs::new();
    for p in ["/d", "/d/worker", "/d/sibling"] {
        fs.mkdir(p).unwrap();
    }
    fs.write_file("/d/worker", "cgroup.type", "threaded", None)
        .unwrap();
    fs.rmdir("/d/worker").unwrap();
    let kind = |p| fs.read_file(p, "cgroup.type").unwrap();
    assert_eq!([kind("/d"), kind("/d/sibling")], ["domain\n", "domain\n"]);
}

#[test]
fn root_allows_threaded_child() {
    let fs = CgroupFs::new();
    fs.mkdir("/worker").unwrap();
    assert_eq!(
        fs.write_file("/worker", "cgroup.type", "threaded", None),
        Ok(())
    );
}

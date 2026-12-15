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

#[test]
fn root_keeps_populated_domain_siblings_and_filters_controllers() {
    let fs = CgroupFs::new();
    fs.write_file("/", "cgroup.subtree_control", "+cpu +memory", None)
        .unwrap();
    fs.mkdir("/ordinary").unwrap();
    fs.write_file("/ordinary", "cgroup.procs", "10", None)
        .unwrap();
    fs.mkdir("/worker").unwrap();
    fs.write_file("/worker", "cgroup.type", "threaded", None)
        .unwrap();
    assert_eq!(
        fs.read_file("/worker", "cgroup.controllers").unwrap(),
        "cpu\n"
    );
    assert_eq!(
        fs.read_file("/ordinary", "cgroup.type").unwrap(),
        "domain\n"
    );
    assert_eq!(fs.read_file("/ordinary", "cgroup.procs").unwrap(), "10\n");
    fs.mkdir("/later").unwrap();
    assert_eq!(fs.read_file("/later", "cgroup.type").unwrap(), "domain\n");
}

#[test]
fn last_child_and_active_controller_are_independent_causes() {
    let fs = CgroupFs::new();
    fs.write_file("/", "cgroup.subtree_control", "+cpu", None)
        .unwrap();
    for path in ["/d", "/d/a", "/d/b", "/d/empty", "/d/empty/deep"] {
        fs.mkdir(path).unwrap();
    }
    let kind = |p| fs.read_file(p, "cgroup.type").unwrap();
    for path in ["/d/a", "/d/b"] {
        fs.write_file(path, "cgroup.type", "threaded", None)
            .unwrap();
    }
    fs.rmdir("/d/a").unwrap();
    assert_eq!(kind("/d"), "domain threaded\n");
    assert_eq!(kind("/d/empty/deep"), "domain invalid\n");
    fs.write_file("/d", "cgroup.procs", "11", None).unwrap();
    fs.write_file("/d", "cgroup.subtree_control", "+cpu", None)
        .unwrap();
    fs.rmdir("/d/b").unwrap();
    assert_eq!(kind("/d"), "domain threaded\n");
    fs.write_file("/d", "cgroup.subtree_control", "-cpu", None)
        .unwrap();
    assert_eq!(kind("/d"), "domain\n");
    assert_eq!(kind("/d/empty/deep"), "domain\n");

    fs.write_file("/d", "cgroup.subtree_control", "+cpu", None)
        .unwrap();
    assert_eq!(kind("/d"), "domain threaded\n");
    fs.write_file("/", "cgroup.procs", "11", None).unwrap();
    assert_eq!(kind("/d"), "domain\n");
    fs.write_file("/d", "cgroup.procs", "11", None).unwrap();
    assert_eq!(kind("/d"), "domain threaded\n");
    fs.remove_process(11);
    assert_eq!(kind("/d"), "domain\n");
    assert_eq!(kind("/d/empty"), "domain\n");
}

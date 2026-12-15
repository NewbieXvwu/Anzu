// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_runtime::cgroupfs::CgroupFs;

#[test]
fn member_tid_moves_the_whole_process() {
    let fs = CgroupFs::new();
    fs.mkdir("/app").unwrap();
    fs.register_process(41);
    fs.register_thread(41, 42);
    fs.write_file("/app", "cgroup.procs", "42", None).unwrap();
    assert_eq!(fs.read_file("/app", "cgroup.procs").unwrap(), "41\n");
    assert_eq!(fs.read_file("/app", "cgroup.threads").unwrap(), "41\n42\n");
    assert_eq!(fs.render_proc_cgroup(41), "0::/app\n");
    fs.remove_process(41);
    assert!(fs.rmdir("/app").is_ok());
}

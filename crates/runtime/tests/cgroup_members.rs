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

use anzu_runtime::cgroupfs::CgroupCallbacks;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Moves(Mutex<Vec<(u32, String, String)>>);

impl CgroupCallbacks for Moves {
    fn on_move(&self, pid: u32, old: &str, new: &str) {
        self.0.lock().unwrap().push((pid, old.into(), new.into()));
    }
}

#[test]
fn leader_member_and_caller_id_keep_one_process_record() {
    let calls = Arc::new(Moves::default());
    let fs = CgroupFs::with_config(Default::default(), calls.clone());
    fs.mkdir("/a").unwrap();
    fs.mkdir("/b").unwrap();
    fs.register_process(41);
    fs.register_thread(41, 42);
    fs.register_thread(41, 43);
    for (old, new, id) in [("/", "/a", "41"), ("/a", "/b", "42"), ("/b", "/a", "0")] {
        fs.write_file(new, "cgroup.procs", id, Some(43)).unwrap();
        fs.write_file(new, "cgroup.procs", "43", None).unwrap();
        assert_eq!(fs.read_file(old, "cgroup.procs").unwrap(), "");
        assert_eq!(fs.read_file(old, "cgroup.threads").unwrap(), "");
        assert_eq!(fs.read_file(new, "cgroup.procs").unwrap(), "41\n");
        assert_eq!(fs.read_file(new, "cgroup.threads").unwrap(), "41\n42\n43\n");
        for tid in 41..=43 {
            assert_eq!(fs.render_proc_cgroup(tid), format!("0::{new}\n"));
        }
        assert_eq!(
            std::mem::take(&mut *calls.0.lock().unwrap()),
            [(41, old.to_owned(), new.to_owned())]
        );
    }
    fs.mkdir("/a/workers").unwrap();
    fs.write_file("/a/workers", "cgroup.type", "threaded", None)
        .unwrap();
    fs.write_file("/a/workers", "cgroup.threads", "42", None)
        .unwrap();
    assert_eq!(fs.render_proc_cgroup(42), "0::/a/workers\n");
    fs.write_file("/a", "cgroup.procs", "42", None).unwrap();
    assert_eq!(
        fs.read_file("/a", "cgroup.threads").unwrap(),
        "41\n42\n43\n"
    );
    assert!(calls.0.lock().unwrap().is_empty());

    fs.remove_process(41);
    fs.rmdir("/a/workers").unwrap();
    fs.rmdir("/a").unwrap();
    fs.rmdir("/b").unwrap();
    fs.register_process(42);
    assert_eq!(fs.read_file("/", "cgroup.procs").unwrap(), "42\n");
    assert_eq!(fs.read_file("/", "cgroup.threads").unwrap(), "42\n");
}

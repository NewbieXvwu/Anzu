// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_abi::errno::EOPNOTSUPP;
use anzu_runtime::cgroupfs::{CgroupCallbacks, CgroupFs};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Calls(Mutex<Vec<Vec<u32>>>);

impl CgroupCallbacks for Calls {
    fn on_kill(&self, _: &str, pids: &[u32]) {
        self.0.lock().unwrap().push(pids.to_vec());
    }
}

fn setup() -> (CgroupFs, Arc<Calls>) {
    let calls = Arc::new(Calls::default());
    let fs = CgroupFs::with_config(Default::default(), calls.clone());
    fs.mkdir("/d").unwrap();
    fs.mkdir("/d/w").unwrap();
    fs.write_file("/d/w", "cgroup.type", "threaded", None)
        .unwrap();
    fs.register_process(41);
    fs.register_thread(41, 42);
    (fs, calls)
}

#[test]
fn threaded_procs_write_moves_every_thread_and_keeps_domain_owner() {
    let (fs, _) = setup();
    assert_eq!(fs.read_file("/d/w", "cgroup.procs"), Err(EOPNOTSUPP));
    fs.write_file("/d/w", "cgroup.procs", "42", None).unwrap();
    assert_eq!(fs.read_file("/d", "cgroup.procs").unwrap(), "41\n");
    assert_eq!(fs.read_file("/d", "cgroup.threads").unwrap(), "");
    assert_eq!(fs.read_file("/d/w", "cgroup.threads").unwrap(), "41\n42\n");
    for tid in [41, 42] {
        assert_eq!(fs.render_proc_cgroup(tid), "0::/d/w\n");
    }
    fs.write_file("/d", "cgroup.procs", "41", None).unwrap();
    assert_eq!(fs.read_file("/d", "cgroup.threads").unwrap(), "41\n42\n");
    fs.rmdir("/d/w").unwrap();
}

#[test]
fn threaded_kill_rejects_before_callback() {
    let (fs, calls) = setup();
    fs.write_file("/d", "cgroup.procs", "41", None).unwrap();
    fs.write_file("/d/w", "cgroup.threads", "42", None).unwrap();
    assert_eq!(
        fs.write_file("/d/w", "cgroup.kill", "1", None),
        Err(EOPNOTSUPP)
    );
    assert!(calls.0.lock().unwrap().is_empty());
    fs.write_file("/d", "cgroup.kill", "1", None).unwrap();
    assert_eq!(*calls.0.lock().unwrap(), [vec![41]]);
}

// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_runtime::cgroupfs::{CgroupCallbacks, CgroupFs};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Seen(Mutex<Vec<u32>>);
impl CgroupCallbacks for Seen {
    fn on_freeze(&self, _: &str, frozen: bool, pids: &[u32]) {
        if !frozen {
            self.0.lock().unwrap().extend_from_slice(pids);
        }
    }
}

#[test]
fn child_keeps_its_own_freeze() {
    let cb = Arc::new(Seen::default());
    let fs = CgroupFs::with_config(Default::default(), cb.clone());
    for p in ["/d", "/d/kept", "/d/normal"] {
        fs.mkdir(p).unwrap();
    }
    fs.write_file("/d/kept", "cgroup.procs", "41", None)
        .unwrap();
    fs.write_file("/d/normal", "cgroup.procs", "42", None)
        .unwrap();
    fs.write_file("/d/kept", "cgroup.freeze", "1", None)
        .unwrap();
    fs.write_file("/d", "cgroup.freeze", "1", None).unwrap();
    fs.write_file("/d", "cgroup.freeze", "0", None).unwrap();
    assert!(
        fs.read_file("/d/kept", "cgroup.events")
            .unwrap()
            .contains("frozen 1")
    );
    assert_eq!(*cb.0.lock().unwrap(), vec![42]);
}

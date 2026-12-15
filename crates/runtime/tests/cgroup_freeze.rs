// SPDX-License-Identifier: GPL-3.0-or-later

use anzu_runtime::cgroupfs::{CgroupCallbacks, CgroupFs};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Seen(Mutex<Vec<(String, bool, Vec<u32>)>>);

impl CgroupCallbacks for Seen {
    fn on_freeze(&self, path: &str, frozen: bool, pids: &[u32]) {
        self.0
            .lock()
            .unwrap()
            .push((path.into(), frozen, pids.to_vec()));
    }
}

#[test]
fn child_keeps_its_own_freeze() {
    let cb = Arc::new(Seen::default());
    let fs = CgroupFs::with_config(Default::default(), cb.clone());
    for path in ["/d", "/d/kept", "/d/kept/nested", "/d/normal"] {
        fs.mkdir(path).unwrap();
    }
    let members = [("/d/kept", 41), ("/d/normal", 42), ("/d/kept/nested", 43)];
    for (path, pid) in members {
        fs.write_file(path, "cgroup.procs", &pid.to_string(), None)
            .unwrap();
    }

    let step = |path: &str, freeze: bool, states: [bool; 3], changed: &[u32]| {
        fs.write_file(path, "cgroup.freeze", if freeze { "1" } else { "0" }, None)
            .unwrap();
        for ((group, _), expected) in members.into_iter().zip(states) {
            let events = fs.read_file(group, "cgroup.events").unwrap();
            assert!(
                events
                    .lines()
                    .any(|line| line == format!("frozen {}", u8::from(expected))),
                "{group}: {events}"
            );
        }
        let events = std::mem::take(&mut *cb.0.lock().unwrap());
        if changed.is_empty() {
            assert!(events.is_empty());
        } else {
            assert_eq!(events, [(path.into(), freeze, changed.to_vec())]);
        }
    };

    // A child's own freeze protects both it and its descendants from a parent thaw.
    step("/d/kept", true, [true, false, true], &[41, 43]);
    step("/d", true, [true; 3], &[42]);
    step("/d", true, [true; 3], &[]);
    step("/d", false, [true, false, true], &[42]);
    step("/d", false, [true, false, true], &[]);
    step("/d/kept", false, [false; 3], &[41, 43]);

    // A child request made under a frozen ancestor takes effect on thaw.
    step("/d", true, [true; 3], &[41, 42, 43]);
    step("/d/kept/nested", true, [true; 3], &[]);
    step("/d", false, [false, false, true], &[41, 42]);
    step("/d/kept/nested", false, [false; 3], &[43]);
}

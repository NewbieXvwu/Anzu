// SPDX-License-Identifier: GPL-3.0-or-later
//! Scheduling queries about guest threads: `getpriority(2)`,
//! `sched_getparam(2)` and `sched_getscheduler(2)`, which ART makes when it
//! dumps its threads.
//!
//! The runtime does not change a guest thread's scheduling, so every live
//! guest thread has what Linux gives a new ordinary task: `SCHED_OTHER`,
//! priority 0 and nice 0. A thread id names a live guest thread of any
//! guest process, and 0 the caller, as Linux's `find_task_by_vpid` does.

use std::sync::LazyLock;

use anzu_abi::errno::EFAULT;
use mach2::traps::mach_task_self;
use mach2::vm::mach_vm_write;

use crate::attrs::{self, PRIO_PGRP, PRIO_PROCESS, PRIO_USER, SchedAttrs};

/// The scheduling state of every guest thread.
static ORDINARY: LazyLock<SchedAttrs> =
    LazyLock::new(|| SchedAttrs::new(1).expect("one CPU is a valid mask"));

/// The live guest thread `tid`, or the caller for 0.
fn thread(tid: i32) -> Option<&'static SchedAttrs> {
    (tid == 0 || super::task::with_task(None, tid, |_| ()).is_some()).then_some(&*ORDINARY)
}

/// The guest threads `getpriority(which, who)` covers, as `kernel/sys.c`
/// picks them: one thread, a process group, or every thread of a real uid.
fn threads(which: u32, who: i32) -> Vec<&'static SchedAttrs> {
    let found = match which {
        PRIO_PROCESS => thread(who).is_some(),
        // Guest processes share the host's process group, which getpgid
        // reports for them.
        // SAFETY: a plain process query.
        PRIO_PGRP => who == 0 || who == unsafe { libc::getpgrp() },
        PRIO_USER => {
            let uid = match who {
                0 => super::task::process().creds.lock().unwrap().uid,
                _ => who as u32,
            };
            super::task::all_processes()
                .iter()
                .any(|p| p.creds.lock().unwrap().uid == uid)
        }
        _ => false,
    };
    if found { vec![&*ORDINARY] } else { Vec::new() }
}

/// `getpriority(which, who)`: the raw call returns 20 minus nice.
pub(super) fn getpriority(which: u64, who: u64) -> i64 {
    match attrs::getpriority(which as i32 as u32, who as i32 as u32, |which, who| {
        threads(which, who as i32)
    }) {
        Ok(priority) => priority.into(),
        Err(e) => -e,
    }
}

/// `sched_getparam(pid, param)`, storing `struct sched_param`'s one `int`.
pub(super) fn sched_getparam(pid: u64, param: u64) -> i64 {
    let priority = match attrs::sched_getparam(pid as i32, param == 0, thread) {
        Ok(priority) => priority,
        Err(e) => return -e,
    };
    // SAFETY: Mach checks the guest destination.
    let kr = unsafe {
        mach_vm_write(
            mach_task_self(),
            param,
            std::ptr::addr_of!(priority) as usize,
            size_of::<i32>() as u32,
        )
    };
    if kr != 0 { -EFAULT } else { 0 }
}

/// `sched_getscheduler(pid)`.
pub(super) fn sched_getscheduler(pid: u64) -> i64 {
    match attrs::sched_target(pid as i32, thread) {
        Ok(t) => t.get_scheduler().into(),
        Err(e) => -e,
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-thread runtime state: one [`Task`] for each guest thread.
//!
//! Each guest thread runs on a host thread of its own, and finds its task
//! through a host thread-specific data key. Rust code reads the key with
//! `pthread_getspecific`; the system-call entry, which must not call
//! anything before it has saved the guest's registers, reads the same slot
//! straight from the thread's TSD block (`TPIDRRO_EL0`), the way Darwin's
//! own `pthread_getspecific` does. [`init`] checks that both agree before
//! the guest starts.

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use super::signal::TaskSignals;

/// The runtime's state for one guest thread.
#[repr(C)]
pub(super) struct Task {
    /// Set while runtime code runs on this thread: from system-call entry
    /// until the guest's thread pointer is back, and before the program
    /// starts. The signal handler reads it to tell guest code from host
    /// code. The entry assembly reaches it at offset 0.
    pub in_host: AtomicU32,
    pub signals: TaskSignals,
}

const _: () = assert!(std::mem::offset_of!(Task, in_host) == 0);

/// The TSD key that holds each guest thread's [`Task`]; the entry assembly
/// loads it, so it is read as a plain word there.
#[unsafe(no_mangle)]
pub static ANZU_TASK_KEY: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Creates the key and the task of the calling thread, the guest's first.
pub(super) fn init() -> Result<(), String> {
    let mut key: libc::pthread_key_t = 0;
    // SAFETY: creates a key with no destructor.
    if unsafe { libc::pthread_key_create(&mut key, None) } != 0 {
        return Err("creating the task key failed".into());
    }
    let key = key as usize;
    ANZU_TASK_KEY.store(key, Ordering::SeqCst);
    let task = Box::into_raw(Box::new(Task {
        in_host: AtomicU32::new(1),
        signals: TaskSignals::default(),
    }));
    // SAFETY: the task lives as long as its thread.
    if unsafe { libc::pthread_setspecific(key as libc::pthread_key_t, task.cast()) } != 0 {
        return Err("setting the task key failed".into());
    }
    if direct(key) != task.cast() {
        return Err("this host's thread-specific data layout is not the expected one".into());
    }
    Ok(())
}

/// The slot for `key` read the way the system-call entry reads it.
fn direct(key: usize) -> *mut libc::c_void {
    let base: u64;
    // SAFETY: TPIDRRO_EL0 holds the address of this thread's TSD block,
    // with the CPU number in its low bits on some releases.
    unsafe {
        std::arch::asm!("mrs {}, tpidrro_el0", out(reg) base, options(nomem, nostack));
        *((base & !7) as *const *mut libc::c_void).add(key)
    }
}

/// The calling thread's task, if it runs a guest thread.
pub(super) fn current() -> Option<&'static Task> {
    let key = ANZU_TASK_KEY.load(Ordering::Relaxed);
    if key == usize::MAX {
        return None;
    }
    // SAFETY: the slot holds null or a task that outlives its thread's use.
    unsafe { (libc::pthread_getspecific(key as libc::pthread_key_t) as *const Task).as_ref() }
}

/// The calling thread's task, for code that only runs on guest threads.
pub(super) fn this() -> &'static Task {
    current().expect("a guest thread has a task")
}

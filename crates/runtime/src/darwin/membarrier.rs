// SPDX-License-Identifier: GPL-3.0-or-later
//! Darwin backend for Linux `membarrier(2)`.
//!
//! On Apple arm64, `mprotect` invalidates TLBs with broadcast `TLBI`
//! instructions rather than IPIs, so it does not force other cores through a
//! barrier or context-synchronizing instruction. Instead, we enumerate all
//! host threads via `task_threads()` and call
//! `thread_get_register_pointer_values()` on every thread except the caller,
//! then `mach_port_deallocate` each returned port and `mach_vm_deallocate` the
//! array. Reading a thread's registers forces a running thread off-core,
//! providing both the memory barrier for `PRIVATE_EXPEDITED` and the context
//! synchronization required by `PRIVATE_EXPEDITED_SYNC_CORE` (the same
//! technique Wine uses for `NtFlushProcessWriteBuffers` on macOS).
//!
//! Because all guest processes live in one host process, flushing all host
//! threads is a conservative superset of Linux's per-`mm` barrier.

use std::mem::size_of;
use std::sync::atomic::{Ordering, fence};

use anzu_abi::errno::{EIO, ENOMEM};
use mach2::kern_return::{KERN_RESOURCE_SHORTAGE, KERN_SUCCESS, KERN_TERMINATED, kern_return_t};
use mach2::mach_port::mach_port_deallocate;
use mach2::mach_types::{thread_act_array_t, thread_act_t};
use mach2::message::{MACH_SEND_INVALID_DEST, mach_msg_type_number_t};
use mach2::task::task_threads;
use mach2::thread_state::thread_get_register_pointer_values;
use mach2::traps::mach_task_self;
use mach2::vm::mach_vm_deallocate;
use mach2::vm_types::{mach_vm_address_t, mach_vm_size_t};

use crate::membarrier::{ThreadQuery, flush_threads};

fn classify_register_query(kr: kern_return_t) -> ThreadQuery {
    match kr {
        KERN_SUCCESS => ThreadQuery::Ok,
        // Confirmed thread exit after `task_threads()` snapshotted the list:
        // a terminated thread is already off-core.
        KERN_TERMINATED | MACH_SEND_INVALID_DEST => ThreadQuery::Exited,
        KERN_RESOURCE_SHORTAGE => ThreadQuery::Failed(ENOMEM),
        _ => ThreadQuery::Failed(EIO),
    }
}

fn flush_process_write_buffers() -> Result<(), i64> {
    fence(Ordering::SeqCst);

    // SAFETY: plain Mach/pthread queries on the current task and thread.
    // `pthread_mach_thread_np` returns a borrowed port name (no new send right).
    let task = unsafe { mach_task_self() };
    let self_thread = unsafe { libc::pthread_mach_thread_np(libc::pthread_self()) };

    let mut threads: thread_act_array_t = std::ptr::null_mut();
    let mut count: mach_msg_type_number_t = 0;

    // SAFETY: `task_threads` writes an out-of-line array of `count` thread send
    // rights owned by this task, which we deallocate below.
    let kr = unsafe { task_threads(task, &mut threads, &mut count) };
    if kr != KERN_SUCCESS {
        return Err(if kr == KERN_RESOURCE_SHORTAGE {
            ENOMEM
        } else {
            EIO
        });
    }

    if !threads.is_null() && count > 0 {
        // SAFETY: `task_threads` succeeded with `count` valid `thread_act_t` entries.
        let list = unsafe { std::slice::from_raw_parts(threads, count as usize) };
        let mut values = [0usize; 64];
        let byte_len = (count as usize).saturating_mul(size_of::<thread_act_t>());
        flush_threads(
            list,
            self_thread,
            |thread| {
                let mut sp: usize = 0;
                let mut len: usize = values.len();
                // SAFETY: `thread` is a valid send right returned by `task_threads`
                // and `sp`/`len`/`values` point to valid stack storage.
                let kr = unsafe {
                    thread_get_register_pointer_values(
                        thread,
                        &mut sp,
                        &mut len,
                        values.as_mut_ptr(),
                    )
                };
                classify_register_query(kr)
            },
            |thread| {
                // SAFETY: every entry in `list` (including `self_thread`) holds a
                // send right acquired by `task_threads` and must be released.
                unsafe {
                    mach_port_deallocate(task, thread);
                }
            },
            || {
                // SAFETY: `threads` was VM-allocated by `task_threads` with `byte_len` bytes.
                unsafe {
                    mach_vm_deallocate(
                        task,
                        threads as mach_vm_address_t,
                        byte_len as mach_vm_size_t,
                    );
                }
            },
        )?;
    }

    fence(Ordering::SeqCst);
    Ok(())
}

/// `membarrier(cmd, flags, cpu_id)`.
pub(super) fn syscall(cmd: u64, flags: u64, cpu_id: u64) -> i64 {
    let p = super::task::process();
    match p.membarrier.call(
        cmd as i32,
        flags as u32,
        cpu_id as i32,
        flush_process_write_buffers,
    ) {
        Ok(r) => r,
        Err(e) => -e,
    }
}

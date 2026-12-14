// SPDX-License-Identifier: GPL-3.0-or-later
//! Darwin backend for Linux `membarrier(2)`.
//!
//! Uses a dedicated private anonymous page (kept outside the guest's
//! [`crate::mm::Maps`] so `fork` / `execve` / process exit never unmap it) and
//! flips it `PROT_READ | PROT_WRITE` -> dirty write -> `PROT_NONE` under a
//! mutex to force a host TLB/write-buffer barrier across the process's threads
//! (`FlushProcessWriteBuffers` / asymmetric-fence technique).

use std::sync::Mutex;
use std::sync::atomic::{Ordering, fence};

struct BarrierPage {
    ptr: *mut u8,
    len: usize,
    seq: u8,
}

// SAFETY: `BarrierPage` is only accessed while holding `BARRIER_PAGE`, which
// serializes all `mprotect` transitions and volatile stores to the private page.
unsafe impl Send for BarrierPage {}

static BARRIER_PAGE: Mutex<Option<BarrierPage>> = Mutex::new(None);

fn host_page_size() -> usize {
    // SAFETY: plain POSIX query.
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if sz > 0 { sz as usize } else { 0x4000 }
}

fn flush_process_write_buffers() -> Result<(), i64> {
    let mut guard = BARRIER_PAGE.lock().unwrap_or_else(|e| e.into_inner());
    let page = match guard.as_mut() {
        Some(p) => p,
        None => {
            let len = host_page_size();
            // SAFETY: private anonymous host mapping outside guest address space.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(-super::syscall::errno());
            }
            guard.insert(BarrierPage {
                ptr: ptr.cast::<u8>(),
                len,
                seq: 0,
            })
        }
    };

    fence(Ordering::SeqCst);

    // SAFETY: `page.ptr..page.ptr + page.len` is our private mmap'd page and
    // `BARRIER_PAGE` serializes all concurrent callers so another thread cannot
    // downgrade the page to `PROT_NONE` while we write to it.
    unsafe {
        if libc::mprotect(
            page.ptr.cast::<libc::c_void>(),
            page.len,
            libc::PROT_READ | libc::PROT_WRITE,
        ) != 0
        {
            return Err(-super::syscall::errno());
        }
        page.seq = page.seq.wrapping_add(1);
        std::ptr::write_volatile(page.ptr, page.seq);
        fence(Ordering::SeqCst);
        if libc::mprotect(page.ptr.cast::<libc::c_void>(), page.len, libc::PROT_NONE) != 0 {
            return Err(-super::syscall::errno());
        }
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

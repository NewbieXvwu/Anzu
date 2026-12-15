// SPDX-License-Identifier: GPL-3.0-or-later
//! The guest's address space: the record of its mappings, and operations
//! Darwin has no POSIX call for.

use std::os::fd::RawFd;
use std::sync::MutexGuard;

use crate::mm::{Backing, Maps, PROT_EXEC, PROT_READ, PROT_WRITE, Region};
use anzu_abi::errno::{EINVAL, ENOMEM};
use mach2::traps::mach_task_self;
use mach2::vm_statistics::{VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE};

/// Linux `mremap` with `MREMAP_MAYMOVE`: moves the pages of
/// `old..old + old_len` to `to` (or anywhere) and grows the mapping to
/// `new_len` with zero pages of the same protection. Lengths are
/// page-aligned and `new_len > old_len` unless `to` is given. With `keep`,
/// the old range stays mapped and shares the moved memory, for the caller
/// to replace (`MREMAP_DONTUNMAP`).
pub fn move_pages(old: u64, old_len: u64, new_len: u64, to: Option<u64>, keep: bool) -> i64 {
    let dest = match to {
        Some(d) => {
            if !d.is_multiple_of(0x4000) || (d < old + old_len && old < d + new_len) {
                return -EINVAL;
            }
            d
        }
        None => {
            // SAFETY: a fresh reservation for the new range.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    new_len as usize,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                return -ENOMEM;
            }
            p as u64
        }
    };
    let moved = old_len.min(new_len);
    let mut at = dest;
    let mut cur = 0;
    let mut max = 0;
    // SAFETY: both ranges belong to the guest; copy = false moves the same
    // memory objects, as Linux moves the same pages.
    let kr = super::binder::change_mapping(dest, new_len, || {
        let kr = unsafe {
            mach2::vm::mach_vm_remap(
                mach_task_self(),
                &mut at,
                moved,
                0,
                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                mach_task_self(),
                old,
                0,
                &mut cur,
                &mut max,
                mach2::vm_inherit::VM_INHERIT_COPY,
            )
        };
        if kr == 0 { 0 } else { -ENOMEM }
    });
    if kr != 0 {
        if to.is_none() {
            // SAFETY: the reservation made above.
            unsafe { libc::munmap(dest as *mut _, new_len as usize) };
        }
        return -ENOMEM;
    }
    if new_len > moved {
        // SAFETY: the tail of the new range, which this call owns.
        let p = unsafe {
            libc::mmap(
                (dest + moved) as *mut _,
                (new_len - moved) as usize,
                cur,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return -ENOMEM;
        }
    }
    if !keep {
        // SAFETY: the old range, now moved.
        super::binder::unmap(old, old_len);
    }
    dest as i64
}

/// Replaces `start..start + len` with fresh zero memory of protection
/// `prot`, as Linux leaves private anonymous memory that `MADV_DONTNEED`
/// or `MREMAP_DONTUNMAP` emptied.
pub(super) fn zero(start: u64, len: u64, prot: u32) -> i64 {
    // SAFETY: the guest's own private mapping, replaced in place.
    let p = unsafe {
        libc::mmap(
            start as *mut _,
            len as usize,
            prot as i32,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED { -ENOMEM } else { 0 }
}

/// The guest page size.
pub(super) const PAGE: u64 = 0x4000;

/// The record of the guest's mappings. Callers hold it across the host
/// call that changes a mapping, so that the record follows the host in the
/// same order.
pub(super) fn maps() -> MutexGuard<'static, Maps> {
    super::task::process()
        .maps
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Unmaps every mapping of the guest, for `execve`.
pub(super) fn unmap_all() {
    let mut m = maps();
    for (start, r) in m.iter() {
        // SAFETY: the guest's own mapping; no guest code runs any more.
        super::binder::unmap(start, r.end - start);
    }
    m.clear();
    let mm = &super::task::process().uffd;
    mm.registry.clear();
    mm.forget_all();
}

/// Rounds a length up to whole guest pages.
pub(super) fn pages(len: u64) -> u64 {
    len.next_multiple_of(PAGE)
}

/// A region with `prot` (Linux or Darwin bits, which agree for read, write
/// and execute) and nothing behind it.
pub(super) fn anon(prot: u64, shared: bool, name: Option<&str>) -> Region {
    Region {
        end: 0,
        prot: prot as u32 & (PROT_READ | PROT_WRITE | PROT_EXEC),
        shared,
        backing: Backing::Anon(name.map(Into::into)),
    }
}

/// A region with `prot` backed by the host file `fd`, shown as `path`,
/// from `offset`.
pub(super) fn file(prot: u64, shared: bool, path: &str, fd: RawFd, offset: u64) -> Region {
    // SAFETY: st is plain data that fstat fills.
    let st = unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        libc::fstat(fd, &mut st);
        st
    };
    Region {
        backing: Backing::File {
            path: path.into(),
            dev: st.st_dev as u64,
            inode: st.st_ino,
            offset,
        },
        ..anon(prot, shared, None)
    }
}

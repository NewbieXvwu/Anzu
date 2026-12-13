// SPDX-License-Identifier: GPL-3.0-or-later
//! Address-space operations Darwin has no POSIX call for.

use anzu_abi::errno::{EINVAL, ENOMEM};
use mach2::traps::mach_task_self;
use mach2::vm_statistics::{VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE};

/// Linux `mremap` with `MREMAP_MAYMOVE`: moves the pages of
/// `old..old + old_len` to `to` (or anywhere) and grows the mapping to
/// `new_len` with zero pages of the same protection. Lengths are
/// page-aligned and `new_len > old_len` unless `to` is given.
pub fn move_pages(old: u64, old_len: u64, new_len: u64, to: Option<u64>) -> i64 {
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
    // SAFETY: the old range, now moved.
    unsafe { libc::munmap(old as *mut _, old_len as usize) };
    dest as i64
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Darwin memory primitives behind userfaultfd's SIGBUS mode
//! (docs/gc.md): a missing page is kept inaccessible so the guest faults
//! on it, and the runtime fills it through a second view of the same
//! memory that only the runtime uses, then gives the page back its
//! protection.

use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm_inherit::VM_INHERIT_NONE;
use mach2::vm_statistics::VM_FLAGS_ANYWHERE;

use super::vm::PAGE;
use anzu_abi::errno::{EINVAL, ENOMEM};

/// A readable and writable second view of a guest range that shares its
/// memory. A guest fork that replaces the range's memory (fork.rs) leaves
/// the view on the old memory, so the view is made again afterwards.
pub(super) struct Alias {
    guest: u64,
    len: u64,
    view: u64,
}

impl Alias {
    /// A view of `guest..guest + len`, page aligned.
    pub(super) fn new(guest: u64, len: u64) -> Result<Alias, i64> {
        if !guest.is_multiple_of(PAGE) || !len.is_multiple_of(PAGE) || len == 0 {
            return Err(-EINVAL);
        }
        let mut at = 0;
        let (mut cur, mut max) = (0, 0);
        // SAFETY: remaps a guest range; copy = false shares its memory.
        let kr = unsafe {
            mach2::vm::mach_vm_remap(
                mach_task_self(),
                &mut at,
                len,
                0,
                VM_FLAGS_ANYWHERE,
                mach_task_self(),
                guest,
                0,
                &mut cur,
                &mut max,
                VM_INHERIT_NONE,
            )
        };
        if kr != KERN_SUCCESS {
            return Err(-ENOMEM);
        }
        let a = Alias {
            guest,
            len,
            view: at,
        };
        // SAFETY: the view just made; the guest's own protection is not
        // touched.
        let r = unsafe {
            libc::mprotect(
                at as *mut _,
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if r != 0 {
            return Err(-ENOMEM);
        }
        Ok(a)
    }

    /// The guest range the view covers.
    pub(super) fn range(&self) -> (u64, u64) {
        (self.guest, self.len)
    }

    /// The view's address for guest address `addr`, if the view covers
    /// `addr..addr + len`.
    fn at(&self, addr: u64, len: u64) -> Option<u64> {
        let end = addr.checked_add(len)?;
        (addr >= self.guest && end <= self.guest + self.len).then(|| self.view + addr - self.guest)
    }

    /// Fills `addr..addr + len` with `src`, or with zeroes for `None`,
    /// then gives the guest pages protection `prot`. The guest sees no
    /// partly filled page: the pages stay inaccessible until the copy is
    /// done.
    pub(super) fn fill(&self, addr: u64, len: u64, src: Option<&[u8]>, prot: u32) -> i64 {
        if !addr.is_multiple_of(PAGE) || !len.is_multiple_of(PAGE) || len == 0 {
            return -EINVAL;
        }
        let Some(at) = self.at(addr, len) else {
            return -EINVAL;
        };
        // SAFETY: the view is the runtime's own and covers the range.
        unsafe {
            match src {
                Some(s) if s.len() as u64 == len => {
                    std::ptr::copy_nonoverlapping(s.as_ptr(), at as *mut u8, len as usize)
                }
                Some(_) => return -EINVAL,
                None => std::ptr::write_bytes(at as *mut u8, 0, len as usize),
            }
            if libc::mprotect(addr as *mut _, len as usize, prot as i32) != 0 {
                return -ENOMEM;
            }
        }
        0
    }
}

impl Drop for Alias {
    fn drop(&mut self) {
        // SAFETY: the view is the runtime's own; the guest's memory stays.
        unsafe { mach2::vm::mach_vm_deallocate(mach_task_self(), self.view, self.len) };
    }
}

/// Makes `start..start + len` inaccessible, so the guest faults on it.
pub(super) fn hide(start: u64, len: u64) -> i64 {
    // SAFETY: a guest range the caller registered.
    let r = unsafe { libc::mprotect(start as *mut _, len as usize, libc::PROT_NONE) };
    if r == 0 { 0 } else { -ENOMEM }
}

/// For each page of `start..start + len`, whether it has memory behind it
/// (resident or paged out). A page without is one Linux would call
/// missing: never touched, or emptied by `MADV_DONTNEED`. Darwin also sets
/// `MINCORE_ANONYMOUS` on untouched anonymous pages, so only the two
/// residency bits count.
pub(super) fn backed(start: u64, len: u64) -> Result<Vec<bool>, i64> {
    const MINCORE_INCORE: u8 = 0x1;
    const MINCORE_PAGED_OUT: u8 = 0x20;
    let pages = (len / PAGE) as usize;
    let mut vec = vec![0u8; pages];
    // SAFETY: vec has one byte per page of the range.
    let r = unsafe { libc::mincore(start as *mut _, len as usize, vec.as_mut_ptr().cast()) };
    if r != 0 {
        return Err(-ENOMEM);
    }
    Ok(vec
        .into_iter()
        .map(|b| b & (MINCORE_INCORE | MINCORE_PAGED_OUT) != 0)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pages: u64) -> u64 {
        // SAFETY: a fresh mapping for the test.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                (pages * PAGE) as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        p as u64
    }

    fn byte(addr: u64) -> u8 {
        // SAFETY: a readable test page.
        unsafe { std::ptr::read_volatile(addr as *const u8) }
    }

    #[test]
    fn fills_hidden_pages_through_the_view() {
        let g = map(4);
        let a = Alias::new(g, 4 * PAGE).unwrap();
        assert_eq!(hide(g + PAGE, 2 * PAGE), 0);
        let src = vec![7u8; PAGE as usize];
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        assert_eq!(a.fill(g + PAGE, PAGE, Some(&src), rw as u32), 0);
        assert_eq!(byte(g + PAGE + 100), 7);
        assert_eq!(a.fill(g + 2 * PAGE, PAGE, None, libc::PROT_READ as u32), 0);
        assert_eq!(byte(g + 2 * PAGE), 0);
        // A guest write shows through the view.
        // SAFETY: page 0 is writable.
        unsafe { std::ptr::write_volatile(g as *mut u8, 3) };
        assert_eq!(byte(a.view), 3);
        assert_eq!(a.fill(g + 3 * PAGE, 2 * PAGE, None, 0), -EINVAL);
        assert_eq!(a.fill(g + 1, PAGE, None, 0), -EINVAL);
        drop(a);
        assert_eq!(byte(g + PAGE), 7);
        // SAFETY: the test's own mapping.
        unsafe { libc::munmap(g as *mut _, (4 * PAGE) as usize) };
    }

    #[test]
    fn untouched_pages_have_no_memory() {
        let g = map(4);
        // SAFETY: page 1 is writable.
        unsafe { std::ptr::write_volatile((g + PAGE) as *mut u8, 1) };
        assert_eq!(backed(g, 4 * PAGE).unwrap(), [false, true, false, false]);
        // SAFETY: the test's own mapping.
        unsafe { libc::munmap(g as *mut _, (4 * PAGE) as usize) };
    }
}

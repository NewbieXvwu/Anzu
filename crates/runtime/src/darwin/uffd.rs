// SPDX-License-Identifier: GPL-3.0-or-later
//! userfaultfd on Darwin, in SIGBUS mode (docs/gc.md): a missing page is
//! kept inaccessible so the guest faults on it, and the runtime fills it
//! through a second view of the same memory that only the runtime uses,
//! then gives the page back its protection. The registrations and the
//! ioctls are the host-neutral [`crate::uffd`].

use std::sync::{Arc, Mutex, Weak};

use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm_inherit::VM_INHERIT_NONE;
use mach2::vm_statistics::VM_FLAGS_ANYWHERE;

use super::files::{self, File, Object};
use super::task::Process;
use super::vm::PAGE;
use crate::mm::Backing;
use crate::uffd::{Registry, Userfaultfd};
use crate::waitq::Pollable;
use anzu_abi::errno::{EFAULT, EINVAL, ENOENT, ENOMEM};
use anzu_abi::uffd::{
    UFFD_MSG_SIZE, UFFDIO_API, UFFDIO_COPY, UFFDIO_REGISTER, UFFDIO_UNREGISTER, UFFDIO_WAKE,
    UFFDIO_ZEROPAGE, uffdio_api, uffdio_copy, uffdio_range, uffdio_register, uffdio_zeropage,
};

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

/// One process's userfaultfd state: its registrations, and the views the
/// runtime fills them through, made on first use.
#[derive(Default)]
pub(super) struct Mm {
    pub registry: Registry,
    views: Mutex<Vec<Arc<Alias>>>,
}

impl Mm {
    /// Drops the views over any part of `start..start + len`, where a
    /// mapping call replaced the memory.
    pub(super) fn forget(&self, start: u64, len: u64) {
        let end = start.saturating_add(len);
        self.views.lock().unwrap().retain(|a| {
            let (s, l) = a.range();
            s + l <= start || s >= end
        });
    }

    /// Drops every view, for `execve` and after a fork puts memory back.
    pub(super) fn forget_all(&self) {
        self.views.lock().unwrap().clear();
    }

    /// Hides again the registered pages of `start..start + len` that are
    /// not present, after a call changed the host protection there.
    pub(super) fn rehide(&self, start: u64, len: u64) {
        for (s, l) in self.registry.absent(start, len) {
            hide(s, l);
        }
    }

    /// A view covering `start..start + len`, made over `region` if none
    /// does yet.
    fn view(&self, start: u64, len: u64, region: (u64, u64)) -> Result<Arc<Alias>, i64> {
        let mut views = self.views.lock().unwrap();
        if let Some(a) = views.iter().find(|a| a.at(start, len).is_some()) {
            return Ok(a.clone());
        }
        let a = Arc::new(Alias::new(region.0, region.1 - region.0).map_err(|e| -e)?);
        views.push(a.clone());
        Ok(a)
    }
}

/// Process `p`'s memory, as userfaultfd reaches it.
pub(super) struct Host<'a>(pub &'a Process);

/// A mapped piece of a range, in one region.
struct Part {
    start: u64,
    len: u64,
    /// The whole region it lies in.
    region: (u64, u64),
    prot: u32,
    anon: bool,
}

impl Host<'_> {
    /// The mapped parts of `start..start + len`, each with the whole
    /// region it lies in and that region's protection; `None` if part of
    /// the range is unmapped.
    fn parts(&self, start: u64, len: u64) -> Option<Vec<Part>> {
        let end = start.checked_add(len)?;
        let maps = self.0.maps.lock().unwrap_or_else(|e| e.into_inner());
        let (parts, hole) = maps.within(start, end);
        if hole {
            return None;
        }
        Some(
            parts
                .into_iter()
                .map(|(s, r)| {
                    let region = maps.find(s).map_or((s, r.end), |(ws, w)| (ws, w.end));
                    Part {
                        start: s,
                        len: r.end - s,
                        region,
                        prot: r.host_prot() & 7,
                        anon: matches!(r.backing, Backing::Anon(_)),
                    }
                })
                .collect(),
        )
    }

    /// Whether `start..start + len` may be registered: mapped throughout,
    /// and anonymous, the only memory missing mode supports here.
    fn registrable(&self, start: u64, len: u64) -> bool {
        self.parts(start, len)
            .is_some_and(|p| !p.is_empty() && p.iter().all(|p| p.anon))
    }

    /// Gives `start..start + len` back its regions' protection.
    pub(super) fn restore(&self, start: u64, len: u64) {
        for p in self.parts(start, len).unwrap_or_default() {
            // SAFETY: a guest range, given back its own protection.
            unsafe { libc::mprotect(p.start as *mut _, p.len as usize, p.prot as i32) };
        }
    }

    /// Fills `dst..dst + len` from guest address `src`, or with zeroes,
    /// through the views, and gives it back its protection. Errors are
    /// errno values.
    fn fill(&self, dst: u64, len: u64, src: Option<u64>) -> Result<(), i64> {
        let parts = self.parts(dst, len).ok_or(ENOENT)?;
        for p in parts {
            let view = self.0.uffd.view(p.start, p.len, p.region)?;
            let from = src.map(|a| {
                // SAFETY: the guest passed a source of len bytes.
                unsafe {
                    std::slice::from_raw_parts((a + p.start - dst) as *const u8, p.len as usize)
                }
            });
            let r = view.fill(p.start, p.len, from, p.prot);
            if r < 0 {
                return Err(-r);
            }
        }
        Ok(())
    }
}

/// A userfaultfd descriptor's object. Its registrations belong to the
/// process that made it, wherever the descriptor goes.
pub(super) struct Uffd {
    fd: Arc<Userfaultfd>,
    owner: Weak<Process>,
}

impl Uffd {
    /// The last descriptor is closed: registrations go, and missing pages
    /// become ordinary memory.
    pub(super) fn close(&self) {
        self.fd.close();
        if let Some(p) = self.owner.upgrade() {
            let host = Host(&p);
            for (s, l) in p.uffd.registry.close_uffd(&self.fd) {
                host.restore(s, l);
            }
        }
    }

    pub(super) fn set_nonblock(&self, on: bool) {
        self.fd.set_nonblock(on);
    }

    pub(super) fn pollable(&self) -> Arc<dyn Pollable> {
        self.fd.clone()
    }
}

/// `userfaultfd(flags)`.
pub(super) fn userfaultfd(flags: u64) -> i64 {
    let Ok(flags) = u32::try_from(flags) else {
        return -EINVAL;
    };
    match Userfaultfd::new(flags) {
        Ok(fd) => {
            let (nonblock, cloexec) = (fd.is_nonblock(), fd.is_cloexec());
            let owner = Arc::downgrade(&super::task::this().process);
            files::install_object(
                Object::Userfaultfd(Arc::new(Uffd {
                    fd: Arc::new(fd),
                    owner,
                })),
                nonblock,
                cloexec,
            )
        }
        Err(e) => -e,
    }
}

/// Runs `f` on a copy of the guest's argument structure at `arg` and
/// writes the copy back only if `f` changed it, as Linux writes back only
/// the fields it sets.
fn with<T: Copy>(arg: u64, f: impl FnOnce(&mut T) -> Result<(), i64>) -> i64 {
    let ptr = arg as *mut T;
    // SAFETY: the guest passed its argument structure; the uapi
    // structures are plain data without padding.
    let old = unsafe { ptr.read_unaligned() };
    let mut new = old;
    let r = f(&mut new);
    let bytes = |v: &T| {
        // SAFETY: as above.
        unsafe { std::slice::from_raw_parts((v as *const T).cast::<u8>(), size_of::<T>()) }.to_vec()
    };
    if bytes(&new) != bytes(&old) {
        // SAFETY: as above.
        unsafe { ptr.write_unaligned(new) };
    }
    match r {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

/// `ioctl` on a userfaultfd; `None` for other files.
pub(super) fn ioctl(f: &File, cmd: u64, arg: u64) -> Option<i64> {
    let Some(Object::Userfaultfd(u)) = &f.object else {
        return None;
    };
    let fd = &u.fd;
    let cmd = cmd as u32;
    if !matches!(
        cmd,
        UFFDIO_API
            | UFFDIO_REGISTER
            | UFFDIO_UNREGISTER
            | UFFDIO_WAKE
            | UFFDIO_COPY
            | UFFDIO_ZEROPAGE
    ) {
        return Some(-EINVAL);
    }
    // Linux refuses every other command before the handshake without
    // reading the argument.
    if cmd != UFFDIO_API && !fd.is_initialized() {
        return Some(-EINVAL);
    }
    if arg == 0 {
        return Some(-EFAULT);
    }
    let Some(p) = u.owner.upgrade() else {
        return Some(-EINVAL);
    };
    let host = Host(&p);
    let reg = &p.uffd.registry;
    Some(match cmd {
        UFFDIO_API => with(arg, |a: &mut uffdio_api| {
            let r = fd.api(a);
            if r.is_err() {
                *a = uffdio_api {
                    api: 0,
                    features: 0,
                    ioctls: 0,
                };
            }
            r
        }),
        UFFDIO_REGISTER => with(arg, |r: &mut uffdio_register| {
            let (start, len) = (r.range.start, r.range.len);
            if !host.registrable(start, len) {
                return Err(EINVAL);
            }
            reg.ioctl_register(fd, r, |page| backed(page, PAGE).is_ok_and(|b| !b[0]))?;
            for (s, l) in reg.absent(start, len) {
                hide(s, l);
            }
            Ok(())
        }),
        UFFDIO_UNREGISTER => with(arg, |r: &mut uffdio_range| {
            for (s, l) in reg.ioctl_unregister(fd, r)? {
                host.restore(s, l);
            }
            Ok(())
        }),
        UFFDIO_WAKE => with(arg, |r: &mut uffdio_range| reg.ioctl_wake(fd, r)),
        UFFDIO_COPY => with(arg, |c: &mut uffdio_copy| {
            reg.ioctl_copy(fd, c, |dst, src, ps| host.fill(dst, ps, Some(src)))
        }),
        _ => with(arg, |z: &mut uffdio_zeropage| {
            reg.ioctl_zeropage(fd, z, |dst, ps| host.fill(dst, ps, None))
        }),
    })
}

/// `read`: no message ever comes in SIGBUS mode, so a blocking reader
/// waits until a signal interrupts it.
pub(super) fn read(u: &Uffd, len: u64) -> i64 {
    let mut buf = vec![0u8; (len as usize).min(UFFD_MSG_SIZE)];
    match super::futex::interruptible(|w| u.fd.read(&mut buf, Some(w))) {
        Ok(n) => n as i64,
        Err(e) => -e,
    }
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

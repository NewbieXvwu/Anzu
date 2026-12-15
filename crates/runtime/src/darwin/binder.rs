// SPDX-License-Identifier: GPL-3.0-or-later
//! Binder's device files on [`anzu_binder::Device`]. Each `open` is one
//! binder process, held by the guest file, whose host descriptor is one of
//! `/dev/null`, kept only as a handle; `ioctl` and `mmap` on it come here. Guest addresses are host addresses, so the device reads and
//! writes the caller's memory directly, with faults reported as `EFAULT`.

use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use anzu_abi::errno::*;
use anzu_abi::uapi::{EPOLLERR, EPOLLIN, EPOLLRDNORM};
use anzu_binder::device::DEFAULT_SECURITY_CONTEXT;
use anzu_binder::{Device, Error, Host, Proc, Thread};
use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm::{mach_vm_read_overwrite, mach_vm_write};

use super::files::{self, File};
use super::syscall::errno;
use super::{signal, task};
use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue};

/// The device files, each with its own context manager, as on Android.
const PATHS: [&str; 3] = ["/dev/binder", "/dev/hwbinder", "/dev/vndbinder"];

const LINUX_PROT_WRITE: u64 = 2;

/// The binder process a device file opened; it closes with the file.
pub(super) struct Open {
    device: usize,
    proc: Proc,
    pub poll: Arc<Poll>,
}

impl Drop for Open {
    fn drop(&mut self) {
        self.poll.waitq.close();
        devices()[self.device].close(self.proc);
    }
}

/// A binder device file as `epoll` sees it: readable when the calling
/// thread has work, as the device's `poll` says.
pub(super) struct Poll {
    device: usize,
    proc: Proc,
    waitq: WaitQueue,
}

impl Pollable for Poll {
    fn poll_id(&self) -> PollableId {
        self.waitq.id()
    }

    fn poll_events(&self) -> u32 {
        let thread = Thread {
            proc: self.proc,
            tid: super::syscall::gettid(),
        };
        match devices()[self.device].poll(thread) {
            Ok(true) => EPOLLIN | EPOLLRDNORM,
            Ok(false) => 0,
            Err(_) => EPOLLERR,
        }
    }

    fn register_waiter(&self, mask: u32, exclusive: bool, cb: WaitCallback) -> Option<WaitKey> {
        self.waitq.register(mask, exclusive, cb)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.waitq.unregister(key);
    }
}

/// Every open binder file's [`Poll`].
static POLLS: Mutex<Vec<Weak<Poll>>> = Mutex::new(Vec::new());

/// From the relay, after the device woke its readers: wakes every `epoll`
/// waiter on a binder file, which then asks the device again.
pub(super) fn wake_pollers() {
    let live: Vec<Arc<Poll>> = {
        let mut polls = POLLS.lock().unwrap();
        polls.retain(|p| p.strong_count() > 0);
        polls.iter().filter_map(Weak::upgrade).collect()
    };
    for p in live {
        p.waitq.notify(EPOLLIN | EPOLLRDNORM);
    }
}

/// A thread's binder call, in its task, so that a signal, an `execve` or a
/// fork can end a blocking read in it with `EINTR`.
#[derive(Default)]
pub(super) struct Waiting {
    /// Set during the call; the signal handler reads it.
    active: AtomicBool,
    at: std::sync::Mutex<Option<(usize, Thread)>>,
}

impl Waiting {
    pub fn active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }
}

/// Ends `t`'s blocking binder read, if it is in a binder call.
pub(super) fn interrupt(t: &task::Task) {
    if let Some((device, thread)) = *t.binder.at.lock().unwrap() {
        devices()[device].interrupt(thread);
    }
}

static DEVICES: OnceLock<[Device<OwnedFd>; 3]> = OnceLock::new();

/// All device files share the host address space. Take device locks in
/// fixed order and only around the host operation, never around registration.
pub(super) fn change_mapping(start: u64, len: u64, change: impl FnOnce() -> i64) -> i64 {
    let Some([a, b, c]) = DEVICES.get() else {
        return change();
    };
    if len == 0 {
        return change();
    }
    a.change_mapping(start, len, || {
        b.change_mapping(start, len, || c.change_mapping(start, len, change))
    })
}

pub(super) fn unmap(start: u64, len: u64) -> i64 {
    change_mapping(start, len, || {
        // SAFETY: caller requests the guest range, validated by Darwin.
        super::syscall::ret(unsafe { libc::munmap(start as *mut _, len as usize) }.into())
    })
}

fn devices() -> &'static [Device<OwnedFd>; 3] {
    DEVICES.get_or_init(|| {
        let d = [Device::new(), Device::new(), Device::new()];
        for dev in &d {
            dev.set_waker(super::futex::poke_binder);
        }
        d
    })
}

/// Whether the absolute guest path `path` is a binder device file.
pub(super) fn is_device(path: &str) -> bool {
    PATHS.contains(&path)
}

/// Opens the device file at `path` with host open flags `flags` and
/// installs it; the new descriptor, or a negative errno.
pub(super) fn open(path: &str, flags: i32) -> i64 {
    let Some(device) = PATHS.iter().position(|p| *p == path) else {
        return -ENOENT;
    };
    let keep = flags & libc::O_NONBLOCK;
    // SAFETY: a plain open of a host path.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC | keep) };
    if fd < 0 {
        return errno();
    }
    // The guest's own pid and effective uid: every guest process shares
    // the host's.
    let pid = task::process().pid();
    let euid = super::ids::with(|c| c.euid);
    let proc = devices()[device].open(pid, euid, DEFAULT_SECURITY_CONTEXT);
    // SAFETY: fd is the descriptor just opened.
    let mut file = File::new(unsafe { OwnedFd::from_raw_fd(fd) }, Some(path.to_owned()));
    let poll = Arc::new(Poll {
        device,
        proc,
        waitq: WaitQueue::new(),
    });
    POLLS.lock().unwrap().push(Arc::downgrade(&poll));
    file.binder = Some(Open { device, proc, poll });
    files::install(file, flags & libc::O_CLOEXEC != 0)
}

/// `ioctl` on `file`, if it is a binder device file.
pub(super) fn ioctl(file: &File, request: u64, arg: u64) -> Option<i64> {
    let &Open { device, proc, .. } = file.binder.as_ref()?;
    // SAFETY: a plain descriptor query.
    let nonblock = unsafe { libc::fcntl(file.fd(), libc::F_GETFL) } & libc::O_NONBLOCK != 0;
    let thread = Thread {
        proc,
        tid: super::syscall::gettid(),
    };
    let t = task::this();
    *t.binder.at.lock().unwrap() = Some((device, thread));
    t.binder.active.store(true, Ordering::SeqCst);
    // What came before the call began would find no wait to end.
    if signal::deliverable_pending() || task::interrupted() {
        devices()[device].interrupt(thread);
    }
    let r = devices()[device].ioctl(thread, &mut Memory, request as u32, arg, nonblock);
    t.binder.active.store(false, Ordering::SeqCst);
    Some(r.unwrap_or_else(|e| -e.errno()))
}

/// `mmap` of the receive area on `file`, if it is a binder device file. The
/// guest sees it read-only on Linux; here it is writable too, since the
/// device writes it through the same pages.
pub(super) fn mmap(file: &File, addr: u64, len: u64, prot: u64, fixed: bool) -> Option<i64> {
    let &Open { device, proc, .. } = file.binder.as_ref()?;
    if prot & LINUX_PROT_WRITE != 0 {
        return Some(-EPERM);
    }
    let mut flags = libc::MAP_ANON | libc::MAP_PRIVATE;
    if fixed {
        flags |= libc::MAP_FIXED;
    }
    // SAFETY: anonymous memory, at a fixed address only if the guest asked.
    let result = change_mapping(addr, if fixed { len } else { 0 }, || {
        let p = unsafe {
            libc::mmap(
                addr as *mut libc::c_void,
                len as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return errno();
        }
        p as i64
    });
    if result < 0 {
        return Some(result);
    }
    let p = result as *mut libc::c_void;
    match devices()[device].mmap(proc, p as u64, len as usize) {
        Ok(()) => Some(p as i64),
        Err(e) => {
            // SAFETY: p is the mapping just made.
            unsafe { libc::munmap(p, len as usize) };
            Some(-e.errno())
        }
    }
}

/// The calling guest process's memory and descriptors.
struct Memory;

impl Host for Memory {
    type File = OwnedFd;

    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Error> {
        if buf.is_empty() {
            return Ok(());
        }
        let mut got = 0;
        // SAFETY: the kernel checks the source range and fails rather than
        // fault; buf has room for buf.len() bytes.
        let kr = unsafe {
            mach_vm_read_overwrite(
                mach_task_self(),
                addr,
                buf.len() as u64,
                buf.as_mut_ptr() as u64,
                &mut got,
            )
        };
        if kr == KERN_SUCCESS && got == buf.len() as u64 {
            Ok(())
        } else {
            Err(Error::Fault)
        }
    }

    fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), Error> {
        if buf.is_empty() {
            return Ok(());
        }
        // SAFETY: as for read, with the kernel checking the destination.
        let kr = unsafe {
            mach_vm_write(
                mach_task_self(),
                addr,
                buf.as_ptr() as usize,
                buf.len() as u32,
            )
        };
        if kr == KERN_SUCCESS {
            Ok(())
        } else {
            Err(Error::Fault)
        }
    }

    fn take_file(&mut self, fd: u32) -> Option<OwnedFd> {
        let file = files::get(i32::try_from(fd).ok()?).ok()?;
        // SAFETY: duplicating the host descriptor of a guest file.
        let new = unsafe { libc::fcntl(file.fd(), libc::F_DUPFD_CLOEXEC, 0) };
        // SAFETY: new is a fresh descriptor nobody else owns.
        (new >= 0).then(|| unsafe { OwnedFd::from_raw_fd(new) })
    }

    fn install_file(&mut self, file: OwnedFd) -> Option<u32> {
        // Close-on-exec, as the driver installs it.
        u32::try_from(files::install(File::new(file, None), true)).ok()
    }
}

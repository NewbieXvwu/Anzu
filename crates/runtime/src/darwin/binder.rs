// SPDX-License-Identifier: GPL-3.0-or-later
//! Binder's device files on [`anzu_binder::Device`]. Each `open` is one
//! binder process, held by the guest file, whose host descriptor is one of
//! `/dev/null`, kept only as a handle; `ioctl` and `mmap` on it come here. Guest addresses are host addresses, so the device reads and
//! writes the caller's memory directly, with faults reported as `EFAULT`.

use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use anzu_abi::errno::*;
use anzu_binder::device::DEFAULT_SECURITY_CONTEXT;
use anzu_binder::{Device, Error, Host, Proc, Thread};
use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm::{mach_vm_read_overwrite, mach_vm_write};

use super::files::{self, File};
use super::syscall::errno;
use super::{signal, task};

/// The device files, each with its own context manager, as on Android.
const PATHS: [&str; 3] = ["/dev/binder", "/dev/hwbinder", "/dev/vndbinder"];

const LINUX_PROT_WRITE: u64 = 2;

/// The binder process a device file opened; it closes with the file.
pub(super) struct Open {
    device: usize,
    proc: Proc,
}

impl Drop for Open {
    fn drop(&mut self) {
        devices()[self.device].close(self.proc);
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

fn devices() -> &'static [Device<OwnedFd>; 3] {
    static DEVICES: OnceLock<[Device<OwnedFd>; 3]> = OnceLock::new();
    DEVICES.get_or_init(|| [Device::new(), Device::new(), Device::new()])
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
    // SAFETY: plain process queries.
    let (pid, euid) = unsafe { (libc::getpid(), libc::geteuid()) };
    let proc = devices()[device].open(pid, euid, DEFAULT_SECURITY_CONTEXT);
    // SAFETY: fd is the descriptor just opened.
    let mut file = File::new(unsafe { OwnedFd::from_raw_fd(fd) }, Some(path.to_owned()));
    file.binder = Some(Open { device, proc });
    files::install(file, flags & libc::O_CLOEXEC != 0)
}

/// `ioctl` on `file`, if it is a binder device file.
pub(super) fn ioctl(file: &File, request: u64, arg: u64) -> Option<i64> {
    let &Open { device, proc } = file.binder.as_ref()?;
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
    let &Open { device, proc } = file.binder.as_ref()?;
    if prot & LINUX_PROT_WRITE != 0 {
        return Some(-EPERM);
    }
    let mut flags = libc::MAP_ANON | libc::MAP_PRIVATE;
    if fixed {
        flags |= libc::MAP_FIXED;
    }
    // SAFETY: anonymous memory, at a fixed address only if the guest asked.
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
        return Some(errno());
    }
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

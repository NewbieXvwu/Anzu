// SPDX-License-Identifier: GPL-3.0-or-later
//! Binder's device files on [`anzu_binder::Device`]. Each `open` is one
//! binder process. The guest's descriptor is a host descriptor of
//! `/dev/null`, kept only as its handle; `ioctl`, `mmap` and `close` on it
//! come here. Guest addresses are host addresses, so the device reads and
//! writes the caller's memory directly, with faults reported as `EFAULT`.

use std::collections::HashMap;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::{Mutex, OnceLock};

use anzu_abi::errno::*;
use anzu_binder::device::DEFAULT_SECURITY_CONTEXT;
use anzu_binder::{Device, Error, Host, Proc, Thread};
use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm::{mach_vm_read_overwrite, mach_vm_write};

use super::syscall::errno;

/// The device files, each with its own context manager, as on Android.
const PATHS: [&str; 3] = ["/dev/binder", "/dev/hwbinder", "/dev/vndbinder"];

const LINUX_PROT_WRITE: u64 = 2;

struct Open {
    device: usize,
    proc: Proc,
}

#[derive(Default)]
struct Table {
    /// Guest descriptors that name a binder process.
    fds: HashMap<i32, Open>,
    /// How many descriptors name each binder process.
    refs: HashMap<(usize, Proc), usize>,
}

static TABLE: Mutex<Option<Table>> = Mutex::new(None);

fn devices() -> &'static [Device<OwnedFd>; 3] {
    static DEVICES: OnceLock<[Device<OwnedFd>; 3]> = OnceLock::new();
    DEVICES.get_or_init(|| [Device::new(), Device::new(), Device::new()])
}

fn with<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    f(TABLE.lock().unwrap().get_or_insert_with(Table::default))
}

fn lookup(fd: i32) -> Option<(usize, Proc)> {
    with(|t| t.fds.get(&fd).map(|o| (o.device, o.proc)))
}

/// Whether the absolute guest path `path` is a binder device file.
pub(super) fn is_device(path: &str) -> bool {
    PATHS.contains(&path)
}

/// Opens the device file at `path` with host open flags `flags`; the new
/// descriptor, or a negative errno.
pub(super) fn open(path: &str, flags: i32) -> i64 {
    let Some(device) = PATHS.iter().position(|p| *p == path) else {
        return -ENOENT;
    };
    let keep = flags & (libc::O_CLOEXEC | libc::O_NONBLOCK);
    // SAFETY: a plain open of a host path.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | keep) };
    if fd < 0 {
        return errno();
    }
    // SAFETY: plain process queries.
    let (pid, euid) = unsafe { (libc::getpid(), libc::geteuid()) };
    let proc = devices()[device].open(pid, euid, DEFAULT_SECURITY_CONTEXT);
    with(|t| {
        t.fds.insert(fd, Open { device, proc });
        t.refs.insert((device, proc), 1);
    });
    fd.into()
}

/// Records that `new` names what `old` does, after a `dup`.
pub(super) fn duplicated(old: i32, new: i32) {
    with(|t| {
        if let Some(&Open { device, proc }) = t.fds.get(&old) {
            t.fds.insert(new, Open { device, proc });
            *t.refs.entry((device, proc)).or_default() += 1;
        }
    });
}

/// Forgets `fd`, before the host descriptor closes; the binder process
/// closes with its last descriptor.
pub(super) fn closing(fd: i32) {
    let last = with(|t| {
        let o = t.fds.remove(&fd)?;
        let n = t.refs.get_mut(&(o.device, o.proc))?;
        *n -= 1;
        (*n == 0).then(|| {
            t.refs.remove(&(o.device, o.proc));
            (o.device, o.proc)
        })
    });
    if let Some((device, proc)) = last {
        devices()[device].close(proc);
    }
}

/// `ioctl` on `fd`, if it is a binder descriptor.
pub(super) fn ioctl(fd: i32, request: u64, arg: u64) -> Option<i64> {
    let (device, proc) = lookup(fd)?;
    // SAFETY: a plain descriptor query.
    let nonblock = unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_NONBLOCK != 0;
    let thread = Thread {
        proc,
        tid: super::syscall::gettid(),
    };
    let r = devices()[device].ioctl(thread, &mut Memory, request as u32, arg, nonblock);
    Some(r.unwrap_or_else(|e| -e.errno()))
}

/// `mmap` of the receive area on `fd`, if it is a binder descriptor. The
/// guest sees it read-only on Linux; here it is writable too, since the
/// device writes it through the same pages.
pub(super) fn mmap(fd: i32, addr: u64, len: u64, prot: u64, fixed: bool) -> Option<i64> {
    let (device, proc) = lookup(fd)?;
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
        // SAFETY: duplicating a descriptor the guest names.
        let new = unsafe { libc::fcntl(fd as i32, libc::F_DUPFD_CLOEXEC, 0) };
        // SAFETY: new is a fresh descriptor nobody else owns.
        (new >= 0).then(|| unsafe { OwnedFd::from_raw_fd(new) })
    }

    fn install_file(&mut self, file: OwnedFd) -> Option<u32> {
        // Close-on-exec, as the driver installs it.
        u32::try_from(file.into_raw_fd()).ok()
    }
}

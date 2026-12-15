// SPDX-License-Identifier: GPL-3.0-or-later

//! `/dev/dri/renderD128` and `/dev/dri/card0`, backed by [`anzu_gpu`].
//!
//! One [`DrmDevice`] is shared by the runtime (currently using
//! [`FakeBackend`]); each `open` creates a separate [`DrmFile`] (following
//! `drivers/gpu/drm/drm_file.c`, `drm_open_helper`). `ioctl` requests copy
//! their user-space argument structure in and out according to the Linux
//! `_IOC_*` direction and size bits (`drivers/gpu/drm/drm_ioctl.c`,
//! `drm_ioctl`) and expose guest memory to [`DrmFile::ioctl`] through Mach VM
//! calls so unmapped pointers fail with `EFAULT`.

use std::os::fd::FromRawFd;
use std::sync::{Mutex, OnceLock};

use anzu_abi::drm::DRM_IOCTL_BASE;
use anzu_abi::errno::{EFAULT, EINVAL, ENOENT, ENOTDIR, ENOTTY};
use anzu_gpu::{DrmDevice, DrmFile, FakeBackend, UserMemory};
use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm::{mach_vm_read_overwrite, mach_vm_write};

use super::files::{self, File};
use super::syscall::errno;
use crate::sysfs::{DRM_MAJOR, darwin_makedev, drm_minor};

/// Linux ioctl direction bits (`include/uapi/asm-generic/ioctl.h`).
const IOC_WRITE: u32 = 1 << 30;
const IOC_READ: u32 = 2 << 30;

fn device() -> &'static DrmDevice<FakeBackend> {
    static DEV: OnceLock<DrmDevice<FakeBackend>> = OnceLock::new();
    DEV.get_or_init(|| DrmDevice::new(FakeBackend::new()))
}

/// An open `/dev/dri/*` file description.
pub(super) struct Open {
    file: Mutex<DrmFile<FakeBackend>>,
    minor: u32,
}

/// Returns the DRM minor number if `path` is a served `/dev/dri/*` node.
pub(super) fn minor_of(path: &str) -> Option<u32> {
    drm_minor(path)
}

/// Fills `s` with character-device metadata (`S_IFCHR`, major 226, `minor`).
pub(super) fn stat_minor(minor: u32, s: &mut libc::stat) {
    s.st_mode = libc::S_IFCHR | 0o666;
    s.st_nlink = 1;
    s.st_rdev = darwin_makedev(DRM_MAJOR, minor);
}

/// Fills `s` for an already-open DRM file.
pub(super) fn stat(open: &Open, s: &mut libc::stat) {
    stat_minor(open.minor, s);
}

/// Opens `/dev/dri/renderD128` or `/dev/dri/card0` and installs a guest fd.
pub(super) fn open(path: &str, flags: i32) -> i64 {
    let Some(minor) = minor_of(path) else {
        return -ENOENT;
    };
    // Device nodes are character devices, never directories (`open(2)`).
    if flags & libc::O_DIRECTORY != 0 {
        return -ENOTDIR;
    }
    // Preserve the caller's requested access mode so `fcntl(F_GETFL)` matches.
    let acc = flags & libc::O_ACCMODE;
    if !matches!(acc, libc::O_RDONLY | libc::O_WRONLY | libc::O_RDWR) {
        return -EINVAL;
    }
    let keep = flags & libc::O_NONBLOCK;
    // SAFETY: a plain open of `/dev/null` as the placeholder host handle.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), acc | libc::O_CLOEXEC | keep) };
    if fd < 0 {
        return errno();
    }
    // SAFETY: `fd` is the fresh descriptor just returned by `open`.
    let mut file = File::new(
        unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
        Some(path.to_owned()),
    );
    file.drm = Some(Open {
        file: Mutex::new(device().open()),
        minor,
    });
    files::install(file, flags & libc::O_CLOEXEC != 0)
}

/// Dispatches `ioctl(2)` on `file` if it is a DRM device file.
///
/// Mirrors `drm_ioctl` (`drivers/gpu/drm/drm_ioctl.c`): non-`'d'` requests
/// return `ENOTTY` before touching user memory; `'d'` requests copy in
/// `_IOC_SIZE(cmd)` bytes when `_IOC_WRITE` is set and copy out when
/// `_IOC_READ` is set.
pub(super) fn ioctl(file: &File, request: u64, arg: u64) -> Option<i64> {
    let open = file.drm.as_ref()?;
    let cmd = request as u32;
    if ((cmd >> 8) & 0xff) as u8 != DRM_IOCTL_BASE {
        return Some(-ENOTTY);
    }

    let user_size = ((cmd >> 16) & 0x3fff) as usize;
    let mut kbuf = vec![0u8; user_size];
    let mut mem = Memory;

    if user_size > 0
        && (cmd & IOC_WRITE) != 0
        && let Err(e) = mem.read(arg, &mut kbuf)
    {
        return Some(-e);
    }

    let res = open.file.lock().unwrap().ioctl(cmd, &mut kbuf, &mut mem);
    if let Err(e) = res {
        return Some(-e);
    }

    if user_size > 0
        && (cmd & IOC_READ) != 0
        && let Err(e) = mem.write(arg, &kbuf)
    {
        return Some(-e);
    }

    Some(0)
}

/// Guest address-space accessor for [`DrmFile::ioctl`].
struct Memory;

impl UserMemory for Memory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), i64> {
        if buf.is_empty() {
            return Ok(());
        }
        if addr == 0 {
            return Err(EFAULT);
        }
        let mut got = 0;
        // SAFETY: the Mach kernel validates the source range and fails with a
        // non-zero kern_return instead of faulting; `buf` has room for
        // `buf.len()` bytes.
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
            Err(EFAULT)
        }
    }

    fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), i64> {
        if buf.is_empty() {
            return Ok(());
        }
        if addr == 0 {
            return Err(EFAULT);
        }
        // SAFETY: as for `read`, with the kernel validating the destination.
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
            Err(EFAULT)
        }
    }
}

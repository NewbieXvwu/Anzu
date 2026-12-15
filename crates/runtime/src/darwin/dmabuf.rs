// SPDX-License-Identifier: GPL-3.0-or-later

//! Darwin backing for `/dev/dma_heap/system` and `dma-buf` file descriptors.
//!
//! Each `dma-buf` fd holds an unlinked temporary file truncated to the
//! page-aligned buffer size as its host descriptor, so `MAP_SHARED` mappings
//! share pages across multiple mappings, `dup`, `SCM_RIGHTS` transfers, and
//! `fork`, and remain valid after the fd is closed.

use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::sync::Arc;

use anzu_abi::drm::{
    DMA_BUF_IOCTL_SYNC, DMA_BUF_NAME_LEN, DMA_BUF_SET_NAME_A, DMA_BUF_SET_NAME_B,
    DMA_HEAP_IOCTL_ALLOC,
};
use anzu_abi::errno::{EFAULT, EINVAL, ENOTDIR, ENOTTY};

use super::files::{self, File, Object, guest};
use super::syscall::errno;
use super::vm;
use crate::dmabuf::{DMA_HEAP_SYSTEM_PATH, DmaBuf, LINUX_O_CLOEXEC, validate_heap_alloc};

/// Open `dma-buf` state attached to a guest [`File`].
pub(super) struct Open {
    pub buf: Arc<DmaBuf<()>>,
    pub accmode: u32,
}

/// Whether `path` is `/dev/dma_heap/system`.
pub(super) fn is_heap_device(path: &str) -> bool {
    path == DMA_HEAP_SYSTEM_PATH
}

/// Opens `/dev/dma_heap/system` and installs a guest fd.
pub(super) fn open_heap(flags: i32) -> i64 {
    // `/dev/dma_heap/system` is a character device, never a directory (`open(2)`).
    if flags & libc::O_DIRECTORY != 0 {
        return -ENOTDIR;
    }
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
    // SAFETY: `fd` is the descriptor just opened above.
    let mut file = File::new(
        unsafe { OwnedFd::from_raw_fd(fd) },
        Some(DMA_HEAP_SYSTEM_PATH.to_owned()),
    );
    file.object = Some(Object::DmaHeap);
    files::install(file, flags & libc::O_CLOEXEC != 0)
}

/// Creates an unlinked shared-memory host fd sized to `size` bytes.
fn create_backing_fd(size: u64) -> Result<OwnedFd, i64> {
    let mut name = std::env::temp_dir()
        .join("anzu-dmabuf-XXXXXX")
        .into_os_string()
        .into_vec();
    name.push(0);
    // SAFETY: `name` is a writable NUL-terminated mkstemp template.
    let fd = unsafe { libc::mkstemp(name.as_mut_ptr().cast()) };
    if fd < 0 {
        return Err(-errno());
    }
    // SAFETY: unlink the path immediately and size the open file; nobody else
    // holds `fd`.
    let ok = unsafe {
        libc::unlink(name.as_ptr().cast());
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::ftruncate(fd, size as libc::off_t) == 0
    };
    if !ok {
        let e = -errno();
        // SAFETY: closing the fresh descriptor on failure.
        unsafe { libc::close(fd) };
        return Err(e);
    }
    // SAFETY: `fd` is a fresh unlinked file descriptor owned solely by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Reads a NUL-terminated string of at most `max_len` bytes (including NUL)
/// from guest memory, matching Linux `strndup_user(arg, DMA_BUF_NAME_LEN)`.
fn read_user_name(addr: u64, max_len: usize) -> Result<Vec<u8>, i64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut out = Vec::with_capacity(max_len);
    for i in 0..max_len {
        let mut b = [0u8; 1];
        if guest::read(addr.wrapping_add(i as u64), &mut b) != 1 {
            return Err(EFAULT);
        }
        if b[0] == 0 {
            return Ok(out);
        }
        out.push(b[0]);
    }
    // No NUL terminator found within `max_len` bytes.
    Err(EINVAL)
}

/// Dispatches `ioctl(2)` on `/dev/dma_heap/system` or a `dma-buf` fd.
pub(super) fn ioctl(file: &File, request: u64, arg: u64) -> Option<i64> {
    match file.object.as_ref()? {
        Object::DmaHeap => Some(heap_ioctl(request as u32, arg)),
        Object::DmaBuf(d) => Some(dmabuf_ioctl(d, request as u32, arg)),
        _ => None,
    }
}

fn heap_ioctl(cmd: u32, arg: u64) -> i64 {
    if cmd != DMA_HEAP_IOCTL_ALLOC {
        return -ENOTTY;
    }
    // `struct dma_heap_allocation_data` (24 bytes):
    //   0..8:   len (u64)
    //   8..12:  fd (u32, out; must be 0 on input)
    //   12..16: fd_flags (u32)
    //   16..24: heap_flags (u64)
    let mut raw = [0u8; 24];
    if guest::read(arg, &mut raw) != raw.len() {
        return -EFAULT;
    }
    let len = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let fd_in = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let fd_flags = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    let heap_flags = u64::from_le_bytes(raw[16..24].try_into().unwrap());

    let req = match validate_heap_alloc(len, fd_in, fd_flags, heap_flags, vm::PAGE) {
        Ok(r) => r,
        Err(e) => return -e,
    };

    let host_fd = match create_backing_fd(req.size) {
        Ok(f) => f,
        Err(e) => return -e,
    };

    let mut f = File::new(host_fd, Some("anon_inode:dmabuf".to_owned()));
    f.object = Some(Object::DmaBuf(Open {
        buf: Arc::new(DmaBuf::new(req.size, "system", ())),
        accmode: req.accmode,
    }));

    let guest_fd = files::install(f, req.cloexec);
    if guest_fd < 0 {
        return guest_fd;
    }

    raw[8..12].copy_from_slice(&(guest_fd as u32).to_le_bytes());
    if guest::write(arg, &raw) != raw.len() {
        files::close(guest_fd as i32);
        return -EFAULT;
    }
    0
}

fn dmabuf_ioctl(open: &Open, cmd: u32, arg: u64) -> i64 {
    match cmd {
        DMA_BUF_IOCTL_SYNC => {
            let mut raw = [0u8; 8];
            if guest::read(arg, &mut raw) != raw.len() {
                return -EFAULT;
            }
            let flags = u64::from_le_bytes(raw);
            open.buf.sync(flags).map_or_else(|e| -e, |()| 0)
        }
        DMA_BUF_SET_NAME_A | DMA_BUF_SET_NAME_B => {
            // `arg` is the guest pointer directly to the NUL-terminated string
            // (`drivers/dma-buf/dma-buf.c`, `dma_buf_set_name`).
            match read_user_name(arg, DMA_BUF_NAME_LEN as usize) {
                Ok(bytes) => open.buf.set_name(&bytes).map_or_else(|e| -e, |()| 0),
                Err(e) => -e,
            }
        }
        _ => -ENOTTY,
    }
}

/// `lseek(2)` on a `dma-buf` fd (`dma_buf_llseek`).
pub(super) fn lseek(file: &File, off: i64, whence: u64) -> Option<i64> {
    let Some(Object::DmaBuf(open)) = file.object.as_ref() else {
        return None;
    };
    let w = match u32::try_from(whence) {
        Ok(w) => w,
        Err(_) => return Some(-EINVAL),
    };
    Some(open.buf.lseek(off, w).unwrap_or_else(|e| -e))
}

/// `mmap(2)` on a `dma-buf` fd (`dma_buf_mmap_internal`).
pub(super) fn mmap(
    file: &File,
    addr: u64,
    len: u64,
    host_prot: i32,
    host_flags: i32,
    off: u64,
    noreplace: bool,
) -> Option<i64> {
    let Some(Object::DmaBuf(open)) = file.object.as_ref() else {
        return None;
    };
    let shared = host_flags & libc::MAP_SHARED != 0;
    let prot_write = host_prot & libc::PROT_WRITE != 0;
    if let Err(e) = open
        .buf
        .validate_mmap(off, len, vm::PAGE, prot_write, shared, open.accmode)
    {
        return Some(-e);
    }
    // SAFETY: `file.fd()` is the unlinked backing file sized to `open.buf.size()`.
    let p = unsafe {
        libc::mmap(
            addr as *mut libc::c_void,
            len as usize,
            host_prot,
            host_flags,
            file.fd(),
            off as libc::off_t,
        )
    };
    if p == libc::MAP_FAILED {
        return Some(errno());
    }
    if noreplace && p as u64 != addr {
        // SAFETY: `p` is the mapping just made above.
        unsafe { libc::munmap(p, len as usize) };
        return Some(-anzu_abi::errno::EEXIST);
    }
    Some(p as i64)
}

/// Returns the Linux access-mode flags (`O_RDONLY`/`O_WRONLY`/`O_RDWR`) for a
/// `dma-buf` fd (`fcntl(F_GETFL)`).
pub(super) fn accmode(file: &File) -> Option<u64> {
    match file.object.as_ref() {
        Some(Object::DmaBuf(open)) => Some(u64::from(open.accmode)),
        _ => None,
    }
}

/// Renders `/proc/self/fdinfo/<fd>` for a `dma-buf` fd.
pub(super) fn fdinfo(file: &File, cloexec: bool) -> Option<String> {
    let Some(Object::DmaBuf(open)) = file.object.as_ref() else {
        return None;
    };
    let mut flags = open.accmode;
    if cloexec {
        flags |= LINUX_O_CLOEXEC;
    }
    Some(open.buf.fdinfo(flags, Arc::strong_count(&open.buf)))
}

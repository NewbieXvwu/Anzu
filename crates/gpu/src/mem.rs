// SPDX-License-Identifier: GPL-3.0-or-later

//! Guest user-space memory and PRIME fd abstraction for DRM ioctls.
//!
//! Several DRM and virtio-gpu ioctl structures embed guest virtual addresses
//! (`drm_version::{name,date,desc}`, `drm_virtgpu_getparam::value`,
//! `drm_virtgpu_get_caps::addr`, `drm_virtgpu_context_init::ctx_set_params`,
//! `VIRTGPU_CONTEXT_PARAM_DEBUG_NAME`, `drm_virtgpu_resource_create_blob::cmd`),
//! and `PRIME_HANDLE_TO_FD` / `PRIME_FD_TO_HANDLE` exchange [`DmaBuf`] values
//! through guest file descriptors. Modeling these accesses through
//! [`UserMemory`] keeps `anzu-gpu` host-neutral and safe while allowing unit
//! tests to exercise `EFAULT` and `EBADF` paths deterministically.

use std::collections::{BTreeMap, BTreeSet};

use anzu_abi::errno::{EBADF, EFAULT, EMFILE, ENOSYS};

use crate::gem::DmaBuf;
use crate::sync::SyncFile;

/// Guest user-space memory and fd-table accessor used by [`crate::DrmFile::ioctl`].
pub trait UserMemory {
    /// Copies `buf.len()` bytes starting at guest address `addr` into `buf`.
    ///
    /// Must return `Err(EFAULT)` if `addr` is null, unmapped, or unreadable.
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), i64>;

    /// Copies `buf` to guest address `addr`.
    ///
    /// Must return `Err(EFAULT)` if `addr` is null, unmapped, or read-only.
    fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), i64>;

    /// Installs an exported [`DmaBuf`] as a guest file descriptor for
    /// `DRM_IOCTL_PRIME_HANDLE_TO_FD`.
    fn install_dmabuf(&mut self, _dmabuf: DmaBuf, _flags: u32) -> Result<i32, i64> {
        Err(ENOSYS)
    }

    /// Looks up a guest file descriptor as a [`DmaBuf`] for
    /// `DRM_IOCTL_PRIME_FD_TO_HANDLE` (`dma_buf_get` in
    /// `drivers/dma-buf/dma-buf.c` returns `EBADF` for invalid fds).
    fn get_dmabuf(&self, _fd: i32) -> Result<DmaBuf, i64> {
        Err(EBADF)
    }

    /// Reserves an unused guest file descriptor slot before a command is
    /// submitted (`get_unused_fd_flags` in
    /// `drivers/gpu/drm/virtio/virtgpu_ioctl.c`), so descriptor exhaustion
    /// (`EMFILE`) fails before backend submission.
    fn reserve_sync_fd(&mut self) -> Result<i32, i64> {
        Err(ENOSYS)
    }

    /// Publishes `sync_file` into a descriptor reserved via
    /// [`UserMemory::reserve_sync_fd`] (`fd_install`).
    fn commit_reserved_sync_fd(&mut self, _fd: i32, _sync_file: SyncFile) {}

    /// Releases a descriptor reserved via [`UserMemory::reserve_sync_fd`]
    /// without publishing a file (`put_unused_fd`) when submission fails.
    fn release_reserved_sync_fd(&mut self, _fd: i32) {}

    /// Installs an exported [`SyncFile`] as a guest file descriptor for
    /// `VIRTGPU_EXECBUFFER` (`VIRTGPU_EXECBUF_FENCE_FD_OUT`) and
    /// `SYNC_IOC_MERGE`.
    fn install_sync_file(&mut self, sync_file: SyncFile) -> Result<i32, i64> {
        let fd = self.reserve_sync_fd()?;
        self.commit_reserved_sync_fd(fd, sync_file);
        Ok(fd)
    }

    /// Looks up a guest file descriptor as a [`SyncFile`] for
    /// `VIRTGPU_EXECBUFFER` (`VIRTGPU_EXECBUF_FENCE_FD_IN`) and
    /// `SYNC_IOC_MERGE` (`sync_file_fdget` in `drivers/dma-buf/sync_file.c`).
    fn get_sync_file(&self, _fd: i32) -> Result<SyncFile, i64> {
        Err(EBADF)
    }

    /// Reads a NUL-terminated string up to `max_len` bytes (excluding NUL)
    /// from guest address `addr`, matching `strncpy_from_user(..., max_len)`
    /// in `drivers/gpu/drm/virtio/virtgpu_ioctl.c`.
    ///
    /// Returns `Err(EFAULT)` if `addr` is null or any byte before the NUL
    /// terminator (within `max_len` bytes) is unreadable.
    fn read_c_string(&self, addr: u64, max_len: usize) -> Result<String, i64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let mut bytes = Vec::new();
        for offset in 0..max_len {
            let mut b = [0u8; 1];
            let byte_addr = addr.checked_add(offset as u64).ok_or(EFAULT)?;
            self.read(byte_addr, &mut b)?;
            if b[0] == 0 {
                break;
            }
            bytes.push(b[0]);
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// A [`UserMemory`] implementation with no mapped addresses or fds.
///
/// Every read or write returns `Err(EFAULT)`. Useful for ioctls that take no
/// indirect pointers (`DRM_IOCTL_GET_CAP`, `DRM_IOCTL_GEM_CLOSE`) or for
/// verifying `EFAULT` handling.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoMemory;

impl UserMemory for NoMemory {
    fn read(&self, _addr: u64, _buf: &mut [u8]) -> Result<(), i64> {
        Err(EFAULT)
    }

    fn write(&mut self, _addr: u64, _buf: &[u8]) -> Result<(), i64> {
        Err(EFAULT)
    }
}

#[derive(Clone, Debug)]
struct Region {
    base: u64,
    data: Vec<u8>,
    writable: bool,
}

/// Safe in-memory guest address space and PRIME dma-buf fd table for unit tests.
///
/// Regions are allocated at page-aligned non-zero addresses so that address 0
/// and out-of-bounds accesses reliably return `Err(EFAULT)`.
#[derive(Clone, Debug)]
pub struct TestMemory {
    next_addr: u64,
    regions: Vec<Region>,
    next_fd: i32,
    max_fds: Option<usize>,
    dmabufs: BTreeMap<i32, DmaBuf>,
    sync_files: BTreeMap<i32, SyncFile>,
    reserved_fds: BTreeSet<i32>,
}

impl Default for TestMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl TestMemory {
    /// Creates an empty guest address space.
    pub fn new() -> Self {
        Self {
            next_addr: 0x10000,
            regions: Vec::new(),
            next_fd: 10,
            max_fds: None,
            dmabufs: BTreeMap::new(),
            sync_files: BTreeMap::new(),
            reserved_fds: BTreeSet::new(),
        }
    }

    /// Allocates a zero-filled writable region of `len` bytes and returns its
    /// guest address.
    pub fn alloc(&mut self, len: usize) -> u64 {
        self.alloc_bytes(&vec![0u8; len])
    }

    /// Allocates a writable region initialized with `bytes` and returns its
    /// guest address.
    pub fn alloc_bytes(&mut self, bytes: &[u8]) -> u64 {
        self.alloc_region(bytes, true)
    }

    /// Allocates a read-only region initialized with `bytes` and returns its
    /// guest address. Writes to this region fail with `EFAULT`.
    pub fn alloc_readonly(&mut self, bytes: &[u8]) -> u64 {
        self.alloc_region(bytes, false)
    }

    /// Closes a PRIME dma-buf fd previously installed by
    /// `DRM_IOCTL_PRIME_HANDLE_TO_FD`, dropping that fd's reference to the
    /// underlying [`DmaBuf`].
    pub fn close_dmabuf(&mut self, fd: i32) -> Option<DmaBuf> {
        self.dmabufs.remove(&fd)
    }

    /// Looks up a [`SyncFile`] previously installed in this test fd table.
    pub fn sync_file(&self, fd: i32) -> Option<SyncFile> {
        self.sync_files.get(&fd).cloned()
    }

    /// Closes a `sync_file` fd previously installed by `VIRTGPU_EXECBUFFER` or
    /// `SYNC_IOC_MERGE`.
    pub fn close_sync_file(&mut self, fd: i32) -> Option<SyncFile> {
        self.sync_files.remove(&fd)
    }

    /// Sets an optional limit on simultaneously open/reserved guest file
    /// descriptors so tests can deterministically inject `EMFILE`.
    pub fn set_max_fds(&mut self, max_fds: Option<usize>) {
        self.max_fds = max_fds;
    }

    /// Returns how many descriptors are currently open or reserved.
    pub fn open_fd_count(&self) -> usize {
        self.dmabufs.len() + self.sync_files.len() + self.reserved_fds.len()
    }

    fn alloc_fd(&mut self) -> Result<i32, i64> {
        if self
            .max_fds
            .is_some_and(|limit| self.open_fd_count() >= limit)
        {
            return Err(EMFILE);
        }
        let fd = self.next_fd;
        self.next_fd += 1;
        Ok(fd)
    }

    fn alloc_region(&mut self, bytes: &[u8], writable: bool) -> u64 {
        let base = self.next_addr;
        let advance = (bytes.len() as u64).max(1).div_ceil(0x1000) * 0x1000 + 0x1000;
        self.next_addr += advance;
        self.regions.push(Region {
            base,
            data: bytes.to_vec(),
            writable,
        });
        base
    }

    /// Reads `len` bytes from guest address `addr` for test assertions.
    pub fn read_vec(&self, addr: u64, len: usize) -> Result<Vec<u8>, i64> {
        let mut out = vec![0u8; len];
        self.read(addr, &mut out)?;
        Ok(out)
    }

    fn find_region(&self, addr: u64, len: usize) -> Result<(&Region, usize), i64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let end = addr.checked_add(len as u64).ok_or(EFAULT)?;
        for r in &self.regions {
            let r_end = r.base + r.data.len() as u64;
            if addr >= r.base && end <= r_end {
                return Ok((r, (addr - r.base) as usize));
            }
        }
        Err(EFAULT)
    }

    fn find_region_mut(&mut self, addr: u64, len: usize) -> Result<(&mut Region, usize), i64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let end = addr.checked_add(len as u64).ok_or(EFAULT)?;
        for r in &mut self.regions {
            let r_end = r.base + r.data.len() as u64;
            if addr >= r.base && end <= r_end {
                let offset = (addr - r.base) as usize;
                return Ok((r, offset));
            }
        }
        Err(EFAULT)
    }
}

impl UserMemory for TestMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), i64> {
        if buf.is_empty() {
            return Ok(());
        }
        let (region, offset) = self.find_region(addr, buf.len())?;
        buf.copy_from_slice(&region.data[offset..offset + buf.len()]);
        Ok(())
    }

    fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), i64> {
        if buf.is_empty() {
            return Ok(());
        }
        let (region, offset) = self.find_region_mut(addr, buf.len())?;
        if !region.writable {
            return Err(EFAULT);
        }
        region.data[offset..offset + buf.len()].copy_from_slice(buf);
        Ok(())
    }

    fn install_dmabuf(&mut self, dmabuf: DmaBuf, _flags: u32) -> Result<i32, i64> {
        let fd = self.alloc_fd()?;
        self.dmabufs.insert(fd, dmabuf);
        Ok(fd)
    }

    fn get_dmabuf(&self, fd: i32) -> Result<DmaBuf, i64> {
        self.dmabufs.get(&fd).cloned().ok_or(EBADF)
    }

    fn reserve_sync_fd(&mut self) -> Result<i32, i64> {
        let fd = self.alloc_fd()?;
        self.reserved_fds.insert(fd);
        Ok(fd)
    }

    fn commit_reserved_sync_fd(&mut self, fd: i32, sync_file: SyncFile) {
        self.reserved_fds.remove(&fd);
        self.sync_files.insert(fd, sync_file);
    }

    fn release_reserved_sync_fd(&mut self, fd: i32) {
        self.reserved_fds.remove(&fd);
    }

    fn install_sync_file(&mut self, sync_file: SyncFile) -> Result<i32, i64> {
        let fd = self.alloc_fd()?;
        self.sync_files.insert(fd, sync_file);
        Ok(fd)
    }

    fn get_sync_file(&self, fd: i32) -> Result<SyncFile, i64> {
        self.sync_files.get(&fd).cloned().ok_or(EBADF)
    }
}

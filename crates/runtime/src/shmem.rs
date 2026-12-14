// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral `memfd` seals and Android `/dev/ashmem` state.
//!
//! Actual backing pages are supplied by the host backend through the
//! [`ShmemBacking`] trait; this module enforces Linux `memfd_create(2)` /
//! `fcntl(2)` file-seal rules and every `/dev/ashmem` ioctl rule from
//! `linux/ashmem.h`.
//!
//! Note on ashmem purging: Anzu never reclaims unpinned ashmem pages under
//! memory pressure, so `ASHMEM_PIN` always returns `ASHMEM_NOT_PURGED` (`0`)
//! and never returns `ASHMEM_WAS_PURGED` (`1`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anzu_abi::errno::{EBUSY, EINVAL, EPERM};
use anzu_abi::uapi::{
    ASHMEM_GET_FILE_ID, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK,
    ASHMEM_GET_SIZE, ASHMEM_IS_PINNED, ASHMEM_IS_UNPINNED, ASHMEM_NAME_LEN, ASHMEM_NOT_PURGED,
    ASHMEM_PIN, ASHMEM_PURGE_ALL_CACHES, ASHMEM_SET_NAME, ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE,
    ASHMEM_UNPIN, F_ADD_SEALS, F_GET_SEALS, F_SEAL_EXEC, F_SEAL_FUTURE_WRITE, F_SEAL_GROW,
    F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_WRITE, MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_EXEC,
    MFD_NOEXEC_SEAL, ashmem_pin,
};

use crate::mm::{Backing, PROT_EXEC, PROT_READ, PROT_WRITE};

/// Maximum `memfd_create` name length in bytes (`NAME_MAX - strlen("memfd:") = 249`).
pub const MFD_NAME_MAX: usize = 249;

/// Default ashmem region name reported by `ASHMEM_GET_NAME` before `ASHMEM_SET_NAME`.
pub const ASHMEM_DEFAULT_NAME: &str = "dev/ashmem";

/// Default page size on Anzu arm64 (16 KiB).
pub const DEFAULT_PAGE_SIZE: usize = 16 * 1024;

/// `fallocate(2)` mode bits relevant to seal enforcement (`linux/falloc.h`).
pub const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
pub const FALLOC_FL_ZERO_RANGE: u32 = 0x10;

const ALL_SEALS: u32 =
    F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_EXEC;

const ALLOWED_MFD_FLAGS: u32 = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC;

const PROT_ALL: u32 = PROT_READ | PROT_WRITE | PROT_EXEC;

static NEXT_INODE: AtomicU64 = AtomicU64::new(1);
static NEXT_ASHMEM_FILE_ID: AtomicU64 = AtomicU64::new(1);

/// Backing memory interface implemented by the host runtime (or [`VecBacking`] in tests).
pub trait ShmemBacking: Send + Sync {
    /// Current size of the backing object in bytes.
    fn size(&self) -> usize;

    /// Resizes the backing object, zero-filling any newly allocated tail.
    fn resize(&mut self, new_size: usize) -> Result<(), i64>;

    /// Reads bytes starting at `offset` into `dst`, returning the byte count read.
    fn read_at(&self, offset: usize, dst: &mut [u8]) -> Result<usize, i64>;

    /// Writes `src` starting at `offset`, extending the backing size if needed.
    fn write_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, i64>;

    /// Zeroes `[offset .. offset + len]` within the current size (for hole punching / zero range).
    fn zero_range(&mut self, offset: usize, len: usize) -> Result<(), i64>;

    /// Device and inode identity shown in `/proc/self/maps`.
    fn maps_id(&self) -> (u64, u64);
}

/// Pure in-memory [`ShmemBacking`] backed by a `Vec<u8>`, suitable for tests.
#[derive(Debug)]
pub struct VecBacking {
    bytes: Vec<u8>,
    inode: u64,
}

impl VecBacking {
    /// Creates a zero-filled backing of `size` bytes with a fresh unique inode.
    pub fn new(size: usize) -> Self {
        Self {
            bytes: vec![0; size],
            inode: NEXT_INODE.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Borrows the underlying byte slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl Default for VecBacking {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ShmemBacking for VecBacking {
    fn size(&self) -> usize {
        self.bytes.len()
    }

    fn resize(&mut self, new_size: usize) -> Result<(), i64> {
        self.bytes.resize(new_size, 0);
        Ok(())
    }

    fn read_at(&self, offset: usize, dst: &mut [u8]) -> Result<usize, i64> {
        if offset >= self.bytes.len() {
            return Ok(0);
        }
        let n = (self.bytes.len() - offset).min(dst.len());
        dst[..n].copy_from_slice(&self.bytes[offset..offset + n]);
        Ok(n)
    }

    fn write_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, i64> {
        let end = offset.checked_add(src.len()).ok_or(EINVAL)?;
        if end > self.bytes.len() {
            self.bytes.resize(end, 0);
        }
        self.bytes[offset..end].copy_from_slice(src);
        Ok(src.len())
    }

    fn zero_range(&mut self, offset: usize, len: usize) -> Result<(), i64> {
        if offset >= self.bytes.len() || len == 0 {
            return Ok(());
        }
        let end = offset.saturating_add(len).min(self.bytes.len());
        self.bytes[offset..end].fill(0);
        Ok(())
    }

    fn maps_id(&self) -> (u64, u64) {
        (0, self.inode)
    }
}

/// Host-neutral Linux `memfd` object with full file-seal enforcement.
#[derive(Debug)]
pub struct Memfd<B: ShmemBacking> {
    name: String,
    seals: u32,
    executable: bool,
    cloexec: bool,
    page_size: usize,
    writable_shared_mappings: usize,
    backing: B,
}

impl<B: ShmemBacking> Memfd<B> {
    /// Creates a new `memfd` following Linux `memfd_create(2)` rules.
    ///
    /// - Rejects unknown flags (including hugetlb) and the mutually exclusive
    ///   combination `MFD_NOEXEC_SEAL | MFD_EXEC` with `EINVAL`.
    /// - Rejects names longer than [`MFD_NAME_MAX`] (249) bytes or containing NUL.
    /// - Without `MFD_ALLOW_SEALING`, initializes `F_SEAL_SEAL` so subsequent
    ///   `F_ADD_SEALS` fails with `EPERM`.
    /// - With `MFD_NOEXEC_SEAL`, marks the file non-executable and sets `F_SEAL_EXEC`
    ///   (implying `MFD_ALLOW_SEALING`, so further seals may still be added).
    pub fn create(
        name: &str,
        flags: u32,
        backing: B,
        page_size: usize,
    ) -> Result<(Self, bool), i64> {
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(EINVAL);
        }
        if (flags & !ALLOWED_MFD_FLAGS) != 0 {
            return Err(EINVAL);
        }
        if (flags & MFD_NOEXEC_SEAL) != 0 && (flags & MFD_EXEC) != 0 {
            return Err(EINVAL);
        }
        if name.len() > MFD_NAME_MAX || name.as_bytes().contains(&0) {
            return Err(EINVAL);
        }

        let cloexec = (flags & MFD_CLOEXEC) != 0;
        let noexec_seal = (flags & MFD_NOEXEC_SEAL) != 0;
        // On Linux (Documentation/userspace-api/mfd_noexec.rst), MFD_NOEXEC_SEAL
        // implies MFD_ALLOW_SEALING so callers can still add further seals.
        let allow_sealing = (flags & MFD_ALLOW_SEALING) != 0 || noexec_seal;

        let mut seals = 0u32;
        if !allow_sealing {
            seals |= F_SEAL_SEAL;
        }
        if noexec_seal {
            seals |= F_SEAL_EXEC;
        }

        let mfd = Self {
            name: name.to_owned(),
            seals,
            executable: !noexec_seal,
            cloexec,
            page_size,
            writable_shared_mappings: 0,
            backing,
        };
        Ok((mfd, cloexec))
    }

    /// Returns the raw `memfd:<name>` label.
    pub fn label(&self) -> String {
        format!("memfd:{}", self.name)
    }

    /// Returns the `/proc/self/maps` and `/proc/self/fd` path string
    /// (`/memfd:<name> (deleted)`).
    pub fn maps_name(&self) -> String {
        format!("/memfd:{} (deleted)", self.name)
    }

    /// Builds a [`crate::mm::Backing`] entry for `/proc/self/maps`.
    pub fn maps_backing(&self, offset: u64) -> Backing {
        let (dev, inode) = self.backing.maps_id();
        Backing::File {
            path: Arc::from(self.maps_name()),
            dev,
            inode,
            offset,
        }
    }

    /// Returns whether `MFD_CLOEXEC` was passed at creation.
    pub fn is_cloexec(&self) -> bool {
        self.cloexec
    }

    /// Returns the configured page size in bytes.
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    /// Returns whether executable mappings (`PROT_EXEC`) are permitted.
    pub fn is_executable(&self) -> bool {
        self.executable
    }

    /// Changes whether the memfd is executable (models `fchmod` of `S_IXUSR`).
    ///
    /// Returns `EPERM` when `F_SEAL_EXEC` is set.
    pub fn set_executable(&mut self, exec: bool) -> Result<(), i64> {
        if (self.seals & F_SEAL_EXEC) != 0 && exec != self.executable {
            return Err(EPERM);
        }
        self.executable = exec;
        Ok(())
    }

    /// Current size in bytes.
    pub fn size(&self) -> usize {
        self.backing.size()
    }

    /// Returns the current seal bitmask (`F_GET_SEALS`).
    pub fn get_seals(&self) -> u32 {
        self.seals
    }

    /// Adds seals to this memfd (`F_ADD_SEALS`).
    ///
    /// - Unknown seal bits return `EINVAL`.
    /// - If `F_SEAL_SEAL` is already set, returns `EPERM`.
    /// - Adding `F_SEAL_WRITE` while at least one writable shared mapping exists
    ///   returns `EBUSY`.
    pub fn add_seals(&mut self, seals: u32) -> Result<(), i64> {
        if (seals & !ALL_SEALS) != 0 {
            return Err(EINVAL);
        }
        if (self.seals & F_SEAL_SEAL) != 0 {
            return Err(EPERM);
        }
        if (seals & F_SEAL_WRITE) != 0
            && (self.seals & F_SEAL_WRITE) == 0
            && self.writable_shared_mappings > 0
        {
            return Err(EBUSY);
        }
        self.seals |= seals;
        Ok(())
    }

    /// Dispatches `F_GET_SEALS` / `F_ADD_SEALS` (`fcntl(2)`).
    pub fn fcntl(&mut self, cmd: u32, arg: u32) -> Result<u32, i64> {
        match cmd {
            F_GET_SEALS => Ok(self.get_seals()),
            F_ADD_SEALS => {
                self.add_seals(arg)?;
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }

    /// Reads bytes at `offset`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> Result<usize, i64> {
        self.backing.read_at(offset, dst)
    }

    /// Writes `src` at `offset`, enforcing `F_SEAL_WRITE`, `F_SEAL_FUTURE_WRITE`,
    /// and `F_SEAL_GROW`.
    pub fn write_at(&mut self, offset: usize, src: &[u8]) -> Result<usize, i64> {
        if (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(EPERM);
        }
        let end = offset.checked_add(src.len()).ok_or(EINVAL)?;
        if end > self.backing.size() && (self.seals & F_SEAL_GROW) != 0 {
            return Err(EPERM);
        }
        self.backing.write_at(offset, src)
    }

    /// Resizes the file (`ftruncate(2)`), enforcing `F_SEAL_SHRINK` and `F_SEAL_GROW`.
    pub fn ftruncate(&mut self, new_size: usize) -> Result<(), i64> {
        let cur = self.backing.size();
        if new_size < cur && (self.seals & F_SEAL_SHRINK) != 0 {
            return Err(EPERM);
        }
        if new_size > cur && (self.seals & F_SEAL_GROW) != 0 {
            return Err(EPERM);
        }
        self.backing.resize(new_size)
    }

    /// Performs `fallocate(2)` with seal enforcement.
    ///
    /// - `FALLOC_FL_PUNCH_HOLE` (must be paired with `FALLOC_FL_KEEP_SIZE`) and
    ///   `FALLOC_FL_ZERO_RANGE` fail with `EPERM` under `F_SEAL_WRITE` or
    ///   `F_SEAL_FUTURE_WRITE`.
    /// - Any mode that extends the file size (`!(mode & FALLOC_FL_KEEP_SIZE)` and
    ///   `offset + len > size`) fails with `EPERM` under `F_SEAL_GROW`.
    pub fn fallocate(&mut self, mode: u32, offset: usize, len: usize) -> Result<(), i64> {
        let allowed = FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE;
        if (mode & !allowed) != 0 || len == 0 {
            return Err(EINVAL);
        }
        let end = offset.checked_add(len).ok_or(EINVAL)?;
        let punch = (mode & FALLOC_FL_PUNCH_HOLE) != 0;
        let zero = (mode & FALLOC_FL_ZERO_RANGE) != 0;
        let keep_size = (mode & FALLOC_FL_KEEP_SIZE) != 0;

        if punch && !keep_size {
            return Err(EINVAL);
        }
        if (punch || zero) && (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(EPERM);
        }
        if !keep_size && end > self.backing.size() {
            if (self.seals & F_SEAL_GROW) != 0 {
                return Err(EPERM);
            }
            self.backing.resize(end)?;
        }
        if punch || zero {
            self.backing.zero_range(offset, len)?;
        }
        Ok(())
    }

    /// Validates and records a new mapping (`mmap(2)`).
    ///
    /// - Writable shared mappings (`shared && (prot & PROT_WRITE) != 0`) are
    ///   rejected with `EPERM` when `F_SEAL_WRITE` or `F_SEAL_FUTURE_WRITE` is set.
    /// - Executable mappings (`(prot & PROT_EXEC) != 0`) are rejected with `EPERM`
    ///   when the memfd is non-executable (e.g. `MFD_NOEXEC_SEAL`).
    /// - Tracks active writable shared mappings so `F_ADD_SEALS(F_SEAL_WRITE)`
    ///   returns `EBUSY` while any exists.
    pub fn mmap(&mut self, prot: u32, shared: bool) -> Result<(), i64> {
        if (prot & !PROT_ALL) != 0 {
            return Err(EINVAL);
        }
        if (prot & PROT_EXEC) != 0 && !self.executable {
            return Err(EPERM);
        }
        let writable_shared = shared && (prot & PROT_WRITE) != 0;
        if writable_shared && (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(EPERM);
        }
        if writable_shared {
            self.writable_shared_mappings += 1;
        }
        Ok(())
    }

    /// Records the removal of a mapping (`munmap(2)`), decrementing the
    /// writable shared mapping counter when applicable.
    pub fn munmap(&mut self, prot: u32, shared: bool) {
        if shared && (prot & PROT_WRITE) != 0 {
            self.writable_shared_mappings = self.writable_shared_mappings.saturating_sub(1);
        }
    }

    /// Number of currently tracked writable shared mappings.
    pub fn writable_shared_mappings(&self) -> usize {
        self.writable_shared_mappings
    }

    /// Borrows the underlying backing object.
    pub fn backing(&self) -> &B {
        &self.backing
    }
}

/// Typed request for [`Ashmem::ioctl`].
#[derive(Clone, Debug)]
pub enum AshmemIoctl<'a> {
    SetName(&'a str),
    GetName,
    SetSize(usize),
    GetSize,
    SetProtMask(u32),
    GetProtMask,
    Pin(ashmem_pin),
    Unpin(ashmem_pin),
    GetPinStatus(ashmem_pin),
    PurgeAllCaches,
    GetFileId,
}

/// Result returned by [`Ashmem::ioctl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AshmemReply {
    Status(u32),
    Size(usize),
    Name(String),
    ProtMask(u32),
    FileId(u64),
}

/// Host-neutral Android `/dev/ashmem` region.
///
/// Unpinned ranges are maintained as sorted, disjoint, coalesced half-open
/// byte intervals `[start, end)`. Everything starts pinned (empty unpinned
/// list). Because Anzu never reclaims unpinned pages under memory pressure,
/// [`pin`](Self::pin) always returns `ASHMEM_NOT_PURGED` (`0`) and never
/// returns `ASHMEM_WAS_PURGED` (`1`).
#[derive(Debug)]
pub struct Ashmem<B: ShmemBacking> {
    /// Custom name set by `ASHMEM_SET_NAME`, or `None` before it is set.
    name: Option<String>,
    size: usize,
    prot_mask: u32,
    mapped: bool,
    page_size: usize,
    file_id: u64,
    /// Sorted, non-overlapping, non-adjacent half-open byte intervals that are
    /// currently unpinned.
    unpinned: Vec<(usize, usize)>,
    backing: B,
}

impl<B: ShmemBacking> Ashmem<B> {
    /// Creates a new unmapped `/dev/ashmem` region with default name
    /// (`dev/ashmem`), size `0`, full `PROT_READ | PROT_WRITE | PROT_EXEC`
    /// protection mask, and a unique `file_id`.
    pub fn new(backing: B, page_size: usize) -> Result<Self, i64> {
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(EINVAL);
        }
        Ok(Self {
            name: None,
            size: 0,
            prot_mask: PROT_ALL,
            mapped: false,
            page_size,
            file_id: NEXT_ASHMEM_FILE_ID.fetch_add(1, Ordering::Relaxed),
            unpinned: Vec::new(),
            backing,
        })
    }

    /// `ASHMEM_SET_NAME`: sets the region name (only allowed before first `mmap`).
    pub fn set_name(&mut self, name: &str) -> Result<(), i64> {
        if self.mapped {
            return Err(EINVAL);
        }
        if name.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        // Linux ashmem truncates to ASHMEM_NAME_LEN - 1 (255 bytes) for NUL termination.
        let max = (ASHMEM_NAME_LEN as usize) - 1;
        let truncated = if name.len() > max {
            let mut end = max;
            while end > 0 && !name.is_char_boundary(end) {
                end -= 1;
            }
            &name[..end]
        } else {
            name
        };
        if truncated.is_empty() {
            self.name = None;
        } else {
            self.name = Some(truncated.to_owned());
        }
        Ok(())
    }

    /// `ASHMEM_GET_NAME`: returns the region name, or [`ASHMEM_DEFAULT_NAME`]
    /// (`"dev/ashmem"`) if none was set.
    pub fn get_name(&self) -> &str {
        self.name.as_deref().unwrap_or(ASHMEM_DEFAULT_NAME)
    }

    /// Path shown in `/proc/self/maps`: `/dev/ashmem/<name> (deleted)` (or
    /// `/dev/ashmem (deleted)` when unnamed).
    pub fn maps_name(&self) -> String {
        match &self.name {
            Some(n) => format!("/dev/ashmem/{n} (deleted)"),
            None => "/dev/ashmem (deleted)".to_owned(),
        }
    }

    /// Builds a [`crate::mm::Backing`] entry for `/proc/self/maps`.
    pub fn maps_backing(&self, offset: u64) -> Backing {
        let (dev, inode) = self.backing.maps_id();
        Backing::File {
            path: Arc::from(self.maps_name()),
            dev,
            inode,
            offset,
        }
    }

    /// `ASHMEM_SET_SIZE`: sets the region size rounded up to a multiple of
    /// `page_size` (only allowed before first `mmap`).
    pub fn set_size(&mut self, size: usize) -> Result<(), i64> {
        if self.mapped {
            return Err(EINVAL);
        }
        if size == 0 {
            self.size = 0;
            return Ok(());
        }
        let rounded = round_up(size, self.page_size).ok_or(EINVAL)?;
        self.size = rounded;
        Ok(())
    }

    /// `ASHMEM_GET_SIZE`: returns the region size in bytes.
    pub fn get_size(&self) -> usize {
        self.size
    }

    /// `ASHMEM_SET_PROT_MASK`: narrows the allowed protection mask (`EINVAL`
    /// if attempting to add bits not currently set or unknown bits).
    pub fn set_prot_mask(&mut self, prot: u32) -> Result<(), i64> {
        if (prot & !PROT_ALL) != 0 {
            return Err(EINVAL);
        }
        if (prot & !self.prot_mask) != 0 {
            return Err(EINVAL);
        }
        self.prot_mask = prot;
        Ok(())
    }

    /// `ASHMEM_GET_PROT_MASK`: returns the current allowed protection mask.
    pub fn get_prot_mask(&self) -> u32 {
        self.prot_mask
    }

    /// Validates and commits an `mmap(2)` of this ashmem region.
    ///
    /// - Fails with `EINVAL` when size is 0 or `prot` has unknown bits.
    /// - Fails with `EPERM` when `prot` requests bits outside `prot_mask`.
    /// - Locks `name` and `size` against subsequent `ASHMEM_SET_NAME` /
    ///   `ASHMEM_SET_SIZE` and resizes the backing store to `self.size`.
    pub fn mmap(&mut self, prot: u32) -> Result<(), i64> {
        if (prot & !PROT_ALL) != 0 || self.size == 0 {
            return Err(EINVAL);
        }
        if (prot & !self.prot_mask) != 0 {
            return Err(EPERM);
        }
        if !self.mapped {
            self.backing.resize(self.size)?;
            self.mapped = true;
        }
        Ok(())
    }

    /// Reports whether this ashmem region has been mapped at least once.
    pub fn is_mapped(&self) -> bool {
        self.mapped
    }

    fn normalize_pin(&self, pin: ashmem_pin) -> Result<(usize, usize), i64> {
        if !self.mapped || self.size == 0 {
            return Err(EINVAL);
        }
        let start = pin.offset as usize;
        if !start.is_multiple_of(self.page_size) || start >= self.size {
            return Err(EINVAL);
        }
        let len = if pin.len == 0 {
            self.size - start
        } else {
            let l = pin.len as usize;
            if !l.is_multiple_of(self.page_size) {
                return Err(EINVAL);
            }
            l
        };
        let end = start.checked_add(len).ok_or(EINVAL)?;
        if end > self.size {
            return Err(EINVAL);
        }
        Ok((start, end))
    }

    /// `ASHMEM_PIN`: marks `[offset .. offset + len)` as pinned, splitting or
    /// trimming any overlapping unpinned intervals.
    ///
    /// Always returns `ASHMEM_NOT_PURGED` (`0`) because Anzu never discards
    /// unpinned pages.
    pub fn pin(&mut self, range: ashmem_pin) -> Result<u32, i64> {
        let (start, end) = self.normalize_pin(range)?;
        let mut next = Vec::with_capacity(self.unpinned.len() + 1);
        for &(a, b) in &self.unpinned {
            if b <= start || a >= end {
                // Disjoint.
                next.push((a, b));
            } else {
                // Overlapping: keep any left and/or right remainder.
                if a < start {
                    next.push((a, start));
                }
                if b > end {
                    next.push((end, b));
                }
            }
        }
        self.unpinned = next;
        Ok(ASHMEM_NOT_PURGED)
    }

    /// `ASHMEM_UNPIN`: marks `[offset .. offset + len)` as unpinned, merging
    /// overlapping or adjacent unpinned intervals.
    pub fn unpin(&mut self, range: ashmem_pin) -> Result<u32, i64> {
        let (mut start, mut end) = self.normalize_pin(range)?;
        let mut next = Vec::with_capacity(self.unpinned.len() + 1);
        let mut inserted = false;
        for &(a, b) in &self.unpinned {
            if b < start {
                next.push((a, b));
            } else if a > end {
                if !inserted {
                    next.push((start, end));
                    inserted = true;
                }
                next.push((a, b));
            } else {
                // Overlapping or adjacent: merge.
                start = start.min(a);
                end = end.max(b);
            }
        }
        if !inserted {
            next.push((start, end));
        }
        self.unpinned = next;
        Ok(ASHMEM_NOT_PURGED)
    }

    /// `ASHMEM_GET_PIN_STATUS`: returns `ASHMEM_IS_UNPINNED` (`0`) if any page
    /// in the requested range is unpinned, else `ASHMEM_IS_PINNED` (`1`).
    pub fn get_pin_status(&self, range: ashmem_pin) -> Result<u32, i64> {
        let (start, end) = self.normalize_pin(range)?;
        let any_unpinned = self.unpinned.iter().any(|&(a, b)| a < end && b > start);
        Ok(if any_unpinned {
            ASHMEM_IS_UNPINNED
        } else {
            ASHMEM_IS_PINNED
        })
    }

    /// `ASHMEM_PURGE_ALL_CACHES`: accepted as a no-op (Anzu never purges pages)
    /// and returns `ASHMEM_NOT_PURGED` (`0`).
    pub fn purge_all_caches(&mut self) -> u32 {
        ASHMEM_NOT_PURGED
    }

    /// `ASHMEM_GET_FILE_ID`: returns this region's unique numeric identifier.
    pub fn get_file_id(&self) -> u64 {
        self.file_id
    }

    /// Returns the sorted, coalesced list of currently unpinned `[start, end)` byte intervals.
    pub fn unpinned_ranges(&self) -> &[(usize, usize)] {
        &self.unpinned
    }

    /// Dispatches a typed [`AshmemIoctl`] request.
    pub fn ioctl(&mut self, req: AshmemIoctl<'_>) -> Result<AshmemReply, i64> {
        match req {
            AshmemIoctl::SetName(name) => {
                self.set_name(name)?;
                Ok(AshmemReply::Status(0))
            }
            AshmemIoctl::GetName => Ok(AshmemReply::Name(self.get_name().to_owned())),
            AshmemIoctl::SetSize(sz) => {
                self.set_size(sz)?;
                Ok(AshmemReply::Status(0))
            }
            AshmemIoctl::GetSize => Ok(AshmemReply::Size(self.get_size())),
            AshmemIoctl::SetProtMask(mask) => {
                self.set_prot_mask(mask)?;
                Ok(AshmemReply::Status(0))
            }
            AshmemIoctl::GetProtMask => Ok(AshmemReply::ProtMask(self.get_prot_mask())),
            AshmemIoctl::Pin(r) => Ok(AshmemReply::Status(self.pin(r)?)),
            AshmemIoctl::Unpin(r) => Ok(AshmemReply::Status(self.unpin(r)?)),
            AshmemIoctl::GetPinStatus(r) => Ok(AshmemReply::Status(self.get_pin_status(r)?)),
            AshmemIoctl::PurgeAllCaches => Ok(AshmemReply::Status(self.purge_all_caches())),
            AshmemIoctl::GetFileId => Ok(AshmemReply::FileId(self.get_file_id())),
        }
    }

    /// Checks whether `cmd` is a recognized `ASHMEM_*` ioctl number from `linux/ashmem.h`.
    pub const fn is_ashmem_ioctl(cmd: u32) -> bool {
        matches!(
            cmd,
            ASHMEM_SET_NAME
                | ASHMEM_GET_NAME
                | ASHMEM_SET_SIZE
                | ASHMEM_GET_SIZE
                | ASHMEM_SET_PROT_MASK
                | ASHMEM_GET_PROT_MASK
                | ASHMEM_PIN
                | ASHMEM_UNPIN
                | ASHMEM_GET_PIN_STATUS
                | ASHMEM_PURGE_ALL_CACHES
                | ASHMEM_GET_FILE_ID
        )
    }

    /// Borrows the underlying backing object.
    pub fn backing(&self) -> &B {
        &self.backing
    }
}

fn round_up(value: usize, align: usize) -> Option<usize> {
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anzu_abi::uapi::MFD_HUGETLB;

    #[test]
    fn memfd_flags_names_and_noexec_seal() {
        // Unknown / unsupported flags and oversized names return EINVAL.
        assert!(
            Memfd::create("ok", MFD_HUGETLB, VecBacking::default(), DEFAULT_PAGE_SIZE).is_err()
        );
        assert!(
            Memfd::create(
                "ok",
                MFD_NOEXEC_SEAL | MFD_EXEC,
                VecBacking::default(),
                DEFAULT_PAGE_SIZE
            )
            .is_err()
        );
        let too_long = "a".repeat(MFD_NAME_MAX + 1);
        assert_eq!(
            Memfd::create(&too_long, 0, VecBacking::default(), DEFAULT_PAGE_SIZE).unwrap_err(),
            EINVAL
        );

        // Exact 249-byte name succeeds.
        let max_name = "b".repeat(MFD_NAME_MAX);
        let (m, cloexec) = Memfd::create(
            &max_name,
            MFD_CLOEXEC,
            VecBacking::default(),
            DEFAULT_PAGE_SIZE,
        )
        .unwrap();
        assert!(cloexec);
        assert!(m.is_cloexec());
        assert_eq!(m.label(), format!("memfd:{max_name}"));
        assert_eq!(m.maps_name(), format!("/memfd:{max_name} (deleted)"));
        // Without MFD_ALLOW_SEALING, F_SEAL_SEAL is pre-applied.
        assert_eq!(m.get_seals(), F_SEAL_SEAL);

        // MFD_NOEXEC_SEAL implies MFD_ALLOW_SEALING on Linux: starts with only F_SEAL_EXEC,
        // blocks PROT_EXEC, and still allows adding further seals (including F_SEAL_SEAL).
        let (mut noexec, _) = Memfd::create(
            "parcel",
            MFD_NOEXEC_SEAL,
            VecBacking::default(),
            DEFAULT_PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(noexec.maps_name(), "/memfd:parcel (deleted)");
        assert!(!noexec.is_executable());
        assert_eq!(noexec.get_seals(), F_SEAL_EXEC);
        assert_eq!(noexec.mmap(PROT_READ | PROT_EXEC, true), Err(EPERM));
        assert_eq!(noexec.set_executable(true), Err(EPERM));
        noexec.add_seals(F_SEAL_WRITE).unwrap();
        assert_eq!(noexec.get_seals(), F_SEAL_EXEC | F_SEAL_WRITE);
        noexec.add_seals(F_SEAL_SEAL).unwrap();
        assert_eq!(noexec.add_seals(F_SEAL_GROW), Err(EPERM));

        // MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING sets only F_SEAL_EXEC, allowing further seals.
        let (mut noexec_sealable, _) = Memfd::create(
            "parcel2",
            MFD_NOEXEC_SEAL | MFD_ALLOW_SEALING,
            VecBacking::default(),
            DEFAULT_PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(noexec_sealable.get_seals(), F_SEAL_EXEC);
        noexec_sealable.add_seals(F_SEAL_GROW).unwrap();
        assert_eq!(noexec_sealable.get_seals(), F_SEAL_EXEC | F_SEAL_GROW);
    }

    #[test]
    fn memfd_every_seal_against_every_operation_and_ebusy() {
        let (mut m, _) = Memfd::create(
            "buf",
            MFD_ALLOW_SEALING,
            VecBacking::default(),
            DEFAULT_PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(m.fcntl(F_GET_SEALS, 0), Ok(0));
        m.ftruncate(4096).unwrap();
        m.write_at(0, b"hello").unwrap();

        // F_SEAL_SHRINK blocks shrinking ftruncate, allows growing.
        m.fcntl(F_ADD_SEALS, F_SEAL_SHRINK).unwrap();
        assert_eq!(m.ftruncate(2048), Err(EPERM));
        m.ftruncate(8192).unwrap();

        // F_SEAL_GROW blocks growing ftruncate, growing write, and growing fallocate.
        m.add_seals(F_SEAL_GROW).unwrap();
        assert_eq!(m.ftruncate(16384), Err(EPERM));
        assert_eq!(m.write_at(8190, b"abcd"), Err(EPERM));
        assert_eq!(m.fallocate(0, 8192, 4096), Err(EPERM));
        // In-bounds write and punch-hole still work before write seals.
        m.write_at(0, b"world").unwrap();
        m.fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 5)
            .unwrap();
        let mut check = [1u8; 5];
        m.read_at(0, &mut check).unwrap();
        assert_eq!(check, [0; 5]);

        // Active writable shared mapping causes F_SEAL_WRITE to return EBUSY!
        m.mmap(PROT_READ | PROT_WRITE, true).unwrap();
        assert_eq!(m.writable_shared_mappings(), 1);
        assert_eq!(m.add_seals(F_SEAL_WRITE), Err(EBUSY));

        // F_SEAL_FUTURE_WRITE succeeds even with an existing writable shared mapping,
        // blocking future writes, hole punches, and new writable shared mmaps.
        m.add_seals(F_SEAL_FUTURE_WRITE).unwrap();
        assert_eq!(m.write_at(0, b"x"), Err(EPERM));
        assert_eq!(
            m.fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 0, 4),
            Err(EPERM)
        );
        assert_eq!(m.fallocate(FALLOC_FL_ZERO_RANGE, 0, 4), Err(EPERM));
        assert_eq!(m.mmap(PROT_READ | PROT_WRITE, true), Err(EPERM));
        // Read-only shared and writable private mappings remain permitted.
        m.mmap(PROT_READ, true).unwrap();
        m.mmap(PROT_READ | PROT_WRITE, false).unwrap();

        // Once the writable shared mapping is unmapped, F_SEAL_WRITE succeeds.
        m.munmap(PROT_READ | PROT_WRITE, true);
        assert_eq!(m.writable_shared_mappings(), 0);
        m.add_seals(F_SEAL_WRITE).unwrap();

        // F_SEAL_EXEC freezes executability.
        m.add_seals(F_SEAL_EXEC).unwrap();
        assert_eq!(m.set_executable(false), Err(EPERM));

        // F_SEAL_SEAL prevents any further seal additions (even already-set ones).
        m.add_seals(F_SEAL_SEAL).unwrap();
        assert_eq!(m.add_seals(F_SEAL_SEAL), Err(EPERM));
        assert_eq!(m.add_seals(0x8000), Err(EINVAL));
    }

    #[test]
    fn ashmem_ioctls_set_after_mmap_prot_narrowing_and_file_id() {
        let mut a = Ashmem::new(VecBacking::default(), DEFAULT_PAGE_SIZE).unwrap();
        let b = Ashmem::new(VecBacking::default(), DEFAULT_PAGE_SIZE).unwrap();

        // Default name and unique file IDs.
        assert_eq!(
            a.ioctl(AshmemIoctl::GetName),
            Ok(AshmemReply::Name("dev/ashmem".into()))
        );
        assert_eq!(a.maps_name(), "/dev/ashmem (deleted)");
        assert_ne!(a.get_file_id(), b.get_file_id());
        assert_eq!(
            a.ioctl(AshmemIoctl::GetFileId),
            Ok(AshmemReply::FileId(a.get_file_id()))
        );

        // Cannot mmap with size 0.
        assert_eq!(a.mmap(PROT_READ), Err(EINVAL));

        // Set name and size (rounded up to 16 KiB pages).
        a.ioctl(AshmemIoctl::SetName("dalvik-heap")).unwrap();
        assert_eq!(a.get_name(), "dalvik-heap");
        assert_eq!(a.maps_name(), "/dev/ashmem/dalvik-heap (deleted)");
        a.ioctl(AshmemIoctl::SetSize(20_000)).unwrap();
        assert_eq!(
            a.ioctl(AshmemIoctl::GetSize),
            Ok(AshmemReply::Size(2 * DEFAULT_PAGE_SIZE))
        );

        // Narrow protection mask: dropping EXEC succeeds, widening back fails with EINVAL.
        assert_eq!(
            a.ioctl(AshmemIoctl::GetProtMask),
            Ok(AshmemReply::ProtMask(PROT_READ | PROT_WRITE | PROT_EXEC))
        );
        a.ioctl(AshmemIoctl::SetProtMask(PROT_READ | PROT_WRITE))
            .unwrap();
        assert_eq!(
            a.ioctl(AshmemIoctl::SetProtMask(PROT_READ | PROT_WRITE | PROT_EXEC)),
            Err(EINVAL)
        );
        // mmap requesting more protection than prot_mask fails with EPERM.
        assert_eq!(a.mmap(PROT_READ | PROT_EXEC), Err(EPERM));
        assert!(!a.is_mapped());

        // Valid mmap succeeds and locks name + size against changes.
        a.mmap(PROT_READ | PROT_WRITE).unwrap();
        assert!(a.is_mapped());
        assert_eq!(a.backing().size(), 2 * DEFAULT_PAGE_SIZE);
        assert_eq!(a.ioctl(AshmemIoctl::SetName("late")), Err(EINVAL));
        assert_eq!(
            a.ioctl(AshmemIoctl::SetSize(DEFAULT_PAGE_SIZE)),
            Err(EINVAL)
        );

        // Narrowing prot_mask further after mmap works and blocks subsequent writable mmap.
        a.ioctl(AshmemIoctl::SetProtMask(PROT_READ)).unwrap();
        assert_eq!(a.mmap(PROT_READ | PROT_WRITE), Err(EPERM));
        a.mmap(PROT_READ).unwrap();

        assert_eq!(
            a.ioctl(AshmemIoctl::PurgeAllCaches),
            Ok(AshmemReply::Status(ASHMEM_NOT_PURGED))
        );
        assert!(Ashmem::<VecBacking>::is_ashmem_ioctl(ASHMEM_SET_NAME));
        assert!(Ashmem::<VecBacking>::is_ashmem_ioctl(ASHMEM_GET_FILE_ID));
    }

    #[test]
    fn ashmem_pin_ranges_split_and_merge() {
        let pg = DEFAULT_PAGE_SIZE as u32;
        let mut a = Ashmem::new(VecBacking::default(), DEFAULT_PAGE_SIZE).unwrap();
        a.set_size(6 * DEFAULT_PAGE_SIZE).unwrap();

        // Pin/unpin before mmap -> EINVAL.
        assert_eq!(a.unpin(ashmem_pin { offset: 0, len: pg }), Err(EINVAL));
        a.mmap(PROT_READ | PROT_WRITE).unwrap();

        // Non-page-aligned or out-of-bounds -> EINVAL.
        assert_eq!(a.unpin(ashmem_pin { offset: 1, len: pg }), Err(EINVAL));
        assert_eq!(
            a.unpin(ashmem_pin {
                offset: 0,
                len: 100
            }),
            Err(EINVAL)
        );
        assert_eq!(
            a.unpin(ashmem_pin {
                offset: 5 * pg,
                len: 2 * pg
            }),
            Err(EINVAL)
        );

        // Initially everything is pinned.
        assert_eq!(
            a.get_pin_status(ashmem_pin { offset: 0, len: 0 }),
            Ok(ASHMEM_IS_PINNED)
        );

        // Unpin pages [1, 2) and [3, 5), then [2, 3) -> merges into one interval [1, 5)!
        assert_eq!(
            a.unpin(ashmem_pin {
                offset: pg,
                len: pg
            }),
            Ok(ASHMEM_NOT_PURGED)
        );
        assert_eq!(
            a.unpin(ashmem_pin {
                offset: 3 * pg,
                len: 2 * pg
            }),
            Ok(ASHMEM_NOT_PURGED)
        );
        assert_eq!(
            a.unpinned_ranges(),
            &[
                (DEFAULT_PAGE_SIZE, 2 * DEFAULT_PAGE_SIZE),
                (3 * DEFAULT_PAGE_SIZE, 5 * DEFAULT_PAGE_SIZE)
            ]
        );
        a.unpin(ashmem_pin {
            offset: 2 * pg,
            len: pg,
        })
        .unwrap();
        assert_eq!(
            a.unpinned_ranges(),
            &[(DEFAULT_PAGE_SIZE, 5 * DEFAULT_PAGE_SIZE)]
        );

        // Pin page [2, 4) in the middle -> splits [1, 5) into [1, 2) and [4, 5)!
        assert_eq!(
            a.pin(ashmem_pin {
                offset: 2 * pg,
                len: 2 * pg
            }),
            Ok(ASHMEM_NOT_PURGED)
        );
        assert_eq!(
            a.unpinned_ranges(),
            &[
                (DEFAULT_PAGE_SIZE, 2 * DEFAULT_PAGE_SIZE),
                (4 * DEFAULT_PAGE_SIZE, 5 * DEFAULT_PAGE_SIZE)
            ]
        );

        assert_eq!(
            a.get_pin_status(ashmem_pin {
                offset: 2 * pg,
                len: 2 * pg
            }),
            Ok(ASHMEM_IS_PINNED)
        );
        assert_eq!(
            a.get_pin_status(ashmem_pin {
                offset: pg,
                len: 2 * pg
            }),
            Ok(ASHMEM_IS_UNPINNED)
        );

        // len == 0 pins from offset to end of region.
        a.pin(ashmem_pin { offset: 0, len: 0 }).unwrap();
        assert!(a.unpinned_ranges().is_empty());
        assert_eq!(
            a.get_pin_status(ashmem_pin { offset: 0, len: 0 }),
            Ok(ASHMEM_IS_PINNED)
        );
    }
}

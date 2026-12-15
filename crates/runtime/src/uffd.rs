// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux `userfaultfd` (SIGBUS mode, `COPY` and `ZEROPAGE`).
//!
//! This module owns the `userfaultfd` file-descriptor state, per-process range
//! registrations, and per-page state transitions (`Unregistered`, `Missing`,
//! `Installing`, `Present`). It performs no host memory-protection or signal
//! operations; the platform backend drives host `mprotect`, alias views, and
//! guest `SIGBUS` delivery on top of [`Userfaultfd`] and [`Registry`].

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use anzu_abi::errno::{EAGAIN, EBADF, EBUSY, EEXIST, EINTR, EINVAL, ENOENT};
use anzu_abi::uffd::{
    _UFFDIO_COPY, _UFFDIO_WAKE, _UFFDIO_ZEROPAGE, UFFD_API, UFFD_API_IOCTLS, UFFD_FEATURE_SIGBUS,
    UFFD_MSG_SIZE, UFFD_O_CLOEXEC, UFFD_O_NONBLOCK, UFFD_USER_MODE_ONLY, UFFDIO_COPY_MODE_DONTWAKE,
    UFFDIO_COPY_MODE_WP, UFFDIO_REGISTER_MODE_MISSING, UFFDIO_ZEROPAGE_MODE_DONTWAKE, uffdio_api,
    uffdio_copy, uffdio_range, uffdio_register, uffdio_zeropage,
};

use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue, WaitResult, Waiter};

/// Default guest/host page size on Anzu arm64 (16 KiB).
pub const DEFAULT_PAGE_SIZE: u64 = 16 * 1024;

/// Supported `UFFDIO_API` feature mask: SIGBUS mode only.
pub const SUPPORTED_FEATURES: u64 = UFFD_FEATURE_SIGBUS;

/// Supported range ioctl bitmask returned by `UFFDIO_REGISTER`.
pub const REGISTER_IOCTLS: u64 =
    (1 << _UFFDIO_WAKE) | (1 << _UFFDIO_COPY) | (1 << _UFFDIO_ZEROPAGE);

const VALID_CREATE_FLAGS: u32 = UFFD_O_CLOEXEC | UFFD_O_NONBLOCK | UFFD_USER_MODE_ONLY;

static NEXT_UFFD_ID: AtomicU64 = AtomicU64::new(1);

// Encodings stored in `AtomicU8` per registered page.
const STATE_MISSING: u8 = 1;
const STATE_INSTALLING: u8 = 2;
const STATE_PRESENT: u8 = 3;

/// Per-page classification returned by [`Registry::state`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Page {
    /// Address does not lie in any active `userfaultfd` registration.
    Unregistered,
    /// Registered page with no backing memory installed yet (fault raises `SIGBUS`).
    Missing,
    /// Another thread has claimed this page via `UFFDIO_COPY` / `UFFDIO_ZEROPAGE`
    /// and is currently installing it.
    Installing,
    /// Registered page that has already been populated.
    Present,
}

impl Page {
    fn from_raw(raw: u8) -> Self {
        match raw {
            STATE_MISSING => Self::Missing,
            STATE_INSTALLING => Self::Installing,
            STATE_PRESENT => Self::Present,
            _ => Self::Unregistered,
        }
    }
}

struct UffdState {
    nonblock: bool,
    closed: bool,
    initialized: bool,
    enabled_features: u64,
}

/// A Linux `userfaultfd` file-descriptor object (SIGBUS mode only).
///
/// In SIGBUS mode no event messages are ever queued, so `read` always returns
/// `EAGAIN` in non-blocking mode (or blocks until interrupted/closed) and
/// [`Pollable::poll_events`] always reports `0`.
pub struct Userfaultfd {
    id: u64,
    cloexec: bool,
    user_mode_only: bool,
    state: Mutex<UffdState>,
    waitq: WaitQueue,
}

impl Userfaultfd {
    /// Creates a new `userfaultfd` as in `userfaultfd(flags)`.
    ///
    /// Accepts `O_CLOEXEC`, `O_NONBLOCK` and `UFFD_USER_MODE_ONLY`; rejects any
    /// other bit with `EINVAL`.
    pub fn new(flags: u32) -> Result<Self, i64> {
        if flags & !VALID_CREATE_FLAGS != 0 {
            return Err(EINVAL);
        }
        Ok(Self {
            id: NEXT_UFFD_ID.fetch_add(1, Ordering::Relaxed),
            cloexec: flags & UFFD_O_CLOEXEC != 0,
            user_mode_only: flags & UFFD_USER_MODE_ONLY != 0,
            state: Mutex::new(UffdState {
                nonblock: flags & UFFD_O_NONBLOCK != 0,
                closed: false,
                initialized: false,
                enabled_features: 0,
            }),
            waitq: WaitQueue::new(),
        })
    }

    /// Unique identifier for this `userfaultfd` instance within the process.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Reports whether `O_CLOEXEC` was passed at creation.
    pub fn is_cloexec(&self) -> bool {
        self.cloexec
    }

    /// Reports whether `UFFD_USER_MODE_ONLY` was passed at creation.
    pub fn is_user_mode_only(&self) -> bool {
        self.user_mode_only
    }

    /// Reports whether non-blocking mode (`O_NONBLOCK`) is currently set.
    pub fn is_nonblock(&self) -> bool {
        self.state.lock().unwrap().nonblock
    }

    /// Updates non-blocking mode (for `fcntl(F_SETFL, O_NONBLOCK)`).
    pub fn set_nonblock(&self, nonblock: bool) {
        self.state.lock().unwrap().nonblock = nonblock;
    }

    /// Reports whether `UFFDIO_API` has completed successfully on this fd.
    pub fn is_initialized(&self) -> bool {
        let st = self.state.lock().unwrap();
        !st.closed && st.initialized
    }

    /// Returns the feature flags requested by the caller in `UFFDIO_API`.
    pub fn enabled_features(&self) -> u64 {
        self.state.lock().unwrap().enabled_features
    }

    /// Implements the `UFFDIO_API` ioctl.
    ///
    /// - `req.api` must be `UFFD_API` (`0xAA`), else `EINVAL`.
    /// - Only `UFFD_FEATURE_SIGBUS` is supported; requesting any other feature
    ///   bit returns `EINVAL`.
    /// - A second `UFFDIO_API` after a successful handshake returns `EINVAL`.
    /// - On success writes `SUPPORTED_FEATURES` (`UFFD_FEATURE_SIGBUS`) into
    ///   `req.features` and `UFFD_API_IOCTLS` into `req.ioctls`.
    pub fn api(&self, req: &mut uffdio_api) -> Result<(), i64> {
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        if st.initialized || req.api != UFFD_API || (req.features & !SUPPORTED_FEATURES) != 0 {
            // Linux zeroes the struct on err_out before copying back to userspace.
            *req = uffdio_api {
                api: 0,
                features: 0,
                ioctls: 0,
            };
            return Err(EINVAL);
        }
        st.enabled_features = req.features;
        st.initialized = true;
        req.features = SUPPORTED_FEATURES;
        req.ioctls = UFFD_API_IOCTLS;
        Ok(())
    }

    /// Implements `read(2)` on a `userfaultfd` in SIGBUS mode.
    ///
    /// Returns EINVAL before UFFDIO_API or for a short buffer, EBADF if
    /// closed, EAGAIN if non-blocking, and otherwise blocks until interrupted
    /// (`EINTR`) or closed (`EBADF`) because no events are ever queued.
    pub fn read(&self, buf: &mut [u8], waiter: Option<&Waiter>) -> Result<usize, i64> {
        if buf.len() < UFFD_MSG_SIZE {
            return Err(EINVAL);
        }
        let mut owned_waiter: Option<Waiter> = None;
        loop {
            {
                let st = self.state.lock().unwrap();
                if st.closed {
                    return Err(EBADF);
                }
                if !st.initialized {
                    return Err(EINVAL);
                }
                if st.nonblock {
                    return Err(EAGAIN);
                }
            }
            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };
            if w.is_interrupted() {
                return Err(EINTR);
            }
            w.reset_notified();
            let Some(key) = self
                .waitq
                .register(anzu_abi::uapi::EPOLLIN, false, w.callback())
            else {
                return Err(EBADF);
            };
            {
                let st = self.state.lock().unwrap();
                if st.closed {
                    self.waitq.unregister(key);
                    return Err(EBADF);
                }
            }
            let res = w.wait_until(None);
            self.waitq.unregister(key);
            if res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    /// Closes this `userfaultfd` object and wakes any blocked readers.
    ///
    /// Callers should also invoke [`Registry::close_uffd`] to drop this fd's
    /// registrations from the process registry.
    pub fn close(&self) {
        {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
        }
        self.waitq.close();
    }
}

impl Pollable for Userfaultfd {
    fn poll_id(&self) -> PollableId {
        self.waitq.id()
    }

    fn poll_events(&self) -> u32 {
        // Linux userfaultfd_poll requires both a completed handshake
        // and O_NONBLOCK. In SIGBUS mode no messages are queued.
        let st = self.state.lock().unwrap();
        if !st.closed && st.initialized && st.nonblock {
            0
        } else {
            anzu_abi::uapi::EPOLLERR
        }
    }

    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey> {
        self.waitq.register(mask, exclusive, callback)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.waitq.unregister(key);
    }
}

/// One contiguous registered virtual-address range owned by a single
/// [`Userfaultfd`].
struct Region {
    start: u64,
    len: u64,
    uffd_id: u64,
    /// Per-page atomic state (`STATE_MISSING`, `STATE_INSTALLING`, `STATE_PRESENT`).
    pages: Vec<AtomicU8>,
}

impl Region {
    fn end(&self) -> u64 {
        self.start + self.len
    }

    fn clone_slice(&self, slice_start: u64, slice_end: u64, page_size: u64) -> Self {
        let first = ((slice_start - self.start) / page_size) as usize;
        let count = ((slice_end - slice_start) / page_size) as usize;
        let pages = self.pages[first..first + count]
            .iter()
            .map(|a| AtomicU8::new(a.load(Ordering::Acquire)))
            .collect();
        Self {
            start: slice_start,
            len: slice_end - slice_start,
            uffd_id: self.uffd_id,
            pages,
        }
    }
}

struct RegistryInner {
    page_size: u64,
    /// Sorted, non-overlapping regions.
    regions: RwLock<Vec<Region>>,
    /// Epoch counter notified whenever any page leaves `Installing` or a
    /// registration changes.
    wait_lock: Mutex<u64>,
    wait_cv: Condvar,
}

impl RegistryInner {
    fn wake_waiters(&self) {
        let mut epoch = self.wait_lock.lock().unwrap();
        *epoch = epoch.wrapping_add(1);
        self.wait_cv.notify_all();
    }

    fn validate_range(&self, start: u64, len: u64) -> Result<u64, i64> {
        if len == 0 {
            return Err(EINVAL);
        }
        if !start.is_multiple_of(self.page_size) || !len.is_multiple_of(self.page_size) {
            return Err(EINVAL);
        }
        start.checked_add(len).ok_or(EINVAL)
    }

    fn is_registered_for(&self, uffd_id: u64, start: u64, end: u64) -> bool {
        let regions = self.regions.read().unwrap();
        let idx = regions.partition_point(|r| r.end() <= start);
        regions
            .get(idx)
            .is_some_and(|r| r.uffd_id == uffd_id && start >= r.start && end <= r.end())
    }

    fn state_at(&self, addr: u64) -> Page {
        let regions = self.regions.read().unwrap();
        let idx = regions.partition_point(|r| r.end() <= addr);
        let Some(reg) = regions.get(idx) else {
            return Page::Unregistered;
        };
        if addr < reg.start {
            return Page::Unregistered;
        }
        let page_idx = ((addr - reg.start) / self.page_size) as usize;
        Page::from_raw(reg.pages[page_idx].load(Ordering::Acquire))
    }

    fn apply_finish(&self, start: u64, claimed_len: u64, done: u64) {
        let done_aligned = (done.min(claimed_len) / self.page_size) * self.page_size;
        let total_pages = claimed_len / self.page_size;
        let present_pages = done_aligned / self.page_size;

        {
            let regions = self.regions.read().unwrap();
            for i in 0..total_pages {
                let addr = start + i * self.page_size;
                let idx = regions.partition_point(|r| r.end() <= addr);
                let Some(reg) = regions.get(idx) else {
                    continue;
                };
                if addr < reg.start {
                    continue;
                }
                let p = ((addr - reg.start) / self.page_size) as usize;
                let target = if i < present_pages {
                    STATE_PRESENT
                } else {
                    STATE_MISSING
                };
                // Only transition pages still in STATE_INSTALLING (a concurrent
                // MADV_DONTNEED may have already reset a page to STATE_MISSING).
                let _ = reg.pages[p].compare_exchange(
                    STATE_INSTALLING,
                    target,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
        self.wake_waiters();
    }
}

/// An atomic claim on one or more contiguous `Missing` pages transitioning
/// through `Installing`.
///
/// Pass the claim to [`Registry::finish`] once the host copy or zero-fill
/// completes. If dropped without calling [`Registry::finish`], all claimed
/// pages are safely reverted to [`Page::Missing`] and any waiters are woken.
pub struct Claim {
    inner: Option<Arc<RegistryInner>>,
    start: u64,
    len: u64,
    requested_len: u64,
    page_size: u64,
}

impl Claim {
    /// Start address of the claimed range (always page-aligned).
    pub fn start(&self) -> u64 {
        self.start
    }

    /// Number of bytes claimed (a non-zero multiple of `page_size`).
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Always `false` since a [`Claim`] covers at least one page.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Original byte length requested by the caller.
    pub fn requested_len(&self) -> u64 {
        self.requested_len
    }

    /// Returns `true` if the claim stopped early before covering `requested_len`
    /// (because a subsequent page was already present, being installed, or
    /// outside the registration).
    pub fn is_partial(&self) -> bool {
        self.len < self.requested_len
    }

    /// Page size of the owning [`Registry`].
    pub fn page_size(&self) -> u64 {
        self.page_size
    }

    /// Iterates over the start address of each claimed page in ascending order.
    pub fn pages(&self) -> impl Iterator<Item = u64> + use<> {
        let start = self.start;
        let ps = self.page_size;
        let count = self.len / ps;
        (0..count).map(move |i| start + i * ps)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            inner.apply_finish(self.start, self.len, 0);
        }
    }
}

/// Per-process registry of all active `userfaultfd` range registrations and
/// their per-page states.
///
/// A fork child starts with a fresh, empty `Registry` (since
/// `UFFD_FEATURE_EVENT_FORK` is not supported).
pub struct Registry {
    inner: Arc<RegistryInner>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// Creates an empty registry using [`DEFAULT_PAGE_SIZE`] (16 KiB).
    pub fn new() -> Self {
        Self::with_page_size(DEFAULT_PAGE_SIZE).expect("default page size is valid")
    }

    /// Creates an empty registry with an explicit power-of-two `page_size`.
    pub fn with_page_size(page_size: u64) -> Result<Self, i64> {
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(EINVAL);
        }
        Ok(Self {
            inner: Arc::new(RegistryInner {
                page_size,
                regions: RwLock::new(Vec::new()),
                wait_lock: Mutex::new(0),
                wait_cv: Condvar::new(),
            }),
        })
    }

    /// Returns the page size in bytes used by this registry.
    pub fn page_size(&self) -> u64 {
        self.inner.page_size
    }

    /// Implements `UFFDIO_REGISTER`.
    ///
    /// - Only `UFFDIO_REGISTER_MODE_MISSING` is accepted (`WP`/`MINOR`/0 -> `EINVAL`).
    /// - `start` and `len` must be page-aligned and non-empty (`EINVAL`).
    /// - `uffd` must have completed `UFFDIO_API` (`EINVAL`).
    /// - Overlapping a registration owned by another `Userfaultfd` returns `EBUSY`.
    /// - For each newly registered page, `missing(page_addr)` tells the registry
    ///   whether the page starts in [`Page::Missing`] (`true`) or
    ///   [`Page::Present`] (`false`).
    /// - Returns the supported range ioctls mask (`COPY` and `ZEROPAGE`, plus `WAKE`).
    pub fn register(
        &self,
        uffd: &Arc<Userfaultfd>,
        start: u64,
        len: u64,
        mode: u64,
        missing: impl Fn(u64) -> bool,
    ) -> Result<u64, i64> {
        if !uffd.is_initialized() {
            return Err(EINVAL);
        }
        if mode != UFFDIO_REGISTER_MODE_MISSING {
            return Err(EINVAL);
        }
        let end = self.inner.validate_range(start, len)?;
        let ps = self.inner.page_size;

        let mut regions = self.inner.regions.write().unwrap();

        // Check for overlap with any other userfaultfd first.
        for r in regions.iter() {
            if r.end() <= start {
                continue;
            }
            if r.start >= end {
                break;
            }
            if r.uffd_id != uffd.id {
                return Err(EBUSY);
            }
        }

        // Preserve existing page states for pages already registered by `uffd`,
        // and initialize newly covered pages via `missing(addr)`.
        let mut cursor = start;
        let mut new_regions: Vec<Region> = Vec::new();
        for r in regions.iter() {
            if r.end() <= cursor {
                continue;
            }
            if r.start >= end {
                break;
            }
            if r.start > cursor {
                new_regions.push(build_region(cursor, r.start, uffd.id, ps, &missing));
            }
            cursor = cursor.max(r.end().min(end));
        }
        if cursor < end {
            new_regions.push(build_region(cursor, end, uffd.id, ps, &missing));
        }

        if !new_regions.is_empty() {
            regions.extend(new_regions);
            regions.sort_by_key(|r| r.start);
            coalesce_regions(&mut regions);
        }

        Ok(REGISTER_IOCTLS)
    }

    /// Typed `UFFDIO_REGISTER` ioctl wrapper that populates `req.ioctls`.
    pub fn ioctl_register(
        &self,
        uffd: &Arc<Userfaultfd>,
        req: &mut uffdio_register,
        missing: impl Fn(u64) -> bool,
    ) -> Result<(), i64> {
        let ioctls = self.register(uffd, req.range.start, req.range.len, req.mode, missing)?;
        req.ioctls = ioctls;
        Ok(())
    }

    /// Implements `UFFDIO_UNREGISTER`.
    ///
    /// Drops `uffd`'s registrations within `[start, start + len)` and returns
    /// coalesced `(start, len)` ranges whose pages were still [`Page::Missing`]
    /// (or [`Page::Installing`]), so the host backend can restore them to
    /// ordinary zero memory.
    pub fn unregister(
        &self,
        uffd: &Userfaultfd,
        start: u64,
        len: u64,
    ) -> Result<Vec<(u64, u64)>, i64> {
        if !uffd.is_initialized() {
            return Err(EINVAL);
        }
        let end = self.inner.validate_range(start, len)?;
        let ps = self.inner.page_size;

        let missing_ranges = {
            let mut regions = self.inner.regions.write().unwrap();
            for r in regions.iter() {
                if r.end() <= start {
                    continue;
                }
                if r.start >= end {
                    break;
                }
                if r.uffd_id != uffd.id {
                    return Err(EINVAL);
                }
            }
            remove_range(&mut regions, start, end, Some(uffd.id), ps)
        };
        self.inner.wake_waiters();
        Ok(missing_ranges)
    }

    /// Typed `UFFDIO_UNREGISTER` ioctl wrapper.
    pub fn ioctl_unregister(
        &self,
        uffd: &Userfaultfd,
        range: &uffdio_range,
    ) -> Result<Vec<(u64, u64)>, i64> {
        self.unregister(uffd, range.start, range.len)
    }

    /// Typed `UFFDIO_WAKE` ioctl wrapper (validates fd/range; wakes any
    /// internal page waiters).
    pub fn ioctl_wake(&self, uffd: &Userfaultfd, range: &uffdio_range) -> Result<(), i64> {
        if !uffd.is_initialized() {
            return Err(EINVAL);
        }
        let _ = self.inner.validate_range(range.start, range.len)?;
        self.inner.wake_waiters();
        Ok(())
    }

    /// Drops every registration owned by `uffd` (called when the last fd
    /// reference is closed) and returns coalesced ranges whose pages were still
    /// missing.
    pub fn close_uffd(&self, uffd: &Userfaultfd) -> Vec<(u64, u64)> {
        let ps = self.inner.page_size;
        let missing_ranges = {
            let mut regions = self.inner.regions.write().unwrap();
            let mut missing = Vec::new();
            regions.retain(|r| {
                if r.uffd_id == uffd.id {
                    collect_missing_ranges(r, r.start, r.end(), ps, &mut missing);
                    false
                } else {
                    true
                }
            });
            coalesce_addr_ranges(missing)
        };
        self.inner.wake_waiters();
        missing_ranges
    }

    /// Classifies `addr` into [`Page`].
    ///
    /// Acquires the registry `RwLock` read lock without heap allocation or
    /// blocking on page-install condvars (safe on the fault path because guest
    /// code holds no runtime lock).
    pub fn state(&self, addr: u64) -> Page {
        self.inner.state_at(addr)
    }

    /// Returns coalesced `(start, len)` ranges of every registered page
    /// overlapping `[start, start + len)` that is not [`Page::Present`] (i.e.
    /// [`Page::Missing`] or [`Page::Installing`]).
    ///
    /// Platform backends use this after `mprotect`, `MADV_DONTNEED`,
    /// `MREMAP_DONTUNMAP`, or `fork` to re-hide unpopulated pages.
    pub fn unpopulated_ranges(&self, start: u64, len: u64) -> Vec<(u64, u64)> {
        if len == 0 {
            return Vec::new();
        }
        let ps = self.inner.page_size;
        let lo = start & !(ps - 1);
        let hi = start.saturating_add(len).saturating_add(ps - 1) & !(ps - 1);
        if lo >= hi {
            return Vec::new();
        }
        let regions = self.inner.regions.read().unwrap();
        let mut out = Vec::new();
        for r in regions.iter() {
            if r.end() <= lo {
                continue;
            }
            if r.start >= hi {
                break;
            }
            let cut_lo = r.start.max(lo);
            let cut_hi = r.end().min(hi);
            collect_missing_ranges(r, cut_lo, cut_hi, ps, &mut out);
        }
        coalesce_addr_ranges(out)
    }

    /// Atomically claims consecutive [`Page::Missing`] pages starting at
    /// `start` for `UFFDIO_COPY` / `UFFDIO_ZEROPAGE`, up to `len` bytes or the
    /// first non-missing page.
    ///
    /// - Returns `EINVAL` if `uffd` is uninitialized or `start`/`len` is invalid.
    /// - Returns `ENOENT` if `start` is outside `uffd`'s registrations.
    /// - Returns `EEXIST` if the first page is already [`Page::Present`].
    /// - If the first page is currently [`Page::Installing`], blocks until that
    ///   install finishes and re-checks (yielding `EEXIST` on success, or
    ///   claiming the page if the prior install rolled back).
    /// - Stops before any subsequent page that is not [`Page::Missing`],
    ///   returning a partial [`Claim`] (`claim.is_partial() == true`).
    pub fn claim(&self, uffd: &Userfaultfd, start: u64, len: u64) -> Result<Claim, i64> {
        if !uffd.is_initialized() {
            return Err(EINVAL);
        }
        let end = self.inner.validate_range(start, len)?;
        let ps = self.inner.page_size;
        let max_pages = len / ps;

        loop {
            let mut wait_first = false;
            let result = {
                let regions = self.inner.regions.read().unwrap();
                let mut claimed_pages = 0u64;
                let mut first_err = None;

                // Linux validate_dst_vma requires the entire [start, end) range
                // to be covered by this uffd's registration before copying any page.
                let idx = regions.partition_point(|r| r.end() <= start);
                match regions.get(idx) {
                    Some(reg)
                        if reg.uffd_id == uffd.id && start >= reg.start && end <= reg.end() =>
                    {
                        let base_page = ((start - reg.start) / ps) as usize;
                        for i in 0..max_pages as usize {
                            match reg.pages[base_page + i].compare_exchange(
                                STATE_MISSING,
                                STATE_INSTALLING,
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ) {
                                Ok(_) => {
                                    claimed_pages += 1;
                                }
                                Err(STATE_PRESENT) => {
                                    if i == 0 {
                                        first_err = Some(EEXIST);
                                    }
                                    break;
                                }
                                Err(STATE_INSTALLING) => {
                                    if i == 0 {
                                        wait_first = true;
                                    }
                                    break;
                                }
                                Err(_) => {
                                    if i == 0 {
                                        first_err = Some(ENOENT);
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    _ => {
                        first_err = Some(ENOENT);
                    }
                }

                if let Some(err) = first_err {
                    Err(err)
                } else if wait_first {
                    Ok(None)
                } else {
                    Ok(Some(Claim {
                        inner: Some(Arc::clone(&self.inner)),
                        start,
                        len: claimed_pages * ps,
                        requested_len: len,
                        page_size: ps,
                    }))
                }
            };

            match result {
                Err(e) => return Err(e),
                Ok(Some(claim)) => return Ok(claim),
                Ok(None) => {
                    self.wait(start);
                }
            }
        }
    }

    /// Marks the first `done` bytes of `claim` as [`Page::Present`], reverts
    /// any remaining bytes in `claim` back to [`Page::Missing`], and wakes all
    /// threads waiting on [`Registry::wait`].
    pub fn finish(&self, mut claim: Claim, done: u64) {
        if let Some(inner) = claim.inner.take() {
            inner.apply_finish(claim.start, claim.len, done);
        }
    }

    /// Blocks until the page containing `addr` is no longer [`Page::Installing`].
    pub fn wait(&self, addr: u64) {
        let mut epoch = self.inner.wait_lock.lock().unwrap();
        while self.inner.state_at(addr) == Page::Installing {
            epoch = self.inner.wait_cv.wait(epoch).unwrap();
        }
    }

    // Linux fs/userfaultfd.c reports a positive short count and EAGAIN
    // whenever some pages were installed. The backend errno is visible
    // only if it stopped before the first page completed.
    fn install_pages(
        &self,
        claim: Claim,
        count: &mut i64,
        mut install: impl FnMut(u64, u64) -> Result<(), i64>,
    ) -> Result<(), i64> {
        let ps = claim.page_size();
        let requested = claim.requested_len();
        let mut done = 0;
        for dst in claim.pages() {
            if let Err(e) = install(dst, ps) {
                if done == 0 {
                    self.finish(claim, 0);
                    *count = -e;
                    return Err(e);
                }
                break;
            }
            done += ps;
        }
        self.finish(claim, done);
        *count = done as i64;
        if done < requested {
            Err(EAGAIN)
        } else {
            Ok(())
        }
    }

    /// Full `UFFDIO_COPY` ioctl logic driven by a caller-supplied per-page copy
    /// callback `copy_page(dst_page, src_addr, page_size)`.
    ///
    /// - Rejects `UFFDIO_COPY_MODE_WP` and unknown mode bits with `EINVAL`;
    ///   accepts `0` and `UFFDIO_COPY_MODE_DONTWAKE`.
    /// - Sets `req.copy` to `-errno` on a zero-byte error (`EINVAL`, `ENOENT`,
    ///   `EEXIST`, or a callback error on page 0), to the partial byte count
    ///   with `Err(EAGAIN)` on any short installation, and to
    ///   `req.len` with `Ok(())` when all pages succeed.
    pub fn ioctl_copy(
        &self,
        uffd: &Userfaultfd,
        req: &mut uffdio_copy,
        mut copy_page: impl FnMut(u64, u64, u64) -> Result<(), i64>,
    ) -> Result<(), i64> {
        // Pre-API, unknown-mode, and range/alignment errors leave req.copy untouched.
        if !uffd.is_initialized() {
            return Err(EINVAL);
        }
        if req.mode & !(UFFDIO_COPY_MODE_DONTWAKE | UFFDIO_COPY_MODE_WP) != 0 {
            return Err(EINVAL);
        }
        let Ok(end) = self.inner.validate_range(req.dst, req.len) else {
            return Err(EINVAL);
        };
        if req.src.checked_add(req.len).is_none() {
            return Err(EINVAL);
        }

        // Linux checks dst registration before rejecting UFFDIO_COPY_MODE_WP on
        // a missing-only range: unregistered dst -> ENOENT, registered -> EINVAL.
        if req.mode & UFFDIO_COPY_MODE_WP != 0 {
            let err = if self.inner.is_registered_for(uffd.id, req.dst, end) {
                EINVAL
            } else {
                ENOENT
            };
            req.copy = -err;
            return Err(err);
        }

        let claim = match self.claim(uffd, req.dst, req.len) {
            Ok(c) => c,
            Err(e) => {
                req.copy = -e;
                return Err(e);
            }
        };

        self.install_pages(claim, &mut req.copy, |dst, ps| {
            copy_page(dst, req.src + (dst - req.dst), ps)
        })
    }

    /// Full `UFFDIO_ZEROPAGE` ioctl logic driven by a caller-supplied per-page
    /// zero-fill callback `zero_page(dst_page, page_size)`.
    ///
    /// - Accepts `0` and `UFFDIO_ZEROPAGE_MODE_DONTWAKE`; rejects other mode
    ///   bits with `EINVAL`.
    /// - Sets `req.zeropage` and returns `EEXIST` / `ENOENT` / `EAGAIN` with
    ///   partial counts matching Linux.
    pub fn ioctl_zeropage(
        &self,
        uffd: &Userfaultfd,
        req: &mut uffdio_zeropage,
        zero_page: impl FnMut(u64, u64) -> Result<(), i64>,
    ) -> Result<(), i64> {
        // Pre-API, unknown-mode, and range/alignment errors leave req.zeropage untouched.
        if !uffd.is_initialized() {
            return Err(EINVAL);
        }
        if req.mode & !UFFDIO_ZEROPAGE_MODE_DONTWAKE != 0 {
            return Err(EINVAL);
        }
        if self
            .inner
            .validate_range(req.range.start, req.range.len)
            .is_err()
        {
            return Err(EINVAL);
        }

        let claim = match self.claim(uffd, req.range.start, req.range.len) {
            Ok(c) => c,
            Err(e) => {
                req.zeropage = -e;
                return Err(e);
            }
        };

        self.install_pages(claim, &mut req.zeropage, zero_page)
    }

    /// Marks every registered page overlapping `[start, start + len)` as
    /// [`Page::Missing`] (called on `madvise(..., MADV_DONTNEED)`).
    pub fn mark_missing(&self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end = start.saturating_add(len);
        let ps = self.inner.page_size;
        let mut woke = false;
        {
            let regions = self.inner.regions.read().unwrap();
            for r in regions.iter() {
                if r.end() <= start {
                    continue;
                }
                if r.start >= end {
                    break;
                }
                let lo = r.start.max(start & !(ps - 1));
                let hi = r.end().min(end.saturating_add(ps - 1) & !(ps - 1));
                if lo >= hi {
                    continue;
                }
                let first = ((lo - r.start) / ps) as usize;
                let last = ((hi - r.start) / ps) as usize;
                for slot in &r.pages[first..last] {
                    if slot.swap(STATE_MISSING, Ordering::AcqRel) == STATE_INSTALLING {
                        woke = true;
                    }
                }
            }
        }
        if woke {
            self.inner.wake_waiters();
        }
    }

    /// Drops or splits registrations overlapping `[start, start + len)` (called
    /// on `munmap` or `mmap(MAP_FIXED)`).
    pub fn unmap(&self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let ps = self.inner.page_size;
        let lo = start & !(ps - 1);
        let hi = start.saturating_add(len).saturating_add(ps - 1) & !(ps - 1);
        if lo >= hi {
            return;
        }
        {
            let mut regions = self.inner.regions.write().unwrap();
            let _ = remove_range(&mut regions, lo, hi, None, ps);
        }
        self.inner.wake_waiters();
    }

    /// The registered pages of `[start, start + len)` that are not
    /// [`Page::Present`], as coalesced `(start, len)` ranges: the pages a
    /// backend keeps inaccessible, to hide again after a call changed their
    /// host protection.
    pub fn absent(&self, start: u64, len: u64) -> Vec<(u64, u64)> {
        let ps = self.inner.page_size;
        let lo = start & !(ps - 1);
        let hi = start.saturating_add(len).saturating_add(ps - 1) & !(ps - 1);
        let mut out = Vec::new();
        let regions = self.inner.regions.read().unwrap();
        for r in regions.iter() {
            if r.end() <= lo {
                continue;
            }
            if r.start >= hi {
                break;
            }
            collect_missing_ranges(r, r.start.max(lo), r.end().min(hi), ps, &mut out);
        }
        coalesce_addr_ranges(out)
    }

    /// Drops every registration (on `execve`, which replaces the memory).
    pub fn clear(&self) {
        self.inner.regions.write().unwrap().clear();
        self.inner.wake_waiters();
    }

    /// Updates registrations on `mremap(old, len, len, ...)`.
    ///
    /// - Any pre-existing registration at `[new, new + len)` is dropped first.
    /// - When `dontunmap` is `true` (`MREMAP_DONTUNMAP`), Linux keeps the
    ///   `userfaultfd` registration on `[old, old + len)` and leaves those
    ///   pages [`Page::Missing`] (while the moved pages at `new` are
    ///   unregistered).
    /// - When `dontunmap` is `false`, Linux drops the `userfaultfd` context
    ///   unless `UFFD_FEATURE_EVENT_REMAP` is enabled (unsupported here), so
    ///   registrations overlapping `[old, old + len)` are dropped and
    ///   `[new, new + len)` is left [`Page::Unregistered`].
    pub fn moved(&self, old: u64, new: u64, len: u64, dontunmap: bool) {
        if len == 0 {
            return;
        }
        let ps = self.inner.page_size;
        if !old.is_multiple_of(ps) || !new.is_multiple_of(ps) || !len.is_multiple_of(ps) {
            return;
        }
        let Some(old_end) = old.checked_add(len) else {
            return;
        };
        let Some(new_end) = new.checked_add(len) else {
            return;
        };

        {
            let mut regions = self.inner.regions.write().unwrap();
            if dontunmap {
                // Destination loses any prior registration; source stays registered
                // with its pages reset to Missing because the pages moved away.
                if new != old {
                    let _ = remove_range(&mut regions, new, new_end, None, ps);
                }
                for r in regions.iter() {
                    if r.end() <= old {
                        continue;
                    }
                    if r.start >= old_end {
                        break;
                    }
                    let lo = r.start.max(old);
                    let hi = r.end().min(old_end);
                    let first = ((lo - r.start) / ps) as usize;
                    let last = ((hi - r.start) / ps) as usize;
                    for slot in &r.pages[first..last] {
                        slot.store(STATE_MISSING, Ordering::Release);
                    }
                }
            } else {
                // Without UFFD_FEATURE_EVENT_REMAP, Linux drops the uffd context on mremap.
                let _ = remove_range(&mut regions, old, old_end, None, ps);
                if new != old {
                    let _ = remove_range(&mut regions, new, new_end, None, ps);
                }
            }
        }
        self.inner.wake_waiters();
    }
}

fn build_region(
    start: u64,
    end: u64,
    uffd_id: u64,
    page_size: u64,
    missing: &impl Fn(u64) -> bool,
) -> Region {
    let count = ((end - start) / page_size) as usize;
    let mut pages = Vec::with_capacity(count);
    for i in 0..count {
        let addr = start + (i as u64) * page_size;
        let state = if missing(addr) {
            STATE_MISSING
        } else {
            STATE_PRESENT
        };
        pages.push(AtomicU8::new(state));
    }
    Region {
        start,
        len: end - start,
        uffd_id,
        pages,
    }
}

fn coalesce_regions(regions: &mut Vec<Region>) {
    if regions.len() <= 1 {
        return;
    }
    let mut out: Vec<Region> = Vec::with_capacity(regions.len());
    for reg in regions.drain(..) {
        if let Some(last) = out.last_mut()
            && last.uffd_id == reg.uffd_id
            && last.end() == reg.start
        {
            last.len += reg.len;
            last.pages.extend(reg.pages);
            continue;
        }
        out.push(reg);
    }
    *regions = out;
}

/// Removes `[start, end)` from every matching region (all regions if
/// `only_uffd` is `None`, or only those owned by `id`), returning coalesced
/// missing ranges from the removed portion.
fn remove_range(
    regions: &mut Vec<Region>,
    start: u64,
    end: u64,
    only_uffd: Option<u64>,
    page_size: u64,
) -> Vec<(u64, u64)> {
    let mut next: Vec<Region> = Vec::with_capacity(regions.len() + 1);
    let mut missing: Vec<(u64, u64)> = Vec::new();

    for r in regions.drain(..) {
        if r.end() <= start || r.start >= end || only_uffd.is_some_and(|id| r.uffd_id != id) {
            next.push(r);
            continue;
        }
        let cut_lo = r.start.max(start);
        let cut_hi = r.end().min(end);
        collect_missing_ranges(&r, cut_lo, cut_hi, page_size, &mut missing);

        if r.start < cut_lo {
            next.push(r.clone_slice(r.start, cut_lo, page_size));
        }
        if cut_hi < r.end() {
            next.push(r.clone_slice(cut_hi, r.end(), page_size));
        }
    }

    *regions = next;
    coalesce_addr_ranges(missing)
}

fn collect_missing_ranges(r: &Region, lo: u64, hi: u64, page_size: u64, out: &mut Vec<(u64, u64)>) {
    let first = ((lo - r.start) / page_size) as usize;
    let last = ((hi - r.start) / page_size) as usize;
    let mut run_start: Option<u64> = None;

    for i in first..last {
        let st = r.pages[i].load(Ordering::Acquire);
        let addr = r.start + (i as u64) * page_size;
        if st != STATE_PRESENT {
            if run_start.is_none() {
                run_start = Some(addr);
            }
        } else if let Some(rs) = run_start.take() {
            out.push((rs, addr - rs));
        }
    }
    if let Some(rs) = run_start {
        out.push((rs, hi - rs));
    }
}

fn coalesce_addr_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_by_key(|&(s, _)| s);
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, l) in ranges {
        if let Some(last) = out.last_mut()
            && last.0 + last.1 == s
        {
            last.1 += l;
            continue;
        }
        out.push((s, l));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicUsize;
    use std::thread;
    use std::time::Duration;

    use anzu_abi::errno::EFAULT;
    use anzu_abi::uffd::{
        UFFD_FEATURE_EVENT_FORK, UFFD_FEATURE_MOVE, UFFDIO_REGISTER_MODE_MINOR,
        UFFDIO_REGISTER_MODE_WP,
    };

    const P: u64 = DEFAULT_PAGE_SIZE;

    fn make_api_uffd(flags: u32) -> Arc<Userfaultfd> {
        let u = Arc::new(Userfaultfd::new(flags).unwrap());
        let mut api = uffdio_api {
            api: UFFD_API,
            features: UFFD_FEATURE_SIGBUS,
            ioctls: 0,
        };
        u.api(&mut api).unwrap();
        assert_eq!(api.features, UFFD_FEATURE_SIGBUS);
        assert_eq!(api.ioctls, UFFD_API_IOCTLS);
        u
    }

    #[test]
    fn create_flags_read_poll_and_api_rules() {
        // Invalid flags -> EINVAL.
        assert!(Userfaultfd::new(1 << 20).is_err());
        assert_eq!(Userfaultfd::new(2).err(), Some(EINVAL));

        let u = Arc::new(
            Userfaultfd::new(UFFD_O_CLOEXEC | UFFD_O_NONBLOCK | UFFD_USER_MODE_ONLY).unwrap(),
        );
        assert!(u.is_cloexec());
        assert!(u.is_nonblock());
        assert!(u.is_user_mode_only());
        assert!(!u.is_initialized());
        assert_eq!(u.poll_events(), anzu_abi::uapi::EPOLLERR);

        // The API handshake precedes the empty-queue check.
        assert_eq!(u.read(&mut [0u8; 16], None), Err(EINVAL));
        assert_eq!(u.read(&mut [0u8; UFFD_MSG_SIZE], None), Err(EINVAL));

        // Other ioctls before UFFDIO_API -> EINVAL.
        let reg = Registry::new();
        assert_eq!(
            reg.register(&u, 0x10_0000, P, UFFDIO_REGISTER_MODE_MISSING, |_| true),
            Err(EINVAL)
        );
        assert_eq!(reg.unregister(&u, 0x10_0000, P), Err(EINVAL));
        assert_eq!(reg.claim(&u, 0x10_0000, P).err(), Some(EINVAL));

        // Wrong API version -> EINVAL (does not lock out valid handshake).
        let mut bad_ver = uffdio_api {
            api: 0xBB,
            features: 0,
            ioctls: 0,
        };
        assert_eq!(u.api(&mut bad_ver), Err(EINVAL));

        // Unsupported feature bit -> EINVAL.
        let mut bad_feat = uffdio_api {
            api: UFFD_API,
            features: UFFD_FEATURE_SIGBUS | UFFD_FEATURE_MOVE,
            ioctls: 0,
        };
        assert_eq!(u.api(&mut bad_feat), Err(EINVAL));
        let mut bad_fork = uffdio_api {
            api: UFFD_API,
            features: UFFD_FEATURE_EVENT_FORK,
            ioctls: 0,
        };
        assert_eq!(u.api(&mut bad_fork), Err(EINVAL));

        // Feature-query call (features = 0) reports UFFD_FEATURE_SIGBUS only.
        let mut ok_api = uffdio_api {
            api: UFFD_API,
            features: 0,
            ioctls: 0,
        };
        u.api(&mut ok_api).unwrap();
        assert_eq!(ok_api.features, UFFD_FEATURE_SIGBUS);
        assert_eq!(ok_api.ioctls, UFFD_API_IOCTLS);
        assert!(u.is_initialized());
        assert_eq!(u.poll_events(), 0);
        assert_eq!(u.read(&mut [0u8; UFFD_MSG_SIZE], None), Err(EAGAIN));

        // Blocking read interrupted -> EINTR.
        u.set_nonblock(false);
        let waiter = Arc::new(Waiter::new());
        let waiter_int = Arc::clone(&waiter);
        let u_bg = Arc::clone(&u);
        let t = thread::spawn(move || u_bg.read(&mut [0u8; UFFD_MSG_SIZE], Some(&waiter)));
        thread::sleep(Duration::from_millis(15));
        waiter_int.interrupt();
        assert_eq!(t.join().unwrap(), Err(EINTR));
        u.set_nonblock(true);

        // Second UFFDIO_API -> EINVAL.
        let mut second = uffdio_api {
            api: UFFD_API,
            features: UFFD_FEATURE_SIGBUS,
            ioctls: 0,
        };
        assert_eq!(u.api(&mut second), Err(EINVAL));
    }

    #[test]
    fn register_unregister_overlap_and_mode_checks() {
        let reg = Registry::new();
        let u1 = make_api_uffd(UFFD_O_CLOEXEC | UFFD_USER_MODE_ONLY);
        let u2 = make_api_uffd(UFFD_O_CLOEXEC | UFFD_USER_MODE_ONLY);
        let base = 0x1000_0000;

        // Unaligned / zero-length / unsupported modes -> EINVAL.
        assert_eq!(
            reg.register(&u1, base + 1, P, UFFDIO_REGISTER_MODE_MISSING, |_| true),
            Err(EINVAL)
        );
        assert_eq!(
            reg.register(&u1, base, P + 4096, UFFDIO_REGISTER_MODE_MISSING, |_| true),
            Err(EINVAL)
        );
        assert_eq!(
            reg.register(&u1, base, 0, UFFDIO_REGISTER_MODE_MISSING, |_| true),
            Err(EINVAL)
        );
        assert_eq!(reg.register(&u1, base, P, 0, |_| true), Err(EINVAL));
        assert_eq!(
            reg.register(
                &u1,
                base,
                P,
                UFFDIO_REGISTER_MODE_MISSING | UFFDIO_REGISTER_MODE_WP,
                |_| true
            ),
            Err(EINVAL)
        );
        assert_eq!(
            reg.register(&u1, base, P, UFFDIO_REGISTER_MODE_MINOR, |_| true),
            Err(EINVAL)
        );

        // Register 4 pages: page 1 already present, pages 0, 2, 3 missing.
        let mut rreq = uffdio_register {
            range: uffdio_range {
                start: base,
                len: 4 * P,
            },
            mode: UFFDIO_REGISTER_MODE_MISSING,
            ioctls: 0,
        };
        reg.ioctl_register(&u1, &mut rreq, |addr| addr != base + P)
            .unwrap();
        assert_ne!(rreq.ioctls & (1 << _UFFDIO_COPY), 0);
        assert_ne!(rreq.ioctls & (1 << _UFFDIO_ZEROPAGE), 0);
        assert_eq!(reg.state(base), Page::Missing);
        assert_eq!(reg.state(base + P + 123), Page::Present);
        assert_eq!(reg.state(base + 2 * P), Page::Missing);
        assert_eq!(reg.state(base + 4 * P), Page::Unregistered);

        // Overlapping registration by a different userfaultfd -> EBUSY.
        assert_eq!(
            reg.register(
                &u2,
                base + 2 * P,
                2 * P,
                UFFDIO_REGISTER_MODE_MISSING,
                |_| { true }
            ),
            Err(EBUSY)
        );

        // Unregister middle 2 pages: returns only page 2 (page 1 was Present),
        // leaving pages 0 and 3 registered.
        let missing = reg.unregister(&u1, base + P, 2 * P).unwrap();
        assert_eq!(missing, vec![(base + 2 * P, P)]);
        assert_eq!(reg.state(base), Page::Missing);
        assert_eq!(reg.state(base + P), Page::Unregistered);
        assert_eq!(reg.state(base + 2 * P), Page::Unregistered);
        assert_eq!(reg.state(base + 3 * P), Page::Missing);

        // Now u2 can register the freed middle range.
        reg.register(&u2, base + P, 2 * P, UFFDIO_REGISTER_MODE_MISSING, |_| true)
            .unwrap();
        assert_eq!(reg.state(base + P), Page::Missing);

        // Closing u1 drops its remaining pages (0 and 3) and reports them missing.
        let closed_missing = reg.close_uffd(&u1);
        assert_eq!(closed_missing, vec![(base, P), (base + 3 * P, P)]);
        assert_eq!(reg.state(base), Page::Unregistered);
        assert_eq!(reg.state(base + P), Page::Missing);
    }

    #[test]
    fn copy_zeropage_partial_eagain_eexist_enoent_and_modes() {
        let reg = Registry::new();
        let u = make_api_uffd(UFFD_O_CLOEXEC | UFFD_USER_MODE_ONLY);
        let base = 0x2000_0000;

        // Register 4 pages: pages 0, 1 missing; page 2 present; page 3 missing.
        reg.register(&u, base, 4 * P, UFFDIO_REGISTER_MODE_MISSING, |addr| {
            addr != base + 2 * P
        })
        .unwrap();

        // Outside registered range -> ENOENT and copy = -ENOENT.
        let mut c = uffdio_copy {
            dst: base + 4 * P,
            src: 0x3000_0000,
            len: P,
            mode: 0,
            copy: 0,
        };
        assert_eq!(reg.ioctl_copy(&u, &mut c, |_, _, _| Ok(())), Err(ENOENT));
        assert_eq!(c.copy, -ENOENT);

        // UFFDIO_COPY_MODE_WP rejected with EINVAL in missing-only mode.
        let mut c_wp = uffdio_copy {
            dst: base,
            src: 0x3000_0000,
            len: P,
            mode: UFFDIO_COPY_MODE_WP,
            copy: 0,
        };
        assert_eq!(reg.ioctl_copy(&u, &mut c_wp, |_, _, _| Ok(())), Err(EINVAL));
        assert_eq!(c_wp.copy, -EINVAL);

        // Already-present page 2 -> EEXIST and copy = -EEXIST.
        let mut c_exist = uffdio_copy {
            dst: base + 2 * P,
            src: 0x3000_0000,
            len: P,
            mode: UFFDIO_COPY_MODE_DONTWAKE,
            copy: 0,
        };
        assert_eq!(
            reg.ioctl_copy(&u, &mut c_exist, |_, _, _| Ok(())),
            Err(EEXIST)
        );
        assert_eq!(c_exist.copy, -EEXIST);

        // Multi-page UFFDIO_COPY across [0, 1, 2(present), 3]: installs 0 and 1,
        // stops at present page 2, returns EAGAIN with copy = 2 * P.
        let mut copied_pages = Vec::new();
        let mut c_partial = uffdio_copy {
            dst: base,
            src: 0x3000_0000,
            len: 4 * P,
            mode: UFFDIO_COPY_MODE_DONTWAKE,
            copy: 0,
        };
        assert_eq!(
            reg.ioctl_copy(&u, &mut c_partial, |dst, src, len| {
                copied_pages.push((dst, src, len));
                Ok(())
            }),
            Err(EAGAIN)
        );
        assert_eq!(c_partial.copy, (2 * P) as i64);
        assert_eq!(
            copied_pages,
            vec![(base, 0x3000_0000, P), (base + P, 0x3000_0000 + P, P)]
        );
        assert_eq!(reg.state(base), Page::Present);
        assert_eq!(reg.state(base + P), Page::Present);
        assert_eq!(reg.state(base + 3 * P), Page::Missing);

        // UFFDIO_ZEROPAGE on page 3 succeeds (with DONTWAKE); second call -> EEXIST.
        let mut z = uffdio_zeropage {
            range: uffdio_range {
                start: base + 3 * P,
                len: P,
            },
            mode: UFFDIO_ZEROPAGE_MODE_DONTWAKE,
            zeropage: 0,
        };
        reg.ioctl_zeropage(&u, &mut z, |_, _| Ok(())).unwrap();
        assert_eq!(z.zeropage, P as i64);
        assert_eq!(reg.state(base + 3 * P), Page::Present);

        assert_eq!(reg.ioctl_zeropage(&u, &mut z, |_, _| Ok(())), Err(EEXIST));
        assert_eq!(z.zeropage, -EEXIST);

        // Callback failure on page 1 of a 2-page copy commits page 0 and reverts page 1.
        reg.mark_missing(base, 2 * P);
        let mut c_fault = uffdio_copy {
            dst: base,
            src: 0x3000_0000,
            len: 2 * P,
            mode: 0,
            copy: 0,
        };
        let mut n = 0;
        assert_eq!(
            reg.ioctl_copy(&u, &mut c_fault, |_, _, _| {
                n += 1;
                if n == 2 { Err(EFAULT) } else { Ok(()) }
            }),
            Err(EAGAIN)
        );
        assert_eq!(c_fault.copy, P as i64);
        assert_eq!(reg.state(base), Page::Present);
        assert_eq!(reg.state(base + P), Page::Missing);
    }

    #[test]
    fn mark_missing_unmap_and_moved_with_and_without_dontunmap() {
        let reg = Registry::new();
        let u = make_api_uffd(UFFD_O_CLOEXEC | UFFD_USER_MODE_ONLY);
        let base = 0x4000_0000;
        let dst = 0x5000_0000;

        reg.register(&u, base, 4 * P, UFFDIO_REGISTER_MODE_MISSING, |_| false)
            .unwrap();
        assert_eq!(reg.state(base), Page::Present);
        assert_eq!(reg.state(base + P), Page::Present);

        // MADV_DONTNEED marks [base + P, base + 3*P) missing.
        reg.mark_missing(base + P, 2 * P);
        assert_eq!(reg.state(base), Page::Present);
        assert_eq!(reg.state(base + P), Page::Missing);
        assert_eq!(reg.state(base + 2 * P), Page::Missing);
        assert_eq!(reg.state(base + 3 * P), Page::Present);

        // MREMAP_DONTUNMAP: keeps registration on `base` with all moved pages Missing;
        // destination `dst` is NOT registered.
        reg.moved(base, dst, 4 * P, true);
        for i in 0..4 {
            assert_eq!(reg.state(base + i * P), Page::Missing);
            assert_eq!(reg.state(dst + i * P), Page::Unregistered);
        }

        // Populate page 0 and page 3, then plain mremap (dontunmap = false) to `dst`.
        let c0 = reg.claim(&u, base, P).unwrap();
        reg.finish(c0, P);
        let c3 = reg.claim(&u, base + 3 * P, P).unwrap();
        reg.finish(c3, P);

        reg.moved(base, dst, 4 * P, false);
        for i in 0..4 {
            assert_eq!(reg.state(base + i * P), Page::Unregistered);
            assert_eq!(reg.state(dst + i * P), Page::Unregistered);
        }

        // Re-register dst (pages 0 and 3 present, 1 and 2 missing), verify
        // unpopulated_ranges, and verify munmap splits the region.
        reg.register(&u, dst, 4 * P, UFFDIO_REGISTER_MODE_MISSING, |addr| {
            addr == dst + P || addr == dst + 2 * P
        })
        .unwrap();
        assert_eq!(reg.unpopulated_ranges(dst, 4 * P), vec![(dst + P, 2 * P)]);

        reg.unmap(dst + P, 2 * P);
        assert_eq!(reg.state(dst), Page::Present);
        assert_eq!(reg.state(dst + P), Page::Unregistered);
        assert_eq!(reg.state(dst + 2 * P), Page::Unregistered);
        assert_eq!(reg.state(dst + 3 * P), Page::Present);
        assert_eq!(reg.unpopulated_ranges(dst, 4 * P), Vec::new());
    }

    #[test]
    fn concurrent_claims_and_wait_on_installing_page() {
        let reg = Arc::new(Registry::new());
        let u = make_api_uffd(UFFD_O_CLOEXEC | UFFD_USER_MODE_ONLY);
        let base = 0x6000_0000;
        let num_pages = 32u64;
        reg.register(
            &u,
            base,
            num_pages * P,
            UFFDIO_REGISTER_MODE_MISSING,
            |_| true,
        )
        .unwrap();

        // 8 threads race to install every single page via ioctl_copy.
        // Exactly one thread must win each page; every loser sees EEXIST.
        let threads = 8usize;
        let barrier = Arc::new(Barrier::new(threads));
        let wins = Arc::new(
            (0..num_pages as usize)
                .map(|_| AtomicUsize::new(0))
                .collect::<Vec<_>>(),
        );

        let mut handles = Vec::new();
        for _ in 0..threads {
            let reg = Arc::clone(&reg);
            let u = Arc::clone(&u);
            let barrier = Arc::clone(&barrier);
            let wins = Arc::clone(&wins);
            handles.push(thread::spawn(move || {
                barrier.wait();
                for page in 0..num_pages {
                    let mut req = uffdio_copy {
                        dst: base + page * P,
                        src: 0x7000_0000,
                        len: P,
                        mode: 0,
                        copy: 0,
                    };
                    match reg.ioctl_copy(&u, &mut req, |_, _, _| {
                        thread::yield_now();
                        Ok(())
                    }) {
                        Ok(()) => {
                            assert_eq!(req.copy, P as i64);
                            wins[page as usize].fetch_add(1, Ordering::Relaxed);
                        }
                        Err(EEXIST) => {
                            assert_eq!(req.copy, -EEXIST);
                        }
                        Err(other) => panic!("unexpected errno {other}"),
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        for (i, w) in wins.iter().enumerate() {
            assert_eq!(w.load(Ordering::Relaxed), 1, "page {i} claimed != 1 time");
            assert_eq!(reg.state(base + (i as u64) * P), Page::Present);
        }

        // Explicit wait() test: a faulting thread waits while a page is Installing
        // and wakes as soon as finish() runs.
        reg.mark_missing(base, P);
        let claim = reg.claim(&u, base, P).unwrap();
        assert_eq!(reg.state(base), Page::Installing);
        let reg_w = Arc::clone(&reg);
        let t = thread::spawn(move || {
            reg_w.wait(base);
            reg_w.state(base)
        });
        thread::sleep(Duration::from_millis(20));
        reg.finish(claim, P);
        assert_eq!(t.join().unwrap(), Page::Present);

        // Dropping a Claim without calling finish() safely reverts Installing -> Missing.
        reg.mark_missing(base, P);
        {
            let _dropped_claim = reg.claim(&u, base, P).unwrap();
            assert_eq!(reg.state(base), Page::Installing);
        }
        assert_eq!(reg.state(base), Page::Missing);
    }

    #[test]
    fn review_copy_past_the_registration_is_enoent() {
        let reg = Registry::new();
        let u = make_api_uffd(UFFD_USER_MODE_ONLY);
        let base = 0x2000_0000;
        reg.register(&u, base, 2 * P, UFFDIO_REGISTER_MODE_MISSING, |_| true)
            .unwrap();
        let mut c = uffdio_copy {
            dst: base,
            src: 0x3000_0000,
            len: 3 * P,
            mode: 0,
            copy: 0,
        };
        assert_eq!(reg.ioctl_copy(&u, &mut c, |_, _, _| Ok(())), Err(ENOENT));
        assert_eq!(c.copy, -ENOENT);
        assert_eq!(reg.state(base), Page::Missing);
    }

    #[test]
    fn review_mremap_does_not_carry_the_registration() {
        let reg = Registry::new();
        let u = make_api_uffd(UFFD_USER_MODE_ONLY);
        let (base, dst) = (0x4000_0000, 0x5000_0000);
        reg.register(&u, base, 2 * P, UFFDIO_REGISTER_MODE_MISSING, |_| true)
            .unwrap();
        reg.moved(base, dst, 2 * P, false);
        assert_eq!(reg.state(dst), Page::Unregistered);
    }

    #[test]
    fn review_unregister_through_another_uffd_is_einval() {
        let reg = Registry::new();
        let (a, b) = (
            make_api_uffd(UFFD_USER_MODE_ONLY),
            make_api_uffd(UFFD_USER_MODE_ONLY),
        );
        let base = 0x6000_0000;
        reg.register(&a, base, P, UFFDIO_REGISTER_MODE_MISSING, |_| true)
            .unwrap();
        assert_eq!(reg.unregister(&b, base, P).map(|_| ()), Err(EINVAL));
        assert_eq!(reg.state(base), Page::Missing);
    }

    #[test]
    fn review_argument_errors_leave_copy_alone() {
        let reg = Registry::new();
        let u = make_api_uffd(UFFD_USER_MODE_ONLY);
        let mut c = uffdio_copy {
            dst: 0x2000_0001,
            src: 0,
            len: P,
            mode: 0,
            copy: 7,
        };
        assert_eq!(reg.ioctl_copy(&u, &mut c, |_, _, _| Ok(())), Err(EINVAL));
        assert_eq!(c.copy, 7);

        // Pre-API ioctl_copy / ioctl_zeropage also leave the field untouched.
        let uninit = Userfaultfd::new(UFFD_USER_MODE_ONLY).unwrap();
        let mut z = uffdio_zeropage {
            range: uffdio_range {
                start: 0x2000_0000,
                len: P,
            },
            mode: 0,
            zeropage: 9,
        };
        assert_eq!(
            reg.ioctl_zeropage(&uninit, &mut z, |_, _| Ok(())),
            Err(EINVAL)
        );
        assert_eq!(z.zeropage, 9);
    }

    #[test]
    fn review_copy_mode_wp_on_unregistered_dst_is_enoent() {
        let reg = Registry::new();
        let u = make_api_uffd(UFFD_USER_MODE_ONLY);
        let mut c = uffdio_copy {
            dst: 0x7000_0000,
            src: 0,
            len: P,
            mode: UFFDIO_COPY_MODE_WP,
            copy: 0,
        };
        assert_eq!(reg.ioctl_copy(&u, &mut c, |_, _, _| Ok(())), Err(ENOENT));
        assert_eq!(c.copy, -ENOENT);
    }

    #[test]
    fn review_poll_before_api_is_epollerr() {
        let u = Userfaultfd::new(UFFD_USER_MODE_ONLY).unwrap();
        assert_eq!(u.poll_events(), anzu_abi::uapi::EPOLLERR);
    }

    #[test]
    fn review_failed_api_zeroes_the_struct() {
        let u = Userfaultfd::new(UFFD_USER_MODE_ONLY).unwrap();
        let mut api = uffdio_api {
            api: 0xAB,
            features: UFFD_FEATURE_SIGBUS,
            ioctls: 5,
        };
        assert_eq!(u.api(&mut api), Err(EINVAL));
        assert_eq!((api.api, api.features, api.ioctls), (0, 0, 0));

        // Second handshake failure also zeroes the struct.
        let mut ok = uffdio_api {
            api: UFFD_API,
            features: UFFD_FEATURE_SIGBUS,
            ioctls: 0,
        };
        u.api(&mut ok).unwrap();
        let mut second = uffdio_api {
            api: UFFD_API,
            features: UFFD_FEATURE_SIGBUS,
            ioctls: 99,
        };
        assert_eq!(u.api(&mut second), Err(EINVAL));
        assert_eq!((second.api, second.features, second.ioctls), (0, 0, 0));
    }

    #[test]
    fn absent_lists_the_pages_not_present() {
        let reg = Registry::new();
        let u = make_api_uffd(UFFD_USER_MODE_ONLY);
        let base = 0x2000_0000;
        reg.register(&u, base, 4 * P, UFFDIO_REGISTER_MODE_MISSING, |a| {
            a != base + P
        })
        .unwrap();
        assert_eq!(
            reg.absent(0, u64::MAX),
            vec![(base, P), (base + 2 * P, 2 * P)]
        );
        assert_eq!(reg.absent(base + 3 * P, 1), vec![(base + 3 * P, P)]);
        reg.clear();
        assert!(reg.absent(0, u64::MAX).is_empty());
        assert_eq!(reg.state(base), Page::Unregistered);
    }
}

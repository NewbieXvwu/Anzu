// SPDX-License-Identifier: GPL-3.0-or-later

//! DMA fence and Linux `sync_file` model (`drivers/dma-buf/sync_file.c`).
//!
//! Android's graphics stack (minigbm, gfxstream encoders, ranchu hwc3, and
//! SurfaceFlinger) exchanges explicit GPU completion fences as `sync_file`
//! descriptors returned by `VIRTGPU_EXECBUFFER` (`VIRTGPU_EXECBUF_FENCE_FD_OUT`)
//! and passed back via `VIRTGPU_EXECBUF_FENCE_FD_IN`, `poll(2)` / `epoll(7)`,
//! `SYNC_IOC_MERGE`, and `SYNC_IOC_FILE_INFO`.
//!
//! Behaviour follows `drivers/dma-buf/sync_file.c`,
//! `drivers/dma-buf/dma-fence.c`, and `drivers/dma-buf/dma-fence-array.c`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anzu_abi::drm::{SYNC_IOC_FILE_INFO, SYNC_IOC_MERGE, SYNC_IOC_SET_DEADLINE};
use anzu_abi::errno::{EINVAL, ENOENT, ENOTTY};
use anzu_abi::uapi::EPOLLIN;

use crate::mem::UserMemory;

/// `POLLIN` readiness bit reported by `sync_file_poll`
/// (`drivers/dma-buf/sync_file.c`). Equal to `EPOLLIN` (`0x0001`) on Linux.
pub const SYNC_POLLIN: u32 = EPOLLIN;

/// Size of `struct sync_merge_data` on arm64 Linux (`include/uapi/linux/sync_file.h`).
const SYNC_MERGE_DATA_SIZE: usize = 48;
/// Size of `struct sync_file_info` on arm64 Linux (`include/uapi/linux/sync_file.h`).
const SYNC_FILE_INFO_SIZE: usize = 56;
/// Size of `struct sync_fence_info` on arm64 Linux (`include/uapi/linux/sync_file.h`).
const SYNC_FENCE_INFO_SIZE: usize = 80;
/// Size of `struct sync_set_deadline` on arm64 Linux (`include/uapi/linux/sync_file.h`).
const SYNC_SET_DEADLINE_SIZE: usize = 16;
/// Fixed NUL-terminated string buffer length (`char name[32]`) in `sync_file.h`.
const SYNC_NAME_LEN: usize = 32;

fn monotonic_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

fn now_ns() -> u64 {
    let elapsed = monotonic_epoch().elapsed().as_nanos();
    u64::try_from(elapsed).unwrap_or(u64::MAX).max(1)
}

type SignalCallback = Box<dyn FnOnce() + Send + 'static>;

struct FenceState {
    signaled: bool,
    /// `0` when no error was recorded, or a negative Linux errno (`< 0`),
    /// matching `dma_fence.error` in `drivers/dma-buf/dma-fence.c`.
    error: i32,
    /// Monotonic timestamp (ns) captured when the fence signalled, or `0`
    /// while active (`drivers/dma-buf/dma-fence.c`, `dma_fence_signal_timestamp`).
    timestamp_ns: u64,
    callbacks: Vec<SignalCallback>,
}

/// Host-neutral model of a single Linux `struct dma_fence`
/// (`drivers/dma-buf/dma-fence.c`).
///
/// A fence starts unsignalled (`status() == 0`) and transitions at most once
/// to signalled (`status() == 1` or `< 0` on error). Once signalled, all
/// blocking waiters and registered callbacks are woken.
pub struct Fence {
    driver_name: String,
    obj_name: String,
    context: u64,
    seqno: u64,
    state: Mutex<FenceState>,
    cvar: Condvar,
}

impl fmt::Debug for Fence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fence")
            .field("driver_name", &self.driver_name)
            .field("obj_name", &self.obj_name)
            .field("context", &self.context)
            .field("seqno", &self.seqno)
            .field("status", &self.status())
            .finish()
    }
}

impl Fence {
    /// Creates a new unsignalled fence on timeline `context` with sequence
    /// number `seqno`.
    pub fn new(
        driver_name: impl Into<String>,
        obj_name: impl Into<String>,
        context: u64,
        seqno: u64,
    ) -> Arc<Self> {
        // Initialize the monotonic epoch before the fence can signal so that
        // subsequent `signal()` timestamps are strictly positive.
        let _ = monotonic_epoch();
        Arc::new(Self {
            driver_name: driver_name.into(),
            obj_name: obj_name.into(),
            context,
            seqno,
            state: Mutex::new(FenceState {
                signaled: false,
                error: 0,
                timestamp_ns: 0,
                callbacks: Vec::new(),
            }),
            cvar: Condvar::new(),
        })
    }

    /// Driver name reported in `sync_fence_info.driver_name`.
    pub fn driver_name(&self) -> &str {
        &self.driver_name
    }

    /// Timeline/object name reported in `sync_fence_info.obj_name`.
    pub fn obj_name(&self) -> &str {
        &self.obj_name
    }

    /// Fence timeline context ID (`dma_fence.context`).
    pub fn context(&self) -> u64 {
        self.context
    }

    /// Sequence number within `context` (`dma_fence.seqno`).
    pub fn seqno(&self) -> u64 {
        self.seqno
    }

    /// Signals the fence without error (`dma_fence_signal` in
    /// `drivers/dma-buf/dma-fence.c`).
    ///
    /// Returns `true` if this call transitioned the fence from unsignalled to
    /// signalled, or `false` if it was already signalled.
    pub fn signal(&self) -> bool {
        self.signal_internal(0)
    }

    /// Signals the fence with a Linux error status (`dma_fence_set_error` +
    /// `dma_fence_signal` in `drivers/dma-buf/dma-fence.c`).
    ///
    /// Accepts either a positive or negative errno and stores it as a negative
    /// `i32` (zero signals normally without error).
    pub fn signal_with_error(&self, errno: i32) -> bool {
        let neg = if errno > 0 { -errno } else { errno };
        self.signal_internal(neg)
    }

    fn signal_internal(&self, error: i32) -> bool {
        let callbacks = {
            let mut state = self.state.lock().unwrap();
            if state.signaled {
                return false;
            }
            state.signaled = true;
            state.error = error;
            state.timestamp_ns = now_ns();
            self.cvar.notify_all();
            std::mem::take(&mut state.callbacks)
        };
        for cb in callbacks {
            cb();
        }
        true
    }

    /// Returns whether this fence has been signalled.
    pub fn is_signaled(&self) -> bool {
        self.state.lock().unwrap().signaled
    }

    /// Returns the `dma_fence_get_status` status value
    /// (`include/linux/dma-fence.h`, `drivers/dma-buf/sync_file.c`):
    /// - `0`: active (unsignalled)
    /// - `1`: signalled without error
    /// - `< 0`: signalled with a negative Linux errno
    pub fn status(&self) -> i32 {
        let state = self.state.lock().unwrap();
        if !state.signaled {
            0
        } else if state.error < 0 {
            state.error
        } else {
            1
        }
    }

    /// Returns the monotonic signal timestamp in nanoseconds, or `0` while
    /// unsignalled (`drivers/dma-buf/sync_file.c`, `sync_fill_fence_info`).
    pub fn timestamp_ns(&self) -> u64 {
        self.state.lock().unwrap().timestamp_ns
    }

    /// Atomically snapshots `(status, timestamp_ns)` under the fence lock so
    /// `SYNC_IOC_FILE_INFO` builds consistent fence entries and header status.
    pub fn status_and_timestamp(&self) -> (i32, u64) {
        let state = self.state.lock().unwrap();
        let status = if !state.signaled {
            0
        } else if state.error < 0 {
            state.error
        } else {
            1
        };
        (status, state.timestamp_ns)
    }

    /// Blocks the calling thread until this fence signals.
    pub fn wait(&self) {
        let mut state = self.state.lock().unwrap();
        while !state.signaled {
            state = self.cvar.wait(state).unwrap();
        }
    }

    /// Blocks until this fence signals or `timeout` elapses.
    ///
    /// Returns `true` if the fence is signalled, `false` on timeout.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.state.lock().unwrap();
        while !state.signaled {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            if remaining.is_zero() {
                return false;
            }
            let (guard, result) = self.cvar.wait_timeout(state, remaining).unwrap();
            state = guard;
            if result.timed_out() && !state.signaled {
                return false;
            }
        }
        true
    }

    /// Registers a one-shot callback invoked as soon as this fence signals.
    ///
    /// If the fence is already signalled, `cb` is invoked immediately.
    pub fn on_signal(&self, cb: impl FnOnce() + Send + 'static) {
        let already_signaled = {
            let mut state = self.state.lock().unwrap();
            if state.signaled {
                true
            } else {
                state.callbacks.push(Box::new(cb));
                return;
            }
        };
        if already_signaled {
            cb();
        }
    }
}

struct SyncFileInner {
    name: String,
    fences: Vec<Arc<Fence>>,
}

/// Host-neutral model of Linux's `struct sync_file`
/// (`drivers/dma-buf/sync_file.c`).
///
/// Cloning a `SyncFile` shares the underlying fence set, matching how
/// duplicated file descriptors reference the same kernel `struct sync_file`.
#[derive(Clone)]
pub struct SyncFile {
    inner: Arc<SyncFileInner>,
}

impl fmt::Debug for SyncFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncFile")
            .field("name", &self.inner.name)
            .field("status", &self.status())
            .field("fences", &self.inner.fences)
            .finish()
    }
}

impl SyncFile {
    /// Creates a `SyncFile` wrapping a single [`Fence`], matching
    /// `sync_file_create` in `drivers/dma-buf/sync_file.c`.
    pub fn new(name: impl Into<String>, fence: Arc<Fence>) -> Self {
        Self {
            inner: Arc::new(SyncFileInner {
                name: truncate_sync_name(&name.into()),
                fences: vec![fence],
            }),
        }
    }

    /// Name reported by `SYNC_IOC_FILE_INFO` (`sync_file_info.name`).
    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// Constituent [`Fence`] handles held by this `SyncFile`.
    pub fn fences(&self) -> &[Arc<Fence>] {
        &self.inner.fences
    }

    /// Overall status reported by `SYNC_IOC_FILE_INFO` (`sync_file_info.status`),
    /// following `dma_fence_get_status` and `dma_fence_array`
    /// (`drivers/dma-buf/sync_file.c`, `drivers/dma-buf/dma-fence-array.c`):
    /// - `0` while any constituent fence is still unsignalled
    /// - `< 0` once all fences have signalled if any recorded an error
    /// - `1` once all fences have signalled without error
    pub fn status(&self) -> i32 {
        let mut first_error = 0i32;
        for fence in &self.inner.fences {
            let st = fence.status();
            if st == 0 {
                return 0;
            }
            if st < 0 && first_error == 0 {
                first_error = st;
            }
        }
        if first_error < 0 { first_error } else { 1 }
    }

    /// Returns whether all constituent fences have signalled.
    pub fn is_signaled(&self) -> bool {
        self.status() != 0
    }

    /// Returns Linux `poll(2)` / `epoll(7)` readiness bits, matching
    /// `sync_file_poll` in `drivers/dma-buf/sync_file.c`:
    /// `SYNC_POLLIN` (`POLLIN` / `EPOLLIN`) when signalled, `0` while active.
    pub fn poll_events(&self) -> u32 {
        if self.is_signaled() { SYNC_POLLIN } else { 0 }
    }

    /// Blocks until every constituent fence has signalled.
    pub fn wait(&self) {
        for fence in &self.inner.fences {
            fence.wait();
        }
    }

    /// Blocks until every constituent fence has signalled or `timeout` elapses.
    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        for fence in &self.inner.fences {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !fence.wait_timeout(remaining) {
                return false;
            }
        }
        true
    }

    /// Registers a callback invoked once all constituent fences have signalled
    /// (immediately if already signalled).
    pub fn on_signal(&self, cb: impl FnOnce() + Send + 'static) {
        if self.is_signaled() {
            cb();
            return;
        }
        let remaining = Arc::new(AtomicUsize::new(self.inner.fences.len()));
        let shared_cb = Arc::new(Mutex::new(Some(Box::new(cb) as SignalCallback)));
        for fence in &self.inner.fences {
            let remaining = Arc::clone(&remaining);
            let shared_cb = Arc::clone(&shared_cb);
            fence.on_signal(move || {
                if remaining.fetch_sub(1, Ordering::AcqRel) == 1
                    && let Some(cb) = shared_cb.lock().unwrap().take()
                {
                    cb();
                }
            });
        }
    }

    /// Merges two `SyncFile`s into a new `SyncFile` named `name`, matching
    /// `sync_file_merge` and `add_fence` in `drivers/dma-buf/sync_file.c`:
    ///
    /// - Fences that share a timeline `context` collapse to the later `seqno`
    ///   (`dma_fence_is_later`).
    /// - Already-signalled-without-error fences (`status == 1`) are dropped
    ///   when other unsignalled or errored fences are present.
    /// - If every input fence is already signalled without error, one
    ///   signalled fence is retained so the merged `SyncFile` reports
    ///   `status == 1` and `num_fences == 1`.
    pub fn merge(name: &str, a: &SyncFile, b: &SyncFile) -> Self {
        let mut by_context: BTreeMap<u64, Arc<Fence>> = BTreeMap::new();
        for fence in a.inner.fences.iter().chain(b.inner.fences.iter()) {
            // `add_fence` in `drivers/dma-buf/sync_file.c` skips fences whose
            // status is already 1 (signalled without error) unless no other
            // fences survive.
            if fence.status() == 1 {
                continue;
            }
            match by_context.get(&fence.context) {
                Some(existing) if existing.seqno >= fence.seqno => {}
                _ => {
                    by_context.insert(fence.context, Arc::clone(fence));
                }
            }
        }

        let mut merged: Vec<Arc<Fence>> = by_context.into_values().collect();
        if merged.is_empty() {
            // All fences from both inputs were already signalled without error;
            // keep one fence, matching `if (i == 0) fences[i++] = a_fences[0]`
            // in `drivers/dma-buf/sync_file.c`.
            merged.push(Arc::clone(&a.inner.fences[0]));
        }

        Self {
            inner: Arc::new(SyncFileInner {
                name: truncate_sync_name(name),
                fences: merged,
            }),
        }
    }

    /// Dispatches a `sync_file` `ioctl(2)` request (`SYNC_IOC_MERGE`,
    /// `SYNC_IOC_FILE_INFO`, or `SYNC_IOC_SET_DEADLINE`), following
    /// `sync_file_ioctl` in `drivers/dma-buf/sync_file.c`.
    ///
    /// Unknown commands return `ENOTTY`.
    pub fn ioctl(
        &self,
        request: u32,
        arg: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        match request {
            SYNC_IOC_MERGE => self.ioctl_merge(arg, mem),
            SYNC_IOC_FILE_INFO => self.ioctl_file_info(arg, mem),
            SYNC_IOC_SET_DEADLINE => self.ioctl_set_deadline(arg),
            _ => Err(ENOTTY),
        }
    }

    /// `SYNC_IOC_MERGE` (`drivers/dma-buf/sync_file.c`, `sync_file_ioctl_merge`).
    fn ioctl_merge(&self, arg: &mut [u8], mem: &mut (impl UserMemory + ?Sized)) -> Result<(), i64> {
        if arg.len() < SYNC_MERGE_DATA_SIZE {
            return Err(EINVAL);
        }
        let fd2 = read_i32(arg, 32);
        let flags = read_u32(arg, 40);
        let pad = read_u32(arg, 44);
        if flags != 0 || pad != 0 {
            return Err(EINVAL);
        }

        // `sync_file_ioctl_merge` calls `sync_file_fdget(data.fd2)` and
        // returns `-ENOENT` when `fd2` does not refer to a sync_file.
        let other = mem.get_sync_file(fd2).map_err(|_| ENOENT)?;
        let name = read_fixed_c_string(&arg[0..SYNC_NAME_LEN]);
        let merged = SyncFile::merge(&name, self, &other);
        let out_fd = mem.install_sync_file(merged)?;
        write_i32(arg, 36, out_fd);
        Ok(())
    }

    /// `SYNC_IOC_FILE_INFO` (`drivers/dma-buf/sync_file.c`,
    /// `sync_file_ioctl_fence_info`).
    fn ioctl_file_info(
        &self,
        arg: &mut [u8],
        mem: &mut (impl UserMemory + ?Sized),
    ) -> Result<(), i64> {
        if arg.len() < SYNC_FILE_INFO_SIZE {
            return Err(EINVAL);
        }
        let flags = read_u32(arg, 36);
        let num_fences_in = read_u32(arg, 40);
        let pad = read_u32(arg, 44);
        let fence_info_ptr = read_u64(arg, 48);
        if flags != 0 || pad != 0 {
            return Err(EINVAL);
        }

        let num_fences = u32::try_from(self.inner.fences.len()).map_err(|_| EINVAL)?;

        // Snapshot each fence's `(status, timestamp_ns)` pair under one lock
        // before copying out, and derive the header status from those samples so
        // concurrent signalling during copyout cannot produce inconsistent output.
        let samples: Vec<(i32, u64)> = self
            .inner
            .fences
            .iter()
            .map(|fence| fence.status_and_timestamp())
            .collect();
        let mut first_error = 0i32;
        let mut any_unsignaled = false;
        for &(st, _) in &samples {
            if st == 0 {
                any_unsignaled = true;
                break;
            }
            if st < 0 && first_error == 0 {
                first_error = st;
            }
        }
        let header_status = if any_unsignaled {
            0
        } else if first_error < 0 {
            first_error
        } else {
            1
        };

        // When `num_fences_in == 0`, Linux returns the fence count and header
        // fields without dereferencing `sync_fence_info`. When non-zero, it
        // rejects an array smaller than `num_fences` with `-EINVAL`.
        if num_fences_in != 0 {
            if num_fences_in < num_fences {
                return Err(EINVAL);
            }
            let mut out = vec![0u8; self.inner.fences.len() * SYNC_FENCE_INFO_SIZE];
            for (idx, (fence, &(status, timestamp_ns))) in
                self.inner.fences.iter().zip(samples.iter()).enumerate()
            {
                let slot = &mut out[idx * SYNC_FENCE_INFO_SIZE..(idx + 1) * SYNC_FENCE_INFO_SIZE];
                write_fixed_c_string(&mut slot[0..SYNC_NAME_LEN], fence.obj_name());
                write_fixed_c_string(&mut slot[32..64], fence.driver_name());
                write_i32(slot, 64, status);
                write_u32(slot, 68, 0);
                write_u64(slot, 72, timestamp_ns);
            }
            mem.write(fence_info_ptr, &out)?;
        }

        write_fixed_c_string(&mut arg[0..SYNC_NAME_LEN], &self.inner.name);
        write_i32(arg, 32, header_status);
        write_u32(arg, 36, 0);
        write_u32(arg, 40, num_fences);
        write_u32(arg, 44, 0);
        Ok(())
    }

    /// `SYNC_IOC_SET_DEADLINE` (`drivers/dma-buf/sync_file.c`,
    /// `sync_file_ioctl_set_deadline`).
    fn ioctl_set_deadline(&self, arg: &[u8]) -> Result<(), i64> {
        if arg.len() < SYNC_SET_DEADLINE_SIZE {
            return Err(EINVAL);
        }
        let pad = read_u64(arg, 8);
        if pad != 0 {
            return Err(EINVAL);
        }
        Ok(())
    }
}

fn truncate_sync_name(s: &str) -> String {
    let bytes = s.as_bytes();
    let max = SYNC_NAME_LEN - 1;
    if bytes.len() <= max {
        s.to_owned()
    } else {
        String::from_utf8_lossy(&bytes[..max]).into_owned()
    }
}

fn read_fixed_c_string(buf: &[u8]) -> String {
    // Kernel enforces `data.name[sizeof(data.name) - 1] = '\0'`.
    let max = buf.len().saturating_sub(1);
    let end = buf[..max].iter().position(|&b| b == 0).unwrap_or(max);
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn write_fixed_c_string(dst: &mut [u8], value: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let bytes = value.as_bytes();
    let copy_len = bytes.len().min(dst.len() - 1);
    dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
}

fn read_i32(buf: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().unwrap())
}

fn write_i32(buf: &mut [u8], offset: usize, val: i32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u32(buf: &mut [u8], offset: usize, val: u32) {
    buf[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64(buf: &mut [u8], offset: usize, val: u64) {
    buf[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}

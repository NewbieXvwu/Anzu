// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux `inotify(7)` implementation.
//!
//! File operations in the runtime notify [`InotifyHub`], which fans matching
//! events out to every live [`Inotify`] instance watching the affected
//! [`InodeKey`]. The hub holds only weak references so closed or dropped
//! instances automatically drop out.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use anzu_abi::errno::{EAGAIN, EBADF, EEXIST, EINTR, EINVAL, ENOTDIR};
use anzu_abi::uapi::{
    EPOLLIN, IN_ALL_EVENTS, IN_CLOEXEC, IN_DELETE_SELF, IN_DONT_FOLLOW, IN_EXCL_UNLINK, IN_IGNORED,
    IN_ISDIR, IN_MASK_ADD, IN_MASK_CREATE, IN_MOVE_SELF, IN_MOVED_FROM, IN_MOVED_TO, IN_NONBLOCK,
    IN_ONESHOT, IN_ONLYDIR, IN_Q_OVERFLOW, IN_UNMOUNT, inotify_event,
};

use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue, WaitResult, Waiter};

/// Default Linux `/proc/sys/fs/inotify/max_queued_events` limit.
pub const DEFAULT_MAX_QUEUED_EVENTS: usize = 16384;

/// Byte size of the fixed `struct inotify_event` header (16 bytes).
pub const INOTIFY_EVENT_HEADER_LEN: usize = std::mem::size_of::<inotify_event>();

/// Alignment and padding granularity for `inotify_event` name payloads (16 bytes).
pub const INOTIFY_NAME_ALIGN: usize = INOTIFY_EVENT_HEADER_LEN;

const VALID_INIT_FLAGS: u32 = IN_NONBLOCK | IN_CLOEXEC;
const VALID_WATCH_MODIFIERS: u32 =
    IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_MASK_CREATE | IN_MASK_ADD | IN_ONESHOT;
const VALID_ADD_WATCH_MASK: u32 = IN_ALL_EVENTS | VALID_WATCH_MODIFIERS;
const STORED_WATCH_MODIFIERS: u32 = IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_ONESHOT;

/// Events on a watched object itself that never carry `IN_ISDIR` on Linux.
const NO_SELF_ISDIR_MASK: u32 = IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT | IN_IGNORED;

/// Opaque inode identity supplied by the caller to identify a watched file or
/// directory across path renames and hard links.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct InodeKey {
    pub dev: u64,
    pub ino: u64,
}

impl InodeKey {
    /// Creates an [`InodeKey`] from a `(dev, ino)` pair.
    pub const fn new(dev: u64, ino: u64) -> Self {
        Self { dev, ino }
    }
}

impl From<u64> for InodeKey {
    fn from(ino: u64) -> Self {
        Self { dev: 0, ino }
    }
}

/// Decoded `inotify_event` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InotifyRecord {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: Vec<u8>,
}

impl InotifyRecord {
    /// Returns the padded byte length (`len` field) of the trailing name field.
    ///
    /// Empty names take 0 bytes. Non-empty names are NUL-terminated and padded
    /// with NUL bytes to a multiple of [`INOTIFY_NAME_ALIGN`] (16 bytes).
    pub fn padded_name_len(&self) -> usize {
        padded_name_len(&self.name)
    }

    /// Returns the total encoded byte size of this record (`16 + len`).
    pub fn encoded_len(&self) -> usize {
        INOTIFY_EVENT_HEADER_LEN + self.padded_name_len()
    }

    /// Writes this record into `dst` (which must be at least `self.encoded_len()`
    /// bytes) and returns the number of bytes written.
    pub fn encode_into(&self, dst: &mut [u8]) -> usize {
        let name_len = self.padded_name_len();
        let total = INOTIFY_EVENT_HEADER_LEN + name_len;
        debug_assert!(dst.len() >= total);

        dst[0..4].copy_from_slice(&self.wd.to_le_bytes());
        dst[4..8].copy_from_slice(&self.mask.to_le_bytes());
        dst[8..12].copy_from_slice(&self.cookie.to_le_bytes());
        dst[12..16].copy_from_slice(&(name_len as u32).to_le_bytes());

        if name_len > 0 {
            let n = self.name.len();
            dst[16..16 + n].copy_from_slice(&self.name);
            dst[16 + n..total].fill(0);
        }
        total
    }
}

/// Computes the 16-byte-aligned padded name length for a raw name slice.
pub fn padded_name_len(name: &[u8]) -> usize {
    if name.is_empty() {
        0
    } else {
        // Reserve at least one NUL byte and round up to a multiple of 16.
        let with_nul = name.len() + 1;
        (with_nul + INOTIFY_NAME_ALIGN - 1) & !(INOTIFY_NAME_ALIGN - 1)
    }
}

/// Decodes a sequence of `inotify_event` records produced by [`Inotify::read`].
pub fn decode_events(buf: &[u8]) -> Result<Vec<InotifyRecord>, i64> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        if buf.len() - off < INOTIFY_EVENT_HEADER_LEN {
            return Err(EINVAL);
        }
        let wd = i32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        let mask = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap());
        let cookie = u32::from_le_bytes(buf[off + 8..off + 12].try_into().unwrap());
        let len = u32::from_le_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
        off += INOTIFY_EVENT_HEADER_LEN;
        if buf.len() - off < len {
            return Err(EINVAL);
        }
        let raw_name = &buf[off..off + len];
        let end = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len());
        out.push(InotifyRecord {
            wd,
            mask,
            cookie,
            name: raw_name[..end].to_vec(),
        });
        off += len;
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
struct WatchEntry {
    key: InodeKey,
    is_dir: bool,
    mask: u32,
}

struct InotifyState {
    nonblock: bool,
    closed: bool,
    next_wd: i32,
    max_queued_events: usize,
    by_wd: HashMap<i32, WatchEntry>,
    by_key: HashMap<InodeKey, i32>,
    queue: VecDeque<InotifyRecord>,
    queued_bytes: usize,
}

impl InotifyState {
    fn push_event(&mut self, event: InotifyRecord) -> bool {
        // Merge consecutive identical events that have not yet been read.
        if self.queue.back() == Some(&event) {
            return false;
        }
        if self.queue.len() >= self.max_queued_events {
            // Emit IN_Q_OVERFLOW once while full.
            let overflow = InotifyRecord {
                wd: -1,
                mask: IN_Q_OVERFLOW,
                cookie: 0,
                name: Vec::new(),
            };
            if self.queue.back() != Some(&overflow) {
                self.queued_bytes += overflow.encoded_len();
                self.queue.push_back(overflow);
                return true;
            }
            return false;
        }
        self.queued_bytes += event.encoded_len();
        self.queue.push_back(event);
        true
    }

    fn pop_event(&mut self) -> Option<InotifyRecord> {
        let ev = self.queue.pop_front()?;
        self.queued_bytes -= ev.encoded_len();
        Some(ev)
    }

    fn remove_watch_by_wd(&mut self, wd: i32) -> Option<WatchEntry> {
        let entry = self.by_wd.remove(&wd)?;
        self.by_key.remove(&entry.key);
        Some(entry)
    }
}

struct InotifyInner {
    hub: Arc<InotifyHub>,
    cloexec: bool,
    state: Mutex<InotifyState>,
    waitq: WaitQueue,
}

impl InotifyInner {
    fn ready_mask(&self) -> u32 {
        let st = self.state.lock().unwrap();
        if !st.queue.is_empty() { EPOLLIN } else { 0 }
    }

    fn deliver(&self, key: InodeKey, raw_mask: u32, cookie: u32, name: Option<&[u8]>) -> bool {
        let mut wake = false;
        let mut detach_key = false;

        {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return true;
            }
            let Some(&wd) = st.by_key.get(&key) else {
                return true;
            };
            let Some(&watch) = st.by_wd.get(&wd) else {
                return true;
            };

            let event_bits = raw_mask & IN_ALL_EVENTS;
            let unmount = raw_mask & IN_UNMOUNT != 0;
            let delete_self = raw_mask & IN_DELETE_SELF != 0;

            let matched = (watch.mask & event_bits) != 0 || unmount;
            let mut delivered_any = false;

            if matched {
                let mut out_mask = event_bits | (raw_mask & IN_UNMOUNT);
                if name.is_some() {
                    if raw_mask & IN_ISDIR != 0 {
                        out_mask |= IN_ISDIR;
                    }
                } else if (watch.is_dir || raw_mask & IN_ISDIR != 0)
                    && (out_mask & NO_SELF_ISDIR_MASK) == 0
                {
                    out_mask |= IN_ISDIR;
                }

                let name_bytes = sanitize_name(name);
                wake |= st.push_event(InotifyRecord {
                    wd,
                    mask: out_mask,
                    cookie,
                    name: name_bytes,
                });
                delivered_any = true;
            }

            let remove_watch =
                delete_self || unmount || (delivered_any && (watch.mask & IN_ONESHOT) != 0);
            if remove_watch {
                st.remove_watch_by_wd(wd);
                detach_key = true;
                wake |= st.push_event(InotifyRecord {
                    wd,
                    mask: IN_IGNORED,
                    cookie: 0,
                    name: Vec::new(),
                });
            }
        }

        if wake {
            self.waitq.notify(EPOLLIN);
        }
        detach_key
    }
}

fn sanitize_name(name: Option<&[u8]>) -> Vec<u8> {
    match name {
        None => Vec::new(),
        Some(bytes) => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            bytes[..end].to_vec()
        }
    }
}

/// Global (or isolated test) fan-out hub connecting filesystem mutations to
/// active [`Inotify`] instances.
///
/// The hub only stores weak references to watchers, so dropped or closed
/// [`Inotify`] instances are automatically pruned.
pub struct InotifyHub {
    watchers: Mutex<HashMap<InodeKey, Vec<Weak<InotifyInner>>>>,
    cookie_seq: AtomicU32,
}

impl Default for InotifyHub {
    fn default() -> Self {
        Self {
            watchers: Mutex::new(HashMap::new()),
            cookie_seq: AtomicU32::new(1),
        }
    }
}

impl InotifyHub {
    /// Creates an isolated [`InotifyHub`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Returns the process-wide global [`InotifyHub`].
    pub fn global() -> &'static Arc<Self> {
        static GLOBAL: OnceLock<Arc<InotifyHub>> = OnceLock::new();
        GLOBAL.get_or_init(Self::new)
    }

    /// Allocates a fresh non-zero cookie to pair `IN_MOVED_FROM` and
    /// `IN_MOVED_TO` events.
    pub fn next_cookie(&self) -> u32 {
        loop {
            let val = self.cookie_seq.fetch_add(1, Ordering::Relaxed);
            if val != 0 {
                return val;
            }
        }
    }

    fn register(&self, key: InodeKey, inner: &Arc<InotifyInner>) {
        let mut map = self.watchers.lock().unwrap();
        let list = map.entry(key).or_default();
        list.retain(|w| w.strong_count() > 0);
        if !list
            .iter()
            .any(|w| w.as_ptr() == Arc::as_ptr(inner) && w.strong_count() > 0)
        {
            list.push(Arc::downgrade(inner));
        }
    }

    fn unregister(&self, key: InodeKey, inner: &Arc<InotifyInner>) {
        let mut map = self.watchers.lock().unwrap();
        if let Some(list) = map.get_mut(&key) {
            list.retain(|w| w.strong_count() > 0 && w.as_ptr() != Arc::as_ptr(inner));
            if list.is_empty() {
                map.remove(&key);
            }
        }
    }

    fn unregister_all(&self, keys: &[InodeKey], inner: &Arc<InotifyInner>) {
        let mut map = self.watchers.lock().unwrap();
        for key in keys {
            if let Some(list) = map.get_mut(key) {
                list.retain(|w| w.strong_count() > 0 && w.as_ptr() != Arc::as_ptr(inner));
                if list.is_empty() {
                    map.remove(key);
                }
            }
        }
    }

    /// Returns the number of currently live weak watcher registrations for `key`
    /// (pruning any dead weak pointers).
    pub fn watcher_count(&self, key: InodeKey) -> usize {
        let mut map = self.watchers.lock().unwrap();
        let Some(list) = map.get_mut(&key) else {
            return 0;
        };
        list.retain(|w| w.strong_count() > 0);
        let len = list.len();
        if len == 0 {
            map.remove(&key);
        }
        len
    }

    /// Delivers an event for `key` to every live [`Inotify`] instance watching
    /// that key.
    ///
    /// Pass `name: Some(entry_name)` for directory entry events on a parent
    /// directory, or `name: None` for events on the watched object itself.
    /// Include `IN_ISDIR` in `mask` when the affected directory entry is a
    /// directory.
    pub fn notify(&self, key: InodeKey, mask: u32, cookie: u32, name: Option<&[u8]>) {
        let targets: Vec<Arc<InotifyInner>> = {
            let mut map = self.watchers.lock().unwrap();
            let Some(list) = map.get_mut(&key) else {
                return;
            };
            let mut strong = Vec::with_capacity(list.len());
            list.retain(|w| match w.upgrade() {
                Some(arc) => {
                    strong.push(arc);
                    true
                }
                None => false,
            });
            if list.is_empty() {
                map.remove(&key);
            }
            strong
        };

        let mut detached = Vec::new();
        for target in targets {
            if target.deliver(key, mask, cookie, name) {
                detached.push(target);
            }
        }
        for target in detached {
            self.unregister(key, &target);
        }
    }

    /// Convenience helper for directory entry events (`IN_CREATE`, `IN_DELETE`,
    /// `IN_MOVED_FROM`, `IN_MOVED_TO`, etc.) on `parent`.
    pub fn notify_entry(
        &self,
        parent: InodeKey,
        entry_name: &[u8],
        entry_is_dir: bool,
        mask: u32,
        cookie: u32,
    ) {
        let full_mask = if entry_is_dir { mask | IN_ISDIR } else { mask };
        self.notify(parent, full_mask, cookie, Some(entry_name));
    }

    /// Convenience helper for a rename/move operation: allocates a fresh shared
    /// cookie, emits `IN_MOVED_FROM` on `from_parent`, `IN_MOVED_TO` on
    /// `to_parent`, and optionally `IN_MOVE_SELF` on `entry_key`. Returns the
    /// shared cookie.
    pub fn notify_move(
        &self,
        from_parent: InodeKey,
        from_name: &[u8],
        to_parent: InodeKey,
        to_name: &[u8],
        entry_key: Option<InodeKey>,
        entry_is_dir: bool,
    ) -> u32 {
        let cookie = self.next_cookie();
        self.notify_entry(from_parent, from_name, entry_is_dir, IN_MOVED_FROM, cookie);
        self.notify_entry(to_parent, to_name, entry_is_dir, IN_MOVED_TO, cookie);
        if let Some(key) = entry_key {
            self.notify(key, IN_MOVE_SELF, 0, None);
        }
        cookie
    }
}

/// A Linux `inotify` file descriptor backed by [`InotifyHub`] and [`WaitQueue`].
pub struct Inotify {
    inner: Arc<InotifyInner>,
}

impl Inotify {
    /// Creates a new `inotify` instance registered with [`InotifyHub::global`],
    /// matching `inotify_init1(flags)`.
    pub fn new(flags: u32) -> Result<Self, i64> {
        Self::new_in_hub(Arc::clone(InotifyHub::global()), flags)
    }

    /// Creates a new `inotify` instance registered with a specific [`InotifyHub`].
    pub fn new_in_hub(hub: Arc<InotifyHub>, flags: u32) -> Result<Self, i64> {
        if flags & !VALID_INIT_FLAGS != 0 {
            return Err(EINVAL);
        }
        let inner = Arc::new(InotifyInner {
            hub,
            cloexec: flags & IN_CLOEXEC != 0,
            state: Mutex::new(InotifyState {
                nonblock: flags & IN_NONBLOCK != 0,
                closed: false,
                next_wd: 1,
                max_queued_events: DEFAULT_MAX_QUEUED_EVENTS,
                by_wd: HashMap::new(),
                by_key: HashMap::new(),
                queue: VecDeque::new(),
                queued_bytes: 0,
            }),
            waitq: WaitQueue::new(),
        });
        Ok(Self { inner })
    }

    /// Reports whether `IN_CLOEXEC` was set at creation.
    pub fn is_cloexec(&self) -> bool {
        self.inner.cloexec
    }

    /// Reports whether non-blocking mode (`IN_NONBLOCK` / `O_NONBLOCK`) is set.
    pub fn is_nonblock(&self) -> bool {
        self.inner.state.lock().unwrap().nonblock
    }

    /// Updates non-blocking mode (for `fcntl(F_SETFL, O_NONBLOCK)`).
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.state.lock().unwrap().nonblock = nonblock;
    }

    /// Returns the configured maximum number of queued events before
    /// `IN_Q_OVERFLOW` is generated.
    pub fn max_queued_events(&self) -> usize {
        self.inner.state.lock().unwrap().max_queued_events
    }

    /// Overrides the maximum queued event limit (defaults to
    /// [`DEFAULT_MAX_QUEUED_EVENTS`], 16384).
    pub fn set_max_queued_events(&self, limit: usize) -> Result<(), i64> {
        if limit == 0 {
            return Err(EINVAL);
        }
        self.inner.state.lock().unwrap().max_queued_events = limit;
        Ok(())
    }

    /// Implements `inotify_add_watch(2)`.
    ///
    /// `key` is the caller's opaque inode identity and `is_dir` records whether
    /// the target inode is a directory (checked against `IN_ONLYDIR` and used
    /// to set `IN_ISDIR` on matching directory events).
    pub fn add_watch(&self, key: InodeKey, is_dir: bool, mask: u32) -> Result<i32, i64> {
        if mask & !VALID_ADD_WATCH_MASK != 0 {
            return Err(EINVAL);
        }
        if mask & IN_ALL_EVENTS == 0 {
            return Err(EINVAL);
        }
        if (mask & IN_MASK_ADD != 0) && (mask & IN_MASK_CREATE != 0) {
            return Err(EINVAL);
        }
        if (mask & IN_ONLYDIR != 0) && !is_dir {
            return Err(ENOTDIR);
        }

        let stored_mask = mask & (IN_ALL_EVENTS | STORED_WATCH_MODIFIERS);
        let (wd, is_new) = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            if let Some(&existing_wd) = st.by_key.get(&key) {
                if mask & IN_MASK_CREATE != 0 {
                    return Err(EEXIST);
                }
                let entry = st.by_wd.get_mut(&existing_wd).unwrap();
                entry.is_dir = is_dir;
                if mask & IN_MASK_ADD != 0 {
                    entry.mask |= stored_mask;
                } else {
                    entry.mask = stored_mask;
                }
                (existing_wd, false)
            } else {
                let wd = st.next_wd;
                st.next_wd = st.next_wd.checked_add(1).ok_or(EINVAL)?;
                st.by_wd.insert(
                    wd,
                    WatchEntry {
                        key,
                        is_dir,
                        mask: stored_mask,
                    },
                );
                st.by_key.insert(key, wd);
                (wd, true)
            }
        };

        if is_new {
            self.inner.hub.register(key, &self.inner);
        }
        Ok(wd)
    }

    /// Implements `inotify_rm_watch(2)`.
    ///
    /// Removes the watch descriptor and enqueues an `IN_IGNORED` event.
    pub fn rm_watch(&self, wd: i32) -> Result<(), i64> {
        let (key, wake) = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            let Some(entry) = st.remove_watch_by_wd(wd) else {
                return Err(EINVAL);
            };
            let wake = st.push_event(InotifyRecord {
                wd,
                mask: IN_IGNORED,
                cookie: 0,
                name: Vec::new(),
            });
            (entry.key, wake)
        };

        self.inner.hub.unregister(key, &self.inner);
        if wake {
            self.inner.waitq.notify(EPOLLIN);
        }
        Ok(())
    }

    /// Returns the number of bytes currently available to read, matching
    /// `ioctl(fd, FIONREAD, &n)`.
    pub fn fionread(&self) -> usize {
        self.inner.state.lock().unwrap().queued_bytes
    }

    /// Reads one or more complete `inotify_event` records into `buf`.
    ///
    /// Returns `EINVAL` if `buf` is smaller than 16 bytes or cannot hold the
    /// first queued event (without discarding that event). When no events are
    /// queued, returns `EAGAIN` in non-blocking mode or blocks on `waiter`
    /// until an event arrives, the instance is closed (`EBADF`), or the waiter
    /// is interrupted (`EINTR`).
    pub fn read(&self, buf: &mut [u8], waiter: Option<&Waiter>) -> Result<usize, i64> {
        if buf.len() < INOTIFY_EVENT_HEADER_LEN {
            return Err(EINVAL);
        }

        let mut owned_waiter: Option<Waiter> = None;

        loop {
            match self.try_read(buf) {
                Ok(n) => return Ok(n),
                Err(EAGAIN) => {
                    if self.is_nonblock() {
                        return Err(EAGAIN);
                    }
                }
                Err(e) => return Err(e),
            }

            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };
            if w.is_interrupted() {
                return Err(EINTR);
            }
            w.reset_notified();
            let Some(key) = self.inner.waitq.register(EPOLLIN, false, w.callback()) else {
                return Err(EBADF);
            };

            // Re-check after registering so a concurrent notify cannot be missed.
            match self.try_read(buf) {
                Ok(n) => {
                    self.inner.waitq.unregister(key);
                    return Ok(n);
                }
                Err(EAGAIN) => {}
                Err(e) => {
                    self.inner.waitq.unregister(key);
                    return Err(e);
                }
            }

            let res = w.wait_until(None);
            self.inner.waitq.unregister(key);
            if res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    fn try_read(&self, buf: &mut [u8]) -> Result<usize, i64> {
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        let Some(first) = st.queue.front() else {
            return Err(EAGAIN);
        };
        if first.encoded_len() > buf.len() {
            return Err(EINVAL);
        }

        let mut written = 0;
        while let Some(front) = st.queue.front() {
            let needed = front.encoded_len();
            if written + needed > buf.len() {
                break;
            }
            let ev = st.pop_event().unwrap();
            written += ev.encode_into(&mut buf[written..written + needed]);
        }
        Ok(written)
    }

    /// Closes this `inotify` instance, detaching all watches from the hub and
    /// waking any blocked readers or `epoll` waiters.
    pub fn close(&self) {
        let keys: Vec<InodeKey> = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.closed = true;
            st.by_wd.clear();
            st.by_key.drain().map(|(k, _)| k).collect()
        };
        self.inner.hub.unregister_all(&keys, &self.inner);
        self.inner.waitq.close();
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        self.close();
    }
}

impl Pollable for Inotify {
    fn poll_id(&self) -> PollableId {
        self.inner.waitq.id()
    }

    fn poll_events(&self) -> u32 {
        self.inner.ready_mask()
    }

    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey> {
        self.inner.waitq.register(mask, exclusive, callback)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.inner.waitq.unregister(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    use anzu_abi::uapi::{IN_ATTRIB, IN_CREATE, IN_DELETE, IN_MODIFY, IN_OPEN};

    use crate::epoll::{Epoll, EpollEvent};

    fn read_all(ino: &Inotify) -> Vec<InotifyRecord> {
        let mut buf = vec![0u8; 4096];
        let n = ino.read(&mut buf, None).expect("read should succeed");
        decode_events(&buf[..n]).expect("valid encoded events")
    }

    #[test]
    fn create_modify_delete_and_move_pair_with_shared_cookie() {
        let hub = InotifyHub::new();
        let ino = Inotify::new_in_hub(Arc::clone(&hub), IN_NONBLOCK | IN_CLOEXEC).unwrap();
        assert!(ino.is_nonblock());
        assert!(ino.is_cloexec());

        let dir_a = InodeKey::new(1, 100);
        let dir_b = InodeKey::new(1, 200);
        let file = InodeKey::new(1, 300);

        let wd_a = ino
            .add_watch(
                dir_a,
                true,
                IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO,
            )
            .unwrap();
        let wd_b = ino
            .add_watch(dir_b, true, IN_MOVED_FROM | IN_MOVED_TO)
            .unwrap();
        let wd_f = ino
            .add_watch(file, false, IN_MODIFY | IN_MOVE_SELF)
            .unwrap();
        assert_eq!(wd_a, 1);
        assert_eq!(wd_b, 2);
        assert_eq!(wd_f, 3);

        // Create, modify, move across directories, delete.
        hub.notify_entry(dir_a, b"foo.txt", false, IN_CREATE, 0);
        hub.notify(file, IN_MODIFY, 0, None);
        let cookie = hub.notify_move(dir_a, b"foo.txt", dir_b, b"bar.txt", Some(file), false);
        assert_ne!(cookie, 0);
        hub.notify_entry(dir_b, b"bar.txt", false, IN_DELETE, 0);

        let events = read_all(&ino);
        assert_eq!(events.len(), 5);

        assert_eq!(
            events[0],
            InotifyRecord {
                wd: wd_a,
                mask: IN_CREATE,
                cookie: 0,
                name: b"foo.txt".to_vec(),
            }
        );
        assert_eq!(
            events[1],
            InotifyRecord {
                wd: wd_f,
                mask: IN_MODIFY,
                cookie: 0,
                name: Vec::new(),
            }
        );
        assert_eq!(
            events[2],
            InotifyRecord {
                wd: wd_a,
                mask: IN_MOVED_FROM,
                cookie,
                name: b"foo.txt".to_vec(),
            }
        );
        assert_eq!(
            events[3],
            InotifyRecord {
                wd: wd_b,
                mask: IN_MOVED_TO,
                cookie,
                name: b"bar.txt".to_vec(),
            }
        );
        assert_eq!(
            events[4],
            InotifyRecord {
                wd: wd_f,
                mask: IN_MOVE_SELF,
                cookie: 0,
                name: Vec::new(),
            }
        );

        // dir_b did not subscribe to IN_DELETE, so nothing more is queued.
        let mut buf = [0u8; 64];
        assert_eq!(ino.read(&mut buf, None), Err(EAGAIN));
    }

    #[test]
    fn isdir_oneshot_mask_add_mask_create_and_validation() {
        let hub = InotifyHub::new();

        // Invalid init flags rejected.
        assert!(Inotify::new_in_hub(Arc::clone(&hub), 1 << 30).is_err());

        let ino = Inotify::new_in_hub(Arc::clone(&hub), IN_NONBLOCK).unwrap();
        let file = InodeKey::from(10);
        let dir = InodeKey::from(20);

        // Validation errors.
        assert_eq!(ino.add_watch(file, false, 0), Err(EINVAL));
        assert_eq!(
            ino.add_watch(file, false, IN_MODIFY | IN_MASK_ADD | IN_MASK_CREATE),
            Err(EINVAL)
        );
        assert_eq!(
            ino.add_watch(file, false, IN_MODIFY | IN_ONLYDIR),
            Err(ENOTDIR)
        );

        // IN_DONT_FOLLOW and IN_EXCL_UNLINK accepted; IN_MASK_CREATE works once then EEXIST.
        let wd_dir = ino
            .add_watch(
                dir,
                true,
                IN_CREATE | IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK | IN_MASK_CREATE,
            )
            .unwrap();
        assert_eq!(
            ino.add_watch(dir, true, IN_MODIFY | IN_MASK_CREATE),
            Err(EEXIST)
        );

        // IN_MASK_ADD unions into existing watch and keeps same wd.
        assert_eq!(ino.add_watch(dir, true, IN_OPEN | IN_MASK_ADD), Ok(wd_dir));

        // Directory entry that is a subdir carries IN_ISDIR; directory self-open carries IN_ISDIR.
        hub.notify_entry(dir, b"subdir", true, IN_CREATE, 0);
        hub.notify(dir, IN_OPEN, 0, None);
        let events = read_all(&ino);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].mask, IN_CREATE | IN_ISDIR);
        assert_eq!(events[0].name, b"subdir");
        assert_eq!(events[1].mask, IN_OPEN | IN_ISDIR);
        assert!(events[1].name.is_empty());

        // Without IN_MASK_ADD, add_watch replaces mask and keeps same wd.
        assert_eq!(ino.add_watch(dir, true, IN_ATTRIB), Ok(wd_dir));
        hub.notify(dir, IN_OPEN, 0, None);
        assert_eq!(ino.fionread(), 0);
        hub.notify(dir, IN_ATTRIB, 0, None);
        let events = read_all(&ino);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].mask, IN_ATTRIB | IN_ISDIR);

        // IN_ONESHOT delivers one event + IN_IGNORED, then stops matching.
        let wd_once = ino.add_watch(file, false, IN_MODIFY | IN_ONESHOT).unwrap();
        hub.notify(file, IN_MODIFY, 0, None);
        hub.notify(file, IN_MODIFY, 0, None);
        let events = read_all(&ino);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].wd, wd_once);
        assert_eq!(events[0].mask, IN_MODIFY);
        assert_eq!(events[1].wd, wd_once);
        assert_eq!(events[1].mask, IN_IGNORED);
        assert_eq!(hub.watcher_count(file), 0);
    }

    #[test]
    fn merging_overflow_and_ignored_on_rm_watch_and_delete() {
        let hub = InotifyHub::new();
        let ino = Inotify::new_in_hub(Arc::clone(&hub), IN_NONBLOCK).unwrap();
        assert_eq!(ino.max_queued_events(), DEFAULT_MAX_QUEUED_EVENTS);

        let key1 = InodeKey::from(1);
        let key2 = InodeKey::from(2);
        let key3 = InodeKey::from(3);

        // Consecutive identical events merge into one; different events do not.
        let wd1 = ino
            .add_watch(key1, false, IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF)
            .unwrap();
        hub.notify(key1, IN_MODIFY, 0, None);
        hub.notify(key1, IN_MODIFY, 0, None);
        hub.notify(key1, IN_ATTRIB, 0, None);
        hub.notify(key1, IN_MODIFY, 0, None);
        let events = read_all(&ino);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].mask, IN_MODIFY);
        assert_eq!(events[1].mask, IN_ATTRIB);
        assert_eq!(events[2].mask, IN_MODIFY);

        // IN_DELETE_SELF produces IN_DELETE_SELF (no IN_ISDIR) followed by IN_IGNORED.
        hub.notify(key1, IN_DELETE_SELF, 0, None);
        let events = read_all(&ino);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].wd, wd1);
        assert_eq!(events[0].mask, IN_DELETE_SELF);
        assert_eq!(events[1].wd, wd1);
        assert_eq!(events[1].mask, IN_IGNORED);
        assert_eq!(ino.rm_watch(wd1), Err(EINVAL));

        // Deleting an inode even when IN_DELETE_SELF is not in mask still emits IN_IGNORED.
        let wd2 = ino.add_watch(key2, true, IN_MODIFY).unwrap();
        hub.notify(key2, IN_DELETE_SELF, 0, None);
        let events = read_all(&ino);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].wd, wd2);
        assert_eq!(events[0].mask, IN_IGNORED);

        // rm_watch emits IN_IGNORED and rejects invalid wd.
        let wd3 = ino.add_watch(key3, true, IN_CREATE | IN_DELETE).unwrap();
        ino.rm_watch(wd3).unwrap();
        assert_eq!(ino.rm_watch(wd3), Err(EINVAL));
        let events = read_all(&ino);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].wd, wd3);
        assert_eq!(events[0].mask, IN_IGNORED);

        // Overflow emits a single IN_Q_OVERFLOW with wd == -1.
        ino.set_max_queued_events(3).unwrap();
        let wd3b = ino.add_watch(key3, true, IN_CREATE).unwrap();
        for i in 0..6 {
            let name = format!("f{i}");
            hub.notify_entry(key3, name.as_bytes(), false, IN_CREATE, 0);
        }
        let events = read_all(&ino);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].wd, wd3b);
        assert_eq!(events[0].name, b"f0");
        assert_eq!(events[1].name, b"f1");
        assert_eq!(events[2].name, b"f2");
        assert_eq!(events[3].wd, -1);
        assert_eq!(events[3].mask, IN_Q_OVERFLOW);
        assert_eq!(events[3].cookie, 0);
        assert!(events[3].name.is_empty());
    }

    #[test]
    fn name_padding_too_small_buffer_and_fionread() {
        let hub = InotifyHub::new();
        let ino = Inotify::new_in_hub(Arc::clone(&hub), IN_NONBLOCK).unwrap();
        let dir = InodeKey::from(42);
        ino.add_watch(dir, true, IN_CREATE | IN_OPEN).unwrap();

        assert_eq!(padded_name_len(b""), 0);
        assert_eq!(padded_name_len(b"a"), 16);
        assert_eq!(padded_name_len(&[b'x'; 15]), 16);
        assert_eq!(padded_name_len(&[b'x'; 16]), 32);
        assert_eq!(padded_name_len(&[b'x'; 31]), 32);
        assert_eq!(padded_name_len(&[b'x'; 32]), 48);

        // Queue: 16-byte self event (16B) + 15-byte name (16+16=32B) + 16-byte name (16+32=48B).
        let name15 = [b'a'; 15];
        let name16 = [b'b'; 16];
        hub.notify(dir, IN_OPEN, 0, None);
        hub.notify_entry(dir, &name15, false, IN_CREATE, 0);
        hub.notify_entry(dir, &name16, false, IN_CREATE, 0);
        assert_eq!(ino.fionread(), 16 + 32 + 48);

        // Buffer smaller than 16 bytes -> EINVAL without consuming.
        let mut tiny = [0u8; 15];
        assert_eq!(ino.read(&mut tiny, None), Err(EINVAL));
        assert_eq!(ino.fionread(), 96);

        // Read exactly the first event (16 bytes).
        let mut b16 = [0u8; 16];
        assert_eq!(ino.read(&mut b16, None), Ok(16));
        assert_eq!(ino.fionread(), 32 + 48);

        // Next event is 32 bytes; 31-byte buffer must return EINVAL and preserve it.
        let mut b31 = [0u8; 31];
        assert_eq!(ino.read(&mut b31, None), Err(EINVAL));
        assert_eq!(ino.fionread(), 32 + 48);

        // Read 32-byte record and verify raw NUL padding to 16-byte boundary.
        let mut b32 = [0xAAu8; 32];
        assert_eq!(ino.read(&mut b32, None), Ok(32));
        assert_eq!(u32::from_le_bytes(b32[12..16].try_into().unwrap()), 16);
        assert_eq!(&b32[16..31], &name15);
        assert_eq!(b32[31], 0);
        assert_eq!(ino.fionread(), 48);

        // Read 48-byte record and verify 16 trailing NUL bytes.
        let mut b48 = [0xBBu8; 48];
        assert_eq!(ino.read(&mut b48, None), Ok(48));
        assert_eq!(u32::from_le_bytes(b48[12..16].try_into().unwrap()), 32);
        assert_eq!(&b48[16..32], &name16);
        assert!(b48[32..48].iter().all(|&b| b == 0));
        assert_eq!(ino.fionread(), 0);
    }

    #[test]
    fn epoll_readiness_blocking_read_eintr_and_two_instances_weak_drop() {
        let hub = InotifyHub::new();
        let ino1 = Arc::new(Inotify::new_in_hub(Arc::clone(&hub), 0).unwrap());
        let ino2 = Arc::new(Inotify::new_in_hub(Arc::clone(&hub), IN_NONBLOCK).unwrap());
        let key = InodeKey::from(777);

        let wd1 = ino1.add_watch(key, false, IN_MODIFY).unwrap();
        let wd2 = ino2.add_watch(key, false, IN_MODIFY).unwrap();
        assert_eq!(hub.watcher_count(key), 2);

        // Register ino1 with epoll: initially not ready.
        let ep = Epoll::create1(0).unwrap();
        let target: Arc<dyn Pollable> = ino1.clone();
        ep.ctl_add(
            10,
            &target,
            EpollEvent {
                events: EPOLLIN,
                data: 0x1234,
            },
        )
        .unwrap();
        let mut ready = [EpollEvent::default(); 4];
        assert_eq!(ep.wait(&mut ready, Some(Duration::ZERO), None).unwrap(), 0);

        // Notify wakes both instances and makes epoll ready.
        hub.notify(key, IN_MODIFY, 0, None);
        let n = ep.wait(&mut ready, Some(Duration::ZERO), None).unwrap();
        assert_eq!(n, 1);
        assert_eq!(ready[0].data, 0x1234);
        assert_ne!(ready[0].events & EPOLLIN, 0);

        let ev1 = read_all(&ino1);
        let ev2 = read_all(&ino2);
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].wd, wd1);
        assert_eq!(ev2.len(), 1);
        assert_eq!(ev2[0].wd, wd2);
        assert_eq!(ep.wait(&mut ready, Some(Duration::ZERO), None).unwrap(), 0);

        // Dropping ino2 automatically removes it from the hub (weak ref).
        drop(ino2);
        assert_eq!(hub.watcher_count(key), 1);

        // Blocking read interrupted returns EINTR.
        let waiter = Arc::new(Waiter::new());
        let waiter_int = Arc::clone(&waiter);
        let ino_bg = Arc::clone(&ino1);
        let t = thread::spawn(move || {
            let mut buf = [0u8; 64];
            ino_bg.read(&mut buf, Some(&waiter))
        });
        thread::sleep(Duration::from_millis(20));
        waiter_int.interrupt();
        assert_eq!(t.join().unwrap(), Err(EINTR));

        // Blocking read woken by notify delivers the event.
        let hub_bg = Arc::clone(&hub);
        let t2 = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            hub_bg.notify(key, IN_MODIFY, 0, None);
        });
        let mut buf = [0u8; 64];
        let n = ino1.read(&mut buf, None).unwrap();
        t2.join().unwrap();
        let events = decode_events(&buf[..n]).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].mask, IN_MODIFY);
    }
}

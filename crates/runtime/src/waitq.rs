// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral wait queues, interruptible waiters and the [`Pollable`]
//! interface shared by event-driven runtime objects (`eventfd`, `epoll`, and
//! later `timerfd`, `signalfd` and `pidfd`).
//!
//! Lock ordering: a [`WaitQueue`] never invokes callbacks while holding its
//! own mutex, and [`Waiter`] is a leaf lock. Callers should likewise release
//! their object-state lock before calling [`WaitQueue::notify`] or
//! [`WaitQueue::close`] so callback chains (such as nested `epoll` instances)
//! cannot deadlock.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anzu_abi::uapi::{EPOLLERR, EPOLLHUP};

static NEXT_POLLABLE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_WAIT_KEY: AtomicU64 = AtomicU64::new(1);

/// Unique identity of an open [`Pollable`] object (an open file description).
///
/// Linux `epoll` keys interests by `(fd, open file description)` and tracks
/// object identity for loop and depth checks across nested `epoll` instances.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PollableId(u64);

impl PollableId {
    /// Allocates a fresh, process-unique identifier.
    pub fn next() -> Self {
        Self(NEXT_POLLABLE_ID.fetch_add(1, Ordering::Relaxed))
    }
}

/// Opaque handle returned by [`WaitQueue::register`] and passed to
/// [`WaitQueue::unregister`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WaitKey(u64);

impl WaitKey {
    fn next() -> Self {
        Self(NEXT_WAIT_KEY.fetch_add(1, Ordering::Relaxed))
    }
}

/// Event delivered to a registered [`WaitCallback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitEvent {
    /// One or more readiness bits (Linux `EPOLL*` mask) became active.
    Ready(u32),
    /// The watched object was closed or dropped; the registration is removed.
    Closed,
}

/// Callback invoked when a [`WaitQueue`] signals readiness or closure.
pub type WaitCallback = Arc<dyn Fn(WaitEvent) + Send + Sync>;

/// Outcome of blocking on a [`Waiter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitResult {
    /// A registered event (or object closure) woke the waiter.
    Notified,
    /// The deadline elapsed before any wakeup or interruption.
    TimedOut,
    /// An [`Interrupter`] signalled the waiter (for signal delivery, `EINTR`).
    Interrupted,
}

#[derive(Debug, Default)]
struct WaiterState {
    notified: bool,
    interrupted: bool,
}

#[derive(Debug, Default)]
struct WaiterInner {
    state: Mutex<WaiterState>,
    cv: Condvar,
}

impl WaiterInner {
    fn notify(&self) {
        let mut st = self.state.lock().unwrap();
        st.notified = true;
        self.cv.notify_all();
    }

    fn interrupt(&self) {
        let mut st = self.state.lock().unwrap();
        st.interrupted = true;
        self.cv.notify_all();
    }

    fn clear_interrupt(&self) {
        let mut st = self.state.lock().unwrap();
        st.interrupted = false;
    }

    fn is_interrupted(&self) -> bool {
        self.state.lock().unwrap().interrupted
    }
}

/// Thread-safe handle that interrupts a [`Waiter`] (causing blocked waits to
/// return `EINTR`, as on signal delivery).
#[derive(Clone, Debug)]
pub struct Interrupter {
    inner: Arc<WaiterInner>,
}

impl Interrupter {
    /// Marks the associated [`Waiter`] as interrupted and wakes it if blocked.
    pub fn interrupt(&self) {
        self.inner.interrupt();
    }

    /// Clears a previously set interrupt flag.
    pub fn clear(&self) {
        self.inner.clear_interrupt();
    }

    /// Reports whether an interrupt is currently pending.
    pub fn is_interrupted(&self) -> bool {
        self.inner.is_interrupted()
    }
}

/// A blocking waiter that can be woken by one or more [`WaitQueue`]s, time out,
/// or be interrupted via an [`Interrupter`].
#[derive(Debug)]
pub struct Waiter {
    inner: Arc<WaiterInner>,
}

impl Default for Waiter {
    fn default() -> Self {
        Self::new()
    }
}

impl Waiter {
    /// Creates a new waiter with neither wakeup nor interrupt pending.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(WaiterInner::default()),
        }
    }

    /// Returns a cloneable [`Interrupter`] tied to this waiter.
    pub fn interrupter(&self) -> Interrupter {
        Interrupter {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Marks this waiter as interrupted and wakes it if blocked.
    pub fn interrupt(&self) {
        self.inner.interrupt();
    }

    /// Clears the pending interrupt flag.
    pub fn clear_interrupt(&self) {
        self.inner.clear_interrupt();
    }

    /// Reports whether an interrupt is currently pending.
    pub fn is_interrupted(&self) -> bool {
        self.inner.is_interrupted()
    }

    /// Clears any stale notification flag before starting a new register-and-
    /// recheck cycle. Does not clear a pending interrupt.
    pub fn reset_notified(&self) {
        let mut st = self.inner.state.lock().unwrap();
        st.notified = false;
    }

    /// Wakes this waiter as notified.
    pub fn notify(&self) {
        self.inner.notify();
    }

    /// Builds a [`WaitCallback`] that wakes this waiter on any [`WaitEvent`].
    pub fn callback(&self) -> WaitCallback {
        let inner = Arc::clone(&self.inner);
        Arc::new(move |_event| {
            inner.notify();
        })
    }

    /// Blocks until notified, interrupted, or `deadline` passes.
    pub fn wait_until(&self, deadline: Option<Instant>) -> WaitResult {
        let mut st = self.inner.state.lock().unwrap();
        loop {
            if st.interrupted {
                return WaitResult::Interrupted;
            }
            if st.notified {
                st.notified = false;
                return WaitResult::Notified;
            }
            match deadline {
                None => {
                    st = self.inner.cv.wait(st).unwrap();
                }
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return WaitResult::TimedOut;
                    }
                    let (guard, timeout) = self.inner.cv.wait_timeout(st, dl - now).unwrap();
                    st = guard;
                    if timeout.timed_out() && !st.interrupted && !st.notified {
                        return WaitResult::TimedOut;
                    }
                }
            }
        }
    }

    /// Blocks for at most `timeout` (`None` waits indefinitely).
    pub fn wait_timeout(&self, timeout: Option<Duration>) -> WaitResult {
        self.wait_until(timeout.map(|d| Instant::now() + d))
    }
}

struct WaitEntry {
    key: WaitKey,
    mask: u32,
    exclusive: bool,
    callback: WaitCallback,
}

#[derive(Default)]
struct QueueState {
    closed: bool,
    entries: Vec<WaitEntry>,
}

/// Queue of waiters watching a [`Pollable`] object.
///
/// Dropping a `WaitQueue` automatically closes it and delivers
/// [`WaitEvent::Closed`] to all remaining waiters.
pub struct WaitQueue {
    id: PollableId,
    state: Mutex<QueueState>,
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl WaitQueue {
    /// Creates a new open wait queue with a fresh [`PollableId`].
    pub fn new() -> Self {
        Self {
            id: PollableId::next(),
            state: Mutex::new(QueueState::default()),
        }
    }

    /// Returns this queue's unique [`PollableId`].
    pub fn id(&self) -> PollableId {
        self.id
    }

    /// Reports whether this queue has been closed.
    pub fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    /// Number of currently registered waiters.
    pub fn waiter_count(&self) -> usize {
        self.state.lock().unwrap().entries.len()
    }

    /// Registers `callback` for events matching `mask` (plus `EPOLLERR` and
    /// `EPOLLHUP`, which always match). Returns `None` if the queue is already
    /// closed.
    ///
    /// When `exclusive` is true (as for `EPOLLEXCLUSIVE`), a single
    /// [`notify`](Self::notify) wakes at most one matching exclusive waiter in
    /// addition to all matching non-exclusive waiters.
    pub fn register(&self, mask: u32, exclusive: bool, callback: WaitCallback) -> Option<WaitKey> {
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return None;
        }
        let key = WaitKey::next();
        st.entries.push(WaitEntry {
            key,
            mask,
            exclusive,
            callback,
        });
        Some(key)
    }

    /// Removes a previously registered waiter. Returns `true` if found.
    pub fn unregister(&self, key: WaitKey) -> bool {
        let mut st = self.state.lock().unwrap();
        if let Some(pos) = st.entries.iter().position(|e| e.key == key) {
            st.entries.remove(pos);
            true
        } else {
            false
        }
    }

    /// Notifies waiters whose mask intersects `events` (always matching
    /// `EPOLLERR` and `EPOLLHUP`). Returns the number of callbacks invoked.
    ///
    /// Callbacks run after releasing the queue's lock.
    pub fn notify(&self, events: u32) -> usize {
        if events == 0 {
            return 0;
        }
        let callbacks = {
            let mut st = self.state.lock().unwrap();
            let mut to_wake = Vec::new();
            let mut woke_exclusive_idx = None;
            for (idx, entry) in st.entries.iter().enumerate() {
                if (events & (entry.mask | EPOLLERR | EPOLLHUP)) == 0 {
                    continue;
                }
                if entry.exclusive {
                    if woke_exclusive_idx.is_none() {
                        woke_exclusive_idx = Some(idx);
                        to_wake.push(Arc::clone(&entry.callback));
                    }
                } else {
                    to_wake.push(Arc::clone(&entry.callback));
                }
            }
            // Rotate the woken exclusive waiter to the back for round-robin fairness.
            if let Some(idx) = woke_exclusive_idx {
                let entry = st.entries.remove(idx);
                st.entries.push(entry);
            }
            to_wake
        };

        let count = callbacks.len();
        for cb in callbacks {
            cb(WaitEvent::Ready(events));
        }
        count
    }

    /// Marks the queue closed, removes all waiters, and delivers
    /// [`WaitEvent::Closed`] to each one outside the queue's lock.
    pub fn close(&self) {
        let entries = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.closed = true;
            std::mem::take(&mut st.entries)
        };
        for entry in entries {
            (entry.callback)(WaitEvent::Closed);
        }
    }
}

impl Drop for WaitQueue {
    fn drop(&mut self) {
        self.close();
    }
}

/// Interface implemented by runtime objects that can be monitored by `epoll`
/// or waited on for readiness.
pub trait Pollable: Send + Sync {
    /// Unique identifier for this open object (file description).
    fn poll_id(&self) -> PollableId;

    /// Current readiness mask (`EPOLLIN`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`, ...).
    fn poll_events(&self) -> u32;

    /// Registers a callback for events matching `mask`. Returns `None` if the
    /// object is already closed.
    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey>;

    /// Unregisters a waiter previously added via [`register_waiter`](Self::register_waiter).
    fn unregister_waiter(&self, key: WaitKey);

    /// Reports whether this object supports `epoll` monitoring (`EPERM` if false).
    fn supports_poll(&self) -> bool {
        true
    }

    /// Returns `Some(self)` if this object is itself an [`Epoll`](crate::epoll::Epoll)
    /// instance, so nested `epoll` can check for loops and nesting depth (`ELOOP`).
    fn as_epoll(&self) -> Option<&crate::epoll::Epoll> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::thread;

    use anzu_abi::uapi::{EPOLLIN, EPOLLOUT};

    #[test]
    fn waiter_notify_timeout_and_interrupt() {
        let w = Waiter::new();
        assert_eq!(
            w.wait_timeout(Some(Duration::from_millis(10))),
            WaitResult::TimedOut
        );

        w.notify();
        assert_eq!(w.wait_timeout(None), WaitResult::Notified);
        // Notification is consumed on return.
        assert_eq!(w.wait_timeout(Some(Duration::ZERO)), WaitResult::TimedOut);

        let intr = w.interrupter();
        intr.interrupt();
        assert!(w.is_interrupted());
        assert_eq!(w.wait_timeout(None), WaitResult::Interrupted);

        intr.clear();
        assert!(!w.is_interrupted());
        assert_eq!(w.wait_timeout(Some(Duration::ZERO)), WaitResult::TimedOut);
    }

    #[test]
    fn waiter_interrupted_from_another_thread() {
        let w = Arc::new(Waiter::new());
        let intr = w.interrupter();
        let w2 = Arc::clone(&w);
        let handle = thread::spawn(move || w2.wait_timeout(None));
        thread::sleep(Duration::from_millis(20));
        intr.interrupt();
        assert_eq!(handle.join().unwrap(), WaitResult::Interrupted);
    }

    #[test]
    fn wait_queue_mask_filtering_and_close() {
        let q = WaitQueue::new();
        let in_hits = Arc::new(AtomicUsize::new(0));
        let out_hits = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));

        let in_hits_c = Arc::clone(&in_hits);
        let closed_c = Arc::clone(&closed);
        let k1 = q
            .register(
                EPOLLIN,
                false,
                Arc::new(move |ev| match ev {
                    WaitEvent::Ready(_) => {
                        in_hits_c.fetch_add(1, AtomicOrdering::SeqCst);
                    }
                    WaitEvent::Closed => {
                        closed_c.fetch_add(1, AtomicOrdering::SeqCst);
                    }
                }),
            )
            .unwrap();

        let out_hits_c = Arc::clone(&out_hits);
        let _k2 = q
            .register(
                EPOLLOUT,
                false,
                Arc::new(move |ev| {
                    if let WaitEvent::Ready(_) = ev {
                        out_hits_c.fetch_add(1, AtomicOrdering::SeqCst);
                    }
                }),
            )
            .unwrap();

        assert_eq!(q.notify(EPOLLIN), 1);
        assert_eq!(in_hits.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(out_hits.load(AtomicOrdering::SeqCst), 0);

        // EPOLLERR always wakes every waiter.
        assert_eq!(q.notify(EPOLLERR), 2);
        assert_eq!(in_hits.load(AtomicOrdering::SeqCst), 2);
        assert_eq!(out_hits.load(AtomicOrdering::SeqCst), 1);

        q.close();
        assert_eq!(closed.load(AtomicOrdering::SeqCst), 1);
        assert!(q.is_closed());
        assert_eq!(q.waiter_count(), 0);
        assert!(q.register(EPOLLIN, false, Arc::new(|_| {})).is_none());
        assert!(!q.unregister(k1));
    }

    #[test]
    fn exclusive_waiters_wake_one_at_a_time_round_robin() {
        let q = WaitQueue::new();
        let hits_a = Arc::new(AtomicUsize::new(0));
        let hits_b = Arc::new(AtomicUsize::new(0));
        let hits_non_excl = Arc::new(AtomicUsize::new(0));

        let ha = Arc::clone(&hits_a);
        q.register(
            EPOLLIN,
            true,
            Arc::new(move |_| {
                ha.fetch_add(1, AtomicOrdering::SeqCst);
            }),
        );
        let hb = Arc::clone(&hits_b);
        q.register(
            EPOLLIN,
            true,
            Arc::new(move |_| {
                hb.fetch_add(1, AtomicOrdering::SeqCst);
            }),
        );
        let hn = Arc::clone(&hits_non_excl);
        q.register(
            EPOLLIN,
            false,
            Arc::new(move |_| {
                hn.fetch_add(1, AtomicOrdering::SeqCst);
            }),
        );

        assert_eq!(q.notify(EPOLLIN), 2);
        assert_eq!(hits_a.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(hits_b.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(hits_non_excl.load(AtomicOrdering::SeqCst), 1);

        assert_eq!(q.notify(EPOLLIN), 2);
        assert_eq!(hits_a.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(hits_b.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(hits_non_excl.load(AtomicOrdering::SeqCst), 2);
    }
}

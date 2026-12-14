// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux pending-signal queue for threads and processes.
//!
//! Standard signals (`1..=31`) coalesce and retain the first queued
//! [`SigInfo`]. Real-time signals (`32..=64`) queue every instance in FIFO
//! order with its own [`SigInfo`], bounded by a caller-configured limit
//! (`RLIMIT_SIGPENDING`, returning `EAGAIN` when full).
//!
//! Delivery order follows `man 7 signal`: lowest standard signal number first,
//! then real-time signals in ascending signal number order (FIFO within the
//! same signal number), with `SIGKILL` and `SIGSTOP` never masked.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use anzu_abi::errno::{EAGAIN, EINVAL};
use anzu_abi::uapi::{EPOLLIN, EPOLLRDNORM};

use crate::signal::{NSIG, SigInfo, UNBLOCKABLE, bit, sig};
use crate::waitq::{WaitCallback, WaitKey, WaitQueue};

/// First real-time signal number on Linux (`SIGRTMIN`).
pub const SIGRTMIN: u32 = 32;

/// Default per-queue pending signal limit when none is specified.
pub const DEFAULT_SIGPENDING_LIMIT: usize = 1024;

/// One pending signal instance paired with its 128-byte Linux `siginfo_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedSignal {
    pub signo: u32,
    pub info: SigInfo,
}

/// Pure pending-signal queue with Linux coalescing, RT queueing, limit, and
/// priority delivery order.
#[derive(Clone, Debug)]
pub struct SigQueue {
    /// Bitmask of signals currently pending (bit `signo - 1`).
    pending: u64,
    /// Per-signal queues indexed by `signo - 1` (`0..64`).
    /// Standard signals (`0..31`) hold at most one element.
    slots: [VecDeque<SigInfo>; NSIG as usize],
    /// Total queued signal instances across all slots.
    len: usize,
    /// Maximum queued instances (`RLIMIT_SIGPENDING`).
    limit: usize,
}

impl Default for SigQueue {
    fn default() -> Self {
        Self::new(DEFAULT_SIGPENDING_LIMIT)
    }
}

impl SigQueue {
    /// Creates an empty pending-signal queue bounded by `limit` (`RLIMIT_SIGPENDING`).
    pub fn new(limit: usize) -> Self {
        Self {
            pending: 0,
            slots: std::array::from_fn(|_| VecDeque::new()),
            len: 0,
            limit,
        }
    }

    /// Returns the configured queue limit (`RLIMIT_SIGPENDING`).
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Updates the queue limit (`RLIMIT_SIGPENDING`). Existing queued entries
    /// are preserved; new enqueues check the updated limit.
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit;
    }

    /// Total number of pending signal instances currently queued.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no signals are queued.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the 64-bit Linux `sigset_t` bitmask of pending signals.
    pub fn pending(&self) -> u64 {
        self.pending
    }

    /// Enqueues `signo` with its `info`.
    ///
    /// - Returns `EINVAL` if `signo` is outside `1..=64`.
    /// - Standard signals (`1..=31`) coalesce: if already pending, the first
    ///   `SigInfo` is kept and `Ok(false)` is returned.
    /// - Real-time signals (`32..=64`) queue every instance up to `limit`,
    ///   returning `Err(EAGAIN)` when `self.len() >= self.limit`.
    /// - `SIGKILL` and `SIGSTOP` always bypass the pending limit so a thread
    ///   can always be killed or stopped.
    ///
    /// Returns `Ok(true)` when a new entry was added, `Ok(false)` when a
    /// standard signal coalesced into an already-pending entry.
    pub fn push(&mut self, signo: u32, mut info: SigInfo) -> Result<bool, i64> {
        if signo == 0 || signo > NSIG {
            return Err(EINVAL);
        }
        // Keep si_signo consistent with signo if caller left it zeroed.
        if u32::from_le_bytes(info[0..4].try_into().unwrap()) == 0 {
            info[0..4].copy_from_slice(&signo.to_le_bytes());
        }
        let idx = (signo - 1) as usize;
        let mask_bit = bit(signo);

        if signo < SIGRTMIN && (self.pending & mask_bit) != 0 {
            // Standard signal already pending: coalesce and keep first siginfo.
            return Ok(false);
        }

        let unblockable = signo == sig::SIGKILL || signo == sig::SIGSTOP;
        if !unblockable && self.len >= self.limit {
            return Err(EAGAIN);
        }

        self.slots[idx].push_back(info);
        self.pending |= mask_bit;
        self.len += 1;
        Ok(true)
    }

    /// Dequeues the next deliverable signal allowed by `blocked_mask`.
    ///
    /// Bits set in `blocked_mask` are blocked, except `SIGKILL` and `SIGSTOP`
    /// which are never blockable. Order: lowest standard signal (`1..=31`)
    /// first, then real-time signals (`32..=64`) in ascending number order
    /// (FIFO within each real-time signal).
    pub fn take(&mut self, blocked_mask: u64) -> Option<QueuedSignal> {
        let allowed = !blocked_mask | UNBLOCKABLE;
        self.take_from_allowed(allowed)
    }

    /// Dequeues the next pending signal whose bit is set in `accept_mask`
    /// (used by [`crate::signalfd::SignalFd`]; `SIGKILL`/`SIGSTOP` are never
    /// matched when stripped by the caller).
    pub fn take_matching(&mut self, accept_mask: u64) -> Option<QueuedSignal> {
        self.take_from_allowed(accept_mask)
    }

    fn take_from_allowed(&mut self, allowed: u64) -> Option<QueuedSignal> {
        let ready = self.pending & allowed;
        if ready == 0 {
            return None;
        }
        // Trailing zeros picks the lowest set bit: 0..30 (standard 1..=31)
        // strictly before 31..63 (real-time 32..=64), in ascending order.
        let idx = ready.trailing_zeros() as usize;
        let signo = (idx as u32) + 1;
        let info = self.slots[idx].pop_front()?;
        self.len -= 1;
        if self.slots[idx].is_empty() {
            self.pending &= !bit(signo);
        }
        Some(QueuedSignal { signo, info })
    }

    /// Discards all pending instances of `signo` (e.g. when its disposition is
    /// set to `SIG_IGN`). Returns the number of discarded instances.
    pub fn flush(&mut self, signo: u32) -> usize {
        if signo == 0 || signo > NSIG {
            return 0;
        }
        let idx = (signo - 1) as usize;
        let removed = self.slots[idx].len();
        if removed > 0 {
            self.slots[idx].clear();
            self.len -= removed;
            self.pending &= !bit(signo);
        }
        removed
    }

    /// Discards every pending signal in the queue.
    pub fn clear(&mut self) {
        for slot in &mut self.slots {
            slot.clear();
        }
        self.pending = 0;
        self.len = 0;
    }
}

/// Thread-safe [`SigQueue`] paired with a [`WaitQueue`] so [`crate::signalfd::SignalFd`]
/// instances can observe arrivals and wake blocked readers or `epoll`.
pub struct SharedSigQueue {
    inner: Mutex<SigQueue>,
    waitq: WaitQueue,
}

impl Default for SharedSigQueue {
    fn default() -> Self {
        Self::new(DEFAULT_SIGPENDING_LIMIT)
    }
}

impl SharedSigQueue {
    /// Creates a shared queue with the given `RLIMIT_SIGPENDING` limit.
    pub fn new(limit: usize) -> Self {
        Self {
            inner: Mutex::new(SigQueue::new(limit)),
            waitq: WaitQueue::new(),
        }
    }

    /// Convenience constructor returning an `Arc<Self>`.
    pub fn new_arc(limit: usize) -> Arc<Self> {
        Arc::new(Self::new(limit))
    }

    /// Returns the current pending bitmask.
    pub fn pending(&self) -> u64 {
        self.inner.lock().unwrap().pending()
    }

    /// Returns the total queued signal count.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    /// Returns `true` if no signals are queued.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().unwrap().is_empty()
    }

    /// Updates `RLIMIT_SIGPENDING`.
    pub fn set_limit(&self, limit: usize) {
        self.inner.lock().unwrap().set_limit(limit);
    }

    /// Enqueues a signal and notifies any attached waiters (outside the lock)
    /// when a new instance is added.
    pub fn push(&self, signo: u32, info: SigInfo) -> Result<bool, i64> {
        let added = self.inner.lock().unwrap().push(signo, info)?;
        if added {
            self.waitq.notify(EPOLLIN | EPOLLRDNORM);
        }
        Ok(added)
    }

    /// Dequeues the next signal not blocked by `blocked_mask`.
    pub fn take(&self, blocked_mask: u64) -> Option<QueuedSignal> {
        self.inner.lock().unwrap().take(blocked_mask)
    }

    /// Dequeues the next signal whose bit is set in `accept_mask`.
    pub fn take_matching(&self, accept_mask: u64) -> Option<QueuedSignal> {
        self.inner.lock().unwrap().take_matching(accept_mask)
    }

    /// Flushes all pending instances of `signo`.
    pub fn flush(&self, signo: u32) -> usize {
        self.inner.lock().unwrap().flush(signo)
    }

    /// Registers a waiter on signal arrivals.
    pub(crate) fn register_waiter(&self, cb: WaitCallback) -> Option<WaitKey> {
        self.waitq.register(EPOLLIN, false, cb)
    }

    /// Unregisters a previously registered arrival waiter.
    pub(crate) fn unregister_waiter(&self, key: WaitKey) {
        self.waitq.unregister(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::{SI_USER, siginfo, siginfo_sent};

    #[test]
    fn standard_signals_coalesce_and_keep_first_siginfo() {
        let mut q = SigQueue::new(16);
        let first = siginfo_sent(10, SI_USER, 100, 1000);
        let second = siginfo_sent(10, SI_USER, 200, 2000);

        assert_eq!(q.push(10, first), Ok(true));
        assert_eq!(q.push(10, second), Ok(false));
        assert_eq!(q.len(), 1);
        assert_eq!(q.pending(), bit(10));

        let got = q.take(0).unwrap();
        assert_eq!(got.signo, 10);
        assert_eq!(got.info, first);
        assert_eq!(q.pending(), 0);
        assert!(q.is_empty());
    }

    #[test]
    fn realtime_signals_queue_distinct_siginfo_and_respect_limit() {
        let mut q = SigQueue::new(3);
        let a = siginfo(34, -1, [1, 11, 0]);
        let b = siginfo(34, -1, [2, 22, 0]);
        let c = siginfo(35, -1, [3, 33, 0]);
        let d = siginfo(34, -1, [4, 44, 0]);

        assert_eq!(q.push(34, a), Ok(true));
        assert_eq!(q.push(34, b), Ok(true));
        assert_eq!(q.push(35, c), Ok(true));
        assert_eq!(q.push(34, d), Err(EAGAIN));
        assert_eq!(q.len(), 3);

        // SIGKILL still enqueues even at limit.
        let kill_info = siginfo_sent(sig::SIGKILL, SI_USER, 1, 0);
        assert_eq!(q.push(sig::SIGKILL, kill_info), Ok(true));

        // Delivery order: SIGKILL (9) first, then RT 34 (a, then b), then RT 35 (c).
        assert_eq!(q.take(0).unwrap().signo, sig::SIGKILL);
        assert_eq!(q.take(0).unwrap().info, a);
        assert_eq!(q.take(0).unwrap().info, b);
        assert_eq!(q.take(0).unwrap().info, c);
        assert!(q.take(0).is_none());
    }

    #[test]
    fn delivery_order_sigkill_unblockable_and_flush() {
        let mut q = SigQueue::new(16);
        q.push(40, siginfo_sent(40, -1, 1, 0)).unwrap();
        q.push(32, siginfo_sent(32, -1, 2, 0)).unwrap();
        q.push(15, siginfo_sent(15, SI_USER, 3, 0)).unwrap();
        q.push(2, siginfo_sent(2, SI_USER, 4, 0)).unwrap();
        q.push(sig::SIGKILL, siginfo_sent(sig::SIGKILL, SI_USER, 5, 0))
            .unwrap();
        q.push(sig::SIGSTOP, siginfo_sent(sig::SIGSTOP, SI_USER, 6, 0))
            .unwrap();

        // Even with every bit set in blocked_mask, SIGKILL (9) and SIGSTOP (19) come through.
        let all_blocked = u64::MAX;
        assert_eq!(q.take(all_blocked).unwrap().signo, sig::SIGKILL);
        assert_eq!(q.take(all_blocked).unwrap().signo, sig::SIGSTOP);
        assert!(q.take(all_blocked).is_none());

        // Flush signal 32; remaining order is 2, 15, 40.
        assert_eq!(q.flush(32), 1);
        assert_eq!(q.pending() & bit(32), 0);

        assert_eq!(q.take(0).unwrap().signo, 2);
        assert_eq!(q.take(0).unwrap().signo, 15);
        assert_eq!(q.take(0).unwrap().signo, 40);
        assert!(q.is_empty());

        // Invalid signal numbers return EINVAL.
        assert_eq!(q.push(0, [0; 128]), Err(EINVAL));
        assert_eq!(q.push(65, [0; 128]), Err(EINVAL));
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral Linux futex table.
//!
//! Guest addresses are host addresses in Anzu's single-address-space runtime,
//! so waiters are keyed directly by the 4-byte-aligned address of the futex
//! word. Each waiter parks on its own [`Condvar`] so signal delivery can
//! interrupt a single blocked thread with `EINTR` without disturbing other
//! waiters on the same word.
//!
//! UAPI operation numbers, flags and `FUTEX_WAKE_OP` encodings follow bionic's
//! `libc/kernel/uapi/linux/futex.h`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anzu_abi::errno::{EAGAIN, EFAULT, EINTR, EINVAL, ENOSYS, ETIMEDOUT};

pub use anzu_abi::uapi::{
    FUTEX_BITSET_MATCH_ANY, FUTEX_CLOCK_REALTIME, FUTEX_CMP_REQUEUE, FUTEX_CMP_REQUEUE_PI,
    FUTEX_CMP_REQUEUE_PI_PRIVATE, FUTEX_CMP_REQUEUE_PRIVATE, FUTEX_FD, FUTEX_LOCK_PI,
    FUTEX_LOCK_PI_PRIVATE, FUTEX_LOCK_PI2, FUTEX_LOCK_PI2_PRIVATE, FUTEX_OP_ADD, FUTEX_OP_ANDN,
    FUTEX_OP_CMP_EQ, FUTEX_OP_CMP_GE, FUTEX_OP_CMP_GT, FUTEX_OP_CMP_LE, FUTEX_OP_CMP_LT,
    FUTEX_OP_CMP_NE, FUTEX_OP_OPARG_SHIFT, FUTEX_OP_OR, FUTEX_OP_SET, FUTEX_OP_XOR,
    FUTEX_PRIVATE_FLAG, FUTEX_REQUEUE, FUTEX_REQUEUE_PRIVATE, FUTEX_TRYLOCK_PI,
    FUTEX_TRYLOCK_PI_PRIVATE, FUTEX_UNLOCK_PI, FUTEX_UNLOCK_PI_PRIVATE, FUTEX_WAIT,
    FUTEX_WAIT_BITSET, FUTEX_WAIT_BITSET_PRIVATE, FUTEX_WAIT_PRIVATE, FUTEX_WAIT_REQUEUE_PI,
    FUTEX_WAIT_REQUEUE_PI_PRIVATE, FUTEX_WAKE, FUTEX_WAKE_BITSET, FUTEX_WAKE_BITSET_PRIVATE,
    FUTEX_WAKE_OP, FUTEX_WAKE_OP_PRIVATE, FUTEX_WAKE_PRIVATE,
};

/// Mask selecting the base futex command (the generated `anzu_abi::uapi::FUTEX_CMD_MASK`
/// is typed `i32`).
pub const FUTEX_CMD_MASK: u32 = anzu_abi::uapi::FUTEX_CMD_MASK as u32;

/// Encodes `val3` for `FUTEX_WAKE_OP`, matching bionic's `FUTEX_OP` macro.
pub const fn futex_op(op: u32, oparg: i32, cmp: u32, cmparg: i32) -> u32 {
    ((op & 0xf) << 28)
        | ((cmp & 0xf) << 24)
        | (((oparg as u32) & 0xfff) << 12)
        | ((cmparg as u32) & 0xfff)
}

const NANOS_PER_SEC: i64 = 1_000_000_000;
const NUM_BUCKETS: usize = 64;

/// A Linux `struct timespec` as passed to `futex(2)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl Timespec {
    /// Validates the `timespec` as Linux does (`tv_sec >= 0` and
    /// `0 <= tv_nsec < 1_000_000_000`) and converts it to a [`Duration`].
    pub fn to_duration(self) -> Result<Duration, i64> {
        if self.tv_sec < 0 || !(0..NANOS_PER_SEC).contains(&self.tv_nsec) {
            return Err(EINVAL);
        }
        Ok(Duration::new(self.tv_sec as u64, self.tv_nsec as u32))
    }

    /// Validates the `timespec` and converts it to an absolute realtime
    /// [`SystemTime`] (`UNIX_EPOCH + self`), returning `Ok(None)` if the
    /// timestamp lies beyond the representable range of [`SystemTime`].
    pub fn to_realtime(self) -> Result<Option<SystemTime>, i64> {
        let dur = self.to_duration()?;
        Ok(UNIX_EPOCH.checked_add(dur))
    }
}

/// An absolute timeout deadline for `FUTEX_WAIT_BITSET`.
#[derive(Clone, Copy, Debug)]
pub enum Deadline {
    /// Absolute instant on the monotonic clock (default for `FUTEX_WAIT_BITSET`).
    Monotonic(Instant),
    /// Absolute timestamp on the wall clock (`FUTEX_CLOCK_REALTIME`).
    Realtime(SystemTime),
}

impl Deadline {
    fn remaining(self) -> Option<Duration> {
        match self {
            Deadline::Monotonic(inst) => inst.checked_duration_since(Instant::now()),
            Deadline::Realtime(sys) => sys.duration_since(SystemTime::now()).ok(),
        }
    }
}

/// The fourth argument to [`FutexTable::futex`]: a timeout/deadline for wait
/// operations, or `val2` for requeue and `FUTEX_WAKE_OP`.
#[derive(Clone, Copy, Debug, Default)]
pub enum FutexArg4 {
    /// Null timeout / zero `val2`.
    #[default]
    None,
    /// Relative `timespec` timeout for `FUTEX_WAIT`.
    Relative(Timespec),
    /// Absolute deadline for `FUTEX_WAIT_BITSET`.
    Absolute(Deadline),
    /// Absolute `CLOCK_REALTIME` `timespec` for `FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME`.
    RealtimeTimespec(Timespec),
    /// Integer count `val2` for `FUTEX_REQUEUE`, `FUTEX_CMP_REQUEUE`, and `FUTEX_WAKE_OP`.
    Count(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitStatus {
    Waiting,
    Woken,
    Interrupted,
    TimedOut,
}

struct WaiterState {
    status: WaitStatus,
    bitset: u32,
}

struct WaiterInner {
    state: Mutex<WaiterState>,
    cvar: Condvar,
    /// Guest address of the queue currently holding this waiter, or `0` if not
    /// queued. Updated under the bucket lock(s) on enqueue, requeue, wake, and
    /// removal.
    current_addr: AtomicUsize,
}

/// Handle for a single futex wait operation, allowing signal delivery on
/// another thread to wake that specific waiter with `EINTR`.
///
/// Each wait call should use a fresh `FutexWaiter`. Cloning the handle refers
/// to the same underlying waiter so one clone can be stored for signal delivery
/// while the waiting thread blocks on it.
#[derive(Clone)]
pub struct FutexWaiter {
    inner: Arc<WaiterInner>,
}

impl Default for FutexWaiter {
    fn default() -> Self {
        Self::new()
    }
}

impl FutexWaiter {
    /// Creates a new unqueued waiter handle.
    pub fn new() -> Self {
        FutexWaiter {
            inner: Arc::new(WaiterInner {
                state: Mutex::new(WaiterState {
                    status: WaitStatus::Waiting,
                    bitset: FUTEX_BITSET_MATCH_ANY,
                }),
                cvar: Condvar::new(),
                current_addr: AtomicUsize::new(0),
            }),
        }
    }

    /// Marks this waiter as interrupted and wakes it so its wait returns
    /// `Err(EINTR)`.
    ///
    /// Returns `true` if the waiter transitioned from waiting to interrupted,
    /// or `false` if it was already woken, timed out, or interrupted.
    pub fn interrupt(&self) -> bool {
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.status == WaitStatus::Waiting {
            st.status = WaitStatus::Interrupted;
            drop(st);
            self.inner.cvar.notify_one();
            true
        } else {
            false
        }
    }

    /// Returns whether this waiter has been interrupted.
    pub fn is_interrupted(&self) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status
            == WaitStatus::Interrupted
    }
}

#[derive(Default)]
struct Bucket {
    queues: HashMap<usize, VecDeque<Arc<WaiterInner>>>,
}

enum BucketPair<'a> {
    Same(MutexGuard<'a, Bucket>),
    Different {
        first: MutexGuard<'a, Bucket>,
        second: MutexGuard<'a, Bucket>,
        swapped: bool,
    },
}

impl BucketPair<'_> {
    fn first_mut(&mut self) -> &mut Bucket {
        match self {
            BucketPair::Same(g) => g,
            BucketPair::Different {
                first,
                second,
                swapped,
            } => {
                if *swapped {
                    second
                } else {
                    first
                }
            }
        }
    }

    fn second_mut(&mut self) -> &mut Bucket {
        match self {
            BucketPair::Same(g) => g,
            BucketPair::Different {
                first,
                second,
                swapped,
            } => {
                if *swapped {
                    first
                } else {
                    second
                }
            }
        }
    }
}

/// Decoded `FUTEX_WAKE_OP` `val3` argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WakeOp {
    op: u32,
    operand: u32,
    cmp: u32,
    cmparg: i32,
}

impl WakeOp {
    fn decode(encoded: u32) -> Result<Self, i64> {
        let raw_op = (encoded >> 28) & 0xf;
        let cmp = (encoded >> 24) & 0xf;
        let op_shift = (raw_op & FUTEX_OP_OPARG_SHIFT) != 0;
        let op = raw_op & !FUTEX_OP_OPARG_SHIFT;

        if op > FUTEX_OP_XOR || cmp > FUTEX_OP_CMP_GE {
            return Err(ENOSYS);
        }

        // 12-bit signed fields in bits [23:12] and [11:0].
        let raw_oparg = ((encoded << 8) as i32) >> 20;
        let cmparg = ((encoded << 20) as i32) >> 20;

        let operand = if op_shift {
            1u32.wrapping_shl(raw_oparg as u32)
        } else {
            raw_oparg as u32
        };

        Ok(WakeOp {
            op,
            operand,
            cmp,
            cmparg,
        })
    }

    fn apply(&self, old: u32) -> u32 {
        match self.op {
            FUTEX_OP_SET => self.operand,
            FUTEX_OP_ADD => old.wrapping_add(self.operand),
            FUTEX_OP_OR => old | self.operand,
            FUTEX_OP_ANDN => old & !self.operand,
            FUTEX_OP_XOR => old ^ self.operand,
            _ => unreachable!(),
        }
    }

    fn compare(&self, old: u32) -> bool {
        let old = old as i32;
        match self.cmp {
            FUTEX_OP_CMP_EQ => old == self.cmparg,
            FUTEX_OP_CMP_NE => old != self.cmparg,
            FUTEX_OP_CMP_LT => old < self.cmparg,
            FUTEX_OP_CMP_LE => old <= self.cmparg,
            FUTEX_OP_CMP_GT => old > self.cmparg,
            FUTEX_OP_CMP_GE => old >= self.cmparg,
            _ => unreachable!(),
        }
    }
}

/// Host-neutral futex wait table keyed by guest futex-word address.
///
/// Lock hierarchy (strictly acyclic):
/// 1. Sharded bucket mutexes, acquired in ascending bucket-index order when an
///    operation touches two addresses (`requeue`, `cmp_requeue`, `wake_op`).
/// 2. Per-waiter state mutex (`WaiterInner::state`), never acquiring a bucket
///    mutex while held.
pub struct FutexTable {
    buckets: [Mutex<Bucket>; NUM_BUCKETS],
}

impl Default for FutexTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FutexTable {
    /// Creates an empty futex table.
    pub fn new() -> Self {
        FutexTable {
            buckets: std::array::from_fn(|_| Mutex::new(Bucket::default())),
        }
    }

    fn bucket_index(addr: usize) -> usize {
        // Futex addresses are 4-byte aligned; mix above the low 2 zero bits.
        let mixed = (addr >> 2).wrapping_mul(0x9e37_79b9_7f4a_7c15_u64 as usize);
        (mixed ^ (mixed >> 16)) & (NUM_BUCKETS - 1)
    }

    fn lock_bucket(&self, addr: usize) -> MutexGuard<'_, Bucket> {
        self.buckets[Self::bucket_index(addr)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn lock_two_buckets(&self, addr1: usize, addr2: usize) -> BucketPair<'_> {
        let i1 = Self::bucket_index(addr1);
        let i2 = Self::bucket_index(addr2);
        if i1 == i2 {
            BucketPair::Same(self.buckets[i1].lock().unwrap_or_else(|e| e.into_inner()))
        } else if i1 < i2 {
            let first = self.buckets[i1].lock().unwrap_or_else(|e| e.into_inner());
            let second = self.buckets[i2].lock().unwrap_or_else(|e| e.into_inner());
            BucketPair::Different {
                first,
                second,
                swapped: false,
            }
        } else {
            let first = self.buckets[i2].lock().unwrap_or_else(|e| e.into_inner());
            let second = self.buckets[i1].lock().unwrap_or_else(|e| e.into_inner());
            BucketPair::Different {
                first,
                second,
                swapped: true,
            }
        }
    }

    fn validate_addr(addr: usize) -> Result<(), i64> {
        if addr & 3 != 0 {
            return Err(EINVAL);
        }
        if addr == 0 {
            return Err(EFAULT);
        }
        Ok(())
    }

    /// Blocks until woken, timed out, or interrupted, provided `*word == expected`.
    ///
    /// Implements `FUTEX_WAIT` semantics (relative timeout, matching any bitset).
    pub fn wait(
        &self,
        word: &AtomicU32,
        expected: u32,
        timeout: Option<Duration>,
        waiter: Option<&FutexWaiter>,
    ) -> Result<(), i64> {
        let deadline =
            timeout.and_then(|dur| Instant::now().checked_add(dur).map(Deadline::Monotonic));
        let zero_timeout = timeout.is_some_and(|d| d.is_zero());
        self.wait_inner(
            word,
            expected,
            deadline,
            zero_timeout,
            FUTEX_BITSET_MATCH_ANY,
            waiter,
        )
    }

    /// Blocks until woken by a matching bitset, timed out at `deadline`, or
    /// interrupted, provided `*word == expected`.
    ///
    /// Implements `FUTEX_WAIT_BITSET` semantics (absolute deadline). Returns
    /// `Err(EINVAL)` if `bitset == 0`.
    pub fn wait_bitset(
        &self,
        word: &AtomicU32,
        expected: u32,
        deadline: Option<Deadline>,
        bitset: u32,
        waiter: Option<&FutexWaiter>,
    ) -> Result<(), i64> {
        if bitset == 0 {
            return Err(EINVAL);
        }
        self.wait_inner(word, expected, deadline, false, bitset, waiter)
    }

    fn wait_inner(
        &self,
        word: &AtomicU32,
        expected: u32,
        deadline: Option<Deadline>,
        zero_timeout: bool,
        bitset: u32,
        waiter: Option<&FutexWaiter>,
    ) -> Result<(), i64> {
        let addr = (word as *const AtomicU32).addr();
        let owned;
        let handle = match waiter {
            Some(w) => w,
            None => {
                owned = FutexWaiter::new();
                &owned
            }
        };

        // Atomically check `*word == expected` and enqueue while holding the
        // bucket lock so a concurrent waker cannot slip between check and sleep.
        {
            let mut bucket = self.lock_bucket(addr);
            if word.load(Ordering::SeqCst) != expected {
                return Err(EAGAIN);
            }

            {
                let mut st = handle.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.status == WaitStatus::Interrupted {
                    return Err(EINTR);
                }
                if zero_timeout
                    || deadline.is_some_and(|d| d.remaining().is_none_or(|r| r.is_zero()))
                {
                    st.status = WaitStatus::TimedOut;
                    return Err(ETIMEDOUT);
                }
                st.status = WaitStatus::Waiting;
                st.bitset = bitset;
            }

            handle.inner.current_addr.store(addr, Ordering::Release);
            bucket
                .queues
                .entry(addr)
                .or_default()
                .push_back(Arc::clone(&handle.inner));
        }

        // Park on this waiter's own Condvar until woken, interrupted, or deadline.
        let outcome = {
            let mut st = handle.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                match st.status {
                    WaitStatus::Woken => break Ok(()),
                    WaitStatus::Interrupted => break Err(EINTR),
                    WaitStatus::TimedOut => break Err(ETIMEDOUT),
                    WaitStatus::Waiting => {}
                }

                match deadline {
                    None => {
                        st = handle
                            .inner
                            .cvar
                            .wait(st)
                            .unwrap_or_else(|e| e.into_inner());
                    }
                    Some(dl) => {
                        let Some(rem) = dl.remaining() else {
                            st.status = WaitStatus::TimedOut;
                            break Err(ETIMEDOUT);
                        };
                        if rem.is_zero() {
                            st.status = WaitStatus::TimedOut;
                            break Err(ETIMEDOUT);
                        }
                        let (guard, wait_res) = handle
                            .inner
                            .cvar
                            .wait_timeout(st, rem)
                            .unwrap_or_else(|e| e.into_inner());
                        st = guard;
                        // Re-check status before deciding on timeout so a
                        // concurrent wake or interrupt is never lost.
                        if st.status == WaitStatus::Waiting
                            && wait_res.timed_out()
                            && dl.remaining().is_none_or(|r| r.is_zero())
                        {
                            st.status = WaitStatus::TimedOut;
                            break Err(ETIMEDOUT);
                        }
                    }
                }
            }
        };

        if outcome.is_err() {
            self.remove_waiter(&handle.inner);
        }

        outcome
    }

    /// Wakes at most `max_wake` waiters queued on `word`.
    pub fn wake(&self, word: &AtomicU32, max_wake: usize) -> usize {
        let addr = (word as *const AtomicU32).addr();
        self.wake_addr(addr, max_wake, FUTEX_BITSET_MATCH_ANY)
    }

    /// Wakes at most `max_wake` waiters queued on `word` whose bitset overlaps
    /// `bitset`. Returns `Err(EINVAL)` if `bitset == 0`.
    pub fn wake_bitset(
        &self,
        word: &AtomicU32,
        max_wake: usize,
        bitset: u32,
    ) -> Result<usize, i64> {
        if bitset == 0 {
            return Err(EINVAL);
        }
        let addr = (word as *const AtomicU32).addr();
        Ok(self.wake_addr(addr, max_wake, bitset))
    }

    fn wake_addr(&self, addr: usize, max_wake: usize, bitset: u32) -> usize {
        if max_wake == 0 {
            return 0;
        }
        let mut to_notify = Vec::new();
        {
            let mut bucket = self.lock_bucket(addr);
            wake_in_bucket(&mut bucket, addr, max_wake, bitset, &mut to_notify);
        }
        let woken = to_notify.len();
        for w in to_notify {
            w.cvar.notify_one();
        }
        woken
    }

    /// Wakes up to `max_wake` waiters on `word` and requeues up to `max_requeue`
    /// remaining waiters from `word` to `word2`.
    ///
    /// Matches Linux `FUTEX_REQUEUE`: returns the number of waiters woken plus
    /// the number moved (`kernel/futex/requeue.c:597-680`).
    pub fn requeue(
        &self,
        word: &AtomicU32,
        max_wake: usize,
        max_requeue: usize,
        word2: &AtomicU32,
    ) -> usize {
        let addr1 = (word as *const AtomicU32).addr();
        let addr2 = (word2 as *const AtomicU32).addr();
        let (woken, requeued) = self
            .requeue_addrs(addr1, max_wake, max_requeue, addr2, None)
            .unwrap();
        woken + requeued
    }

    /// Checks `*word == expected`; if equal, wakes up to `max_wake` waiters on
    /// `word` and requeues up to `max_requeue` remaining waiters to `word2`.
    ///
    /// Matches Linux `FUTEX_CMP_REQUEUE`: returns `Err(EAGAIN)` on mismatch, or
    /// `Ok(woken + requeued)` on success.
    pub fn cmp_requeue(
        &self,
        word: &AtomicU32,
        max_wake: usize,
        max_requeue: usize,
        word2: &AtomicU32,
        expected: u32,
    ) -> Result<usize, i64> {
        let addr1 = (word as *const AtomicU32).addr();
        let addr2 = (word2 as *const AtomicU32).addr();
        let (woken, requeued) =
            self.requeue_addrs(addr1, max_wake, max_requeue, addr2, Some((word, expected)))?;
        Ok(woken + requeued)
    }

    fn requeue_addrs(
        &self,
        addr1: usize,
        max_wake: usize,
        max_requeue: usize,
        addr2: usize,
        cmp: Option<(&AtomicU32, u32)>,
    ) -> Result<(usize, usize), i64> {
        let mut to_notify = Vec::new();
        let requeued;

        {
            let mut pair = self.lock_two_buckets(addr1, addr2);
            if let Some((word, expected)) = cmp
                && word.load(Ordering::SeqCst) != expected
            {
                return Err(EAGAIN);
            }

            let mut to_requeue = Vec::new();
            {
                let b1 = pair.first_mut();
                if let Some(queue) = b1.queues.get_mut(&addr1) {
                    let mut remaining = VecDeque::with_capacity(queue.len());
                    while let Some(entry) = queue.pop_front() {
                        if to_notify.len() == max_wake && to_requeue.len() == max_requeue {
                            remaining.push_back(entry);
                            remaining.append(queue);
                            break;
                        }
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.status != WaitStatus::Waiting {
                            // Dead (interrupted or timed out): drop without counting.
                            entry.current_addr.store(0, Ordering::Release);
                            continue;
                        }
                        if to_notify.len() < max_wake {
                            st.status = WaitStatus::Woken;
                            entry.current_addr.store(0, Ordering::Release);
                            drop(st);
                            to_notify.push(entry);
                        } else {
                            // Requeue: preserve the waiter's bitset and update its queue address.
                            entry.current_addr.store(addr2, Ordering::Release);
                            drop(st);
                            to_requeue.push(entry);
                        }
                    }
                    if remaining.is_empty() {
                        b1.queues.remove(&addr1);
                    } else {
                        *queue = remaining;
                    }
                }
            }

            requeued = to_requeue.len();
            if !to_requeue.is_empty() {
                let b2 = pair.second_mut();
                let dst = b2.queues.entry(addr2).or_default();
                dst.extend(to_requeue);
            }
        }

        let woken = to_notify.len();
        for w in to_notify {
            w.cvar.notify_one();
        }
        Ok((woken, requeued))
    }

    /// Atomically modifies `*word2` according to `encoded_op`, wakes up to
    /// `max_wake` waiters on `word`, and if the previous value of `*word2`
    /// satisfies the encoded comparison, wakes up to `max_wake2` waiters on
    /// `word2`.
    ///
    /// Matches Linux `FUTEX_WAKE_OP`: returns the total number of waiters woken
    /// across both addresses.
    pub fn wake_op(
        &self,
        word: &AtomicU32,
        max_wake: usize,
        max_wake2: usize,
        word2: &AtomicU32,
        encoded_op: u32,
    ) -> Result<usize, i64> {
        let addr1 = (word as *const AtomicU32).addr();
        let addr2 = (word2 as *const AtomicU32).addr();
        self.wake_op_addrs(addr1, max_wake, max_wake2, addr2, word2, encoded_op)
    }

    fn wake_op_addrs(
        &self,
        addr1: usize,
        max_wake: usize,
        max_wake2: usize,
        addr2: usize,
        word2: &AtomicU32,
        encoded_op: u32,
    ) -> Result<usize, i64> {
        let op = WakeOp::decode(encoded_op)?;
        let mut to_notify = Vec::new();

        {
            let mut pair = self.lock_two_buckets(addr1, addr2);
            let old = word2
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(op.apply(v)))
                .unwrap();

            if max_wake > 0 {
                wake_in_bucket(
                    pair.first_mut(),
                    addr1,
                    max_wake,
                    FUTEX_BITSET_MATCH_ANY,
                    &mut to_notify,
                );
            }
            if op.compare(old) && max_wake2 > 0 {
                wake_in_bucket(
                    pair.second_mut(),
                    addr2,
                    max_wake2,
                    FUTEX_BITSET_MATCH_ANY,
                    &mut to_notify,
                );
            }
        }

        let woken = to_notify.len();
        for w in to_notify {
            w.cvar.notify_one();
        }
        Ok(woken)
    }

    /// Interrupts one specific waiter so its wait returns `Err(EINTR)`, and
    /// unlinks it from whichever queue it currently sits in.
    ///
    /// Returns `true` if the waiter was transitioned from waiting to
    /// interrupted.
    pub fn interrupt(&self, waiter: &FutexWaiter) -> bool {
        let transitioned = waiter.interrupt();
        if transitioned {
            self.remove_waiter(&waiter.inner);
        }
        transitioned
    }

    /// `futex_waitv(2)` is not implemented and returns `ENOSYS`.
    pub fn waitv(&self) -> Result<usize, i64> {
        Err(ENOSYS)
    }

    /// Dispatches a raw Linux `futex(2)` call on guest addresses.
    ///
    /// `FUTEX_PRIVATE_FLAG` is accepted on all supported operations.
    /// `FUTEX_CLOCK_REALTIME` is accepted on `FUTEX_WAIT` and
    /// `FUTEX_WAIT_BITSET` and returns `ENOSYS` on other operations. PI futex
    /// commands return `ENOSYS`.
    ///
    /// # Safety
    /// Whenever `uaddr` (or `uaddr2` for `FUTEX_WAKE_OP`) is non-null,
    /// 4-byte aligned, and read or written by the requested command, it must
    /// point to a live, properly aligned `u32` readable (and for
    /// `FUTEX_WAKE_OP`'s `uaddr2`, writable) for the duration of the atomic
    /// memory access.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn futex(
        &self,
        uaddr: usize,
        op: u32,
        val: u32,
        arg4: FutexArg4,
        uaddr2: usize,
        val3: u32,
        waiter: Option<&FutexWaiter>,
    ) -> Result<usize, i64> {
        let cmd = op & FUTEX_CMD_MASK;
        let realtime = (op & FUTEX_CLOCK_REALTIME) != 0;

        if realtime && !matches!(cmd, FUTEX_WAIT | FUTEX_WAIT_BITSET) {
            return Err(ENOSYS);
        }

        match cmd {
            FUTEX_WAIT => {
                Self::validate_addr(uaddr)?;
                let timeout = match arg4 {
                    FutexArg4::None => None,
                    FutexArg4::Relative(ts) => Some(ts.to_duration()?),
                    _ => return Err(EINVAL),
                };
                // SAFETY: `uaddr` is non-null, 4-byte aligned, and guaranteed
                // readable for the atomic load by the caller's contract.
                let word = unsafe { &*(uaddr as *const AtomicU32) };
                self.wait(word, val, timeout, waiter)?;
                Ok(0)
            }
            FUTEX_WAKE => {
                Self::validate_addr(uaddr)?;
                Ok(self.wake_addr(uaddr, val as usize, FUTEX_BITSET_MATCH_ANY))
            }
            FUTEX_WAIT_BITSET => {
                Self::validate_addr(uaddr)?;
                if val3 == 0 {
                    return Err(EINVAL);
                }
                let deadline = match arg4 {
                    FutexArg4::None => None,
                    FutexArg4::Absolute(dl) => Some(dl),
                    FutexArg4::RealtimeTimespec(ts) if realtime => {
                        ts.to_realtime()?.map(Deadline::Realtime)
                    }
                    _ => return Err(EINVAL),
                };
                // SAFETY: `uaddr` is non-null, 4-byte aligned, and guaranteed
                // readable for the atomic load by the caller's contract.
                let word = unsafe { &*(uaddr as *const AtomicU32) };
                self.wait_bitset(word, val, deadline, val3, waiter)?;
                Ok(0)
            }
            FUTEX_WAKE_BITSET => {
                Self::validate_addr(uaddr)?;
                if val3 == 0 {
                    return Err(EINVAL);
                }
                Ok(self.wake_addr(uaddr, val as usize, val3))
            }
            FUTEX_REQUEUE => {
                Self::validate_addr(uaddr)?;
                Self::validate_addr(uaddr2)?;
                let val2 = match arg4 {
                    FutexArg4::None => 0,
                    FutexArg4::Count(n) => n,
                    _ => return Err(EINVAL),
                };
                if (val as i32) < 0 || (val2 as i32) < 0 {
                    return Err(EINVAL);
                }
                // Linux futex_requeue() returns woken plus moved waiters.
                let (woken, requeued) =
                    self.requeue_addrs(uaddr, val as usize, val2 as usize, uaddr2, None)?;
                Ok(woken + requeued)
            }
            FUTEX_CMP_REQUEUE => {
                Self::validate_addr(uaddr)?;
                Self::validate_addr(uaddr2)?;
                let val2 = match arg4 {
                    FutexArg4::None => 0,
                    FutexArg4::Count(n) => n,
                    _ => return Err(EINVAL),
                };
                if (val as i32) < 0 || (val2 as i32) < 0 {
                    return Err(EINVAL);
                }
                // SAFETY: `uaddr` is non-null, 4-byte aligned, and guaranteed
                // readable for the atomic load by the caller's contract.
                let word = unsafe { &*(uaddr as *const AtomicU32) };
                let (woken, requeued) = self.requeue_addrs(
                    uaddr,
                    val as usize,
                    val2 as usize,
                    uaddr2,
                    Some((word, val3)),
                )?;
                Ok(woken + requeued)
            }
            FUTEX_WAKE_OP => {
                Self::validate_addr(uaddr)?;
                Self::validate_addr(uaddr2)?;
                let val2 = match arg4 {
                    FutexArg4::None => 0,
                    FutexArg4::Count(n) => n,
                    _ => return Err(EINVAL),
                };
                // SAFETY: `uaddr2` is non-null, 4-byte aligned, and guaranteed
                // readable and writable for the atomic RMW by the caller's contract.
                let word2 = unsafe { &*(uaddr2 as *const AtomicU32) };
                self.wake_op_addrs(uaddr, val as usize, val2 as usize, uaddr2, word2, val3)
            }
            FUTEX_FD
            | FUTEX_LOCK_PI
            | FUTEX_UNLOCK_PI
            | FUTEX_TRYLOCK_PI
            | FUTEX_WAIT_REQUEUE_PI
            | FUTEX_CMP_REQUEUE_PI
            | FUTEX_LOCK_PI2 => Err(ENOSYS),
            _ => Err(ENOSYS),
        }
    }

    fn remove_waiter(&self, inner: &Arc<WaiterInner>) {
        loop {
            let addr = inner.current_addr.load(Ordering::Acquire);
            if addr == 0 {
                return;
            }
            let mut bucket = self.lock_bucket(addr);
            if inner.current_addr.load(Ordering::Acquire) != addr {
                // Requeued to another bucket before we acquired this lock; retry.
                continue;
            }
            if let Some(queue) = bucket.queues.get_mut(&addr) {
                if let Some(pos) = queue.iter().position(|w| Arc::ptr_eq(w, inner)) {
                    queue.remove(pos);
                }
                if queue.is_empty() {
                    bucket.queues.remove(&addr);
                }
            }
            inner.current_addr.store(0, Ordering::Release);
            return;
        }
    }

    /// Number of waiters currently queued across the table.
    #[cfg(test)]
    fn queued_waiters(&self) -> usize {
        self.buckets
            .iter()
            .map(|b| {
                b.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .queues
                    .values()
                    .map(VecDeque::len)
                    .sum::<usize>()
            })
            .sum()
    }

    /// Number of waiters currently queued on `word`.
    #[cfg(test)]
    fn queued_on(&self, word: &AtomicU32) -> usize {
        let addr = (word as *const AtomicU32).addr();
        self.lock_bucket(addr)
            .queues
            .get(&addr)
            .map_or(0, VecDeque::len)
    }
}

fn wake_in_bucket(
    bucket: &mut Bucket,
    addr: usize,
    max_wake: usize,
    bitset: u32,
    to_notify: &mut Vec<Arc<WaiterInner>>,
) {
    let Some(queue) = bucket.queues.get_mut(&addr) else {
        return;
    };

    let mut woken = 0usize;
    let mut kept = VecDeque::with_capacity(queue.len());

    while let Some(entry) = queue.pop_front() {
        if woken == max_wake {
            kept.push_back(entry);
            kept.append(queue);
            break;
        }
        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.status != WaitStatus::Waiting {
            // Already timed out or interrupted; discard without counting.
            entry.current_addr.store(0, Ordering::Release);
            continue;
        }
        if (st.bitset & bitset) != 0 {
            st.status = WaitStatus::Woken;
            entry.current_addr.store(0, Ordering::Release);
            drop(st);
            to_notify.push(entry);
            woken += 1;
        } else {
            drop(st);
            kept.push_back(entry);
        }
    }

    if kept.is_empty() {
        bucket.queues.remove(&addr);
    } else {
        *queue = kept;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    fn wait_until_queued(table: &FutexTable, word: &AtomicU32, expected: usize) {
        let limit = Instant::now() + Duration::from_secs(5);
        while table.queued_on(word) < expected {
            assert!(
                Instant::now() < limit,
                "timed out waiting for {expected} waiters (have {})",
                table.queued_on(word)
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn wait_eagain_on_changed_value() {
        let table = FutexTable::new();
        let word = AtomicU32::new(7);
        assert_eq!(table.wait(&word, 0, None, None), Err(EAGAIN));
        assert_eq!(
            table.wait_bitset(&word, 0, None, FUTEX_BITSET_MATCH_ANY, None),
            Err(EAGAIN)
        );
        // Even with a zero timeout, a mismatched value returns EAGAIN, not ETIMEDOUT.
        assert_eq!(
            table.wait(&word, 0, Some(Duration::ZERO), None),
            Err(EAGAIN)
        );
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn wait_and_wake_single_and_multiple() {
        let table = Arc::new(FutexTable::new());
        let word = Arc::new(AtomicU32::new(0));

        // Waking with no waiters returns 0.
        assert_eq!(table.wake(&word, 1), 0);

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let t = Arc::clone(&table);
                let w = Arc::clone(&word);
                thread::spawn(move || t.wait(&w, 0, None, None))
            })
            .collect();

        wait_until_queued(&table, &word, 4);
        assert_eq!(table.wake(&word, 0), 0);
        assert_eq!(table.queued_on(&word), 4);

        assert_eq!(table.wake(&word, 1), 1);
        assert_eq!(table.queued_on(&word), 3);

        assert_eq!(table.wake(&word, 2), 2);
        assert_eq!(table.queued_on(&word), 1);

        assert_eq!(table.wake(&word, usize::MAX), 1);
        assert_eq!(table.queued_on(&word), 0);

        for h in handles {
            assert_eq!(h.join().unwrap(), Ok(()));
        }
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn timeouts_relative_and_absolute() {
        let table = FutexTable::new();
        let word = AtomicU32::new(42);

        // Immediate zero timeout on matching word.
        assert_eq!(
            table.wait(&word, 42, Some(Duration::ZERO), None),
            Err(ETIMEDOUT)
        );

        // Relative timeout.
        let start = Instant::now();
        assert_eq!(
            table.wait(&word, 42, Some(Duration::from_millis(25)), None),
            Err(ETIMEDOUT)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));

        // Absolute monotonic deadline in the past.
        let past_mono = Deadline::Monotonic(Instant::now() - Duration::from_millis(1));
        assert_eq!(
            table.wait_bitset(&word, 42, Some(past_mono), 1, None),
            Err(ETIMEDOUT)
        );

        // Absolute monotonic deadline in the future.
        let start = Instant::now();
        let future_mono = Deadline::Monotonic(start + Duration::from_millis(25));
        assert_eq!(
            table.wait_bitset(&word, 42, Some(future_mono), 1, None),
            Err(ETIMEDOUT)
        );
        assert!(start.elapsed() >= Duration::from_millis(20));

        // Absolute realtime deadline in the past and future.
        let past_rt = Deadline::Realtime(SystemTime::now() - Duration::from_secs(1));
        assert_eq!(
            table.wait_bitset(&word, 42, Some(past_rt), 1, None),
            Err(ETIMEDOUT)
        );

        let start = Instant::now();
        let future_rt = Deadline::Realtime(SystemTime::now() + Duration::from_millis(25));
        assert_eq!(
            table.wait_bitset(&word, 42, Some(future_rt), 1, None),
            Err(ETIMEDOUT)
        );
        assert!(start.elapsed() >= Duration::from_millis(15));

        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn bitset_matching_and_zero_bitset_einval() {
        let table = Arc::new(FutexTable::new());
        let word = Arc::new(AtomicU32::new(1));

        assert_eq!(table.wait_bitset(&word, 1, None, 0, None), Err(EINVAL));
        assert_eq!(table.wake_bitset(&word, 1, 0), Err(EINVAL));

        let masks = [0b0001u32, 0b0010, 0b0100, 0b0110];
        let mut handles = Vec::with_capacity(masks.len());
        for (i, mask) in masks.into_iter().enumerate() {
            let t = Arc::clone(&table);
            let w = Arc::clone(&word);
            handles.push(thread::spawn(move || {
                t.wait_bitset(&w, 1, None, mask, None)
            }));
            wait_until_queued(&table, &word, i + 1);
        }

        // Disjoint mask wakes nobody.
        assert_eq!(table.wake_bitset(&word, 10, 0b1000), Ok(0));
        assert_eq!(table.queued_on(&word), 4);

        // Mask 0b0010 matches waiters 1 (0b0010) and 3 (0b0110); FIFO wakes waiter 1 first.
        assert_eq!(table.wake_bitset(&word, 1, 0b0010), Ok(1));
        assert_eq!(table.queued_on(&word), 3);

        // Mask 0b0100 now matches both remaining waiters 2 (0b0100) and 3 (0b0110).
        assert_eq!(table.wake_bitset(&word, 10, 0b0100), Ok(2));
        assert_eq!(table.queued_on(&word), 1);

        // Remaining waiter has mask 0b0001.
        assert_eq!(table.wake_bitset(&word, 10, 0b0001), Ok(1));
        assert_eq!(table.queued_on(&word), 0);

        for h in handles {
            assert_eq!(h.join().unwrap(), Ok(()));
        }
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn requeue_and_cmp_requeue() {
        let table = Arc::new(FutexTable::new());
        let src = Arc::new(AtomicU32::new(10));
        let dst = Arc::new(AtomicU32::new(20));

        // 4 waiters on src with distinct bitsets.
        let handles: Vec<_> = (0..4u32)
            .map(|i| {
                let t = Arc::clone(&table);
                let s = Arc::clone(&src);
                thread::spawn(move || t.wait_bitset(&s, 10, None, 1 << i, None))
            })
            .collect();

        wait_until_queued(&table, &src, 4);

        // cmp_requeue fails with EAGAIN when expected does not match, leaving all waiters on src.
        assert_eq!(table.cmp_requeue(&src, 1, 2, &dst, 999), Err(EAGAIN));
        assert_eq!(table.queued_on(&src), 4);
        assert_eq!(table.queued_on(&dst), 0);

        // cmp_requeue with matching value wakes 1 and moves 2 to dst, returning 1 + 2 = 3.
        assert_eq!(table.cmp_requeue(&src, 1, 2, &dst, 10), Ok(3));
        assert_eq!(table.queued_on(&src), 1);
        assert_eq!(table.queued_on(&dst), 2);

        // Plain requeue moves the last waiter from src to dst without waking any, returning 1 (0 woken + 1 moved).
        assert_eq!(table.requeue(&src, 0, 5, &dst), 1);
        assert_eq!(table.queued_on(&src), 0);
        assert_eq!(table.queued_on(&dst), 3);

        // Requeue with same source and destination works cleanly: wake 1, requeue 1 in place.
        assert_eq!(table.cmp_requeue(&dst, 1, 1, &dst, 20), Ok(2));
        assert_eq!(table.queued_on(&dst), 2);

        // Remaining waiters still carry their bitsets on dst; wake all with MATCH_ANY.
        assert_eq!(table.wake(&dst, usize::MAX), 2);
        for h in handles {
            assert_eq!(h.join().unwrap(), Ok(()));
        }
        assert_eq!(table.queued_waiters(), 0);
    }

    /// Queues three waiters on `src`, runs a requeue with `(wake, 2)` through
    /// the selected API, checks the returned count and remaining queues, then
    /// drains both queues and joins the waiters.
    fn run_requeue_case(raw: bool, cmp: bool, wake: usize, expected: usize) {
        let table = Arc::new(FutexTable::new());
        let src = Arc::new(AtomicU32::new(10));
        let dst = Arc::new(AtomicU32::new(20));
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let t = Arc::clone(&table);
                let s = Arc::clone(&src);
                thread::spawn(move || t.wait(&s, 10, None, None))
            })
            .collect();
        wait_until_queued(&table, &src, 3);

        let src_addr = (Arc::as_ptr(&src) as *const AtomicU32).addr();
        let dst_addr = (Arc::as_ptr(&dst) as *const AtomicU32).addr();
        let result = if raw {
            let op = if cmp {
                FUTEX_CMP_REQUEUE
            } else {
                FUTEX_REQUEUE
            };
            // SAFETY: both words are live, aligned `AtomicU32`s.
            unsafe {
                table.futex(
                    src_addr,
                    op,
                    wake as u32,
                    FutexArg4::Count(2),
                    dst_addr,
                    10,
                    None,
                )
            }
        } else if cmp {
            table.cmp_requeue(&src, wake, 2, &dst, 10)
        } else {
            Ok(table.requeue(&src, wake, 2, &dst))
        };

        let label = format!("wake={wake} cmp={cmp} raw={raw}");
        assert_eq!(result, Ok(expected), "{label}");
        assert_eq!(table.queued_on(&src), 3 - expected, "{label}");
        assert_eq!(table.queued_on(&dst), 2, "{label}");

        // Drain both queues so the waiter threads exit.
        table.wake(&src, usize::MAX);
        table.wake(&dst, usize::MAX);
        for h in handles {
            assert_eq!(h.join().unwrap(), Ok(()), "{label}");
        }
        assert_eq!(table.queued_waiters(), 0, "{label}");
    }

    // Linux `futex_requeue()` returns woken plus moved waiters: `task_count`
    // advances for both (`if (++task_count <= nr_wake)` wakes, otherwise
    // requeues) and the return is `ret ? ret : task_count`
    // (kernel/futex/requeue.c:597-680, v6.12).
    #[test]
    fn requeue_helper_wake_zero_moves_two() {
        // Three waiters, wake none and move two -> 2; one waiter remains on src.
        run_requeue_case(false, false, 0, 2);
        run_requeue_case(false, true, 0, 2);
    }

    #[test]
    fn requeue_helper_wake_one_moves_two() {
        // Three waiters, wake one and move two -> 3; src is empty.
        run_requeue_case(false, false, 1, 3);
        run_requeue_case(false, true, 1, 3);
    }

    #[test]
    fn requeue_raw_wake_zero_moves_two() {
        // Three waiters, wake none and move two through futex(2) -> 2.
        run_requeue_case(true, false, 0, 2);
        run_requeue_case(true, true, 0, 2);
    }

    #[test]
    fn requeue_raw_wake_one_moves_two() {
        // Three waiters, wake one and move two through futex(2) -> 3.
        run_requeue_case(true, false, 1, 3);
        run_requeue_case(true, true, 1, 3);
    }

    #[test]
    fn cmp_requeue_mismatch_leaves_waiters_queued() {
        // A value mismatch returns EAGAIN before any waiter is woken or moved
        // (kernel/futex/requeue.c:453-475, v6.12). Queue three waiters, fail
        // the comparison through each dispatch, and check that nothing moved;
        // the matching call then wakes one and moves two (1 + 2 = 3).
        for raw in [false, true] {
            let table = Arc::new(FutexTable::new());
            let src = Arc::new(AtomicU32::new(10));
            let dst = Arc::new(AtomicU32::new(20));
            let handles: Vec<_> = (0..3)
                .map(|_| {
                    let t = Arc::clone(&table);
                    let s = Arc::clone(&src);
                    thread::spawn(move || t.wait(&s, 10, None, None))
                })
                .collect();
            wait_until_queued(&table, &src, 3);

            let call = |expected: u32| {
                if raw {
                    // SAFETY: both words are live, aligned `AtomicU32`s.
                    unsafe {
                        table.futex(
                            (Arc::as_ptr(&src) as *const AtomicU32).addr(),
                            FUTEX_CMP_REQUEUE,
                            1,
                            FutexArg4::Count(2),
                            (Arc::as_ptr(&dst) as *const AtomicU32).addr(),
                            expected,
                            None,
                        )
                    }
                } else {
                    table.cmp_requeue(&src, 1, 2, &dst, expected)
                }
            };

            assert_eq!(call(999), Err(EAGAIN), "raw={raw}");
            assert_eq!(table.queued_on(&src), 3, "raw={raw}");
            assert_eq!(table.queued_on(&dst), 0, "raw={raw}");

            assert_eq!(call(10), Ok(3), "raw={raw}");
            assert_eq!(table.queued_on(&src), 0, "raw={raw}");
            assert_eq!(table.queued_on(&dst), 2, "raw={raw}");

            table.wake(&dst, usize::MAX);
            for h in handles {
                assert_eq!(h.join().unwrap(), Ok(()), "raw={raw}");
            }
            assert_eq!(table.queued_waiters(), 0, "raw={raw}");
        }
    }

    #[test]
    fn requeue_preserves_bitset() {
        let table = Arc::new(FutexTable::new());
        let src = Arc::new(AtomicU32::new(0));
        let dst = Arc::new(AtomicU32::new(0));

        let t = Arc::clone(&table);
        let s = Arc::clone(&src);
        let h = thread::spawn(move || t.wait_bitset(&s, 0, None, 0b1000, None));

        wait_until_queued(&table, &src, 1);
        assert_eq!(table.requeue(&src, 0, 1, &dst), 1);
        assert_eq!(table.queued_on(&src), 0);
        assert_eq!(table.queued_on(&dst), 1);

        // Non-matching bitset on dst must not wake the requeued waiter.
        assert_eq!(table.wake_bitset(&dst, 1, 0b0111), Ok(0));
        assert_eq!(table.queued_on(&dst), 1);

        // Matching bitset on dst wakes it.
        assert_eq!(table.wake_bitset(&dst, 1, 0b1000), Ok(1));
        assert_eq!(h.join().unwrap(), Ok(()));
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn wake_op_all_ops_and_comparisons() {
        let table = Arc::new(FutexTable::new());

        // Test every arithmetic/bitwise op (including OPARG_SHIFT and negative 12-bit oparg).
        let op_cases: &[(u32, u32, i32, u32)] = &[
            (0x1234_5678, FUTEX_OP_SET, 42, 42),
            (0x1234_5678, FUTEX_OP_SET, -1, 0xffff_ffff),
            (10, FUTEX_OP_ADD, 5, 15),
            (10, FUTEX_OP_ADD, -3, 7),
            (0b1010, FUTEX_OP_OR, 0b0101, 0b1111),
            (0b1111, FUTEX_OP_ANDN, 0b0101, 0b1010),
            (0b1100, FUTEX_OP_XOR, 0b1010, 0b0110),
            (0, FUTEX_OP_SET | FUTEX_OP_OPARG_SHIFT, 5, 1 << 5),
            (1, FUTEX_OP_ADD | FUTEX_OP_OPARG_SHIFT, 4, 1 + (1 << 4)),
            (0b0001, FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT, 3, 0b1001),
            (0b1111, FUTEX_OP_ANDN | FUTEX_OP_OPARG_SHIFT, 2, 0b1011),
            (0b1100, FUTEX_OP_XOR | FUTEX_OP_OPARG_SHIFT, 3, 0b0100),
            // Shift amount masked modulo 32 (bit 31).
            (0, FUTEX_OP_SET | FUTEX_OP_OPARG_SHIFT, 31, 1 << 31),
        ];

        let w1 = Arc::new(AtomicU32::new(0));
        let w2 = Arc::new(AtomicU32::new(0));
        for &(initial, op, oparg, expected_after) in op_cases {
            w2.store(initial, Ordering::SeqCst);
            let encoded = futex_op(op, oparg, FUTEX_OP_CMP_EQ, 0);
            assert_eq!(table.wake_op(&w1, 1, 1, &w2, encoded), Ok(0));
            assert_eq!(
                w2.load(Ordering::SeqCst),
                expected_after,
                "op={op:#x} oparg={oparg} initial={initial:#x}"
            );
        }

        // Test every comparison operator on both true and false cases, including signed negative values.
        let cmp_cases: &[(u32, u32, i32, bool)] = &[
            (5, FUTEX_OP_CMP_EQ, 5, true),
            (5, FUTEX_OP_CMP_EQ, 6, false),
            ((-4i32) as u32, FUTEX_OP_CMP_EQ, -4, true),
            (5, FUTEX_OP_CMP_NE, 6, true),
            (5, FUTEX_OP_CMP_NE, 5, false),
            ((-5i32) as u32, FUTEX_OP_CMP_LT, 0, true),
            (0, FUTEX_OP_CMP_LT, 0, false),
            (5, FUTEX_OP_CMP_LT, 4, false),
            (5, FUTEX_OP_CMP_LE, 5, true),
            ((-1i32) as u32, FUTEX_OP_CMP_LE, 0, true),
            (6, FUTEX_OP_CMP_LE, 5, false),
            (6, FUTEX_OP_CMP_GT, 5, true),
            (5, FUTEX_OP_CMP_GT, 5, false),
            ((-1i32) as u32, FUTEX_OP_CMP_GT, 0, false),
            (5, FUTEX_OP_CMP_GE, 5, true),
            (0, FUTEX_OP_CMP_GE, -1, true),
            ((-2i32) as u32, FUTEX_OP_CMP_GE, -1, false),
        ];

        for &(initial, cmp, cmparg, should_wake_w2) in cmp_cases {
            w1.store(0, Ordering::SeqCst);
            w2.store(initial, Ordering::SeqCst);

            let t1 = Arc::clone(&table);
            let a1 = Arc::clone(&w1);
            let h1 = thread::spawn(move || t1.wait(&a1, 0, None, None));

            let t2 = Arc::clone(&table);
            let a2 = Arc::clone(&w2);
            let h2 = thread::spawn(move || t2.wait(&a2, initial, None, None));

            wait_until_queued(&table, &w1, 1);
            wait_until_queued(&table, &w2, 1);

            let encoded = futex_op(FUTEX_OP_ADD, 1, cmp, cmparg);
            let woken = table.wake_op(&w1, 1, 1, &w2, encoded).unwrap();
            assert_eq!(
                woken,
                if should_wake_w2 { 2 } else { 1 },
                "initial={} cmp={} cmparg={}",
                initial as i32,
                cmp,
                cmparg
            );
            assert_eq!(w2.load(Ordering::SeqCst), initial.wrapping_add(1));

            assert_eq!(h1.join().unwrap(), Ok(()));
            if !should_wake_w2 {
                assert_eq!(table.queued_on(&w2), 1);
                assert_eq!(table.wake(&w2, 1), 1);
            }
            assert_eq!(h2.join().unwrap(), Ok(()));
        }

        // Invalid op or cmp returns ENOSYS without modifying word2.
        w2.store(99, Ordering::SeqCst);
        assert_eq!(
            table.wake_op(&w1, 1, 1, &w2, futex_op(5, 0, FUTEX_OP_CMP_EQ, 0)),
            Err(ENOSYS)
        );
        assert_eq!(
            table.wake_op(&w1, 1, 1, &w2, futex_op(FUTEX_OP_SET, 0, 6, 0)),
            Err(ENOSYS)
        );
        assert_eq!(w2.load(Ordering::SeqCst), 99);
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn wake_op_same_address() {
        let table = Arc::new(FutexTable::new());
        let word = Arc::new(AtomicU32::new(1));

        let handles: Vec<_> = (0..3)
            .map(|_| {
                let t = Arc::clone(&table);
                let w = Arc::clone(&word);
                thread::spawn(move || t.wait(&w, 1, None, None))
            })
            .collect();

        wait_until_queued(&table, &word, 3);

        // Wake 1 from first pass + 2 from second pass on the same address.
        let encoded = futex_op(FUTEX_OP_SET, 2, FUTEX_OP_CMP_EQ, 1);
        assert_eq!(table.wake_op(&word, 1, 2, &word, encoded), Ok(3));
        assert_eq!(word.load(Ordering::SeqCst), 2);

        for h in handles {
            assert_eq!(h.join().unwrap(), Ok(()));
        }
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn interrupt_wakes_only_target_waiter_with_eintr() {
        let table = Arc::new(FutexTable::new());
        let word = Arc::new(AtomicU32::new(0));

        let target = FutexWaiter::new();
        let other = FutexWaiter::new();

        let h_target = {
            let t = Arc::clone(&table);
            let w = Arc::clone(&word);
            let waiter = target.clone();
            thread::spawn(move || t.wait(&w, 0, None, Some(&waiter)))
        };
        let h_other = {
            let t = Arc::clone(&table);
            let w = Arc::clone(&word);
            let waiter = other.clone();
            thread::spawn(move || t.wait(&w, 0, None, Some(&waiter)))
        };

        wait_until_queued(&table, &word, 2);

        assert!(table.interrupt(&target));
        assert!(!table.interrupt(&target)); // Already interrupted.
        assert_eq!(h_target.join().unwrap(), Err(EINTR));
        assert_eq!(table.queued_on(&word), 1);

        // Waking 1 wakes `other` (the interrupted waiter did not consume the wake).
        assert_eq!(table.wake(&word, 1), 1);
        assert_eq!(h_other.join().unwrap(), Ok(()));
        // Interrupting an already-woken waiter returns false.
        assert!(!table.interrupt(&other));
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn interrupt_requeued_waiter_and_pre_interrupt() {
        let table = Arc::new(FutexTable::new());
        let src = Arc::new(AtomicU32::new(0));
        let dst = Arc::new(AtomicU32::new(0));

        // Pre-interrupted waiter returns EINTR immediately if word matches,
        // and EAGAIN if word does not match.
        let pre = FutexWaiter::new();
        assert!(pre.interrupt());
        assert_eq!(table.wait(&src, 99, None, Some(&pre)), Err(EAGAIN));
        assert_eq!(table.wait(&src, 0, None, Some(&pre)), Err(EINTR));
        assert_eq!(table.queued_waiters(), 0);

        // Waiter requeued from src to dst is cleanly unlinked from dst when interrupted.
        let waiter = FutexWaiter::new();
        let h = {
            let t = Arc::clone(&table);
            let s = Arc::clone(&src);
            let w = waiter.clone();
            thread::spawn(move || t.wait(&s, 0, None, Some(&w)))
        };

        wait_until_queued(&table, &src, 1);
        assert_eq!(table.requeue(&src, 0, 1, &dst), 1);
        assert_eq!(table.queued_on(&dst), 1);

        // Interrupt directly through the handle (without calling table.interrupt)
        // so the waiter thread itself cleans up from `dst`.
        assert!(waiter.interrupt());
        assert_eq!(h.join().unwrap(), Err(EINTR));
        assert_eq!(table.queued_on(&dst), 0);
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn raw_futex_errors_flags_and_enosys() {
        let table = FutexTable::new();
        let word = AtomicU32::new(0);
        let word2 = AtomicU32::new(0);
        let addr = (&word as *const AtomicU32).addr();
        let addr2 = (&word2 as *const AtomicU32).addr();

        // SAFETY: addresses are valid for the aligned words; invalid/null ones
        // are rejected before any memory access.
        unsafe {
            // Misaligned addresses -> EINVAL.
            assert_eq!(
                table.futex(addr + 1, FUTEX_WAIT, 0, FutexArg4::None, 0, 0, None),
                Err(EINVAL)
            );
            assert_eq!(
                table.futex(addr + 2, FUTEX_WAKE, 1, FutexArg4::None, 0, 0, None),
                Err(EINVAL)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_REQUEUE,
                    1,
                    FutexArg4::Count(1),
                    addr2 + 1,
                    0,
                    None
                ),
                Err(EINVAL)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAKE_OP,
                    1,
                    FutexArg4::Count(1),
                    addr2 + 3,
                    futex_op(FUTEX_OP_SET, 0, FUTEX_OP_CMP_EQ, 0),
                    None
                ),
                Err(EINVAL)
            );

            // Null addresses -> EFAULT.
            assert_eq!(
                table.futex(0, FUTEX_WAIT, 0, FutexArg4::None, 0, 0, None),
                Err(EFAULT)
            );
            assert_eq!(
                table.futex(addr, FUTEX_REQUEUE, 1, FutexArg4::Count(1), 0, 0, None),
                Err(EFAULT)
            );

            // Invalid timespec -> EINVAL (even if value mismatches).
            word.store(1, Ordering::SeqCst);
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAIT,
                    0,
                    FutexArg4::Relative(Timespec {
                        tv_sec: -1,
                        tv_nsec: 0
                    }),
                    0,
                    0,
                    None
                ),
                Err(EINVAL)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAIT,
                    0,
                    FutexArg4::Relative(Timespec {
                        tv_sec: 0,
                        tv_nsec: 1_000_000_000
                    }),
                    0,
                    0,
                    None
                ),
                Err(EINVAL)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAIT,
                    0,
                    FutexArg4::Relative(Timespec {
                        tv_sec: 0,
                        tv_nsec: -5
                    }),
                    0,
                    0,
                    None
                ),
                Err(EINVAL)
            );

            // Negative counts in REQUEUE / CMP_REQUEUE -> EINVAL.
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_REQUEUE,
                    u32::MAX,
                    FutexArg4::Count(0),
                    addr2,
                    0,
                    None
                ),
                Err(EINVAL)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_CMP_REQUEUE,
                    0,
                    FutexArg4::Count(u32::MAX),
                    addr2,
                    1,
                    None
                ),
                Err(EINVAL)
            );

            // FUTEX_PRIVATE_FLAG accepted on all supported ops.
            assert_eq!(
                table.futex(addr, FUTEX_WAIT_PRIVATE, 0, FutexArg4::None, 0, 0, None),
                Err(EAGAIN)
            );
            assert_eq!(
                table.futex(addr, FUTEX_WAKE_PRIVATE, 1, FutexArg4::None, 0, 0, None),
                Ok(0)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAKE_BITSET_PRIVATE,
                    1,
                    FutexArg4::None,
                    0,
                    FUTEX_BITSET_MATCH_ANY,
                    None
                ),
                Ok(0)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_REQUEUE_PRIVATE,
                    1,
                    FutexArg4::Count(1),
                    addr2,
                    0,
                    None
                ),
                Ok(0)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_CMP_REQUEUE_PRIVATE,
                    1,
                    FutexArg4::Count(1),
                    addr2,
                    1,
                    None
                ),
                Ok(0)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAKE_OP_PRIVATE,
                    1,
                    FutexArg4::Count(1),
                    addr2,
                    futex_op(FUTEX_OP_SET, 7, FUTEX_OP_CMP_EQ, 0),
                    None
                ),
                Ok(0)
            );
            assert_eq!(word2.load(Ordering::SeqCst), 7);

            // FUTEX_CLOCK_REALTIME accepted on WAIT and WAIT_BITSET, rejected on others.
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAIT | FUTEX_CLOCK_REALTIME | FUTEX_PRIVATE_FLAG,
                    0,
                    FutexArg4::Relative(Timespec {
                        tv_sec: 0,
                        tv_nsec: 1_000
                    }),
                    0,
                    0,
                    None
                ),
                Err(EAGAIN)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
                    1,
                    FutexArg4::RealtimeTimespec(Timespec {
                        tv_sec: 1,
                        tv_nsec: 0
                    }),
                    0,
                    FUTEX_BITSET_MATCH_ANY,
                    None
                ),
                Err(ETIMEDOUT)
            );
            assert_eq!(
                table.futex(
                    addr,
                    FUTEX_WAKE | FUTEX_CLOCK_REALTIME,
                    1,
                    FutexArg4::None,
                    0,
                    0,
                    None
                ),
                Err(ENOSYS)
            );

            // PI futexes, FUTEX_FD, unknown ops, and futex_waitv -> ENOSYS.
            for unsupported in [
                FUTEX_FD,
                FUTEX_LOCK_PI,
                FUTEX_LOCK_PI_PRIVATE,
                FUTEX_UNLOCK_PI,
                FUTEX_UNLOCK_PI_PRIVATE,
                FUTEX_TRYLOCK_PI,
                FUTEX_TRYLOCK_PI_PRIVATE,
                FUTEX_WAIT_REQUEUE_PI,
                FUTEX_WAIT_REQUEUE_PI_PRIVATE,
                FUTEX_CMP_REQUEUE_PI,
                FUTEX_CMP_REQUEUE_PI_PRIVATE,
                FUTEX_LOCK_PI2,
                FUTEX_LOCK_PI2_PRIVATE,
                99,
            ] {
                assert_eq!(
                    table.futex(addr, unsupported, 0, FutexArg4::None, addr2, 0, None),
                    Err(ENOSYS),
                    "op {unsupported:#x}"
                );
            }
        }
        assert_eq!(table.waitv(), Err(ENOSYS));
    }

    #[test]
    fn stress_no_lost_wakeups_many_threads_many_words() {
        // Implement a classic 3-state futex mutex (0 = unlocked, 1 = locked,
        // 2 = locked with waiters) on top of FutexTable across many words and
        // many contending threads. Any lost wake-up deadlocks immediately.
        struct FutexMutex<'a> {
            table: &'a FutexTable,
            state: AtomicU32,
        }

        impl<'a> FutexMutex<'a> {
            fn new(table: &'a FutexTable) -> Self {
                Self {
                    table,
                    state: AtomicU32::new(0),
                }
            }

            fn lock(&self) {
                if self
                    .state
                    .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return;
                }
                loop {
                    let s = self.state.load(Ordering::Relaxed);
                    if s == 2
                        || (s == 1
                            && self
                                .state
                                .compare_exchange(1, 2, Ordering::Relaxed, Ordering::Relaxed)
                                .is_ok())
                    {
                        match self.table.wait(&self.state, 2, None, None) {
                            Ok(()) | Err(EAGAIN) => {}
                            Err(e) => panic!("unexpected futex wait error: {e}"),
                        }
                    }
                    if self
                        .state
                        .compare_exchange(0, 2, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                    {
                        return;
                    }
                }
            }

            fn unlock(&self) {
                if self.state.swap(0, Ordering::Release) == 2 {
                    self.table.wake(&self.state, 1);
                }
            }
        }

        let table = Arc::new(FutexTable::new());
        let num_words = 16;
        let num_threads = 16;
        let iters_per_thread = 400;

        let locks: Arc<Vec<AtomicU32>> =
            Arc::new((0..num_words).map(|_| AtomicU32::new(0)).collect());
        let counters: Arc<Vec<AtomicU32>> =
            Arc::new((0..num_words).map(|_| AtomicU32::new(0)).collect());
        let start = Arc::new(Barrier::new(num_threads));

        // Use a wrapper that borrows `&table` inside each thread via unsafe-free
        // FutexMutex helper operating directly on `locks[idx]`.
        let handles: Vec<_> = (0..num_threads)
            .map(|tid| {
                let table = Arc::clone(&table);
                let locks = Arc::clone(&locks);
                let counters = Arc::clone(&counters);
                let start = Arc::clone(&start);
                thread::spawn(move || {
                    let lock_word = |word: &AtomicU32| {
                        if word
                            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                            .is_ok()
                        {
                            return;
                        }
                        loop {
                            let s = word.load(Ordering::Relaxed);
                            if s == 2
                                || (s == 1
                                    && word
                                        .compare_exchange(
                                            1,
                                            2,
                                            Ordering::Relaxed,
                                            Ordering::Relaxed,
                                        )
                                        .is_ok())
                            {
                                match table.wait(word, 2, None, None) {
                                    Ok(()) | Err(EAGAIN) => {}
                                    Err(e) => panic!("unexpected wait error: {e}"),
                                }
                            }
                            if word
                                .compare_exchange(0, 2, Ordering::Acquire, Ordering::Relaxed)
                                .is_ok()
                            {
                                return;
                            }
                        }
                    };
                    let unlock_word = |word: &AtomicU32| {
                        if word.swap(0, Ordering::Release) == 2 {
                            table.wake(word, 1);
                        }
                    };

                    start.wait();
                    let mut x = (tid as u32).wrapping_mul(2654435761) ^ 0x9e37_79b9;
                    for _ in 0..iters_per_thread {
                        x ^= x << 13;
                        x ^= x >> 17;
                        x ^= x << 5;
                        let idx = (x as usize) % num_words;
                        lock_word(&locks[idx]);
                        let prev = counters[idx].load(Ordering::Relaxed);
                        counters[idx].store(prev + 1, Ordering::Relaxed);
                        unlock_word(&locks[idx]);
                    }
                })
            })
            .collect();

        // Keep FutexMutex exercised as well.
        let m = FutexMutex::new(&table);
        m.lock();
        m.unlock();

        for h in handles {
            h.join().unwrap();
        }

        let total: u32 = counters.iter().map(|c| c.load(Ordering::Relaxed)).sum();
        assert_eq!(total, (num_threads * iters_per_thread) as u32);
        assert_eq!(table.queued_waiters(), 0);
    }

    #[test]
    fn stress_requeue_wake_op_timeouts_and_interrupts() {
        let table = Arc::new(FutexTable::new());
        let words: Arc<Vec<AtomicU32>> = Arc::new((0..8).map(|_| AtomicU32::new(0)).collect());
        let stop = Arc::new(AtomicU32::new(0));
        let waiters_slot: Arc<Vec<Mutex<Option<FutexWaiter>>>> =
            Arc::new((0..8).map(|_| Mutex::new(None)).collect());

        // Spawn waiter threads that wait with short timeouts and register their
        // handles so an interrupter thread can race with wakers and requeuers.
        let waiter_handles: Vec<_> = (0..8)
            .map(|i| {
                let t = Arc::clone(&table);
                let w = Arc::clone(&words);
                let s = Arc::clone(&stop);
                let slots = Arc::clone(&waiters_slot);
                thread::spawn(move || {
                    let mut rounds = 0usize;
                    while s.load(Ordering::Relaxed) == 0 && rounds < 150 {
                        let idx = (i + rounds) % w.len();
                        let cur = w[idx].load(Ordering::SeqCst);
                        let handle = FutexWaiter::new();
                        *slots[i].lock().unwrap() = Some(handle.clone());
                        let res =
                            t.wait(&w[idx], cur, Some(Duration::from_millis(2)), Some(&handle));
                        *slots[i].lock().unwrap() = None;
                        assert!(
                            matches!(res, Ok(()) | Err(EAGAIN) | Err(ETIMEDOUT) | Err(EINTR)),
                            "unexpected result: {res:?}"
                        );
                        rounds += 1;
                    }
                })
            })
            .collect();

        // Spawn waker / requeuer / wake_op / interrupter threads.
        let driver_handles: Vec<_> = (0..4)
            .map(|d| {
                let t = Arc::clone(&table);
                let w = Arc::clone(&words);
                let s = Arc::clone(&stop);
                let slots = Arc::clone(&waiters_slot);
                thread::spawn(move || {
                    for step in 0..300usize {
                        let a = (d + step) % w.len();
                        let b = (d + step * 3 + 1) % w.len();
                        match (d + step) % 4 {
                            0 => {
                                w[a].fetch_add(1, Ordering::SeqCst);
                                t.wake(&w[a], 2);
                            }
                            1 => {
                                let expected = w[a].load(Ordering::SeqCst);
                                let _ = t.cmp_requeue(&w[a], 1, 2, &w[b], expected);
                            }
                            2 => {
                                let op = futex_op(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_NE, -1);
                                let _ = t.wake_op(&w[a], 1, 1, &w[b], op);
                            }
                            _ => {
                                if let Some(handle) =
                                    slots[step % slots.len()].lock().unwrap().clone()
                                {
                                    t.interrupt(&handle);
                                }
                            }
                        }
                        if step % 16 == 0 {
                            thread::yield_now();
                        }
                    }
                    if d == 0 {
                        s.store(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();

        for h in driver_handles {
            h.join().unwrap();
        }
        stop.store(1, Ordering::Relaxed);
        for w in words.iter() {
            w.fetch_add(1, Ordering::SeqCst);
            table.wake(w, usize::MAX);
        }
        for h in waiter_handles {
            h.join().unwrap();
        }
        assert_eq!(table.queued_waiters(), 0);
    }
}

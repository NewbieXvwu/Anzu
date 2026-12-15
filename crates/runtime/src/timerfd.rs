// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux `timerfd_create(2)`, `timerfd_settime(2)` and
//! `timerfd_gettime(2)` implementation.
//!
//! Built on [`crate::waitq`] and `std` only (no host OS timer APIs), so it
//! compiles and tests identically on Linux and macOS and plugs straight into
//! [`crate::epoll::Epoll`] via [`Pollable`].
//!
//! Supported clocks:
//! - [`CLOCK_REALTIME`] and [`CLOCK_REALTIME_ALARM`] (treated as realtime;
//!   host suspend wakeups are not emulated)
//! - [`CLOCK_MONOTONIC`], [`CLOCK_BOOTTIME`] and [`CLOCK_BOOTTIME_ALARM`]
//!   (treated as monotonic)
//!
//! [`TFD_TIMER_CANCEL_ON_SET`] is accepted on [`TimerFd::settime`] for ABI
//! compatibility and documented as never firing `ECANCELED` because this
//! host-neutral timer does not observe discontinuous host wall-clock jumps.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anzu_abi::errno::{EAGAIN, EBADF, EINTR, EINVAL};
use anzu_abi::uapi::{
    EPOLLIN, TFD_CLOEXEC, TFD_NONBLOCK, TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET, timespec,
};

use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue, WaitResult, Waiter};

/// Linux `CLOCK_REALTIME` (`0`), matching `crates/runtime/src/darwin/syscall.rs`.
pub const CLOCK_REALTIME: i32 = 0;
/// Linux `CLOCK_MONOTONIC` (`1`), matching `crates/runtime/src/darwin/syscall.rs`.
pub const CLOCK_MONOTONIC: i32 = 1;
/// Linux `CLOCK_BOOTTIME` (`7`), treated as monotonic.
pub const CLOCK_BOOTTIME: i32 = 7;
/// Linux `CLOCK_REALTIME_ALARM` (`8`), treated as `CLOCK_REALTIME`.
pub const CLOCK_REALTIME_ALARM: i32 = 8;
/// Linux `CLOCK_BOOTTIME_ALARM` (`9`), treated as monotonic.
pub const CLOCK_BOOTTIME_ALARM: i32 = 9;

const VALID_CREATE_FLAGS: u32 = TFD_NONBLOCK | TFD_CLOEXEC;
const VALID_SETTIME_FLAGS: u32 = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
const EXPIRATION_BYTES: usize = std::mem::size_of::<u64>();
const NANOS_PER_SEC: i64 = 1_000_000_000;

/// Linux arm64 `struct itimerspec`, composed from `anzu_abi::uapi::timespec`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Itimerspec {
    pub it_interval: timespec,
    pub it_value: timespec,
}

impl PartialEq for Itimerspec {
    fn eq(&self, other: &Self) -> bool {
        self.it_interval.tv_sec == other.it_interval.tv_sec
            && self.it_interval.tv_nsec == other.it_interval.tv_nsec
            && self.it_value.tv_sec == other.it_value.tv_sec
            && self.it_value.tv_nsec == other.it_value.tv_nsec
    }
}

impl Eq for Itimerspec {}

impl Default for Itimerspec {
    fn default() -> Self {
        Self::zero()
    }
}

impl Itimerspec {
    /// Returns an all-zero `itimerspec` (disarmed).
    pub const fn zero() -> Self {
        Self {
            it_interval: timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        }
    }

    /// Creates an `Itimerspec` from `Duration` values.
    pub fn from_durations(value: Duration, interval: Duration) -> Self {
        Self {
            it_interval: duration_to_timespec(interval),
            it_value: duration_to_timespec(value),
        }
    }
}

/// Supported Linux `timerfd` clock IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clock {
    Realtime,
    Monotonic,
    Boottime,
    RealtimeAlarm,
    BoottimeAlarm,
}

impl Clock {
    /// Converts a Linux `clockid_t` into a [`Clock`], returning `EINVAL` for
    /// unsupported clocks.
    pub fn from_linux(clockid: i32) -> Result<Self, i64> {
        match clockid {
            CLOCK_REALTIME => Ok(Self::Realtime),
            CLOCK_MONOTONIC => Ok(Self::Monotonic),
            CLOCK_BOOTTIME => Ok(Self::Boottime),
            CLOCK_REALTIME_ALARM => Ok(Self::RealtimeAlarm),
            CLOCK_BOOTTIME_ALARM => Ok(Self::BoottimeAlarm),
            _ => Err(EINVAL),
        }
    }

    /// Returns the Linux `clockid_t` number for this clock.
    pub const fn to_linux(self) -> i32 {
        match self {
            Self::Realtime => CLOCK_REALTIME,
            Self::Monotonic => CLOCK_MONOTONIC,
            Self::Boottime => CLOCK_BOOTTIME,
            Self::RealtimeAlarm => CLOCK_REALTIME_ALARM,
            Self::BoottimeAlarm => CLOCK_BOOTTIME_ALARM,
        }
    }

    /// Whether this clock is backed by wall-clock (`SystemTime`) time.
    pub const fn is_realtime(self) -> bool {
        matches!(self, Self::Realtime | Self::RealtimeAlarm)
    }
}

fn monotonic_origin() -> Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    *ORIGIN.get_or_init(Instant::now)
}

/// Returns the current reading of `clock` as a Linux `timespec`, consistent
/// with absolute deadlines accepted by [`TimerFd::settime`] with
/// `TFD_TIMER_ABSTIME`.
pub fn clock_now(clock: Clock) -> timespec {
    if clock.is_realtime() {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        duration_to_timespec(dur)
    } else {
        let origin = monotonic_origin();
        let dur = Instant::now().saturating_duration_since(origin);
        duration_to_timespec(dur)
    }
}

fn validate_timespec(ts: timespec) -> Result<Duration, i64> {
    if ts.tv_sec < 0 || !(0..NANOS_PER_SEC).contains(&ts.tv_nsec) {
        return Err(EINVAL);
    }
    Ok(Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
}

fn duration_to_timespec(d: Duration) -> timespec {
    timespec {
        tv_sec: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(d.subsec_nanos()),
    }
}

struct TimerState {
    /// Next expiration instant on the monotonic timeline, if armed.
    next_expiry: Option<Instant>,
    /// Periodic reload interval (`Duration::ZERO` for one-shot).
    interval: Duration,
    /// Unread expiration count.
    expirations: u64,
    /// Monotonically incremented on every `settime` / `close` to invalidate
    /// in-flight callbacks for an earlier arm.
    generation: u64,
    nonblock: bool,
    closed: bool,
}

impl TimerState {
    /// Advances `expirations` and `next_expiry` up to `now` in O(1) time.
    /// Returns `true` if at least one new expiration occurred.
    fn advance(&mut self, now: Instant) -> bool {
        let Some(expiry) = self.next_expiry else {
            return false;
        };
        if now < expiry {
            return false;
        }
        if self.interval.is_zero() {
            self.expirations = self.expirations.saturating_add(1);
            self.next_expiry = None;
        } else {
            let elapsed = now.saturating_duration_since(expiry).as_nanos();
            let period = self.interval.as_nanos();
            let ticks = (elapsed / period).saturating_add(1);
            self.expirations = self
                .expirations
                .saturating_add(u64::try_from(ticks).unwrap_or(u64::MAX));
            let rem = period - (elapsed % period);
            let rem_dur = Duration::new(
                u64::try_from(rem / 1_000_000_000).unwrap_or(u64::MAX),
                (rem % 1_000_000_000) as u32,
            );
            self.next_expiry = now.checked_add(rem_dur);
        }
        true
    }

    fn current_itimerspec(&mut self, now: Instant) -> Itimerspec {
        self.advance(now);
        let remaining = match self.next_expiry {
            Some(exp) => exp.saturating_duration_since(now),
            None => Duration::ZERO,
        };
        Itimerspec::from_durations(remaining, self.interval)
    }
}

struct TimerFdInner {
    id: u64,
    clock: Clock,
    cloexec: bool,
    state: Mutex<TimerState>,
    waitq: WaitQueue,
}

impl TimerFdInner {
    /// The worker released the scheduler lock before entering this callback.
    fn on_deadline(self: &Arc<Self>, expected_gen: u64, now: Instant) {
        let fired = {
            let mut st = self.state.lock().unwrap();
            if st.closed || st.generation != expected_gen {
                return;
            }
            let fired = st.advance(now);
            // A concurrent read may already have advanced this periodic timer.
            // Publish the current deadline even if this callback did not fire.
            TimerScheduler::global().update(self, &st);
            fired
        };
        if fired {
            self.waitq.notify(EPOLLIN);
        }
    }
}

struct Scheduled {
    deadline: Instant,
    generation: u64,
    timer: Weak<TimerFdInner>,
}

struct SchedulerState {
    /// Each armed ID has one entry in both indexes, or is in flight.
    deadlines: BTreeSet<(Instant, u64)>,
    timers: HashMap<u64, Scheduled>,
}

struct TimerScheduler {
    state: Mutex<SchedulerState>,
    wake: Condvar,
}

impl TimerScheduler {
    fn global() -> &'static Self {
        static SCHED: OnceLock<TimerScheduler> = OnceLock::new();
        SCHED.get_or_init(|| {
            let sched = TimerScheduler {
                state: Mutex::new(SchedulerState {
                    deadlines: BTreeSet::new(),
                    timers: HashMap::new(),
                }),
                wake: Condvar::new(),
            };
            // Leak-free static reference once initialized; the background thread
            // is spawned lazily on the first armed timer via `ensure_started`.
            sched
        })
    }

    fn ensure_started() {
        static STARTED: OnceLock<()> = OnceLock::new();
        STARTED.get_or_init(|| {
            let _ = thread::Builder::new()
                .name("anzu-timerfd".into())
                .spawn(|| Self::global().run());
        });
    }

    /// Call with the timer state locked. This orders rearm, close and
    /// periodic rescheduling together. The worker never takes the timer
    /// lock under the scheduler lock.
    fn update(&self, inner: &Arc<TimerFdInner>, timer: &TimerState) {
        if timer.next_expiry.is_some() {
            Self::ensure_started();
        }
        let mut st = self.state.lock().unwrap();
        let first = st.deadlines.first().copied();
        if let Some(old) = st.timers.remove(&inner.id) {
            st.deadlines.remove(&(old.deadline, inner.id));
        }
        if let Some(deadline) = timer.next_expiry {
            st.deadlines.insert((deadline, inner.id));
            st.timers.insert(
                inner.id,
                Scheduled {
                    deadline,
                    generation: timer.generation,
                    timer: Arc::downgrade(inner),
                },
            );
        }
        if first != st.deadlines.first().copied() {
            self.wake.notify_one();
        }
    }

    fn run(&self) {
        loop {
            let (inner, epoch) = {
                let mut st = self.state.lock().unwrap();
                loop {
                    let Some(&(deadline, id)) = st.deadlines.first() else {
                        st = self.wake.wait(st).unwrap();
                        continue;
                    };
                    let now = Instant::now();
                    if now >= deadline {
                        st.deadlines.pop_first();
                        if let Some(entry) = st.timers.remove(&id)
                            && let Some(inner) = entry.timer.upgrade()
                        {
                            break (inner, entry.generation);
                        }
                        continue;
                    }
                    let wait = deadline.saturating_duration_since(now);
                    let (guard, _) = self.wake.wait_timeout(st, wait).unwrap();
                    st = guard;
                }
            };
            inner.on_deadline(epoch, Instant::now());
        }
    }
}

fn next_timer_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A host-neutral Linux `timerfd` object backed by [`WaitQueue`].
pub struct TimerFd {
    inner: Arc<TimerFdInner>,
}

impl TimerFd {
    /// Creates a new `timerfd` as in `timerfd_create(clockid, flags)`.
    ///
    /// Returns `EINVAL` for unsupported `clockid` values or unknown flag bits.
    pub fn new(clockid: i32, flags: u32) -> Result<Self, i64> {
        let clock = Clock::from_linux(clockid)?;
        if flags & !VALID_CREATE_FLAGS != 0 {
            return Err(EINVAL);
        }
        // Anchor monotonic origin early so `clock_now` and `settime` agree.
        let _ = monotonic_origin();
        Ok(Self {
            inner: Arc::new(TimerFdInner {
                id: next_timer_id(),
                clock,
                cloexec: flags & TFD_CLOEXEC != 0,
                state: Mutex::new(TimerState {
                    next_expiry: None,
                    interval: Duration::ZERO,
                    expirations: 0,
                    generation: 0,
                    nonblock: flags & TFD_NONBLOCK != 0,
                    closed: false,
                }),
                waitq: WaitQueue::new(),
            }),
        })
    }

    /// Returns the clock this `timerfd` uses.
    pub fn clock(&self) -> Clock {
        self.inner.clock
    }

    /// Reports whether `TFD_CLOEXEC` was set at creation.
    pub fn is_cloexec(&self) -> bool {
        self.inner.cloexec
    }

    /// Reports whether non-blocking mode (`TFD_NONBLOCK` / `O_NONBLOCK`) is set.
    pub fn is_nonblock(&self) -> bool {
        self.inner.state.lock().unwrap().nonblock
    }

    /// Updates non-blocking mode (for `fcntl(F_SETFL, O_NONBLOCK)`).
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.state.lock().unwrap().nonblock = nonblock;
    }

    /// Arms or disarms the timer as in `timerfd_settime(fd, flags, new_value, old_value)`.
    ///
    /// Returns the previous timer setting (`old_value`). Setting `new_value.it_value`
    /// to zero disarms the timer (even when `TFD_TIMER_ABSTIME` is set) and clears
    /// any unread expiration count.
    ///
    /// `TFD_TIMER_CANCEL_ON_SET` is accepted without error and never triggers
    /// `ECANCELED`.
    pub fn settime(&self, flags: u32, new_value: &Itimerspec) -> Result<Itimerspec, i64> {
        if flags & !VALID_SETTIME_FLAGS != 0 {
            return Err(EINVAL);
        }
        let value = validate_timespec(new_value.it_value)?;
        let interval = validate_timespec(new_value.it_interval)?;
        let abstime = flags & TFD_TIMER_ABSTIME != 0;

        let now_mono = Instant::now();
        let now_sys = if abstime && self.inner.clock.is_realtime() {
            Some(SystemTime::now())
        } else {
            None
        };

        let (old, notify_now) = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            let old = st.current_itimerspec(now_mono);

            // Re-arming or disarming resets the unread expiration count and
            // invalidates any previously queued scheduler entry.
            st.generation = st.generation.wrapping_add(1);
            st.expirations = 0;

            let notify_now = if value.is_zero() {
                st.next_expiry = None;
                st.interval = Duration::ZERO;
                false
            } else {
                st.interval = interval;
                let mut fired_immediately = false;
                if abstime {
                    if let Some(sys_now) = now_sys {
                        let target_sys = UNIX_EPOCH.checked_add(value).ok_or(EINVAL)?;
                        match target_sys.duration_since(sys_now) {
                            Ok(rem) if !rem.is_zero() => {
                                st.next_expiry = now_mono.checked_add(rem);
                            }
                            Ok(_) => {
                                st.next_expiry = Some(now_mono);
                                fired_immediately = st.advance(now_mono);
                            }
                            Err(err) => {
                                let past = err.duration();
                                if interval.is_zero() {
                                    st.expirations = 1;
                                    st.next_expiry = None;
                                    fired_immediately = true;
                                } else {
                                    let elapsed = past.as_nanos();
                                    let period = interval.as_nanos();
                                    let ticks = (elapsed / period).saturating_add(1);
                                    st.expirations = u64::try_from(ticks).unwrap_or(u64::MAX);
                                    let rem = period - (elapsed % period);
                                    let rem_dur = Duration::new(
                                        u64::try_from(rem / 1_000_000_000).unwrap_or(u64::MAX),
                                        (rem % 1_000_000_000) as u32,
                                    );
                                    st.next_expiry = now_mono.checked_add(rem_dur);
                                    fired_immediately = true;
                                }
                            }
                        }
                    } else {
                        let target_mono = monotonic_origin().checked_add(value).ok_or(EINVAL)?;
                        st.next_expiry = Some(target_mono);
                        fired_immediately = st.advance(now_mono);
                    }
                } else {
                    st.next_expiry = now_mono.checked_add(value);
                }

                fired_immediately
            };
            TimerScheduler::global().update(&self.inner, &st);
            (old, notify_now)
        };

        if notify_now {
            self.inner.waitq.notify(EPOLLIN);
        }
        Ok(old)
    }

    /// Returns the remaining time until the next expiration and the reload
    /// interval, as in `timerfd_gettime(fd, curr_value)`.
    pub fn gettime(&self) -> Result<Itimerspec, i64> {
        let now = Instant::now();
        let (curr, fired) = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            let fired = st.advance(now);
            let remaining = match st.next_expiry {
                Some(exp) => exp.saturating_duration_since(now),
                None => Duration::ZERO,
            };
            (Itimerspec::from_durations(remaining, st.interval), fired)
        };
        if fired {
            self.inner.waitq.notify(EPOLLIN);
        }
        Ok(curr)
    }

    /// Reads the 8-byte little-endian expiration count since the last read and
    /// resets it to zero.
    ///
    /// Returns `EINVAL` if `buf.len() < 8`, `EAGAIN` in non-blocking mode when
    /// no expirations have occurred, `EINTR` if interrupted via `waiter`, and
    /// `EBADF` if closed.
    pub fn read(&self, buf: &mut [u8], waiter: Option<&Waiter>) -> Result<usize, i64> {
        if buf.len() < EXPIRATION_BYTES {
            return Err(EINVAL);
        }
        let count = self.read_u64(waiter)?;
        buf[..EXPIRATION_BYTES].copy_from_slice(&count.to_le_bytes());
        Ok(EXPIRATION_BYTES)
    }

    /// Reads the expiration count directly as a `u64` and resets it to zero.
    pub fn read_u64(&self, waiter: Option<&Waiter>) -> Result<u64, i64> {
        let mut owned_waiter: Option<Waiter> = None;
        loop {
            let now = Instant::now();
            {
                let mut st = self.inner.state.lock().unwrap();
                if st.closed {
                    return Err(EBADF);
                }
                st.advance(now);
                if st.expirations > 0 {
                    let count = st.expirations;
                    st.expirations = 0;
                    return Ok(count);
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

            let Some(key) = self.inner.waitq.register(EPOLLIN, false, w.callback()) else {
                return Err(EBADF);
            };

            // Re-check after registering to avoid lost wakeups.
            let ready_now = {
                let mut st = self.inner.state.lock().unwrap();
                if st.closed {
                    drop(st);
                    self.inner.waitq.unregister(key);
                    return Err(EBADF);
                }
                st.advance(Instant::now());
                st.expirations > 0
            };
            if ready_now {
                self.inner.waitq.unregister(key);
                continue;
            }

            let res = w.wait_timeout(None);
            self.inner.waitq.unregister(key);
            if res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    /// Closes this `timerfd`, detaching it from any `epoll` instances and
    /// waking blocked readers with `EBADF`.
    pub fn close(&self) {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.closed = true;
            st.next_expiry = None;
            st.generation = st.generation.wrapping_add(1);
            TimerScheduler::global().update(&self.inner, &st);
        }
        self.inner.waitq.close();
    }
}

impl Drop for TimerFd {
    fn drop(&mut self) {
        self.close();
    }
}

impl Pollable for TimerFd {
    fn poll_id(&self) -> PollableId {
        self.inner.waitq.id()
    }

    fn poll_events(&self) -> u32 {
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return 0;
        }
        st.advance(Instant::now());
        if st.expirations > 0 { EPOLLIN } else { 0 }
    }

    fn register_waiter(&self, mask: u32, exclusive: bool, cb: WaitCallback) -> Option<WaitKey> {
        self.inner.waitq.register(mask, exclusive, cb)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.inner.waitq.unregister(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoll::{Epoll, EpollEvent};
    use anzu_abi::uapi::EPOLL_CTL_ADD;

    fn ts(sec: i64, nsec: i64) -> timespec {
        timespec {
            tv_sec: sec,
            tv_nsec: nsec,
        }
    }

    #[test]
    fn itimerspec_layout_matches_arm64() {
        assert_eq!(std::mem::size_of::<Itimerspec>(), 32);
        assert_eq!(std::mem::align_of::<Itimerspec>(), 8);
        assert_eq!(std::mem::offset_of!(Itimerspec, it_interval), 0);
        assert_eq!(std::mem::offset_of!(Itimerspec, it_value), 16);
    }

    #[test]
    fn create_clocks_and_flags_validation() {
        for clk in [
            CLOCK_REALTIME,
            CLOCK_MONOTONIC,
            CLOCK_BOOTTIME,
            CLOCK_REALTIME_ALARM,
            CLOCK_BOOTTIME_ALARM,
        ] {
            let tfd = TimerFd::new(clk, TFD_NONBLOCK | TFD_CLOEXEC).unwrap();
            assert_eq!(tfd.clock().to_linux(), clk);
            assert!(tfd.is_nonblock());
            assert!(tfd.is_cloexec());
        }

        // Unsupported clocks -> EINVAL.
        assert_eq!(TimerFd::new(2, 0).err(), Some(EINVAL)); // CLOCK_PROCESS_CPUTIME_ID
        assert_eq!(TimerFd::new(4, 0).err(), Some(EINVAL)); // CLOCK_MONOTONIC_RAW
        assert_eq!(TimerFd::new(-1, 0).err(), Some(EINVAL));

        // Unknown creation flags -> EINVAL.
        assert_eq!(TimerFd::new(CLOCK_MONOTONIC, 1).err(), Some(EINVAL));

        // Unknown settime flags and invalid timespecs -> EINVAL.
        let tfd = TimerFd::new(CLOCK_MONOTONIC, TFD_NONBLOCK).unwrap();
        assert_eq!(tfd.settime(0x10, &Itimerspec::zero()), Err(EINVAL));
        let bad_neg = Itimerspec {
            it_interval: ts(0, 0),
            it_value: ts(-1, 0),
        };
        assert_eq!(tfd.settime(0, &bad_neg), Err(EINVAL));
        let bad_nsec = Itimerspec {
            it_interval: ts(0, 0),
            it_value: ts(0, 1_000_000_000),
        };
        assert_eq!(tfd.settime(0, &bad_nsec), Err(EINVAL));

        // TFD_TIMER_CANCEL_ON_SET is accepted without error.
        assert!(
            tfd.settime(
                TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET,
                &Itimerspec::zero()
            )
            .is_ok()
        );
    }

    #[test]
    fn oneshot_relative_gettime_expiry_short_buf_and_eagain() {
        let tfd = TimerFd::new(CLOCK_MONOTONIC, TFD_NONBLOCK).unwrap();
        let mut short = [0u8; 7];
        assert_eq!(tfd.read(&mut short, None), Err(EINVAL));

        let mut buf = [0u8; 8];
        assert_eq!(tfd.read(&mut buf, None), Err(EAGAIN));

        let spec = Itimerspec::from_durations(Duration::from_millis(35), Duration::ZERO);
        let old = tfd.settime(0, &spec).unwrap();
        assert_eq!(old, Itimerspec::zero());

        // gettime while armed shows positive remaining time and zero interval.
        let armed = tfd.gettime().unwrap();
        assert_eq!(
            (armed.it_interval.tv_sec, armed.it_interval.tv_nsec),
            (0, 0)
        );
        assert!(
            armed.it_value.tv_sec > 0 || armed.it_value.tv_nsec > 0,
            "expected positive remaining time, got {armed:?}"
        );

        // Wait for expiry.
        thread::sleep(Duration::from_millis(60));

        // gettime after one-shot expiry reports zero remaining time.
        let after = tfd.gettime().unwrap();
        assert_eq!(after, Itimerspec::zero());

        // read returns 8-byte little-endian count = 1, then EAGAIN.
        assert_eq!(tfd.read(&mut buf, None), Ok(8));
        assert_eq!(u64::from_le_bytes(buf), 1);
        assert_eq!(tfd.read(&mut buf, None), Err(EAGAIN));
    }

    #[test]
    fn periodic_counts_missed_expirations_and_disarm_returns_old() {
        let tfd = TimerFd::new(CLOCK_MONOTONIC, TFD_NONBLOCK).unwrap();
        let spec = Itimerspec::from_durations(Duration::from_millis(15), Duration::from_millis(15));
        tfd.settime(0, &spec).unwrap();

        // Sleep across several periods without reading.
        thread::sleep(Duration::from_millis(85));

        let cur = tfd.gettime().unwrap();
        assert_eq!(
            (cur.it_interval.tv_sec, cur.it_interval.tv_nsec),
            (0, 15_000_000)
        );
        assert!(cur.it_value.tv_sec == 0 && cur.it_value.tv_nsec > 0);

        let mut buf = [0u8; 8];
        assert_eq!(tfd.read(&mut buf, None), Ok(8));
        let count = u64::from_le_bytes(buf);
        assert!(
            count >= 3,
            "expected missed periodic expirations >= 3, got {count}"
        );

        // Disarm with zero it_value returns old remaining + interval and clears pending.
        let old = tfd.settime(0, &Itimerspec::zero()).unwrap();
        assert_eq!(
            (old.it_interval.tv_sec, old.it_interval.tv_nsec),
            (0, 15_000_000)
        );
        assert_eq!(tfd.gettime().unwrap(), Itimerspec::zero());

        thread::sleep(Duration::from_millis(30));
        assert_eq!(tfd.read(&mut buf, None), Err(EAGAIN));
    }

    #[test]
    fn absolute_monotonic_and_realtime_timers() {
        // 1. Absolute CLOCK_MONOTONIC in the future.
        let mono = TimerFd::new(CLOCK_MONOTONIC, 0).unwrap();
        let now_m = validate_timespec(clock_now(Clock::Monotonic)).unwrap();
        let target_m = now_m + Duration::from_millis(25);
        mono.settime(
            TFD_TIMER_ABSTIME,
            &Itimerspec::from_durations(target_m, Duration::ZERO),
        )
        .unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(mono.read(&mut buf, None), Ok(8));
        assert_eq!(u64::from_le_bytes(buf), 1);

        // 2. Absolute CLOCK_REALTIME in the past fires immediately (including missed periods).
        let rt = TimerFd::new(CLOCK_REALTIME, TFD_NONBLOCK).unwrap();
        let now_r = validate_timespec(clock_now(Clock::Realtime)).unwrap();
        let past_r = now_r.saturating_sub(Duration::from_millis(55));
        rt.settime(
            TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET,
            &Itimerspec::from_durations(past_r, Duration::from_millis(20)),
        )
        .unwrap();
        assert_eq!(rt.read(&mut buf, None), Ok(8));
        let count = u64::from_le_bytes(buf);
        assert!(
            count >= 3,
            "expected past periodic abstime count >= 3, got {count}"
        );

        // 3. Absolute CLOCK_BOOTTIME_ALARM in the future.
        let bt = TimerFd::new(CLOCK_BOOTTIME_ALARM, 0).unwrap();
        let now_b = validate_timespec(clock_now(Clock::BoottimeAlarm)).unwrap();
        bt.settime(
            TFD_TIMER_ABSTIME,
            &Itimerspec::from_durations(now_b + Duration::from_millis(20), Duration::ZERO),
        )
        .unwrap();
        assert_eq!(bt.read_u64(None), Ok(1));
    }

    #[test]
    fn blocking_read_interruptible_with_eintr() {
        let tfd = Arc::new(TimerFd::new(CLOCK_MONOTONIC, 0).unwrap());
        tfd.settime(
            0,
            &Itimerspec::from_durations(Duration::from_secs(60), Duration::ZERO),
        )
        .unwrap();

        let waiter = Arc::new(Waiter::new());
        let intr = waiter.interrupter();
        let tfd2 = Arc::clone(&tfd);
        let w2 = Arc::clone(&waiter);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 8];
            tfd2.read(&mut buf, Some(&w2))
        });

        thread::sleep(Duration::from_millis(20));
        intr.interrupt();
        assert_eq!(handle.join().unwrap(), Err(EINTR));
    }

    #[test]
    fn epoll_reports_readiness_when_timer_expires() {
        let ep = Epoll::create1(0).unwrap();
        let tfd = Arc::new(TimerFd::new(CLOCK_MONOTONIC, TFD_NONBLOCK).unwrap());
        let target: Arc<dyn Pollable> = tfd.clone();
        ep.ctl(
            EPOLL_CTL_ADD,
            42,
            &target,
            Some(EpollEvent {
                events: EPOLLIN,
                data: 0x4242,
            }),
        )
        .unwrap();

        // Not ready while disarmed.
        let mut out = [EpollEvent { events: 0, data: 0 }; 4];
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None), Ok(0));

        // Arm for 25ms and wait via blocking epoll_wait.
        tfd.settime(
            0,
            &Itimerspec::from_durations(Duration::from_millis(25), Duration::ZERO),
        )
        .unwrap();
        let n = ep
            .wait(&mut out, Some(Duration::from_secs(2)), None)
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(out[0].events, EPOLLIN);
        assert_eq!(out[0].data, 0x4242);

        // Reading resets readiness until next expiry.
        assert_eq!(tfd.read_u64(None), Ok(1));
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None), Ok(0));
    }
}

#[cfg(test)]
mod review_timer_lifetime {
    use super::*;
    use std::sync::Barrier;

    fn counts(id: u64) -> (usize, bool) {
        let state = TimerScheduler::global().state.lock().unwrap();
        (
            state.deadlines.iter().filter(|(_, t)| *t == id).count(),
            state.timers.contains_key(&id),
        )
    }

    fn arm(t: &TimerFd, sec: u64, period: u64) -> (Instant, u64) {
        t.settime(
            0,
            &Itimerspec::from_durations(Duration::from_secs(sec), Duration::from_secs(period)),
        )
        .unwrap();
        let st = t.inner.state.lock().unwrap();
        (st.next_expiry.unwrap(), st.generation)
    }

    #[test]
    fn last_close_releases_scheduler_entries() {
        let t = TimerFd::new(CLOCK_MONOTONIC, 0).unwrap();
        let id = t.inner.id;
        for sec in [300, 301, 302] {
            arm(&t, sec, 0);
            assert_eq!(counts(id), (1, true));
        }
        drop(t);
        assert_eq!(counts(id), (0, false));
    }

    #[test]
    fn rearm_after_expiry_rejects_old_callback_and_disarm_cleans_up() {
        let t = TimerFd::new(CLOCK_MONOTONIC, TFD_NONBLOCK).unwrap();
        let (deadline, epoch) = arm(&t, 300, 0);
        t.inner.on_deadline(epoch, deadline);
        assert_eq!(counts(t.inner.id), (0, false));
        assert_eq!(t.read_u64(None), Ok(1));

        let (new_deadline, _) = arm(&t, 301, 0);
        t.inner.on_deadline(epoch, new_deadline);
        assert_eq!(counts(t.inner.id), (1, true));
        assert_eq!(t.read_u64(None), Err(EAGAIN));
        t.settime(0, &Itimerspec::default()).unwrap();
        assert_eq!(counts(t.inner.id), (0, false));
    }

    #[test]
    fn close_and_periodic_reschedule_leave_no_record() {
        let t = TimerFd::new(CLOCK_MONOTONIC, 0).unwrap();
        let (deadline, epoch) = arm(&t, 300, 10);
        t.inner.on_deadline(epoch, deadline);
        assert_eq!(counts(t.inner.id), (1, true));

        let next = deadline + Duration::from_secs(10);
        let barrier = Arc::new(Barrier::new(2));
        let gate = barrier.clone();
        let inner = t.inner.clone();
        let worker = thread::spawn(move || {
            gate.wait();
            inner.on_deadline(epoch, next);
        });
        barrier.wait();
        t.close();
        worker.join().unwrap();
        assert_eq!(counts(t.inner.id), (0, false));
        t.inner.on_deadline(epoch, next);
        assert_eq!(counts(t.inner.id), (0, false));
    }
}

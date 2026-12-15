// SPDX-License-Identifier: GPL-3.0-or-later
//! `futex` on [`crate::futex::FutexTable`]. Every guest address is a host
//! address, so one table serves every thread.
//!
//! A waiting thread parks on a condition variable, which a host signal
//! does not end. The signal handler, which may take no lock, writes the
//! thread's id to a pipe instead, and a relay thread interrupts the wait;
//! the call then returns `EINTR`, which the system-call exit turns into
//! delivery or a restart. Waits on the runtime's other wait queues
//! ([`interruptible`]) and blocking binder reads are ended the same way.
//! The relay also passes on the binder device's wake-ups to `epoll`
//! ([`poke_binder`]), which may come with the device's lock held.

use std::os::fd::RawFd;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anzu_abi::errno::*;

use super::task::{self, Task};
use crate::futex::{
    Deadline, FUTEX_CLOCK_REALTIME, FUTEX_CMD_MASK, FUTEX_CMP_REQUEUE, FUTEX_PRIVATE_FLAG,
    FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE_OP, FutexArg4, FutexTable,
    FutexWaiter, Timespec,
};
use crate::waitq::{Interrupter, Waiter};

static TABLE: LazyLock<FutexTable> = LazyLock::new(FutexTable::new);

/// The relay pipe's write end, for the signal handler.
static RELAY: AtomicI32 = AtomicI32::new(-1);

/// A thread's futex state, in its task.
#[derive(Default)]
pub(super) struct Waiting {
    robust: std::sync::atomic::AtomicU64,
    /// Set while the thread is in a futex wait; the signal handler reads it.
    active: AtomicBool,
    waiter: std::sync::Mutex<Option<FutexWaiter>>,
    /// The waiter of a wait on another runtime wait queue.
    other: std::sync::Mutex<Option<Interrupter>>,
}

/// Set when the binder device has woken readers since the relay last
/// passed it on.
static BINDER_WOKEN: AtomicBool = AtomicBool::new(false);

/// Runs `f`, a wait on a runtime wait queue, with a waiter the relay ends
/// for a signal, an `execve` or a fork, as it ends a futex wait.
pub(super) fn interruptible<R>(f: impl FnOnce(&Waiter) -> R) -> R {
    let t = task::this();
    let w = Waiter::new();
    *t.futex.other.lock().unwrap() = Some(w.interrupter());
    t.futex.active.store(true, Ordering::SeqCst);
    // What came before the wait began would find no wait to end.
    if super::signal::deliverable_pending() || task::interrupted() {
        w.interrupt();
    }
    let r = f(&w);
    t.futex.active.store(false, Ordering::SeqCst);
    *t.futex.other.lock().unwrap() = None;
    r
}

/// The binder device's waker: has the relay wake `epoll` waiters on binder
/// files. Takes no lock.
pub(super) fn poke_binder() {
    if !BINDER_WOKEN.swap(true, Ordering::SeqCst) {
        let none = -1i32;
        // SAFETY: a write of 4 bytes to a non-blocking pipe. If the pipe is
        // full, the relay has entries left, and it checks the flag after
        // each.
        unsafe { libc::write(RELAY.load(Ordering::Relaxed), (&raw const none).cast(), 4) };
    }
}

/// Starts the relay thread; again in a `fork` child, which has none.
pub(super) fn init() -> Result<(), String> {
    let mut p = [0; 2];
    // SAFETY: p has room for two descriptors.
    if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
        return Err("creating the futex relay pipe failed".into());
    }
    // SAFETY: plain flag changes on fresh descriptors.
    unsafe {
        for fd in p {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        libc::fcntl(p[1], libc::F_SETFL, libc::O_NONBLOCK);
    }
    let old = RELAY.swap(p[1], Ordering::SeqCst);
    if old >= 0 {
        // SAFETY: the previous relay's write end, which nothing else uses.
        unsafe { libc::close(old) };
    }
    // The relay must never take a guest signal, so it starts with every
    // signal blocked.
    let mut all: libc::sigset_t = 0;
    let mut saved: libc::sigset_t = 0;
    // SAFETY: plain mask changes on this thread.
    unsafe {
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut saved);
    }
    let r = std::thread::Builder::new()
        .name("anzu-futex-relay".into())
        .stack_size(64 << 10)
        .spawn(move || relay(p[0]));
    // SAFETY: as above.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &saved, std::ptr::null_mut()) };
    r.map(drop)
        .map_err(|e| format!("starting the futex relay: {e}"))
}

fn relay(fd: RawFd) {
    let mut tid = 0i32;
    loop {
        // SAFETY: tid has room for the 4 bytes read.
        let n = unsafe { libc::read(fd, (&raw mut tid).cast(), 4) };
        if n == 4 {
            // The thread may be in any process.
            task::with_task(None, tid, |t| {
                if let Some(w) = t.futex.waiter.lock().unwrap().as_ref() {
                    TABLE.interrupt(w);
                }
                if let Some(i) = t.futex.other.lock().unwrap().as_ref() {
                    i.interrupt();
                }
                super::binder::interrupt(t);
            });
            if BINDER_WOKEN.swap(false, Ordering::SeqCst) {
                super::binder::wake_pollers();
            }
        } else if n == 0 || (n < 0 && super::syscall::errno() != -EINTR) {
            return;
        }
    }
}

/// In the host signal handler: ends `task`'s futex wait or blocking binder
/// read, if it is in one, because a signal it may take has arrived, or
/// another thread's `execve` or fork. Async-signal-safe.
pub(super) fn signalled(task: &Task) {
    if task.futex.active.load(Ordering::SeqCst) || task.binder.active() {
        let tid = task.tid();
        // SAFETY: a write of 4 bytes to a non-blocking pipe.
        unsafe { libc::write(RELAY.load(Ordering::Relaxed), (&raw const tid).cast(), 4) };
    }
}

/// Wakes one waiter on the word at `addr`, as a thread's exit does for its
/// `clear_tid` word.
pub(super) fn wake_one(addr: u64) {
    if addr != 0 && addr.is_multiple_of(4) {
        // SAFETY: the guest named this address for its thread id.
        let word = unsafe { &*(addr as *const AtomicU32) };
        TABLE.wake(word, 1);
    }
}

/// Wakes every waiter on `word`, as `init` does after it changes a
/// property.
pub(super) fn wake_all(word: &AtomicU32) {
    TABLE.wake(word, usize::MAX);
}

pub(super) fn timespec(p: u64) -> Result<Timespec, i64> {
    if p == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the guest passed a struct timespec, two 64-bit words.
    let w = unsafe { std::ptr::read_unaligned(p as *const [i64; 2]) };
    Ok(Timespec {
        tv_sec: w[0],
        tv_nsec: w[1],
    })
}

/// An absolute `CLOCK_MONOTONIC` time as an [`Instant`].
fn monotonic(ts: Timespec) -> Result<Instant, i64> {
    let at = ts.to_duration()?;
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: now is a valid out-buffer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    let now = Duration::new(now.tv_sec as u64, now.tv_nsec as u32);
    let left = at.saturating_sub(now);
    Ok(Instant::now()
        .checked_add(left)
        .unwrap_or_else(Instant::now))
}

/// `futex(uaddr, op, val, timeout or val2, uaddr2, val3)`.
pub(super) fn syscall(a: [u64; 6]) -> i64 {
    let op = a[1] as u32;
    let cmd = op & FUTEX_CMD_MASK;
    if let Some(r) = pi_call(a, cmd) {
        return r.unwrap_or_else(|e| -e);
    }
    let arg4 = match cmd {
        FUTEX_WAIT if a[3] != 0 => match timespec(a[3]) {
            Ok(ts) => FutexArg4::Relative(ts),
            Err(e) => return -e,
        },
        FUTEX_WAIT_BITSET if a[3] != 0 => {
            let ts = match timespec(a[3]) {
                Ok(ts) => ts,
                Err(e) => return -e,
            };
            if op & FUTEX_CLOCK_REALTIME != 0 {
                FutexArg4::RealtimeTimespec(ts)
            } else {
                match monotonic(ts) {
                    Ok(at) => FutexArg4::Absolute(Deadline::Monotonic(at)),
                    Err(e) => return -e,
                }
            }
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE | FUTEX_WAKE_OP => FutexArg4::Count(a[3] as u32),
        _ => FutexArg4::None,
    };
    let FutexArg4::Relative(ts) = arg4 else {
        return attempt(a, arg4);
    };
    // A fork or a late relay message may interrupt the host wait without
    // a guest handler. Charge that time against the original interval.
    let Ok(timeout) = ts.to_duration() else {
        return -EINVAL;
    };
    let start = Instant::now();
    let mut remaining = ts;
    loop {
        let r = attempt(a, FutexArg4::Relative(remaining));
        if r != -EINTR
            || super::signal::deliverable_pending()
            || task::this().zap.load(Ordering::SeqCst)
        {
            return r;
        }
        super::signal::park();
        let left = timeout.saturating_sub(start.elapsed());
        remaining = Timespec {
            tv_sec: left.as_secs() as i64,
            tv_nsec: left.subsec_nanos().into(),
        };
    }
}

fn attempt(a: [u64; 6], arg4: FutexArg4) -> i64 {
    let op = a[1] as u32;
    let cmd = op & FUTEX_CMD_MASK;
    // A shared futex in a property area meets the runtime's wake there.
    let (uaddr, uaddr2) = if op & FUTEX_PRIVATE_FLAG == 0 {
        (
            super::props::futex_addr(a[0]),
            super::props::futex_addr(a[4]),
        )
    } else {
        (a[0], a[4])
    };
    let waits = matches!(cmd, FUTEX_WAIT | FUTEX_WAIT_BITSET);
    let waiting = &task::this().futex;
    let waiter = waits.then(|| {
        let w = FutexWaiter::new();
        *waiting.waiter.lock().unwrap() = Some(w.clone());
        waiting.active.store(true, Ordering::SeqCst);
        w
    });
    // A signal, another thread's execve or its fork, that came before the wait
    // began would find no wait to end.
    let r = if waits && (super::signal::deliverable_pending() || task::interrupted()) {
        Err(EINTR)
    } else {
        // SAFETY: the guest passed these addresses for the futex words,
        // which the table checks for alignment and null.
        unsafe {
            TABLE.futex(
                uaddr as usize,
                op,
                a[2] as u32,
                arg4,
                uaddr2 as usize,
                a[5] as u32,
                waiter.as_ref(),
            )
        }
    };
    if waits {
        waiting.active.store(false, Ordering::SeqCst);
        *waiting.waiter.lock().unwrap() = None;
    }
    match r {
        Ok(n) => n as i64,
        Err(e) => -e,
    }
}

use crate::futex::{
    FUTEX_CMP_REQUEUE_PI, FUTEX_LOCK_PI, FUTEX_LOCK_PI2, FUTEX_TRYLOCK_PI, FUTEX_UNLOCK_PI,
    FUTEX_WAIT_REQUEUE_PI, pi::PiTable,
};
static PI: LazyLock<PiTable> = LazyLock::new(PiTable::default);

fn pi_call(a: [u64; 6], cmd: u32) -> Option<Result<i64, i64>> {
    if !matches!(
        cmd,
        FUTEX_LOCK_PI
            | FUTEX_LOCK_PI2
            | FUTEX_TRYLOCK_PI
            | FUTEX_UNLOCK_PI
            | FUTEX_WAIT_REQUEUE_PI
            | FUTEX_CMP_REQUEUE_PI
    ) {
        return None;
    }
    Some(pi_op(a, cmd).map(|v| v as i64))
}

fn pi_op(a: [u64; 6], cmd: u32) -> Result<usize, i64> {
    let realtime = a[1] as u32 & FUTEX_CLOCK_REALTIME != 0;
    if realtime && !matches!(cmd, FUTEX_LOCK_PI2 | FUTEX_WAIT_REQUEUE_PI) {
        return Err(ENOSYS);
    }
    let end = if a[3] != 0 && matches!(cmd, FUTEX_LOCK_PI | FUTEX_LOCK_PI2 | FUTEX_WAIT_REQUEUE_PI)
    {
        let ts = timespec(a[3])?;
        if realtime || cmd == FUTEX_LOCK_PI {
            ts.to_realtime()?.map(Deadline::Realtime)
        } else {
            Some(Deadline::Monotonic(monotonic(ts)?))
        }
    } else {
        None
    };
    let word = |addr: u64| {
        if addr & 3 != 0 {
            return Err(EINVAL);
        }
        if addr == 0 {
            return Err(EFAULT);
        }
        // SAFETY: as in attempt, the guest supplies live aligned futex words.
        Ok(unsafe { &*(addr as *const AtomicU32) })
    };
    let w = word(a[0])?;
    let tid = task::this().tid() as u32;
    let stop = || task::interrupted() || super::signal::deliverable_pending();
    match cmd {
        FUTEX_UNLOCK_PI => PI.release(w, tid, false),
        FUTEX_CMP_REQUEUE_PI => PI.requeue(w, a[5] as u32, word(a[4])?, a[2] as u32, a[3] as u32),
        FUTEX_WAIT_REQUEUE_PI => PI.wait_requeue(w, a[2] as u32, word(a[4])?, tid, end, stop),
        _ => PI.lock(w, tid, cmd == FUTEX_TRYLOCK_PI, end, stop),
    }
}

// AArch64 robust_list_head: first tagged link, signed offset, pending link.
// See set_robust_list(2) and Documentation/locking/robust-futexes.rst.
pub(super) fn set_robust(head: u64, len: u64) -> i64 {
    if len != 24 {
        return -EINVAL;
    }
    task::this().futex.robust.store(head, Ordering::Release);
    0
}

fn read_link(addr: u64) -> Option<u64> {
    let mut value = 0u64;
    let mut size = 0;
    // SAFETY: Mach validates the source and copies into a live u64.
    let kr = unsafe {
        mach2::vm::mach_vm_read_overwrite(
            mach2::traps::mach_task_self(),
            addr,
            8,
            &raw mut value as u64,
            &mut size,
        )
    };
    (kr == 0 && size == 8).then_some(value)
}

pub(super) fn owner_exit(t: &Task) {
    use anzu_abi::uapi::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};
    let head = t.futex.robust.swap(0, Ordering::AcqRel);
    if head == 0 {
        return;
    }
    let Some(mut link) = read_link(head) else {
        return;
    };
    let Some(offset) = read_link(head.wrapping_add(8)) else {
        return;
    };
    let Some(pending) = read_link(head.wrapping_add(16)) else {
        return;
    };
    let tid = t.tid() as u32;
    let recover = |tag: u64| {
        let addr = (tag & !1).wrapping_add(offset);
        if addr == 0 || addr & 3 != 0 || read_link(addr & !7).is_none() {
            return;
        }
        // SAFETY: registered guest mutexes supply writable aligned futexes.
        let w = unsafe { &*(addr as *const AtomicU32) };
        if tag & 1 != 0 {
            let _ = PI.release(w, tid, true);
        } else if let Ok(old) = w.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            (v & FUTEX_TID_MASK == tid).then_some((v & FUTEX_WAITERS) | FUTEX_OWNER_DIED)
        }) && old & FUTEX_WAITERS != 0
        {
            TABLE.wake(w, 1);
        }
    };
    // Linux caps a walk at ROBUST_LIST_LIMIT, even for a cyclic list.
    for _ in 0..2048 {
        let node = link & !1;
        if node == head || node == 0 {
            break;
        }
        let Some(next) = read_link(node) else { break };
        if node != pending & !1 {
            recover(link)
        }
        link = next;
    }
    if pending & !1 != 0 {
        recover(pending)
    }
}

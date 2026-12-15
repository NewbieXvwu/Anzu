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

use super::files::guest;
use super::task::{self, Task};
use crate::futex::{
    Deadline, FUTEX_CLOCK_REALTIME, FUTEX_CMD_MASK, FUTEX_CMP_REQUEUE, FUTEX_PRIVATE_FLAG,
    FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE, FUTEX_WAKE_BITSET, FUTEX_WAKE_OP,
    FutexArg4, FutexTable, FutexWaiter, Timespec,
};
use crate::mm::{Backing, PROT_READ, PROT_WRITE};
use crate::waitq::{Interrupter, Waiter};

static TABLE: LazyLock<FutexTable> = LazyLock::new(FutexTable::new);

/// The relay pipe's write end, for the signal handler.
static RELAY: AtomicI32 = AtomicI32::new(-1);

/// A thread's futex state, in its task.
#[derive(Default)]
pub(super) struct Waiting {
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

/// Copies the guest's `struct timespec`; `EFAULT` for a null or inaccessible
/// pointer, as `get_timespec64()` does.
pub(super) fn timespec(p: u64) -> Result<Timespec, i64> {
    let mut bytes = [0u8; 16];
    if guest::read(p, &mut bytes) != bytes.len() {
        return Err(EFAULT);
    }
    let mut words = [0i64; 2];
    for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<8>().0) {
        *word = i64::from_ne_bytes(*chunk);
    }
    Ok(Timespec {
        tv_sec: words[0],
        tv_nsec: words[1],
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

/// Whether the guest can read the futex word at `addr`. A shared key
/// (`get_futex_key()`, `kernel/futex/core.c`) must be writable unless it is
/// file-backed: a read-only anonymous page can never change, while a
/// read-only file mapping (bionic's property area) still has a valid key.
fn readable(addr: u64, shared_key: bool) -> bool {
    let maps = super::vm::maps();
    let Some((_, region)) = maps.find(addr) else {
        return false;
    };
    if addr.checked_add(4).is_none_or(|end| region.end < end) {
        return false;
    }
    let read = region.prot & PROT_READ != 0;
    let write = region.prot & PROT_WRITE != 0;
    read && (!shared_key || write || matches!(region.backing, Backing::File { .. }))
}

/// Whether the guest can write the futex word at `addr` (`WAKE_OP`'s second
/// word and a shared write key).
fn writable(addr: u64) -> bool {
    let maps = super::vm::maps();
    let Some((_, region)) = maps.find(addr) else {
        return false;
    };
    if addr.checked_add(4).is_none_or(|end| region.end < end) {
        return false;
    }
    region.prot & PROT_WRITE != 0
}

/// The guest-pointer checks Linux makes for a futex call, in its order
/// (`kernel/futex/syscalls.c`, `core.c`, `waitwake.c` and `requeue.c`):
/// negative requeue counts and a zero bitset are `EINVAL` before any memory
/// is looked at; every futex word must be aligned; a shared key takes a read
/// or write key as `get_futex_key()` does (`FUTEX_READ` needs read access,
/// and write access or a file backing; `FUTEX_WRITE` needs write access),
/// while a private key only has to be a user address; WAIT and
/// CMP_REQUEUE also read the first word. A faulting word returns `EFAULT`
/// here so the table never touches it.
fn check_access(a: [u64; 6]) -> Result<(), i64> {
    let op = a[1] as u32;
    let cmd = op & FUTEX_CMD_MASK;
    let shared = op & FUTEX_PRIVATE_FLAG == 0;
    let aligned = |addr: u64| {
        if addr.is_multiple_of(4) {
            Ok(())
        } else {
            Err(EINVAL)
        }
    };
    // A private key only goes through `access_ok()`, which every aligned
    // non-null guest address passes; null then fails later as EFAULT.
    let key_read = |addr: u64| -> Result<(), i64> {
        aligned(addr)?;
        if !shared || readable(addr, true) {
            Ok(())
        } else {
            Err(EFAULT)
        }
    };
    let wait_read = |addr: u64| -> Result<(), i64> {
        aligned(addr)?;
        if readable(addr, shared) {
            Ok(())
        } else {
            Err(EFAULT)
        }
    };
    match cmd {
        FUTEX_WAIT => wait_read(a[0]),
        FUTEX_WAIT_BITSET => {
            if a[5] as u32 == 0 {
                return Err(EINVAL);
            }
            wait_read(a[0])
        }
        FUTEX_WAKE => key_read(a[0]),
        FUTEX_WAKE_BITSET => {
            if a[5] as u32 == 0 {
                return Err(EINVAL);
            }
            key_read(a[0])
        }
        FUTEX_WAKE_OP => {
            key_read(a[0])?;
            aligned(a[4])?;
            if writable(a[4]) { Ok(()) } else { Err(EFAULT) }
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            if (a[2] as i32) < 0 || (a[3] as i32) < 0 {
                return Err(EINVAL);
            }
            key_read(a[0])?;
            key_read(a[4])?;
            if cmd == FUTEX_CMP_REQUEUE && !readable(a[0], shared) {
                return Err(EFAULT);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `futex(uaddr, op, val, timeout or val2, uaddr2, val3)`.
pub(super) fn syscall(a: [u64; 6]) -> i64 {
    let op = a[1] as u32;
    let cmd = op & FUTEX_CMD_MASK;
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
    // Linux copies the timeout in `syscall`, then checks counts, bitsets and
    // every guest word before the futex table sees them.
    if let Err(e) = check_access(a) {
        return -e;
    }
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

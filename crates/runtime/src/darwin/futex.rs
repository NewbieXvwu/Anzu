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
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anzu_abi::errno::*;

use super::files::guest;
use super::task::{self, Task};
use crate::futex::{
    Deadline, FUTEX_CLOCK_REALTIME, FUTEX_CMD_MASK, FUTEX_CMP_REQUEUE, FUTEX_PRIVATE_FLAG,
    FUTEX_REQUEUE, FUTEX_WAIT, FUTEX_WAIT_BITSET, FUTEX_WAKE_OP, FutexArg4, FutexTable,
    FutexWaiter, Timespec,
};
use crate::robust;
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
    /// The head of the thread's robust futex list, or 0. A new task, as a
    /// fork child or a new thread gets, has none.
    robust: AtomicU64,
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

/// Runs `f` on the 32-bit futex word at guest address `addr`, or returns
/// `None` when the guest maps no readable word there (or no writable one,
/// when `write` is set). The address-space lock is held across the host
/// check and the access, so a sibling thread's `munmap`, `mprotect` or
/// `mremap` cannot remove or reprotect the page in between: the host
/// access stays valid for as long as `f` runs. Callers must not hold a lock
/// that any of those paths takes while calling this.
fn with_word<R>(addr: u64, write: bool, f: impl FnOnce(&AtomicU32) -> R) -> Option<R> {
    if addr == 0 || !addr.is_multiple_of(4) {
        return None;
    }
    let maps = super::vm::maps();
    if !maps.covers(addr, 4) {
        return None;
    }
    if guest::io_len(addr, 4, write) != Ok(4) {
        return None;
    }
    // SAFETY: the address-space lock is held, so the guest's `munmap`,
    // `mprotect` and `mremap` paths cannot unmap or reprotect this page
    // before the access ends; the mapping covers the word and the host
    // protection allows the access; and the address is 4-byte aligned, so
    // it is a valid `AtomicU32`.
    let word = unsafe { &*(addr as *const AtomicU32) };
    Some(f(word))
}

/// Wakes one waiter on the word at `addr`, as a thread's exit does for its
/// `clear_tid` word and the robust-list walk does for a woken lock. A word
/// the guest protected or unmapped is not a futex word any more: waking it
/// wakes nobody, as Linux's `futex_wake` does when `get_futex_key` fails
/// with `EFAULT`.
pub(super) fn wake_one(addr: u64) {
    let _ = with_word(addr, false, |word| {
        TABLE.wake(word, 1);
    });
}

/// `set_robust_list(head, len)`, as `kernel/futex/syscalls.c` in Linux: a
/// length other than the head's size is `EINVAL`.
pub(super) fn set_robust_list(head: u64, len: u64) -> i64 {
    if len != robust::HEAD_SIZE {
        return -EINVAL;
    }
    task::this().futex.robust.store(head, Ordering::Relaxed);
    0
}

/// `get_robust_list(pid, head_ptr, len_ptr)`: the list of thread `pid`, the
/// caller's for 0. Linux also asks for ptrace access to another process's
/// thread; any guest thread may read any other's here.
pub(super) fn get_robust_list(pid: i32, head_ptr: u64, len_ptr: u64) -> i64 {
    let head = if pid == 0 {
        Some(task::this().futex.robust.load(Ordering::Relaxed))
    } else {
        task::with_task(None, pid, |t| t.futex.robust.load(Ordering::Relaxed))
    };
    let Some(head) = head else {
        return -ESRCH;
    };
    if guest::write(len_ptr, &robust::HEAD_SIZE.to_le_bytes()) != 8 {
        return -EFAULT;
    }
    guest::output(head_ptr, &head.to_le_bytes(), 0)
}

/// Marks the robust locks `task` still holds as their owner died and drops
/// its list, as Linux does when a thread exits or calls `execve`
/// (`futex_exit_release()` and `futex_exec_release()` in
/// `kernel/futex/core.c`). Runs on `task`'s own thread, before its memory
/// goes.
pub(super) fn release_robust(task: &Task) {
    let head = task.futex.robust.swap(0, Ordering::Relaxed);
    if head != 0 {
        robust::exit(&mut Memory, head, task.tid() as u32);
    }
}

/// The calling process's memory for [`robust::exit`].
struct Memory;

impl robust::Memory for Memory {
    fn read_u64(&mut self, addr: u64) -> Option<u64> {
        let mut b = [0; 8];
        (guest::read(addr, &mut b) == 8).then(|| u64::from_le_bytes(b))
    }

    fn read_u32(&mut self, addr: u64) -> Option<u32> {
        let mut b = [0; 4];
        (guest::read(addr, &mut b) == 4).then(|| u32::from_le_bytes(b))
    }

    fn compare_exchange(&mut self, addr: u64, old: u32, new: u32) -> Option<u32> {
        with_word(addr, true, |word| {
            match word.compare_exchange(old, new, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(v) | Err(v) => v,
            }
        })
    }

    fn wake(&mut self, addr: u64) {
        wake_one(addr);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::thread;

    use anzu_abi::uapi::{FUTEX_OWNER_DIED, FUTEX_WAITERS};

    use crate::mm::{PROT_READ, PROT_WRITE};

    const PAGE: usize = super::super::vm::PAGE as usize;

    fn region() -> crate::mm::Region {
        super::super::vm::anon((PROT_READ | PROT_WRITE) as u64, false, None)
    }

    /// A private anonymous host mapping the guest address space knows about,
    /// unmapped and forgotten when dropped.
    struct Mapped {
        base: u64,
        len: usize,
    }

    impl Mapped {
        fn new(pages: usize) -> Self {
            let len = pages * PAGE;
            // SAFETY: an anonymous private mapping of our own.
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert!(
                p != libc::MAP_FAILED,
                "mmap: {}",
                std::io::Error::last_os_error()
            );
            let base = p as u64;
            super::super::vm::maps().map(base, len as u64, region());
            Self { base, len }
        }
    }

    impl Drop for Mapped {
        fn drop(&mut self) {
            let mut maps = super::super::vm::maps();
            maps.unmap(self.base, self.len as u64);
            // SAFETY: our own mapping, with the address space lock held.
            unsafe { libc::munmap(self.base as *mut _, self.len) };
        }
    }

    fn set_word(addr: u64, v: u32) -> bool {
        guest::write(addr, &v.to_le_bytes()) == 4
    }

    fn get_word(addr: u64) -> u32 {
        let mut b = [0; 4];
        assert_eq!(guest::read(addr, &mut b), 4);
        u32::from_le_bytes(b)
    }

    /// A sibling that holds the address-space lock while the word's page is
    /// unmapped models `munmap` on another thread. `compare_exchange` must
    /// wait for that sibling instead of testing and then dereferencing the
    /// word, so it sees the word only once the page is back.
    #[test]
    fn compare_exchange_waits_for_an_unmapping_sibling() {
        let m = Mapped::new(1);
        let page = m.base;
        let addr = page + 0x40;
        assert!(set_word(addr, 5));

        let (unmapped_tx, unmapped_rx) = mpsc::channel();
        let (returned_tx, returned_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let holder = thread::spawn(move || {
            // The sibling is in `munmap`: it takes the address space, removes
            // the page and keeps the lock until the page is back.
            let mut maps = super::super::vm::maps();
            // SAFETY: our own mapping, with the address space lock held.
            assert_eq!(unsafe { libc::munmap(page as *mut _, PAGE) }, 0);
            maps.unmap(page, PAGE as u64);
            unmapped_tx.send(()).unwrap();
            // While the page is gone and the lock is held, a compare_exchange
            // that does not take the lock fails at once; one that takes the
            // lock cannot run yet.
            let early = returned_rx.recv_timeout(Duration::from_millis(250)).is_ok();
            // SAFETY: remapping our own page at the same address.
            let p = unsafe {
                libc::mmap(
                    page as *mut _,
                    PAGE,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            assert_eq!(p as u64, page, "remap");
            maps.map(page, PAGE as u64, region());
            // Still under the lock: the word is reachable again. Write 5
            // directly, since a guest write may race the sibling in general.
            // SAFETY: the page is mapped and the address space lock is held.
            unsafe { (addr as *mut u32).write(5) };
            drop(maps);
            assert!(
                !early,
                "compare_exchange touched the word while it was unmapped"
            );
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("compare_exchange did not return");
        });

        unmapped_rx.recv().unwrap();
        let mut mem = Memory;
        let r = robust::Memory::compare_exchange(&mut mem, addr, 5, 9);
        returned_tx.send(()).unwrap();
        done_tx.send(()).unwrap();
        holder.join().unwrap();
        assert_eq!(r, Some(5), "the word is there when the lock is released");
        assert_eq!(get_word(addr), 9);
    }

    /// A word on a page the guest protected or unmapped cannot be woken or
    /// marked; the futex and robust-list calls must leave it alone without
    /// faulting.
    #[test]
    fn wake_and_compare_exchange_ignore_an_unreachable_word() {
        let m = Mapped::new(1);
        let page = m.base;
        let addr = page + 0x40;
        assert!(set_word(addr, 7));

        // A sibling protected the page: the word is still in the address
        // space record, but the guest cannot read or write it.
        // SAFETY: our own mapping.
        assert_eq!(
            unsafe { libc::mprotect(page as *mut _, PAGE, libc::PROT_NONE) },
            0
        );
        assert!(super::super::vm::maps().protect(page, PAGE as u64, 0));
        wake_one(addr);
        let mut mem = Memory;
        robust::Memory::wake(&mut mem, addr);
        assert_eq!(
            robust::Memory::compare_exchange(&mut mem, addr, 7, 8),
            None
        );

        // And a page the guest unmapped: waking or touching its old word is
        // a no-op.
        let mut maps = super::super::vm::maps();
        // SAFETY: our own mapping, with the address space lock held.
        assert_eq!(unsafe { libc::munmap(page as *mut _, PAGE) }, 0);
        maps.unmap(page, PAGE as u64);
        drop(maps);
        wake_one(addr);
        robust::Memory::wake(&mut mem, addr);
        assert_eq!(
            robust::Memory::compare_exchange(&mut mem, addr, 7, 8),
            None
        );
    }

    /// A sibling unmaps and remaps the page holding the lock word while the
    /// exiting thread walks a robust list over it. The walk must end or skip
    /// safely: no host fault, and the word is left holding only the state it
    /// started in, the state the walk writes, or zero after a remap.
    #[test]
    fn robust_exit_races_with_unmap_and_remap() {
        let m = Mapped::new(2);
        let page = m.base + PAGE as u64;
        let head = m.base;
        let entry = m.base + 0x100;
        let lock = page + 0x40;
        let tid = 4321u32;
        let offset = lock.wrapping_sub(entry);
        let next = head;
        // The list lives on the stable page: one entry, then back to `head`.
        assert_eq!(guest::write(head, &next.to_le_bytes()), 8);
        assert_eq!(guest::write(head + 8, &offset.to_le_bytes()), 8);
        assert_eq!(guest::write(head + 16, &0u64.to_le_bytes()), 8);
        assert_eq!(guest::write(entry, &next.to_le_bytes()), 8);
        assert_eq!(guest::write(entry + 16, &0u64.to_le_bytes()), 8);

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let racing = stop.clone();
        let racer = thread::spawn(move || {
            while !racing.load(Ordering::Relaxed) {
                let mut maps = super::super::vm::maps();
                // SAFETY: our own mapping, with the address space lock held.
                assert_eq!(unsafe { libc::munmap(page as *mut _, PAGE) }, 0);
                maps.unmap(page, PAGE as u64);
                // SAFETY: remapping our own page at the same address.
                let p = unsafe {
                    libc::mmap(
                        page as *mut _,
                        PAGE,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                        -1,
                        0,
                    )
                };
                assert_eq!(p as u64, page, "remap");
                maps.map(page, PAGE as u64, region());
                drop(maps);
            }
        });

        let armed = tid | FUTEX_WAITERS;
        let died = FUTEX_OWNER_DIED | FUTEX_WAITERS;
        for _ in 0..2000 {
            // A failed arming means the page was unmapped: the walk has
            // nothing to mark, as on Linux when the word was unmapped before
            // the exit walk read it.
            if set_word(lock, armed) {
                let mut mem = Memory;
                robust::exit(&mut mem, head, tid);
            }
        }
        stop.store(true, Ordering::Relaxed);
        racer.join().unwrap();

        // The racer may have left the page unmapped; bring it back to read
        // the word. A remap zeroes it, which is what a lost arming leaves.
        let word = {
            let mut maps = super::super::vm::maps();
            if maps.covers(lock, 4) {
                get_word(lock)
            } else {
                // SAFETY: remapping our own page at the same address.
                let p = unsafe {
                    libc::mmap(
                        page as *mut _,
                        PAGE,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                        -1,
                        0,
                    )
                };
                assert_eq!(p as u64, page, "remap");
                maps.map(page, PAGE as u64, region());
                0
            }
        };
        assert!(
            word == 0 || word == armed || word == died,
            "bogus robust word {word:#x}"
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! `eventfd`, `timerfd` and `epoll` on the runtime's own objects
//! ([`crate::eventfd`], [`crate::timerfd`], [`crate::epoll`]), held in the
//! guest's descriptor table. `epoll` watches these objects and binder
//! device files; a host descriptor cannot be watched yet (`EPERM`). Blocking
//! calls wait on the runtime's wait queues, which the futex relay ends for
//! a signal, an `execve` or a fork. `ppoll` and `pselect6` take both
//! runtime objects and host descriptors.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anzu_abi::errno::*;

use super::files::{self, File, Object};
use super::futex::interruptible;
use super::{signal, task};
use crate::epoll::{Epoll, EpollEvent};
use crate::eventfd::EventFd;
use crate::timerfd::{Itimerspec, TimerFd};
use crate::waitq::Pollable;

fn result(r: Result<usize, i64>) -> i64 {
    match r {
        Ok(n) => n as i64,
        Err(e) => -e,
    }
}

/// An `epoll_wait` timeout in milliseconds: none when negative.
fn ms(timeout: u64) -> Option<Duration> {
    u64::try_from(timeout as i32)
        .ok()
        .map(Duration::from_millis)
}

/// Runs `f`, a wait of at most the time it is given, until it ends for
/// something other than another thread's fork or stop. The wait goes on
/// after the stop with what is left of `timeout`, so the guest sees
/// neither an `EINTR` nor a longer wait, as on Linux, whose timeouts
/// count from the call (man 2 epoll_wait, man 2 ppoll).
fn timed<T>(
    timeout: Option<Duration>,
    mut f: impl FnMut(Option<Duration>) -> Result<T, i64>,
) -> Result<T, i64> {
    let deadline = timeout.map(|d| Instant::now() + d);
    loop {
        let r = f(deadline.map(|d| d.saturating_duration_since(Instant::now())));
        if !matches!(r, Err(EINTR))
            || signal::deliverable_pending()
            || task::this().zap.load(Ordering::SeqCst)
        {
            return r;
        }
        signal::park();
    }
}

/// `eventfd2(initval, flags)`.
pub(super) fn eventfd2(initval: u64, flags: u64) -> i64 {
    match EventFd::new(initval as u32, flags as u32) {
        Ok(e) => {
            let (nonblock, cloexec) = (e.is_nonblock(), e.is_cloexec());
            files::install_object(Object::EventFd(Arc::new(e)), nonblock, cloexec)
        }
        Err(e) => -e,
    }
}

/// `timerfd_create(clockid, flags)`.
pub(super) fn timerfd_create(clockid: u64, flags: u64) -> i64 {
    match TimerFd::new(clockid as i32, flags as u32) {
        Ok(t) => {
            let (nonblock, cloexec) = (t.is_nonblock(), t.is_cloexec());
            files::install_object(Object::TimerFd(Arc::new(t)), nonblock, cloexec)
        }
        Err(e) => -e,
    }
}

fn timerfd(fd: u64) -> Result<Arc<TimerFd>, i64> {
    let f = files::get(fd as i32)?;
    match &f.object {
        Some(Object::TimerFd(t)) => Ok(t.clone()),
        _ => Err(EINVAL),
    }
}

/// `timerfd_settime(fd, flags, new, old)`.
pub(super) fn timerfd_settime(fd: u64, flags: u64, new: u64, old: u64) -> i64 {
    let t = match timerfd(fd) {
        Ok(t) => t,
        Err(e) => return -e,
    };
    if new == 0 {
        return -EFAULT;
    }
    // SAFETY: the guest passed a struct itimerspec.
    let spec = unsafe { std::ptr::read_unaligned(new as *const Itimerspec) };
    // The timer thread may start here; it must take no guest signal.
    let mask = signal::block_all();
    let r = t.settime(flags as u32, &spec);
    signal::restore_mask(&mask);
    match r {
        Ok(prev) => {
            if old != 0 {
                // SAFETY: the guest passed room for a struct itimerspec.
                unsafe { std::ptr::write_unaligned(old as *mut Itimerspec, prev) };
            }
            0
        }
        Err(e) => -e,
    }
}

/// `timerfd_gettime(fd, cur)`.
pub(super) fn timerfd_gettime(fd: u64, cur: u64) -> i64 {
    let t = match timerfd(fd) {
        Ok(t) => t,
        Err(e) => return -e,
    };
    match t.gettime() {
        Ok(v) => {
            if cur == 0 {
                return -EFAULT;
            }
            // SAFETY: the guest passed room for a struct itimerspec.
            unsafe { std::ptr::write_unaligned(cur as *mut Itimerspec, v) };
            0
        }
        Err(e) => -e,
    }
}

/// `epoll_create1(flags)`.
pub(super) fn epoll_create1(flags: u64) -> i64 {
    match Epoll::create1(flags as u32) {
        Ok(e) => {
            let cloexec = e.is_cloexec();
            files::install_object(Object::Epoll(e), false, cloexec)
        }
        Err(e) => -e,
    }
}

fn epoll(fd: u64) -> Result<Arc<Epoll>, i64> {
    let f = files::get(fd as i32)?;
    match &f.object {
        Some(Object::Epoll(e)) => Ok(e.clone()),
        _ => Err(EINVAL),
    }
}

/// `epoll_ctl(epfd, op, fd, event)`.
pub(super) fn epoll_ctl(epfd: u64, op: u64, fd: u64, event: u64) -> i64 {
    let ep = match epoll(epfd) {
        Ok(e) => e,
        Err(e) => return -e,
    };
    let target = match files::get(fd as i32) {
        Ok(f) => f,
        Err(e) => return -e,
    };
    let Some(target) = target.pollable() else {
        if super::syscall::strace() {
            eprintln!("anzu: epoll_ctl: descriptor {fd} is a host file, which epoll cannot watch");
        }
        return -EPERM;
    };
    let ev = (event != 0).then(|| {
        // SAFETY: the guest passed a struct epoll_event.
        unsafe { std::ptr::read_unaligned(event as *const EpollEvent) }
    });
    match ep.ctl(op as u32, fd as i32, &target, ev) {
        Ok(()) => 0,
        Err(e) => -e,
    }
}

/// `epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize)`.
pub(super) fn epoll_pwait(a: [u64; 6]) -> i64 {
    let ep = match epoll(a[0]) {
        Ok(e) => e,
        Err(e) => return -e,
    };
    let max = a[2] as i32;
    if max <= 0 || a[1] == 0 {
        return -EINVAL;
    }
    let mut events = vec![EpollEvent::default(); max as usize];
    let mut wait = || {
        timed(ms(a[3]), |t| {
            interruptible(|w| ep.wait(&mut events, t, Some(w)))
        })
    };
    let r = if a[4] != 0 {
        if a[5] != 8 {
            return -EINVAL;
        }
        // SAFETY: a guest pointer to a sigset_t.
        let set = unsafe { *(a[4] as *const u64) };
        signal::with_wait_mask(set, wait)
    } else {
        wait()
    };
    match r {
        Ok(n) => {
            // SAFETY: the guest passed room for maxevents events.
            unsafe {
                std::ptr::copy_nonoverlapping(events.as_ptr(), a[1] as *mut EpollEvent, n);
            }
            n as i64
        }
        Err(e) => -e,
    }
}

/// `epoll_pwait2(epfd, events, maxevents, timeout, sigmask, sigsetsize)`:
/// `epoll_pwait` with a `struct timespec` timeout, none when null (man 2
/// epoll_wait).
pub(super) fn epoll_pwait2(a: [u64; 6]) -> i64 {
    let ep = match epoll(a[0]) {
        Ok(e) => e,
        Err(e) => return -e,
    };
    let max = a[2] as i32;
    if max <= 0 || a[1] == 0 {
        return -EINVAL;
    }
    let timeout = match timespec(a[3]) {
        Ok(t) => t,
        Err(e) => return -e,
    };
    let mut events = vec![EpollEvent::default(); max as usize];
    let mut wait = || {
        timed(timeout, |t| {
            interruptible(|w| ep.wait(&mut events, t, Some(w)))
        })
    };
    let r = if a[4] != 0 {
        if a[5] != 8 {
            return -EINVAL;
        }
        // SAFETY: a guest pointer to a sigset_t.
        let set = unsafe { *(a[4] as *const u64) };
        signal::with_wait_mask(set, wait)
    } else {
        wait()
    };
    match r {
        Ok(n) => {
            // SAFETY: the guest passed room for maxevents events.
            unsafe {
                std::ptr::copy_nonoverlapping(events.as_ptr(), a[1] as *mut EpollEvent, n);
            }
            n as i64
        }
        Err(e) => -e,
    }
}

/// The guest's `struct timespec` at `at` as a timeout: none when `at` is
/// null, `EINVAL` when out of range.
fn timespec(at: u64) -> Result<Option<Duration>, i64> {
    if at == 0 {
        return Ok(None);
    }
    // SAFETY: a guest pointer to a struct timespec.
    let ts = unsafe { *(at as *const [i64; 2]) };
    if ts[0] < 0 || !(0..1_000_000_000).contains(&ts[1]) {
        return Err(EINVAL);
    }
    Ok(Some(Duration::new(ts[0] as u64, ts[1] as u32)))
}

/// `read` on a runtime object; `None` for other files.
pub(super) fn read(f: &File, buf: u64, len: u64) -> Option<i64> {
    // SAFETY: the guest passed a buffer of len bytes.
    let b = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, len as usize) };
    Some(match f.object.as_ref()? {
        Object::EventFd(e) => result(interruptible(|w| e.read(b, Some(w)))),
        Object::TimerFd(t) => result(interruptible(|w| t.read(b, Some(w)))),
        Object::Epoll(_) => -EINVAL,
        Object::PropSock(p) => result(p.recv(b)),
        Object::Userfaultfd(u) => super::uffd::read(u, len),
    })
}

/// `write` on a runtime object; `None` for other files.
pub(super) fn write(f: &File, buf: u64, len: u64) -> Option<i64> {
    // SAFETY: the guest passed a buffer of len bytes.
    let b = unsafe { std::slice::from_raw_parts(buf as *const u8, len as usize) };
    Some(match f.object.as_ref()? {
        Object::EventFd(e) => result(interruptible(|w| e.write(b, Some(w)))),
        Object::TimerFd(_) | Object::Epoll(_) | Object::Userfaultfd(_) => -EINVAL,
        Object::PropSock(p) => result(p.send(b)),
    })
}

/// `O_NONBLOCK` set or cleared with `F_SETFL` on a runtime object.
pub(super) fn set_nonblock(f: &File, on: bool) {
    match &f.object {
        Some(Object::EventFd(e)) => e.set_nonblock(on),
        Some(Object::TimerFd(t)) => t.set_nonblock(on),
        Some(Object::Userfaultfd(u)) => u.set_nonblock(on),
        _ => {}
    }
}

/// `struct pollfd`.
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

// asm-generic/poll.h. Darwin shares the low bits; its POLLWRNORM is
// POLLOUT and its POLLWRBAND is Linux's POLLWRNORM.
const POLLIN: i16 = 0x1;
const POLLPRI: i16 = 0x2;
const POLLOUT: i16 = 0x4;
const POLLERR: i16 = 0x8;
const POLLHUP: i16 = 0x10;
const POLLNVAL: i16 = 0x20;
const POLLRDNORM: i16 = 0x40;
const POLLRDBAND: i16 = 0x80;
const POLLWRNORM: i16 = 0x100;
const POLLWRBAND: i16 = 0x200;
/// What poll reports whether asked or not.
const ALWAYS: i16 = POLLERR | POLLHUP | POLLNVAL;
/// The bits Linux and Darwin agree on: IN, PRI, OUT, ERR, HUP, NVAL,
/// RDNORM and RDBAND.
const SHARED: i16 = 0xff;

fn to_host(events: i16) -> i16 {
    let mut h = events & SHARED;
    if events & POLLWRNORM != 0 {
        h |= libc::POLLWRNORM;
    }
    if events & POLLWRBAND != 0 {
        h |= libc::POLLWRBAND;
    }
    h
}

fn from_host(revents: i16, events: i16) -> i16 {
    let mut l = revents & SHARED & (events | ALWAYS);
    if revents & POLLOUT != 0 && events & POLLWRNORM != 0 {
        l |= POLLWRNORM;
    }
    if revents & libc::POLLWRBAND != 0 && events & POLLWRBAND != 0 {
        l |= POLLWRBAND;
    }
    l
}

/// `ppoll(fds, nfds, timeout, sigmask, sigsetsize)`.
pub(super) fn ppoll(a: [u64; 6]) -> i64 {
    let nfds = a[1] as usize;
    if nfds > 1 << 16 {
        return -EINVAL;
    }
    let timeout = if a[2] == 0 {
        None
    } else {
        // SAFETY: a guest pointer to a struct timespec.
        let ts = unsafe { *(a[2] as *const [i64; 2]) };
        if ts[0] < 0 || !(0..1_000_000_000).contains(&ts[1]) {
            return -EINVAL;
        }
        Some(Duration::new(ts[0] as u64, ts[1] as u32))
    };
    let fds: &mut [PollFd] = if nfds == 0 {
        &mut []
    } else {
        // SAFETY: the guest passed nfds pollfd structures.
        unsafe { std::slice::from_raw_parts_mut(a[0] as *mut PollFd, nfds) }
    };
    let mut wait = || poll(fds, timeout);
    let r = if a[3] != 0 {
        if a[4] != 8 {
            return -EINVAL;
        }
        // SAFETY: a guest pointer to a sigset_t.
        let set = unsafe { *(a[3] as *const u64) };
        signal::with_wait_mask(set, wait)
    } else {
        wait()
    };
    result(r)
}

/// `pselect6(n, readfds, writefds, exceptfds, timeout, sigmask)`:
/// `select` on `ppoll`'s machinery, as Linux's `do_select` in
/// fs/select.c builds it on each file's poll. `sigmask` points at
/// `{ const sigset_t *ss; size_t ss_len; }`. A descriptor in a set that
/// is not open fails the call with `EBADF`; the sets are written back
/// only on success.
pub(super) fn pselect6(a: [u64; 6]) -> i64 {
    // Linux reads no further than its descriptor table; bionic's fd_set
    // ends at FD_SETSIZE.
    const FD_SETSIZE: usize = 1024;
    // fs/select.c: what each set reports.
    const IN: i16 = POLLIN | POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR;
    const OUT: i16 = POLLOUT | POLLWRNORM | POLLWRBAND | POLLERR;
    const EX: i16 = POLLPRI;
    let Ok(n) = usize::try_from(a[0] as i32) else {
        return -EINVAL;
    };
    let n = n.min(FD_SETSIZE);
    let timeout = match timespec(a[4]) {
        Ok(t) => t,
        Err(e) => return -e,
    };
    let mask = if a[5] == 0 {
        None
    } else {
        // SAFETY: a guest pointer to the sigmask pair.
        let [ss, len] = unsafe { *(a[5] as *const [u64; 2]) };
        if ss == 0 {
            None
        } else if len != 8 {
            return -EINVAL;
        } else {
            // SAFETY: a guest pointer to a sigset_t.
            Some(unsafe { *(ss as *const u64) })
        }
    };
    let sets: Vec<Option<&mut [u64]>> = a[1..4]
        .iter()
        .map(|&at| {
            // SAFETY: the guest passed sets of n bits.
            (at != 0)
                .then(|| unsafe { std::slice::from_raw_parts_mut(at as *mut u64, n.div_ceil(64)) })
        })
        .collect();
    let has = |set: usize, fd: usize| {
        sets[set]
            .as_ref()
            .is_some_and(|s| s[fd / 64] & 1 << (fd % 64) != 0)
    };
    let mut fds = Vec::new();
    for fd in 0..n {
        let events = [IN, OUT, EX]
            .iter()
            .enumerate()
            .filter(|&(set, _)| has(set, fd))
            .fold(0, |e, (_, bits)| e | bits);
        if events != 0 {
            if files::get(fd as i32).is_err() {
                return -EBADF;
            }
            fds.push(PollFd {
                fd: fd as i32,
                events,
                revents: 0,
            });
        }
    }
    let mut wait = || poll(&mut fds, timeout);
    let r = match mask {
        Some(set) => signal::with_wait_mask(set, wait),
        None => wait(),
    };
    if let Err(e) = r {
        return -e;
    }
    let mut count = 0;
    for (set, bits) in sets.into_iter().zip([IN, OUT, EX]) {
        let Some(set) = set else { continue };
        let asked = set.to_vec();
        set.fill(0);
        for p in &fds {
            let fd = p.fd as usize;
            if asked[fd / 64] & 1 << (fd % 64) != 0 && p.revents & bits != 0 {
                set[fd / 64] |= 1 << (fd % 64);
                count += 1;
            }
        }
    }
    count
}

/// Polls `fds` until one is ready, `timeout` passes or a signal is due.
/// Runtime objects alone wait on a private epoll set; host descriptors go
/// to the host's poll, in slices, so that the objects and a due signal are
/// seen too.
fn poll(fds: &mut [PollFd], timeout: Option<Duration>) -> Result<usize, i64> {
    let deadline = timeout.map(|d| Instant::now() + d);
    // The open files, held for the call.
    let mut held = Vec::new();
    let mut objects: Vec<(usize, Arc<dyn Pollable>)> = Vec::new();
    let mut hosts: Vec<(usize, libc::pollfd)> = Vec::new();
    let mut bad = 0;
    for (i, p) in fds.iter_mut().enumerate() {
        p.revents = 0;
        if p.fd < 0 {
            continue;
        }
        match files::get(p.fd) {
            Ok(f) => {
                match f.pollable() {
                    Some(o) => objects.push((i, o)),
                    None => hosts.push((
                        i,
                        libc::pollfd {
                            fd: f.fd(),
                            events: to_host(p.events),
                            revents: 0,
                        },
                    )),
                }
                held.push(f);
            }
            Err(_) => {
                p.revents = POLLNVAL;
                bad += 1;
            }
        }
    }
    if objects.is_empty() && hosts.is_empty() && bad == 0 {
        // Nothing to watch: a sleep that a signal ends.
        return match signal::wait_for_signal(timeout) {
            Some(_) => Err(EINTR),
            None => Ok(0),
        };
    }
    let ep = if objects.is_empty() {
        None
    } else {
        let ep = Epoll::create1(0)?;
        for (i, o) in &objects {
            let ev = EpollEvent::new(fds[*i].events as u16 as u32, *i as u64);
            if let Err(e) = ep.ctl_add(*i as i32, o, ev) {
                ep.close();
                return Err(e);
            }
        }
        Some(ep)
    };
    let r = poll_loop(fds, ep.as_deref(), &mut hosts, bad, deadline);
    if let Some(ep) = ep {
        ep.close();
    }
    r
}

fn poll_loop(
    fds: &mut [PollFd],
    ep: Option<&Epoll>,
    hosts: &mut [(usize, libc::pollfd)],
    bad: usize,
    deadline: Option<Instant>,
) -> Result<usize, i64> {
    let slice = if ep.is_some() {
        Duration::from_millis(10)
    } else {
        Duration::from_millis(100)
    };
    let mut events = vec![EpollEvent::default(); fds.len().max(1)];
    loop {
        let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let mut n = bad;
        if let Some(ep) = ep {
            let k = if hosts.is_empty() && bad == 0 {
                // Objects alone: one exact wait.
                timed(left, |t| {
                    interruptible(|w| ep.wait(&mut events, t, Some(w)))
                })?
            } else {
                ep.wait(&mut events, Some(Duration::ZERO), None)?
            };
            for e in &events[..k] {
                let p = &mut fds[e.data as usize];
                p.revents = e.events as i16 & (p.events | ALWAYS);
                if p.revents != 0 {
                    n += 1;
                }
            }
            if hosts.is_empty() {
                return Ok(n);
            }
        }
        if !hosts.is_empty() {
            let t = if n > 0 {
                Duration::ZERO
            } else {
                left.map_or(slice, |l| l.min(slice))
            };
            let mut h: Vec<libc::pollfd> = hosts.iter().map(|(_, p)| *p).collect();
            let ms = t.as_micros().div_ceil(1000) as i32;
            // SAFETY: h holds h.len() pollfd structures.
            let r = unsafe { libc::poll(h.as_mut_ptr(), h.len() as libc::nfds_t, ms) };
            if r > 0 {
                for ((i, _), p) in hosts.iter().zip(&h) {
                    let q = &mut fds[*i];
                    q.revents = from_host(p.revents, q.events);
                    if q.revents != 0 {
                        n += 1;
                    }
                }
            } else if r < 0 && super::syscall::errno() != -EINTR {
                return Err(-super::syscall::errno());
            }
        }
        if n > 0 || left == Some(Duration::ZERO) {
            return Ok(n);
        }
        if signal::deliverable_pending() || task::this().zap.load(Ordering::SeqCst) {
            return Err(EINTR);
        }
        // Another thread's fork or stop: the wait goes on after it.
        signal::park();
    }
}

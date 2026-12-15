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
// fs/select.c: what each select set reports (POLLIN_SET, POLLOUT_SET and
// POLLEX_SET), and so the revents that answer a `pselect6` wait. All three
// include POLLNVAL for a descriptor closed during the wait; at entry the
// call checks every descriptor in a set and fails with EBADF instead.
const SELECT_IN: i16 = POLLIN | POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR | POLLNVAL;
const SELECT_OUT: i16 = POLLOUT | POLLWRNORM | POLLWRBAND | POLLERR | POLLNVAL;
const SELECT_EX: i16 = POLLPRI | POLLNVAL;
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

/// Maps host `revents` back to Linux's. The low bits Linux and Darwin share
/// pass through when asked for (or always, for `ALWAYS`), and the Linux
/// write-band bit is what Darwin calls `POLLWRNORM`.
///
/// Darwin's `poll` reports read readiness for `POLLPRI` on a pipe: a pipe
/// with data answers `POLLPRI`, and a hung-up one answers `POLLPRI|POLLHUP`
/// (`revents` 0x12 for `events` 0x2). Linux's `pipe_poll` never sets
/// `EPOLLPRI`, so a Linux guest sees only `POLLHUP` (0x10). Guest sockets
/// are runtime objects and a host descriptor is a pipe or a file, so host
/// `POLLPRI` is never the guest's exceptional readiness and is dropped.
/// `to_host` still requests `POLLPRI`, so a PRI-only poll wakes on the
/// hangup and reports `POLLHUP`, as Linux does.
fn from_host(revents: i16, events: i16) -> i16 {
    let revents = revents & !POLLPRI;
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
    // Every bit ppoll asks for answers, and poll already limits revents to
    // the asked events and the bits it always reports.
    let report = vec![-1i16; nfds];
    let mut wait = || poll(fds, timeout, &report);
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
        let events = [SELECT_IN, SELECT_OUT, SELECT_EX]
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
    // The descriptor was polled for the union of the sets it is in, which
    // is what those sets report (fs/select.c: POLLIN_SET, POLLOUT_SET and
    // POLLEX_SET): only revents in that mask answer the wait.
    let report: Vec<i16> = fds.iter().map(|p| p.events).collect();
    let mut wait = || poll(&mut fds, timeout, &report);
    let r = match mask {
        Some(set) => signal::with_wait_mask(set, wait),
        None => wait(),
    };
    if let Err(e) = r {
        return -e;
    }
    let mut count = 0;
    for (set, bits) in sets.into_iter().zip([SELECT_IN, SELECT_OUT, SELECT_EX]) {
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

/// Polls `fds` until one answers, `timeout` passes or a signal is due.
/// Runtime objects alone wait on a private epoll set; host descriptors go
/// to the host's poll, in slices, so that the objects and a due signal are
/// seen too. `report[i]` holds the revents bits that count as an answer
/// for `fds[i]`.
fn poll(fds: &mut [PollFd], timeout: Option<Duration>, report: &[i16]) -> Result<usize, i64> {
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
    let r = poll_loop(
        fds,
        ep.as_deref(),
        &objects,
        &mut hosts,
        bad,
        deadline,
        report,
    );
    if let Some(ep) = ep {
        ep.close();
    }
    r
}

/// Stores the revents a poll round reported for `fds[i]` and returns
/// whether they answer. `report[i]` holds the bits that count; a descriptor
/// reporting only other bits stays `quiet`: left out of the blocking polls
/// and checked again each slice.
fn record(fds: &mut [PollFd], report: &[i16], quiet: &mut [bool], i: usize, revents: i16) -> bool {
    fds[i].revents = revents;
    let answers = revents & report[i] != 0;
    quiet[i] = revents != 0 && !answers;
    answers
}

/// Records what an epoll wait returned for the runtime objects.
fn observe_objects(
    fds: &mut [PollFd],
    report: &[i16],
    quiet: &mut [bool],
    events: &[EpollEvent],
) -> usize {
    let mut n = 0;
    for e in events {
        let i = e.data as usize;
        let bits = e.events as i16 & (fds[i].events | ALWAYS);
        n += record(fds, report, quiet, i, bits) as usize;
    }
    n
}

/// Polls the host descriptors `hosts[k]` for the `k` in `which`, for at
/// most `t`, and records the results. A poll cut short by a signal returns
/// nothing: the caller checks for the signal after the other descriptors.
fn poll_hosts(
    fds: &mut [PollFd],
    report: &[i16],
    quiet: &mut [bool],
    hosts: &[(usize, libc::pollfd)],
    which: &[usize],
    t: Duration,
) -> Result<usize, i64> {
    let mut h: Vec<libc::pollfd> = which.iter().map(|&k| hosts[k].1).collect();
    let ms = t.as_micros().div_ceil(1000) as i32;
    // SAFETY: h holds h.len() pollfd structures.
    let r = unsafe { libc::poll(h.as_mut_ptr(), h.len() as libc::nfds_t, ms) };
    if r < 0 {
        let e = super::syscall::errno();
        return if e == -EINTR { Ok(0) } else { Err(-e) };
    }
    let mut n = 0;
    if r > 0 {
        for (&k, p) in which.iter().zip(&h) {
            let i = hosts[k].0;
            let bits = from_host(p.revents, fds[i].events);
            n += record(fds, report, quiet, i, bits) as usize;
            if p.revents != 0 && bits == 0 {
                // The host reported bits that mean nothing to the guest:
                // Darwin's poll echoes POLLPRI for a readable pipe even
                // when only POLLPRI was asked for. Keep the descriptor out
                // of the blocking polls so its persistent readiness cannot
                // spin the wait; it is asked again each slice.
                quiet[i] = true;
            }
        }
    }
    Ok(n)
}

/// Polls `fds` until one answers, `timeout` passes or a signal is due.
/// Runtime objects wait on a private epoll set; host descriptors go to the
/// host's poll, in slices, so that the objects and a due signal are seen
/// too. `report[i]` holds the revents bits that answer for `fds[i]`: every
/// bit for `ppoll`, and for `pselect6` the bits of the sets the descriptor
/// is in (fs/select.c: POLLIN_SET, POLLOUT_SET and POLLEX_SET). A
/// descriptor reporting only other bits, such as a pipe's POLLHUP against
/// the exception set, is left out of the blocking polls and looked at
/// again each slice: a persistent hangup neither ends the wait nor spins
/// it.
fn poll_loop(
    fds: &mut [PollFd],
    ep: Option<&Epoll>,
    objects: &[(usize, Arc<dyn Pollable>)],
    hosts: &mut [(usize, libc::pollfd)],
    bad: usize,
    deadline: Option<Instant>,
    report: &[i16],
) -> Result<usize, i64> {
    let slice = if ep.is_some() {
        Duration::from_millis(10)
    } else {
        Duration::from_millis(100)
    };
    let mut events = vec![EpollEvent::default(); fds.len().max(1)];
    // Descriptors that last reported only bits no requested set reports.
    let mut quiet = vec![false; fds.len()];
    loop {
        let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
        let mut n = bad;
        let mut active_hosts = Vec::new();
        let mut quiet_hosts = Vec::new();
        for (k, (i, _)) in hosts.iter().enumerate() {
            if quiet[*i] {
                quiet_hosts.push(k);
            } else {
                active_hosts.push(k);
            }
        }
        let quiet_objects = objects.iter().any(|(i, _)| quiet[*i]);
        let mut blocked = false;
        if let Some(ep) = ep {
            if active_hosts.is_empty() && !quiet_objects && bad == 0 {
                // Runtime objects can hold the wait alone, also when only
                // quiet hosts remain: those are looked at after it.
                let t = if hosts.is_empty() {
                    left
                } else {
                    Some(left.map_or(slice, |l| l.min(slice)))
                };
                let k = timed(t, |t| interruptible(|w| ep.wait(&mut events, t, Some(w))))?;
                n += observe_objects(fds, report, &mut quiet, &events[..k]);
                blocked = true;
            } else {
                let k = ep.wait(&mut events, Some(Duration::ZERO), None)?;
                n += observe_objects(fds, report, &mut quiet, &events[..k]);
            }
        }
        if !active_hosts.is_empty() {
            let t = if n > 0 {
                Duration::ZERO
            } else {
                left.map_or(slice, |l| l.min(slice))
            };
            n += poll_hosts(fds, report, &mut quiet, hosts, &active_hosts, t)?;
            blocked = true;
        }
        if !quiet_hosts.is_empty() {
            n += poll_hosts(fds, report, &mut quiet, hosts, &quiet_hosts, Duration::ZERO)?;
        }
        // A quiet object stays in the epoll set but outside the reported
        // bits, so ask it directly; an error that clears puts it back in
        // the blocking wait on the next round.
        for (i, o) in objects {
            if quiet[*i] {
                let bits = o.poll_events() as i16 & (fds[*i].events | ALWAYS);
                n += record(fds, report, &mut quiet, *i, bits) as usize;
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
        if !blocked {
            // Nothing could hold the wait: only quiet descriptors were left,
            // or a quiet object kept epoll from waiting. Sleep out the slice,
            // or what is left of the timeout, and look again; a signal ends
            // the sleep.
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let t = left.map_or(slice, |l| l.min(slice));
            if t > Duration::ZERO {
                signal::wait_for_signal(Some(t));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `record` says of one descriptor polled for `events` when a
    /// round reports `revents`: whether it answers, and whether it is left
    /// quiet.
    fn answers(events: i16, revents: i16) -> (bool, bool) {
        let mut fds = [PollFd {
            fd: 0,
            events,
            revents: 0,
        }];
        let report = [events];
        let mut quiet = [false];
        let answered = record(&mut fds, &report, &mut quiet, 0, revents);
        (answered, quiet[0])
    }

    #[test]
    fn select_sets_match_linux() {
        // fs/select.c: POLLIN_SET, POLLOUT_SET and POLLEX_SET.
        assert_eq!(
            SELECT_IN,
            POLLIN | POLLRDNORM | POLLRDBAND | POLLHUP | POLLERR | POLLNVAL
        );
        assert_eq!(
            SELECT_OUT,
            POLLOUT | POLLWRNORM | POLLWRBAND | POLLERR | POLLNVAL
        );
        assert_eq!(SELECT_EX, POLLPRI | POLLNVAL);
    }

    #[test]
    fn hangup_only_answers_the_read_set() {
        // A pipe reader with its writer closed reports POLLHUP. A poll with
        // only POLLPRI asked for reports revents 0x10, and only the read
        // set reports a hangup: the write and exception sets must wait on.
        assert_eq!(answers(SELECT_IN, POLLHUP), (true, false));
        assert_eq!(answers(SELECT_OUT, POLLHUP), (false, true));
        assert_eq!(answers(SELECT_EX, POLLHUP), (false, true));
        // A descriptor in the read and exception sets answers through the
        // read set; its revents still hold only POLLHUP.
        assert_eq!(answers(SELECT_IN | SELECT_EX, POLLHUP), (true, false));
        // A priority event answers the exception set only.
        assert_eq!(answers(SELECT_EX, POLLPRI), (true, false));
        // An error answers the read and write sets, not the exception set.
        assert_eq!(answers(SELECT_IN, POLLERR), (true, false));
        assert_eq!(answers(SELECT_OUT, POLLERR), (true, false));
        assert_eq!(answers(SELECT_EX, POLLERR), (false, true));
        // POLLNVAL answers every set: a descriptor closed during the wait
        // is reported by whichever sets hold it (fs/select.c: all three
        // sets name EPOLLNVAL). The call pre-checks descriptors instead.
        assert_eq!(answers(SELECT_IN, POLLNVAL), (true, false));
        assert_eq!(answers(SELECT_OUT, POLLNVAL), (true, false));
        assert_eq!(answers(SELECT_EX, POLLNVAL), (true, false));
        // A pipe with room to write answers the write set.
        assert_eq!(answers(SELECT_OUT, POLLOUT), (true, false));
        // Nothing reported is not quiet: the descriptor can block again.
        assert_eq!(answers(SELECT_EX, 0), (false, false));
        // ppoll counts every bit it asked for.
        assert_eq!(answers(!0, POLLHUP), (true, false));
        assert_eq!(answers(!0, POLLPRI), (true, false));
    }

    #[test]
    fn host_pollpri_is_not_guest_pri() {
        // Darwin's poll answers read readiness on a pipe with POLLPRI too;
        // Linux's pipe never reports it. A hangup still comes through.
        assert_eq!(from_host(POLLPRI | POLLHUP, SELECT_EX), POLLHUP);
        assert_eq!(from_host(POLLPRI | POLLHUP, SELECT_IN | SELECT_EX), POLLHUP);
        assert_eq!(
            from_host(POLLIN | POLLPRI | POLLHUP, SELECT_IN),
            POLLIN | POLLHUP
        );
    }
}

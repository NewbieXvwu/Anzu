// SPDX-License-Identifier: GPL-3.0-or-later
//! `eventfd`, `timerfd` and `epoll` on the runtime's own objects
//! ([`crate::eventfd`], [`crate::timerfd`], [`crate::epoll`]), held in the
//! guest's descriptor table. `epoll` watches these objects and binder
//! device files; a host descriptor cannot be watched yet (`EPERM`). Blocking
//! calls wait on the runtime's wait queues, which the futex relay ends for
//! a signal, an `execve` or a fork. `ppoll` takes both runtime objects and
//! host descriptors.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anzu_abi::errno::*;

use super::files::guest;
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

fn read_i64_array<const N: usize>(addr: u64) -> Result<[i64; N], i64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut bytes = vec![0u8; N * 8];
    if guest::read(addr, &mut bytes) != bytes.len() {
        return Err(EFAULT);
    }
    let mut out = [0i64; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = i64::from_ne_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
    }
    Ok(out)
}

fn read_u64(addr: u64) -> Result<u64, i64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut bytes = [0u8; 8];
    if guest::read(addr, &mut bytes) != bytes.len() {
        return Err(EFAULT);
    }
    Ok(u64::from_ne_bytes(bytes))
}

fn read_itimerspec(addr: u64) -> Result<Itimerspec, i64> {
    let raw = read_i64_array::<4>(addr)?;
    Ok(Itimerspec {
        it_interval: anzu_abi::uapi::timespec {
            tv_sec: raw[0],
            tv_nsec: raw[1],
        },
        it_value: anzu_abi::uapi::timespec {
            tv_sec: raw[2],
            tv_nsec: raw[3],
        },
    })
}

fn write_itimerspec(addr: u64, spec: &Itimerspec) -> Result<(), i64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut bytes = [0u8; 32];
    bytes[0..8].copy_from_slice(&spec.it_interval.tv_sec.to_ne_bytes());
    bytes[8..16].copy_from_slice(&spec.it_interval.tv_nsec.to_ne_bytes());
    bytes[16..24].copy_from_slice(&spec.it_value.tv_sec.to_ne_bytes());
    bytes[24..32].copy_from_slice(&spec.it_value.tv_nsec.to_ne_bytes());
    if guest::write(addr, &bytes) != bytes.len() {
        return Err(EFAULT);
    }
    Ok(())
}

fn read_epoll_event(addr: u64) -> Result<EpollEvent, i64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut bytes = [0u8; 16];
    if guest::read(addr, &mut bytes) != bytes.len() {
        return Err(EFAULT);
    }
    let events = u32::from_ne_bytes(bytes[0..4].try_into().unwrap());
    let data = u64::from_ne_bytes(bytes[8..16].try_into().unwrap());
    Ok(EpollEvent::new(events, data))
}

fn write_epoll_events(addr: u64, events: &[EpollEvent]) -> Result<(), i64> {
    if events.is_empty() {
        return Ok(());
    }
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut bytes = vec![0u8; events.len() * 16];
    for (i, ev) in events.iter().enumerate() {
        let base = i * 16;
        bytes[base..base + 4].copy_from_slice(&ev.events.to_ne_bytes());
        bytes[base + 8..base + 16].copy_from_slice(&ev.data.to_ne_bytes());
    }
    if guest::write(addr, &bytes) != bytes.len() {
        return Err(EFAULT);
    }
    Ok(())
}

/// `timerfd_settime(fd, flags, new, old)`.
///
/// Matches Linux `SYSCALL_DEFINE4(timerfd_settime)`: reads `new` before
/// changing the timer so a bad `new` returns `EFAULT` leaving the timer
/// untouched, then writes `old` (if non-null) after the update.
pub(super) fn timerfd_settime(fd: u64, flags: u64, new: u64, old: u64) -> i64 {
    let spec = match read_itimerspec(new) {
        Ok(s) => s,
        Err(e) => return -e,
    };
    let t = match timerfd(fd) {
        Ok(t) => t,
        Err(e) => return -e,
    };
    // The timer thread may start here; it must take no guest signal.
    let mask = signal::block_all();
    let r = t.settime(flags as u32, &spec);
    signal::restore_mask(&mask);
    match r {
        Ok(prev) => {
            if old != 0
                && let Err(e) = write_itimerspec(old, &prev)
            {
                return -e;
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
        Ok(v) => match write_itimerspec(cur, &v) {
            Ok(()) => 0,
            Err(e) => -e,
        },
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
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLL_CTL_DEL: u64 = 2;
    const EPOLL_CTL_MOD: u64 = 3;

    // Linux copies `event` before modifying the set, except for EPOLL_CTL_DEL
    // which ignores the event pointer entirely (man 2 epoll_ctl).
    let ev = match op {
        EPOLL_CTL_ADD | EPOLL_CTL_MOD => match read_epoll_event(event) {
            Ok(ev) => Some(ev),
            Err(e) => return -e,
        },
        EPOLL_CTL_DEL => None,
        _ => return -EINVAL,
    };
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
    if max <= 0 {
        return -EINVAL;
    }
    let sigmask = if a[4] != 0 {
        if a[5] != 8 {
            return -EINVAL;
        }
        match read_u64(a[4]) {
            Ok(set) => Some(set),
            Err(e) => return -e,
        }
    } else {
        None
    };
    let mut events = vec![EpollEvent::default(); max as usize];
    let mut wait = || interruptible(|w| ep.pwait(&mut events, a[3] as i32, Some(w)));
    let r = match sigmask {
        Some(set) => signal::with_wait_mask(set, wait),
        None => wait(),
    };
    match r {
        Ok(n) => match write_epoll_events(a[1], &events[..n]) {
            Ok(()) => n as i64,
            Err(e) => -e,
        },
        Err(e) => -e,
    }
}

/// `read` on a runtime object; `None` for other files.
pub(super) fn read(f: &File, buf: u64, len: u64) -> Option<i64> {
    Some(match f.object.as_ref()? {
        Object::EventFd(e) => {
            if len < 8 {
                return Some(-EINVAL);
            }
            let mut tmp = [0u8; 8];
            match interruptible(|w| e.read(&mut tmp, Some(w))) {
                Ok(n) => guest::output(buf, &tmp[..n], n as i64),
                Err(e) => -e,
            }
        }
        Object::TimerFd(t) => {
            if len < 8 {
                return Some(-EINVAL);
            }
            let mut tmp = [0u8; 8];
            match interruptible(|w| t.read(&mut tmp, Some(w))) {
                Ok(n) => guest::output(buf, &tmp[..n], n as i64),
                Err(e) => -e,
            }
        }
        Object::Epoll(_) => -EINVAL,
        Object::PropSock(p) => {
            let max = match guest::io_len(buf, len, true) {
                Ok(n) => n,
                Err(e) => return Some(-e),
            };
            let mut tmp = vec![0u8; max];
            match p.recv(&mut tmp) {
                Ok(n) => guest::output(buf, &tmp[..n], n as i64),
                Err(e) => -e,
            }
        }
        Object::Userfaultfd(u) => super::uffd::read(u, len),
    })
}

/// `write` on a runtime object; `None` for other files.
pub(super) fn write(f: &File, buf: u64, len: u64) -> Option<i64> {
    Some(match f.object.as_ref()? {
        Object::EventFd(e) => {
            if len < 8 {
                return Some(-EINVAL);
            }
            let mut tmp = [0u8; 8];
            if guest::read(buf, &mut tmp) != tmp.len() {
                return Some(-EFAULT);
            }
            result(interruptible(|w| e.write(&tmp, Some(w))))
        }
        Object::TimerFd(_) | Object::Epoll(_) | Object::Userfaultfd(_) => -EINVAL,
        Object::PropSock(p) => {
            let max = match guest::io_len(buf, len, false) {
                Ok(n) => n,
                Err(e) => return Some(-e),
            };
            let mut tmp = vec![0u8; max];
            let got = guest::read(buf, &mut tmp);
            if got == 0 && max > 0 {
                return Some(-EFAULT);
            }
            result(p.send(&tmp[..got]))
        }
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
const POLLOUT: i16 = 0x4;
const POLLERR: i16 = 0x8;
const POLLHUP: i16 = 0x10;
const POLLNVAL: i16 = 0x20;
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

fn read_pollfds(addr: u64, nfds: usize) -> Result<Vec<PollFd>, i64> {
    if nfds == 0 {
        return Ok(Vec::new());
    }
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut raw = vec![0u8; nfds * 8];
    if guest::read(addr, &mut raw) != raw.len() {
        return Err(EFAULT);
    }
    let mut fds = Vec::with_capacity(nfds);
    for chunk in raw.as_chunks::<8>().0 {
        fds.push(PollFd {
            fd: i32::from_ne_bytes(chunk[0..4].try_into().unwrap()),
            events: i16::from_ne_bytes(chunk[4..6].try_into().unwrap()),
            revents: i16::from_ne_bytes(chunk[6..8].try_into().unwrap()),
        });
    }
    Ok(fds)
}

fn write_pollfds(addr: u64, fds: &[PollFd]) -> Result<(), i64> {
    if fds.is_empty() {
        return Ok(());
    }
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut raw = vec![0u8; fds.len() * 8];
    for (i, p) in fds.iter().enumerate() {
        let base = i * 8;
        raw[base..base + 4].copy_from_slice(&p.fd.to_ne_bytes());
        raw[base + 4..base + 6].copy_from_slice(&p.events.to_ne_bytes());
        raw[base + 6..base + 8].copy_from_slice(&p.revents.to_ne_bytes());
    }
    if guest::write(addr, &raw) != raw.len() {
        return Err(EFAULT);
    }
    Ok(())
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
        let ts = match read_i64_array::<2>(a[2]) {
            Ok(ts) => ts,
            Err(e) => return -e,
        };
        if ts[0] < 0 || !(0..1_000_000_000).contains(&ts[1]) {
            return -EINVAL;
        }
        Some(Duration::new(ts[0] as u64, ts[1] as u32))
    };
    let sigmask = if a[3] != 0 {
        if a[4] != 8 {
            return -EINVAL;
        }
        match read_u64(a[3]) {
            Ok(set) => Some(set),
            Err(e) => return -e,
        }
    } else {
        None
    };
    let mut fds = match read_pollfds(a[0], nfds) {
        Ok(fds) => fds,
        Err(e) => return -e,
    };
    let mut wait = || poll(&mut fds, timeout);
    let r = match sigmask {
        Some(set) => signal::with_wait_mask(set, wait),
        None => wait(),
    };
    match r {
        Ok(n) => match write_pollfds(a[0], &fds) {
            Ok(()) => n as i64,
            Err(e) => -e,
        },
        Err(e) => -e,
    }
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
                interruptible(|w| ep.wait(&mut events, left, Some(w)))?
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
        if signal::deliverable_pending() || task::interrupted() {
            return Err(EINTR);
        }
    }
}

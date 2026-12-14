// SPDX-License-Identifier: GPL-3.0-or-later
//! `eventfd`, `timerfd` and `epoll` on the runtime's own objects
//! ([`crate::eventfd`], [`crate::timerfd`], [`crate::epoll`]), held in the
//! guest's descriptor table. `epoll` watches these objects and binder
//! device files; a host descriptor cannot be watched yet (`EPERM`). Blocking
//! calls wait on the runtime's wait queues, which the futex relay ends for
//! a signal, an `execve` or a fork.

use std::sync::Arc;

use anzu_abi::errno::*;

use super::files::{self, File, Object};
use super::futex::interruptible;
use super::signal;
use crate::epoll::{Epoll, EpollEvent};
use crate::eventfd::EventFd;
use crate::timerfd::{Itimerspec, TimerFd};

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
    let mut wait = || interruptible(|w| ep.pwait(&mut events, a[3] as i32, Some(w)));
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

/// `read` on a runtime object; `None` for other files.
pub(super) fn read(f: &File, buf: u64, len: u64) -> Option<i64> {
    // SAFETY: the guest passed a buffer of len bytes.
    let b = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, len as usize) };
    Some(match f.object.as_ref()? {
        Object::EventFd(e) => result(interruptible(|w| e.read(b, Some(w)))),
        Object::TimerFd(t) => result(interruptible(|w| t.read(b, Some(w)))),
        Object::Epoll(_) => -EINVAL,
    })
}

/// `write` on a runtime object; `None` for other files.
pub(super) fn write(f: &File, buf: u64, len: u64) -> Option<i64> {
    // SAFETY: the guest passed a buffer of len bytes.
    let b = unsafe { std::slice::from_raw_parts(buf as *const u8, len as usize) };
    Some(match f.object.as_ref()? {
        Object::EventFd(e) => result(interruptible(|w| e.write(b, Some(w)))),
        Object::TimerFd(_) | Object::Epoll(_) => -EINVAL,
    })
}

/// `O_NONBLOCK` set or cleared with `F_SETFL` on a runtime object.
pub(super) fn set_nonblock(f: &File, on: bool) {
    match &f.object {
        Some(Object::EventFd(e)) => e.set_nonblock(on),
        Some(Object::TimerFd(t)) => t.set_nonblock(on),
        _ => {}
    }
}

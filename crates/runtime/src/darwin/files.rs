// SPDX-License-Identifier: GPL-3.0-or-later
//! The guest's descriptor table. A guest descriptor names an open [`File`],
//! which holds a host descriptor; the numbers are the guest's own, so the
//! runtime's host descriptors (its standard streams included) never show
//! through, and `dup` shares one open file instead of making a host copy.
//! Every host descriptor here is close-on-exec; the guest's flag lives in
//! the table. A runtime object (eventfd, timerfd, epoll, the property
//! service socket) or a binder device
//! file holds `/dev/null` as its host descriptor, only as a handle.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};

use anzu_abi::errno::*;

use super::binder;
use super::fs::Dir;
use super::propsock::PropSock;
use crate::epoll::Epoll;
use crate::eventfd::EventFd;
use crate::fdtable::FdTable;
use crate::timerfd::TimerFd;
use crate::waitq::Pollable;

/// A runtime object behind a descriptor.
pub(super) enum Object {
    EventFd(Arc<EventFd>),
    TimerFd(Arc<TimerFd>),
    Epoll(Arc<Epoll>),
    PropSock(Arc<PropSock>),
    Userfaultfd(Arc<super::uffd::Uffd>),
}

/// An open file.
pub(super) struct File {
    host: OwnedFd,
    /// The guest path it was opened at, for `*at` calls, `fchdir` and
    /// `/proc/self/fd`.
    pub path: Option<String>,
    /// A directory's entries and position, once `getdents64` reads it.
    pub dir: Mutex<Option<Dir>>,
    /// The binder process it opened, if it is a binder device file; that
    /// process closes with the file.
    pub binder: Option<binder::Open>,
    pub object: Option<Object>,
}

impl Drop for File {
    fn drop(&mut self) {
        // The last descriptor for it is gone: waiters wake, and epoll
        // forgets it.
        match &self.object {
            Some(Object::EventFd(e)) => e.close(),
            Some(Object::TimerFd(t)) => t.close(),
            Some(Object::Epoll(e)) => e.close(),
            Some(Object::PropSock(p)) => p.close(),
            Some(Object::Userfaultfd(u)) => u.close(),
            None => {}
        }
    }
}

impl File {
    pub fn new(host: OwnedFd, path: Option<String>) -> Self {
        Self {
            host,
            path,
            dir: Mutex::new(None),
            binder: None,
            object: None,
        }
    }

    /// What `epoll` watches for this file, if it can.
    pub fn pollable(&self) -> Option<Arc<dyn Pollable>> {
        match &self.object {
            Some(Object::EventFd(e)) => Some(e.clone() as Arc<dyn Pollable>),
            Some(Object::TimerFd(t)) => Some(t.clone() as Arc<dyn Pollable>),
            Some(Object::Epoll(e)) => Some(e.clone() as Arc<dyn Pollable>),
            Some(Object::PropSock(p)) => Some(p.clone() as Arc<dyn Pollable>),
            Some(Object::Userfaultfd(u)) => Some(u.pollable()),
            None => self
                .binder
                .as_ref()
                .map(|b| b.poll.clone() as Arc<dyn Pollable>),
        }
    }

    /// The host descriptor.
    pub fn fd(&self) -> RawFd {
        self.host.as_raw_fd()
    }
}

/// The calling process's descriptor table.
fn with<R>(f: impl FnOnce(&mut FdTable<Arc<File>>) -> R) -> R {
    f(&mut super::task::process().files.lock().unwrap())
}

fn set_host_cloexec(fd: RawFd, on: bool) {
    // SAFETY: a plain descriptor flag change.
    unsafe { libc::fcntl(fd, libc::F_SETFD, if on { libc::FD_CLOEXEC } else { 0 }) };
}

/// Fills the table with copies of the host's standard streams.
pub fn init() -> Result<(), String> {
    let mut t = FdTable::default();
    for fd in 0..3 {
        // SAFETY: duplicating a host descriptor if it is open.
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if copy >= 0 {
            // SAFETY: copy is a fresh descriptor nobody else owns.
            let f = File::new(unsafe { OwnedFd::from_raw_fd(copy) }, None);
            t.replace(fd, Arc::new(f), false)
                .map_err(|e| format!("errno {e}"))?;
        }
    }
    *super::task::process().files.lock().unwrap() = t;
    Ok(())
}

/// The file `fd` names, or `EBADF`.
pub fn get(fd: i32) -> Result<Arc<File>, i64> {
    with(|t| t.get(fd).cloned()).ok_or(EBADF)
}

/// Installs `file` at the lowest free descriptor; the descriptor, or a
/// negative errno.
pub fn install(file: File, cloexec: bool) -> i64 {
    match with(|t| t.insert(Arc::new(file), cloexec)) {
        Ok(fd) => fd.into(),
        Err(e) => -e,
    }
}

/// Wraps a fresh host descriptor and installs it.
pub fn install_host(host: RawFd, path: Option<String>, cloexec: bool) -> i64 {
    set_host_cloexec(host, true);
    // SAFETY: host is a fresh descriptor the caller hands over.
    install(
        File::new(unsafe { OwnedFd::from_raw_fd(host) }, path),
        cloexec,
    )
}

/// Installs runtime object `object`, with `/dev/null` as its handle.
pub fn install_object(object: Object, nonblock: bool, cloexec: bool) -> i64 {
    let flags = libc::O_RDWR | libc::O_CLOEXEC | if nonblock { libc::O_NONBLOCK } else { 0 };
    // SAFETY: a plain open of a host path.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), flags) };
    if fd < 0 {
        return super::syscall::errno();
    }
    // SAFETY: fd is the descriptor just opened.
    let mut f = File::new(unsafe { OwnedFd::from_raw_fd(fd) }, None);
    f.object = Some(object);
    install(f, cloexec)
}

/// `close(fd)`.
pub fn close(fd: i32) -> i64 {
    // The file is dropped after the lock, since closing a binder process
    // takes the device's own lock.
    match with(|t| t.remove(fd)) {
        Some(_) => 0,
        None => -EBADF,
    }
}

/// `dup` and `F_DUPFD`: `fd`'s file at the lowest free descriptor not
/// below `min`.
pub fn dup(fd: i32, min: i32, cloexec: bool) -> i64 {
    let r = with(|t| {
        let f = t.get(fd).cloned().ok_or(EBADF)?;
        t.insert_from(min, f, cloexec)
    });
    match r {
        Ok(n) => n.into(),
        Err(e) => -e,
    }
}

/// `dup3(old, new, flags)` once its arguments are checked.
pub fn dup3(old: i32, new: i32, cloexec: bool) -> i64 {
    let r = with(|t| {
        let f = t.get(old).cloned().ok_or(EBADF)?;
        t.replace(new, f, cloexec)
    });
    match r {
        Ok(_replaced) => new.into(),
        Err(e) => -e,
    }
}

/// `F_GETFD`.
pub fn cloexec(fd: i32) -> i64 {
    match with(|t| t.cloexec(fd)) {
        Some(on) => i64::from(on),
        None => -EBADF,
    }
}

/// `F_SETFD`.
pub fn set_cloexec(fd: i32, on: bool) -> i64 {
    if with(|t| t.set_cloexec(fd, on)) {
        0
    } else {
        -EBADF
    }
}

/// Closes the close-on-exec descriptors for `execve`.
pub fn exec() {
    // Dropped after the lock, as in `close`.
    let closed = with(|t| t.exec());
    drop(closed);
}

#[path = "../guest.rs"]
pub(super) mod guest;

/// Runtime objects operate on Rust slices. Give them local storage, never
/// a slice made from the caller's pointer. Counters use one 64-bit word.
fn object_io(file: &File, object: &Object, addr: u64, len: u64, read: bool) -> i64 {
    let limit = match object {
        Object::PropSock(_) => 65536,
        Object::Userfaultfd(u) if read => return super::uffd::read(u, len),
        Object::Epoll(_) | Object::Userfaultfd(_) => return -EINVAL,
        Object::TimerFd(_) if !read => return -EINVAL,
        _ => 8,
    };
    let mut buf = vec![0; len.min(limit) as usize];
    if read {
        let n = super::events::read(file, buf.as_mut_ptr() as u64, buf.len() as u64).unwrap();
        if n <= 0 {
            return n;
        }
        return guest::output(addr, &buf[..n as usize], n);
    }
    if guest::read(addr, &mut buf) != buf.len() {
        return -EFAULT;
    }
    super::events::write(file, buf.as_ptr() as u64, buf.len() as u64).unwrap()
}

pub fn transfer(file: &File, addr: u64, len: u64, offset: Option<i64>, read: bool) -> i64 {
    if offset.is_none()
        && let Some(obj) = &file.object
    {
        return object_io(file, obj, addr, len, read);
    }
    let len = match guest::io_len(addr, len, read) {
        Ok(n) => n,
        Err(e) => return -e,
    };
    let fd = file.fd();
    // SAFETY: the host kernel performs the actual copy, including a fresh
    // access check if a guest thread changed the mapping since io_len.
    let n = unsafe {
        match (read, offset) {
            (true, None) => libc::read(fd, addr as *mut _, len),
            (false, None) => libc::write(fd, addr as *const _, len),
            (true, Some(off)) => libc::pread(fd, addr as *mut _, len, off),
            (false, Some(off)) => libc::pwrite(fd, addr as *const _, len, off),
        }
    };
    super::syscall::ret(n as i64)
}

/// Vectored host transfer (`readv`, `writev`, `preadv`, `pwritev`): one
/// host call over the accessible prefix of the guest vector, so blocking,
/// short reads and pipe atomicity are those of one operation. A vector whose
/// first nonempty iovec is inaccessible fails with `EFAULT`; one that faults
/// later acts on the prefix before the fault.
pub fn transferv(file: &File, vecs: &[(u64, usize)], offset: Option<i64>, read: bool) -> i64 {
    let mut iovecs = Vec::with_capacity(vecs.len());
    for &(base, len) in vecs {
        if len == 0 {
            continue;
        }
        match guest::io_len(base, len as u64, read) {
            Ok(n) => {
                iovecs.push(libc::iovec {
                    iov_base: base as *mut libc::c_void,
                    iov_len: n,
                });
                if n < len {
                    break;
                }
            }
            Err(e) => {
                if iovecs.is_empty() {
                    return -e;
                }
                break;
            }
        }
    }
    if iovecs.is_empty() {
        return 0;
    }
    let fd = file.fd();
    // SAFETY: the host kernel performs the copy during the call, including
    // a fresh access check if a guest thread changed a mapping since io_len.
    let n = unsafe {
        match (read, offset) {
            (true, None) => libc::readv(fd, iovecs.as_ptr(), iovecs.len() as libc::c_int),
            (false, None) => libc::writev(fd, iovecs.as_ptr(), iovecs.len() as libc::c_int),
            (true, Some(off)) => {
                libc::preadv(fd, iovecs.as_ptr(), iovecs.len() as libc::c_int, off)
            }
            (false, Some(off)) => {
                libc::pwritev(fd, iovecs.as_ptr(), iovecs.len() as libc::c_int, off)
            }
        }
    };
    super::syscall::ret(n as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    #[test]
    fn file_io_stops_at_guard_page() {
        let mut host = tempfile::tempfile().unwrap();
        host.write_all(b"abcdefgh").unwrap();
        host.rewind().unwrap();
        let file = File::new(host.into(), None);
        let page = crate::darwin::vm::PAGE as usize;
        // SAFETY: reserve two private pages and keep the guard mapped so
        // another test thread cannot reuse its address.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                2 * page,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        // SAFETY: the first page belongs to our allocation.
        assert_eq!(
            unsafe { libc::mprotect(base, page, libc::PROT_READ | libc::PROT_WRITE) },
            0
        );
        let guard = base as u64 + page as u64;
        let tail = guard - 4;
        assert_eq!(transfer(&file, guard, 8, None, true), -EFAULT);
        assert_eq!(transfer(&file, guard, 8, None, false), -EFAULT);
        assert_eq!(transfer(&file, tail, 8, None, true), 4);
        let mut data = [0; 8];
        assert_eq!(guest::read(tail, &mut data), 4);
        assert_eq!(&data[..4], b"abcd");
        assert_eq!(guest::write(tail, b"12345678"), 4);
        assert_eq!(transfer(&file, tail, 8, None, false), 4);
        assert_eq!(transfer(&file, base as u64, 8, Some(0), true), 8);
        assert_eq!(guest::read(base as u64, &mut data), 8);
        assert_eq!(&data, b"abcd1234");
        // SAFETY: release exactly our two pages.
        unsafe { libc::munmap(base, 2 * page) };
    }
}

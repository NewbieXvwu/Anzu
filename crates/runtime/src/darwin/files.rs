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

/// The descriptor table a thread shares with the threads that have the
/// same one: a task's private table once it has unshared it with
/// `CLOSE_RANGE_UNSHARE`, or the process's table.
pub(super) type Shared = Arc<Mutex<FdTable<Arc<File>>>>;

/// The calling thread's descriptor table: its private one when
/// `CLOSE_RANGE_UNSHARE` gave it one, the process's table otherwise.
fn with<R>(f: impl FnOnce(&mut FdTable<Arc<File>>) -> R) -> R {
    let private =
        super::task::current().and_then(|task| task.private_files.lock().unwrap().clone());
    if let Some(table) = private {
        return f(&mut table.lock().unwrap());
    }
    f(&mut super::task::process().files.lock().unwrap())
}

/// The descriptor table a child of `parent` starts with: the calling
/// thread's table when it is the forking thread of `parent` and has
/// unshared one, else `parent`'s. `fork(2)` gives the child a copy of the
/// calling thread's table, not of the process's.
pub(super) fn fork_table(parent: &Arc<super::task::Process>) -> FdTable<Arc<File>> {
    if let Some(task) = super::task::current()
        && Arc::ptr_eq(&task.process, parent)
    {
        let private = task.private_files.lock().unwrap().clone();
        if let Some(table) = private {
            return table.lock().unwrap().clone();
        }
    }
    parent.files.lock().unwrap().clone()
}

/// Gives the calling thread a private copy of its descriptor table, for
/// `CLOSE_RANGE_UNSHARE`. A table that no other thread shares is already
/// private: Linux's `unshare_fd()` copies only when the table is shared.
fn unshare_table() {
    let task = super::task::this();
    let mut slot = task.private_files.lock().unwrap();
    let Some(table) = slot.as_ref() else {
        let copy = super::task::process().files.lock().unwrap().clone();
        *slot = Some(Arc::new(Mutex::new(copy)));
        return;
    };
    if Arc::strong_count(table) == 1 {
        return;
    }
    let copy = table.lock().unwrap().clone();
    *slot = Some(Arc::new(Mutex::new(copy)));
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

// linux/close_range.h
const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

/// `close_range(2)`: closes, or with `CLOSE_RANGE_CLOEXEC` marks
/// close-on-exec, the open descriptors from `first` to `last`, as
/// `__close_range()` in Linux's `fs/file.c`. With `CLOSE_RANGE_UNSHARE`
/// the calling thread first gets a private copy of its descriptor table
/// (`unshare_fd()`), then the close or CLOEXEC applies only to that table:
/// threads that shared the old table keep their descriptors unchanged.
pub fn close_range(first: u32, last: u32, flags: u32) -> i64 {
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || first > last {
        return -EINVAL;
    }
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        unshare_table();
    }
    // Dropped after the lock, as in `close`.
    let closed = with(|t| t.close_range(first, last, flags & CLOSE_RANGE_CLOEXEC != 0));
    drop(closed);
    0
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
    // When `with` used the calling thread's private table, the other
    // threads are already gone: the process's old table has no user left,
    // so it releases its descriptors now instead of at process exit.
    if super::task::current().is_some_and(|t| t.private_files.lock().unwrap().is_some()) {
        super::task::process().release_files();
    }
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

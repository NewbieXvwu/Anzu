// SPDX-License-Identifier: GPL-3.0-or-later
//! The guest's descriptor table. A guest descriptor names an open [`File`],
//! which holds a host descriptor; the numbers are the guest's own, so the
//! runtime's host descriptors (its standard streams included) never show
//! through, and `dup` shares one open file instead of making a host copy.
//! Every host descriptor here is close-on-exec; the guest's flag lives in
//! the table.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};

use anzu_abi::errno::*;

use super::binder;
use super::fs::Dir;
use crate::fdtable::FdTable;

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
}

impl File {
    pub fn new(host: OwnedFd, path: Option<String>) -> Self {
        Self {
            host,
            path,
            dir: Mutex::new(None),
            binder: None,
        }
    }

    /// The host descriptor.
    pub fn fd(&self) -> RawFd {
        self.host.as_raw_fd()
    }
}

static TABLE: Mutex<Option<FdTable<Arc<File>>>> = Mutex::new(None);

fn with<R>(f: impl FnOnce(&mut FdTable<Arc<File>>) -> R) -> R {
    f(TABLE.lock().unwrap().get_or_insert_with(FdTable::default))
}

fn set_host_cloexec(fd: RawFd, on: bool) {
    // SAFETY: a plain descriptor flag change.
    unsafe { libc::fcntl(fd, libc::F_SETFD, if on { libc::FD_CLOEXEC } else { 0 }) };
}

/// Fills the table. With `inherited`, the list an `execve` passed
/// (`guest=host,...`), those host descriptors become the guest's; without
/// it the guest gets copies of the host's standard streams.
pub fn init(inherited: Option<&str>) -> Result<(), String> {
    let mut t = FdTable::default();
    match inherited {
        Some(list) => {
            let mut files: Vec<(RawFd, Arc<File>)> = Vec::new();
            for pair in list.split(',').filter(|p| !p.is_empty()) {
                let bad = || format!("--fds: bad entry {pair:?}");
                let (g, h) = pair.split_once('=').ok_or_else(bad)?;
                let g: i32 = g.parse().map_err(|_| bad())?;
                let h: RawFd = h.parse().map_err(|_| bad())?;
                let file = match files.iter().find(|(fd, _)| *fd == h) {
                    Some((_, f)) => f.clone(),
                    None => {
                        set_host_cloexec(h, true);
                        // SAFETY: execve handed this descriptor over to us.
                        let f = Arc::new(File::new(unsafe { OwnedFd::from_raw_fd(h) }, None));
                        files.push((h, f.clone()));
                        f
                    }
                };
                t.replace(g, file, false).map_err(|_| bad())?;
            }
        }
        None => {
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
        }
    }
    *TABLE.lock().unwrap() = Some(t);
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

/// The files that survive a host `execve`: each plain file that is not
/// close-on-exec, with its host descriptor made inheritable. The list
/// (`guest=host,...`) goes to the new program's `--fds`; if the `execve`
/// fails, [`exec_failed`] takes the inheritance back.
pub fn for_exec() -> (String, Vec<Arc<File>>) {
    with(|t| {
        let mut list = String::new();
        let mut kept = Vec::new();
        for (fd, f) in t.iter() {
            if t.cloexec(fd) == Some(true) || f.binder.is_some() {
                continue;
            }
            if !list.is_empty() {
                list.push(',');
            }
            list.push_str(&format!("{fd}={}", f.fd()));
            set_host_cloexec(f.fd(), false);
            kept.push(f.clone());
        }
        (list, kept)
    })
}

/// Undoes [`for_exec`] after a failed `execve`.
pub fn exec_failed(kept: &[Arc<File>]) {
    for f in kept {
        set_host_cloexec(f.fd(), true);
    }
}

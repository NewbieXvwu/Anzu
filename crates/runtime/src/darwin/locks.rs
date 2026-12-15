// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest fcntl_locking(2) and flock(2). File owns its host descriptor
//! exclusively until Drop, including across guest dup and fork.
use super::{
    files::{self, File},
    futex, syscall, task,
};
use crate::flock::{Inode, Lock, Owner, Range, Table};
use anzu_abi::errno::*;
use std::sync::{Arc, LazyLock};
static LOCKS: LazyLock<Table> = LazyLock::new(Table::default);

fn stat(file: &File) -> Result<libc::stat, i64> {
    // SAFETY: stat is plain data, filled by fstat.
    let mut st = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor stays open while file is borrowed.
    if unsafe { libc::fstat(file.fd(), &mut st) } != 0 {
        return Err(-syscall::errno());
    }
    Ok(st)
}
fn key(st: &libc::stat) -> Inode {
    (st.st_dev, st.st_ino)
}

pub(super) fn close(file: &File) {
    if let Ok(st) = stat(file) {
        LOCKS.release(Some(key(&st)), Owner::Process(task::process().pid()));
    }
}
pub(super) fn exit(pid: i32) {
    LOCKS.release(None, Owner::Process(pid));
}
pub(super) fn last_close(file: &File) {
    LOCKS.release(None, Owner::Description(file.fd()));
    LOCKS.release(None, Owner::Flock(file.fd()));
}

fn apply(k: Inode, req: Lock, unlock: bool, blocking: bool) -> Result<i64, i64> {
    if blocking && !unlock {
        futex::interruptible(|w| LOCKS.set(k, req, false, Some((task::this().tid(), w))))?;
    } else {
        LOCKS.set(k, req, unlock, None)?;
    }
    Ok(0)
}

pub(super) fn whole(fd: i32, op: u32) -> Result<i64, i64> {
    let f = files::get(fd)?;
    // LOCK_SH, LOCK_EX, LOCK_NB and LOCK_UN (asm-generic/fcntl.h).
    let kind = op & !4;
    if !matches!(kind, 1 | 2 | 8) {
        return Err(EINVAL);
    }
    let req = Lock {
        owner: Owner::Flock(f.fd()),
        range: Range::ALL,
        write: kind == 2,
    };
    apply(key(&stat(&f)?), req, kind == 8, op & 4 == 0)
}

// AArch64 bionic struct flock, with natural padding around the off_t pair.
#[repr(C)]
#[derive(Copy, Clone)]
struct Record {
    kind: i16,
    whence: i16,
    start: i64,
    len: i64,
    // POSIX callers need not initialize the output PID.
    pid: std::mem::MaybeUninit<i32>,
}
const _: () = assert!(size_of::<Record>() == 32);

pub(super) fn record(fd: i32, cmd: u64, addr: u64) -> Result<i64, i64> {
    let f = files::get(fd)?;
    if addr == 0 {
        return Err(EFAULT);
    }
    let ptr = addr as *mut Record;
    // SAFETY: guest fcntl argument points to the UAPI record.
    let mut arg = unsafe { ptr.read_unaligned() };
    let ofd = cmd >= 36;
    let get = matches!(cmd, 5 | 36);
    // SAFETY: Linux requires l_pid as an input for OFD commands only.
    if !(0..=2).contains(&arg.kind)
        || (get && arg.kind == 2)
        || (ofd && unsafe { arg.pid.assume_init() } != 0)
    {
        return Err(EINVAL);
    }
    let st = stat(&f)?;
    let base = match arg.whence {
        0 => 0,
        1 => {
            // SAFETY: plain offset query on the retained descriptor.
            let pos = unsafe { libc::lseek(f.fd(), 0, libc::SEEK_CUR) };
            if pos < 0 {
                return Err(-syscall::errno());
            }
            pos
        }
        2 => st.st_size,
        _ => return Err(EINVAL),
    };
    let req = Lock {
        owner: if ofd {
            Owner::Description(f.fd())
        } else {
            Owner::Process(task::process().pid())
        },
        range: Range::new(base, arg.start, arg.len)?,
        write: arg.kind == 1,
    };
    let k = key(&st);
    if get {
        if let Some(l) = LOCKS.conflict(k, req) {
            arg.kind = i16::from(l.write);
            arg.whence = 0;
            arg.start = l.range.first;
            arg.len = if l.range.last == i64::MAX {
                0
            } else {
                l.range.last - l.range.first + 1
            };
            arg.pid.write(match l.owner {
                Owner::Process(pid) => pid,
                _ => -1,
            });
        } else {
            arg.kind = 2;
        }
        // SAFETY: same in/out buffer as the read above.
        unsafe { ptr.write_unaligned(arg) };
        return Ok(0);
    }
    if arg.kind != 2 {
        // SAFETY: plain flag query.
        let flags = unsafe { libc::fcntl(f.fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(-syscall::errno());
        }
        let mode = flags & libc::O_ACCMODE;
        if (req.write && mode == libc::O_RDONLY) || (!req.write && mode == libc::O_WRONLY) {
            return Err(EBADF);
        }
    }
    apply(k, req, arg.kind == 2, matches!(cmd, 7 | 38))?;
    // A concurrent close may have already run its release hook during a wait.
    if !ofd && arg.kind != 2 && !files::get(fd).is_ok_and(|now| Arc::ptr_eq(&now, &f)) {
        LOCKS.release(Some(k), req.owner);
        return Err(EBADF);
    }
    Ok(0)
}

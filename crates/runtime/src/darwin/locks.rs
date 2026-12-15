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
pub(super) fn record(fd: i32, cmd: u64, addr: u64) -> Result<i64, i64> {
    let f = files::get(fd)?;
    let mut bytes = [0; 32];
    if files::guest::read(addr, &mut bytes) != bytes.len() {
        return Err(EFAULT);
    }
    let kind = i16::from_le_bytes(bytes[..2].try_into().unwrap());
    let whence = i16::from_le_bytes(bytes[2..4].try_into().unwrap());
    let start = i64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let len = i64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let ofd = cmd >= 36;
    let get = matches!(cmd, 5 | 36);
    // Linux requires l_pid as an input for OFD commands only.
    if !(0..=2).contains(&kind) || (get && kind == 2) || (ofd && bytes[24..28] != [0; 4]) {
        return Err(EINVAL);
    }
    let st = stat(&f)?;
    let base = match whence {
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
        range: Range::new(base, start, len)?,
        write: kind == 1,
    };
    let k = key(&st);
    if get {
        if let Some(l) = LOCKS.conflict(k, req) {
            bytes[..2].copy_from_slice(&i16::from(l.write).to_le_bytes());
            bytes[2..4].fill(0); // SEEK_SET
            bytes[8..16].copy_from_slice(&l.range.first.to_le_bytes());
            let len = if l.range.last == i64::MAX {
                0
            } else {
                l.range.last - l.range.first + 1
            };
            bytes[16..24].copy_from_slice(&len.to_le_bytes());
            let pid = match l.owner {
                Owner::Process(pid) => pid,
                _ => -1,
            };
            bytes[24..28].copy_from_slice(&pid.to_le_bytes());
        } else {
            bytes[..2].copy_from_slice(&2i16.to_le_bytes());
        }
        if files::guest::write(addr, &bytes) != bytes.len() {
            return Err(EFAULT);
        }
        return Ok(0);
    }
    if kind != 2 {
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
    apply(k, req, kind == 2, matches!(cmd, 7 | 38))?;
    // A concurrent close may have already run its release hook during a wait.
    if !ofd && kind != 2 && !files::get(fd).is_ok_and(|now| Arc::ptr_eq(&now, &f)) {
        LOCKS.release(Some(k), req.owner);
        return Err(EBADF);
    }
    Ok(0)
}

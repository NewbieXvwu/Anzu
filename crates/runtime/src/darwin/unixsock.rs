// SPDX-License-Identifier: GPL-3.0-or-later

//! Darwin syscall glue for host-neutral `AF_UNIX` sockets ([`crate::unix`]),
//! enabling `socketpair(2)`, `sendmsg(2)`, and `recvmsg(2)` with `SCM_RIGHTS`
//! file-descriptor passing (used for passing `dma-buf` fds between processes).

use std::sync::Arc;

use anzu_abi::errno::{EBADF, EFAULT, EINVAL, ENOTSOCK};
use anzu_abi::uapi::AF_UNIX;

use super::files::{self, File, Object, guest};
use super::futex::interruptible;
use crate::unix::{CallerCreds, SendError, UnixFile, UnixSocket};

/// Wrapper around `Arc<File>` implementing [`UnixFile`] so [`UnixSocket`]
/// garbage collection can detect reference cycles of sockets in flight.
#[derive(Clone)]
pub(super) struct SharedFile(pub Arc<File>);

impl UnixFile for SharedFile {
    fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>> {
        match &self.0.object {
            Some(Object::UnixSock(s)) => Some(s),
            _ => None,
        }
    }
}

fn caller_creds() -> CallerCreds {
    let pid = super::task::process().pid();
    let (uid, gid) = super::ids::with(|c| (c.euid, c.egid));
    CallerCreds {
        pid,
        uid,
        gid,
        is_root: uid == 0,
        sec_label: anzu_binder::device::DEFAULT_SECURITY_CONTEXT.to_owned(),
    }
}

fn get_sock(fd: u64) -> Result<Option<Arc<UnixSocket<SharedFile>>>, i64> {
    let f = i32::try_from(fd).map_err(|_| EBADF).and_then(files::get)?;
    match &f.object {
        Some(Object::UnixSock(s)) => Ok(Some(Arc::clone(s))),
        _ => Ok(None),
    }
}

/// `socketpair(domain, type, protocol, sv)`.
pub(super) fn socketpair(a: [u64; 6]) -> i64 {
    let (domain, sock_type, protocol, sv_ptr) = (a[0] as u32, a[1] as u32, a[2] as u32, a[3]);
    if domain != AF_UNIX {
        return -anzu_abi::errno::EAFNOSUPPORT;
    }
    let creds = caller_creds();
    let (s0, s1, cloexec) =
        match UnixSocket::socketpair_with_creds(domain, sock_type, protocol, &creds) {
            Ok(r) => r,
            Err(e) => return -e,
        };
    let nonblock = s0.is_nonblock();
    let fd0 = files::install_object(Object::UnixSock(s0), nonblock, cloexec);
    if fd0 < 0 {
        return fd0;
    }
    let fd1 = files::install_object(Object::UnixSock(s1), nonblock, cloexec);
    if fd1 < 0 {
        files::close(fd0 as i32);
        return fd1;
    }
    let mut pair = [0u8; 8];
    pair[..4].copy_from_slice(&(fd0 as i32).to_le_bytes());
    pair[4..8].copy_from_slice(&(fd1 as i32).to_le_bytes());
    if guest::write(sv_ptr, &pair) != pair.len() {
        files::close(fd0 as i32);
        files::close(fd1 as i32);
        return -EFAULT;
    }
    0
}

/// Reads an array of Linux `struct iovec` (`{ base: u64, len: u64 }`, 16 bytes
/// each) from guest memory.
fn read_iovecs(ptr: u64, count: usize) -> Result<Vec<(u64, usize)>, i64> {
    const IOV_MAX: usize = 1024;
    if count > IOV_MAX {
        return Err(EINVAL);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut raw = vec![0u8; count * 16];
    if guest::read(ptr, &mut raw) != raw.len() {
        return Err(EFAULT);
    }
    let mut out = Vec::with_capacity(count);
    for chunk in raw.as_chunks::<16>().0 {
        let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(chunk[8..16].try_into().unwrap()) as usize;
        out.push((base, len));
    }
    Ok(out)
}

/// `sendmsg(fd, msg, flags)`.
pub(super) fn sendmsg(a: [u64; 6]) -> i64 {
    let sock = match get_sock(a[0]) {
        Ok(Some(s)) => s,
        Ok(None) => return -ENOTSOCK,
        Err(e) => return -e,
    };
    let msg_ptr = a[1];
    let flags = a[2] as u32;

    // Linux aarch64 `struct msghdr` (56 bytes):
    //   0..8:   msg_name
    //   8..12:  msg_namelen
    //   16..24: msg_iov
    //   24..32: msg_iovlen
    //   32..40: msg_control
    //   40..48: msg_controllen
    //   48..52: msg_flags
    let mut hdr = [0u8; 56];
    if guest::read(msg_ptr, &mut hdr) != hdr.len() {
        return -EFAULT;
    }
    let iov_ptr = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let iov_len = u64::from_le_bytes(hdr[24..32].try_into().unwrap()) as usize;
    let ctrl_ptr = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let ctrl_len = u64::from_le_bytes(hdr[40..48].try_into().unwrap()) as usize;

    let iovs = match read_iovecs(iov_ptr, iov_len) {
        Ok(v) => v,
        Err(e) => return -e,
    };
    let mut data = Vec::new();
    for (base, len) in iovs {
        if len == 0 {
            continue;
        }
        let start = data.len();
        data.resize(start + len, 0);
        if guest::read(base, &mut data[start..]) != len {
            return -EFAULT;
        }
    }

    let mut control = vec![0u8; ctrl_len];
    if ctrl_len > 0 && guest::read(ctrl_ptr, &mut control) != ctrl_len {
        return -EFAULT;
    }

    let creds = caller_creds();
    let res = interruptible(|w| {
        sock.sendmsg(
            &data,
            &control,
            flags,
            None,
            &creds,
            |fd| files::get(fd).map(SharedFile),
            Some(w),
        )
        .map_err(|SendError { errno, .. }| errno)
    });
    match res {
        Ok(n) => n as i64,
        Err(e) => -e,
    }
}

/// `recvmsg(fd, msg, flags)`.
pub(super) fn recvmsg(a: [u64; 6]) -> i64 {
    let sock = match get_sock(a[0]) {
        Ok(Some(s)) => s,
        Ok(None) => return -ENOTSOCK,
        Err(e) => return -e,
    };
    let msg_ptr = a[1];
    let flags = a[2] as u32;

    let mut hdr = [0u8; 56];
    if guest::read(msg_ptr, &mut hdr) != hdr.len() {
        return -EFAULT;
    }
    let iov_ptr = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
    let iov_len = u64::from_le_bytes(hdr[24..32].try_into().unwrap()) as usize;
    let ctrl_ptr = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let ctrl_len = u64::from_le_bytes(hdr[40..48].try_into().unwrap()) as usize;

    let iovs = match read_iovecs(iov_ptr, iov_len) {
        Ok(v) => v,
        Err(e) => return -e,
    };
    let total_len: usize = iovs.iter().map(|(_, l)| *l).sum();
    let mut buf = vec![0u8; total_len];
    let mut control = vec![0u8; ctrl_len];

    let res = interruptible(|w| {
        sock.recvmsg(
            &mut buf,
            &mut control,
            flags,
            |sf, cloexec| {
                let r = files::install_arc(sf.0, cloexec);
                if r < 0 { Err(-r) } else { Ok(r as i32) }
            },
            Some(w),
        )
    });
    let res = match res {
        Ok(r) => r,
        Err(e) => return -e,
    };

    // Scatter received payload into guest iovecs.
    let mut off = 0usize;
    let to_copy = res.len.min(buf.len());
    for (base, len) in iovs {
        if off >= to_copy {
            break;
        }
        let chunk = (to_copy - off).min(len);
        if chunk > 0 && guest::write(base, &buf[off..off + chunk]) != chunk {
            return -EFAULT;
        }
        off += chunk;
    }

    if res.control_len > 0 && guest::write(ctrl_ptr, &control[..res.control_len]) != res.control_len
    {
        return -EFAULT;
    }

    // Write back updated `msg_controllen` and `msg_flags`.
    hdr[40..48].copy_from_slice(&(res.control_len as u64).to_le_bytes());
    hdr[48..52].copy_from_slice(&(res.flags as i32).to_le_bytes());
    if guest::write(msg_ptr, &hdr) != hdr.len() {
        return -EFAULT;
    }

    res.len as i64
}

/// `sendto` on a `UnixSock` (returns `None` for non-`UnixSock` fds).
pub(super) fn sendto(a: [u64; 6]) -> Option<i64> {
    let sock = match get_sock(a[0]) {
        Ok(Some(s)) => s,
        Ok(None) => return None,
        Err(e) => return Some(-e),
    };
    let len = a[2] as usize;
    let mut buf = vec![0u8; len];
    if len > 0 && guest::read(a[1], &mut buf) != len {
        return Some(-EFAULT);
    }
    let res = interruptible(|w| {
        sock.send(&buf, a[3] as u32, Some(w))
            .map_err(|SendError { errno, .. }| errno)
    });
    Some(match res {
        Ok(n) => n as i64,
        Err(e) => -e,
    })
}

/// `recvfrom` on a `UnixSock` (returns `None` for non-`UnixSock` fds).
pub(super) fn recvfrom(a: [u64; 6]) -> Option<i64> {
    let sock = match get_sock(a[0]) {
        Ok(Some(s)) => s,
        Ok(None) => return None,
        Err(e) => return Some(-e),
    };
    let len = a[2] as usize;
    let mut buf = vec![0u8; len];
    let res = interruptible(|w| sock.recv(&mut buf, a[3] as u32, Some(w)));
    Some(match res {
        Ok(res) => {
            let to_copy = res.len.min(buf.len());
            if to_copy > 0 && guest::write(a[1], &buf[..to_copy]) != to_copy {
                return Some(-EFAULT);
            }
            res.len as i64
        }
        Err(e) => -e,
    })
}

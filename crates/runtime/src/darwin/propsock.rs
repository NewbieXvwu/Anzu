// SPDX-License-Identifier: GPL-3.0-or-later
//! The property service's `AF_UNIX` stream socket (`/dev/socket/property_service`),
//! and safe guest-memory vectored I/O (`readv`, `writev`, `preadv`, `pwritev`,
//! `sendmsg`, `recvmsg`, `sendto`, `recvfrom`).
//!
//! `init` serves property writes over this socket. The guest opens an
//! `AF_UNIX` `SOCK_STREAM`, connects to [`PATH`], writes a framed request,
//! and reads the 4-byte response code (plus any trailing bytes on error)
//! as `init` closes it.
//!
//! The socket is a runtime object that never blocks: the request is
//! handled in the `write` that completes it, so the answer is there by the
//! time the guest reads or polls. A read before the request is whole
//! answers it as `init` would at the end of input.

use std::sync::{Arc, Mutex};

use anzu_abi::errno::*;
use anzu_abi::uapi::{EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP};
use anzu_props::service::Step;

use super::files::guest;
use super::files::{self, File, Object};
use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue};

/// `init`'s property service socket.
pub const PATH: &str = "/dev/socket/property_service";

/// `AF_UNIX`.
pub const AF_UNIX: u64 = 1;
/// `SOCK_STREAM`.
pub const SOCK_STREAM: u64 = 1;
/// `SOCK_NONBLOCK` and `SOCK_CLOEXEC` (asm-generic/fcntl.h on arm64).
pub const SOCK_NONBLOCK: u64 = 0o4000;
pub const SOCK_CLOEXEC: u64 = 0o2000000;

/// `struct sockaddr_un`: a 2-byte family, then a 108-byte path.
const SUN_PATH: usize = 108;
/// Linux `UIO_MAXIOV` / `IOV_MAX`.
const IOV_MAX: usize = 1024;
/// Linux `MAX_SOCK_ADDR` (`struct sockaddr_storage`).
const MAX_SOCK_ADDR: usize = 128;
/// Cap on ancillary data buffer copied in `sendmsg`.
const MAX_CMSG_LEN: usize = 65536;

enum State {
    Unconnected,
    /// Connected; the request's bytes so far.
    Sending(Vec<u8>),
    /// The service answered and closed; the answer's unread bytes.
    Answered(Vec<u8>),
}

pub(super) struct PropSock {
    state: Mutex<State>,
    queue: WaitQueue,
}

impl PropSock {
    pub fn new() -> Self {
        PropSock {
            state: Mutex::new(State::Unconnected),
            queue: WaitQueue::new(),
        }
    }

    /// `connect` to the `sockaddr_un` of `len` bytes at `addr`.
    pub fn connect(&self, addr: u64, len: u64) -> Result<(), i64> {
        if addr == 0 {
            return Err(EFAULT);
        }
        if !(2..=2 + SUN_PATH as u64).contains(&len) {
            return Err(EINVAL);
        }
        let mut raw = [0u8; 2 + SUN_PATH];
        let n = len as usize;
        if guest::read(addr, &mut raw[..n]) != n {
            return Err(EFAULT);
        }
        let b = &raw[..n];
        if u16::from_ne_bytes([b[0], b[1]]) as u64 != AF_UNIX {
            return Err(EAFNOSUPPORT);
        }
        let path = &b[2..];
        let path = &path[..path.iter().position(|&c| c == 0).unwrap_or(path.len())];
        let mut state = self.state.lock().unwrap();
        if !matches!(*state, State::Unconnected) {
            return Err(EISCONN);
        }
        // Nothing else listens: an abstract name, or a path with no
        // socket behind it.
        if path != PATH.as_bytes() || !super::props::serving() {
            return Err(if path.is_empty() {
                ECONNREFUSED
            } else {
                ENOENT
            });
        }
        *state = State::Sending(Vec::new());
        drop(state);
        self.queue.notify(EPOLLOUT);
        Ok(())
    }

    /// `write`, `writev` or `send` of `bytes`.
    pub fn send(&self, bytes: &[u8]) -> Result<usize, i64> {
        let mut state = self.state.lock().unwrap();
        let State::Sending(buf) = &mut *state else {
            return Err(match *state {
                State::Unconnected => ENOTCONN,
                _ => EPIPE,
            });
        };
        buf.extend_from_slice(bytes);
        if let Step::Answer(reply) = super::props::serve(buf, false) {
            *state = State::Answered(reply.map(Vec::from).unwrap_or_default());
            drop(state);
            self.queue.notify(EPOLLIN | EPOLLRDHUP | EPOLLHUP);
        }
        Ok(bytes.len())
    }

    /// `read` or `recv` into `out`.
    pub fn recv(&self, out: &mut [u8]) -> Result<usize, i64> {
        let mut state = self.state.lock().unwrap();
        if let State::Sending(buf) = &*state {
            let reply = match super::props::serve(buf, true) {
                Step::Answer(reply) => reply,
                Step::More => None,
            };
            *state = State::Answered(reply.map(Vec::from).unwrap_or_default());
        }
        match &mut *state {
            State::Unconnected => Err(ENOTCONN),
            State::Sending(_) => unreachable!(),
            State::Answered(left) => {
                let n = out.len().min(left.len());
                out[..n].copy_from_slice(&left[..n]);
                left.drain(..n);
                Ok(n)
            }
        }
    }

    pub fn is_connected(&self) -> bool {
        !matches!(*self.state.lock().unwrap(), State::Unconnected)
    }

    pub fn close(&self) {
        self.queue.close();
    }
}

impl Pollable for PropSock {
    fn poll_id(&self) -> PollableId {
        self.queue.id()
    }

    fn poll_events(&self) -> u32 {
        match &*self.state.lock().unwrap() {
            // As Linux reports a stream socket that is not connected.
            State::Unconnected => EPOLLOUT | EPOLLHUP,
            State::Sending(_) => EPOLLOUT,
            State::Answered(_) => EPOLLIN | EPOLLRDHUP | EPOLLHUP,
        }
    }

    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey> {
        self.queue.register(mask, exclusive, callback)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.queue.unregister(key);
    }
}

fn result(r: Result<usize, i64>) -> i64 {
    r.map_or_else(|e| -e, |n| n as i64)
}

/// The socket behind guest descriptor `fd`: `ENOTSOCK` for any other file.
fn sock(fd: u64) -> Result<(Arc<File>, Arc<PropSock>), i64> {
    let f = i32::try_from(fd).map_err(|_| EBADF).and_then(files::get)?;
    match &f.object {
        Some(Object::PropSock(p)) => {
            let p = p.clone();
            Ok((f, p))
        }
        _ => Err(ENOTSOCK),
    }
}

/// Copies and validates `iovcnt` Linux `struct iovec` entries (`[u64; 2]`).
///
/// Rejects `iovcnt` outside `0..=IOV_MAX` (`EINVAL` for file I/O, `EMSGSIZE`
/// for `sendmsg`/`recvmsg`) and any `iov_len` or cumulative length overflow
/// past `isize::MAX` (`EINVAL`) before touching any nested buffer.
fn read_iovecs(iov: u64, iovcnt: u64, is_msg: bool) -> Result<Vec<(u64, usize)>, i64> {
    let count = if is_msg {
        if iovcnt > IOV_MAX as u64 {
            return Err(EMSGSIZE);
        }
        iovcnt as usize
    } else {
        let c = iovcnt as i32;
        if c < 0 || c as usize > IOV_MAX {
            return Err(EINVAL);
        }
        c as usize
    };
    if count == 0 {
        return Ok(Vec::new());
    }
    if iov == 0 {
        return Err(EFAULT);
    }
    let mut raw = vec![0u8; count * 16];
    if guest::read(iov, &mut raw) != raw.len() {
        return Err(EFAULT);
    }
    let mut vecs = Vec::with_capacity(count);
    let mut total: u64 = 0;
    for chunk in raw.as_chunks::<16>().0 {
        let base = u64::from_ne_bytes(chunk[0..8].try_into().unwrap());
        let len = u64::from_ne_bytes(chunk[8..16].try_into().unwrap());
        if (len as i64) < 0 {
            return Err(EINVAL);
        }
        total = total.checked_add(len).ok_or(EINVAL)?;
        if total > i64::MAX as u64 {
            return Err(EINVAL);
        }
        vecs.push((base, len as usize));
    }
    Ok(vecs)
}

/// Linux arm64 `struct msghdr` (56 bytes).
struct MsgHdr {
    msg_name: u64,
    msg_namelen: u32,
    msg_iov: u64,
    msg_iovlen: u64,
    msg_control: u64,
    msg_controllen: u64,
}

fn read_msghdr(addr: u64) -> Result<MsgHdr, i64> {
    if addr == 0 {
        return Err(EFAULT);
    }
    let mut raw = [0u8; 56];
    if guest::read(addr, &mut raw) != raw.len() {
        return Err(EFAULT);
    }
    Ok(MsgHdr {
        msg_name: u64::from_ne_bytes(raw[0..8].try_into().unwrap()),
        msg_namelen: u32::from_ne_bytes(raw[8..12].try_into().unwrap()),
        msg_iov: u64::from_ne_bytes(raw[16..24].try_into().unwrap()),
        msg_iovlen: u64::from_ne_bytes(raw[24..32].try_into().unwrap()),
        msg_control: u64::from_ne_bytes(raw[32..40].try_into().unwrap()),
        msg_controllen: u64::from_ne_bytes(raw[40..48].try_into().unwrap()),
    })
}

fn send_iovecs(p: &PropSock, vecs: &[(u64, usize)]) -> i64 {
    if !p.is_connected() {
        return -ENOTCONN;
    }
    let mut bytes = Vec::new();
    for &(base, len) in vecs {
        if len == 0 {
            continue;
        }
        let max = match guest::io_len(base, len as u64, false) {
            Ok(n) => n,
            Err(e) => {
                if bytes.is_empty() {
                    return -e;
                }
                break;
            }
        };
        let mut tmp = vec![0u8; max];
        let got = guest::read(base, &mut tmp);
        if got == 0 {
            if bytes.is_empty() {
                return -EFAULT;
            }
            break;
        }
        bytes.extend_from_slice(&tmp[..got]);
        if got < len {
            break;
        }
    }
    result(p.send(&bytes))
}

fn recv_iovecs(p: &PropSock, vecs: &[(u64, usize)]) -> Result<usize, i64> {
    if !p.is_connected() {
        return Err(ENOTCONN);
    }
    let mut total = 0usize;
    let mut had_nonempty = false;
    for &(base, len) in vecs {
        if len == 0 {
            continue;
        }
        had_nonempty = true;
        let max = match guest::io_len(base, len as u64, true) {
            Ok(n) => n,
            Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
        };
        let mut tmp = vec![0u8; max];
        let n = match p.recv(&mut tmp) {
            Ok(n) => n,
            Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
        };
        if n == 0 {
            break;
        }
        let written = guest::write(base, &tmp[..n]);
        if written == 0 {
            return if total > 0 { Ok(total) } else { Err(EFAULT) };
        }
        total += written;
        if written < len {
            break;
        }
    }
    if !had_nonempty {
        p.recv(&mut [])?;
    }
    Ok(total)
}

fn write_unnamed_unix(src: u64, src_len: u64) -> Result<(), i64> {
    if src_len == 0 {
        return Err(EFAULT);
    }
    let mut len_bytes = [0u8; 4];
    if guest::read(src_len, &mut len_bytes) != len_bytes.len() {
        return Err(EFAULT);
    }
    let room = u32::from_ne_bytes(len_bytes);
    if (room as i32) < 0 {
        return Err(EINVAL);
    }
    if room >= 2 && guest::write(src, &(AF_UNIX as u16).to_ne_bytes()) != 2 {
        return Err(EFAULT);
    }
    if guest::write(src_len, &2u32.to_ne_bytes()) != 4 {
        return Err(EFAULT);
    }
    Ok(())
}

/// `readv`, `writev`, `preadv`, `pwritev` on a guest file descriptor.
pub(super) fn vectored(f: &File, iov: u64, iovcnt: u64, offset: Option<i64>, read: bool) -> i64 {
    if let Some(off) = offset {
        if off < 0 {
            return -EINVAL;
        }
        if f.object.is_some() {
            return -ESPIPE;
        }
    }
    let vecs = match read_iovecs(iov, iovcnt, false) {
        Ok(v) => v,
        Err(e) => return -e,
    };
    if let Some(Object::PropSock(p)) = &f.object {
        return if read {
            result(recv_iovecs(p, &vecs))
        } else {
            send_iovecs(p, &vecs)
        };
    }
    if f.object.is_some() {
        return -EINVAL;
    }
    let mut total: i64 = 0;
    let mut cur_off = offset;
    for (base, len) in vecs {
        if len == 0 {
            continue;
        }
        let n = files::transfer(f, base, len as u64, cur_off, read);
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
        if let Some(off) = &mut cur_off {
            *off += n;
        }
        if (n as usize) < len {
            break;
        }
    }
    total
}

/// `socket(domain, type, protocol)`. Only `AF_UNIX` stream sockets exist;
/// anything else is refused as before there were any.
pub(super) fn socket(a: [u64; 6]) -> i64 {
    let (domain, kind, protocol) = (a[0], a[1], a[2]);
    if domain != AF_UNIX || kind & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != SOCK_STREAM || protocol != 0 {
        return -EACCES;
    }
    files::install_object(
        Object::PropSock(Arc::new(PropSock::new())),
        kind & SOCK_NONBLOCK != 0,
        kind & SOCK_CLOEXEC != 0,
    )
}

/// `connect(fd, addr, len)`.
pub(super) fn connect(a: [u64; 6]) -> i64 {
    match sock(a[0]) {
        Ok((_f, p)) => p.connect(a[1], a[2]).map_or_else(|e| -e, |()| 0),
        Err(e) => -e,
    }
}

fn sendto_sock(p: &PropSock, a: [u64; 6]) -> i64 {
    if a[4] != 0 {
        if a[5] > MAX_SOCK_ADDR as u64 {
            return -EINVAL;
        }
        if a[5] > 0 {
            let mut dest = vec![0u8; a[5] as usize];
            if guest::read(a[4], &mut dest) != dest.len() {
                return -EFAULT;
            }
        }
        return -EISCONN;
    }
    if (a[2] as i64) < 0 {
        return -EINVAL;
    }
    if !p.is_connected() {
        return -ENOTCONN;
    }
    if a[2] == 0 {
        return result(p.send(&[]));
    }
    let max = match guest::io_len(a[1], a[2], false) {
        Ok(n) => n,
        Err(e) => return -e,
    };
    let mut tmp = vec![0u8; max];
    let got = guest::read(a[1], &mut tmp);
    if got == 0 {
        return -EFAULT;
    }
    result(p.send(&tmp[..got]))
}

/// `sendto(fd, buf, len, flags, dest, dest_len)`; a connected stream takes
/// no destination.
pub(super) fn sendto(a: [u64; 6]) -> i64 {
    let (_f, p) = match sock(a[0]) {
        Ok(s) => s,
        Err(e) => return -e,
    };
    sendto_sock(&p, a)
}

fn recvfrom_sock(p: &PropSock, a: [u64; 6]) -> i64 {
    if (a[2] as i64) < 0 {
        return -EINVAL;
    }
    if !p.is_connected() {
        return -ENOTCONN;
    }
    let written = if a[2] > 0 {
        let max = match guest::io_len(a[1], a[2], true) {
            Ok(n) => n,
            Err(e) => return -e,
        };
        let mut tmp = vec![0u8; max];
        let n = match p.recv(&mut tmp) {
            Ok(n) => n,
            Err(e) => return -e,
        };
        if n > 0 {
            let w = guest::write(a[1], &tmp[..n]);
            if w == 0 {
                return -EFAULT;
            }
            w
        } else {
            0
        }
    } else {
        match p.recv(&mut []) {
            Ok(n) => n,
            Err(e) => return -e,
        }
    };
    if a[4] != 0
        && let Err(e) = write_unnamed_unix(a[4], a[5])
    {
        return -e;
    }
    written as i64
}

/// `recvfrom(fd, buf, len, flags, src, src_len)`. The peer has no name,
/// so a source is reported as an unnamed `AF_UNIX` address.
pub(super) fn recvfrom(a: [u64; 6]) -> i64 {
    let (_f, p) = match sock(a[0]) {
        Ok(s) => s,
        Err(e) => return -e,
    };
    recvfrom_sock(&p, a)
}

fn sendmsg_sock(p: &PropSock, msg_addr: u64) -> i64 {
    let hdr = match read_msghdr(msg_addr) {
        Ok(h) => h,
        Err(e) => return -e,
    };
    let vecs = match read_iovecs(hdr.msg_iov, hdr.msg_iovlen, true) {
        Ok(v) => v,
        Err(e) => return -e,
    };
    if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
        if hdr.msg_namelen as usize > MAX_SOCK_ADDR {
            return -EINVAL;
        }
        let mut name = vec![0u8; hdr.msg_namelen as usize];
        if guest::read(hdr.msg_name, &mut name) != name.len() {
            return -EFAULT;
        }
    }
    if hdr.msg_control != 0 && hdr.msg_controllen > 0 {
        if hdr.msg_controllen as usize > MAX_CMSG_LEN {
            return -ENOBUFS;
        }
        let mut ctrl = vec![0u8; hdr.msg_controllen as usize];
        if guest::read(hdr.msg_control, &mut ctrl) != ctrl.len() {
            return -EFAULT;
        }
    }
    if hdr.msg_name != 0 && hdr.msg_namelen > 0 {
        return -EISCONN;
    }
    send_iovecs(p, &vecs)
}

/// `sendmsg(fd, msg, flags)`.
pub(super) fn sendmsg(a: [u64; 6]) -> i64 {
    let (_f, p) = match sock(a[0]) {
        Ok(s) => s,
        Err(e) => return -e,
    };
    sendmsg_sock(&p, a[1])
}

fn recvmsg_sock(p: &PropSock, msg_addr: u64) -> i64 {
    let hdr = match read_msghdr(msg_addr) {
        Ok(h) => h,
        Err(e) => return -e,
    };
    let vecs = match read_iovecs(hdr.msg_iov, hdr.msg_iovlen, true) {
        Ok(v) => v,
        Err(e) => return -e,
    };
    let total = match recv_iovecs(p, &vecs) {
        Ok(n) => n,
        Err(e) => return -e,
    };
    if hdr.msg_name != 0 {
        if hdr.msg_namelen >= 2 && guest::write(hdr.msg_name, &(AF_UNIX as u16).to_ne_bytes()) != 2
        {
            return -EFAULT;
        }
        if guest::write(msg_addr + 8, &2u32.to_ne_bytes()) != 4 {
            return -EFAULT;
        }
    }
    if guest::write(msg_addr + 40, &0u64.to_ne_bytes()) != 8
        || guest::write(msg_addr + 48, &0i32.to_ne_bytes()) != 4
    {
        return -EFAULT;
    }
    total as i64
}

/// `recvmsg(fd, msg, flags)`.
pub(super) fn recvmsg(a: [u64; 6]) -> i64 {
    let (_f, p) = match sock(a[0]) {
        Ok(s) => s,
        Err(e) => return -e,
    };
    recvmsg_sock(&p, a[1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    #[test]
    fn vectored_file_and_propsock_partial_counts_and_efault() {
        let mut host = tempfile::tempfile().unwrap();
        host.write_all(b"0123456789abcdef").unwrap();
        host.rewind().unwrap();
        let file = File::new(host.into(), None);

        let page = crate::darwin::vm::PAGE as usize;
        // SAFETY: reserve two private pages, second kept PROT_NONE as guard.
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
        // SAFETY: first page belongs to our mapping.
        assert_eq!(
            unsafe { libc::mprotect(base, page, libc::PROT_READ | libc::PROT_WRITE) },
            0
        );
        let good = base as u64;
        let guard = good + page as u64;

        assert_eq!(vectored(&file, guard, 1025, None, true), -EINVAL);
        assert_eq!(vectored(&file, guard, 1, None, true), -EFAULT);

        let ov = [[guard, (i64::MAX as u64) + 1]];
        assert_eq!(vectored(&file, ov.as_ptr() as u64, 1, None, true), -EINVAL);

        let bad_first = [[guard, 4], [good, 4]];
        assert_eq!(
            vectored(&file, bad_first.as_ptr() as u64, 2, None, true),
            -EFAULT
        );

        let good_then_bad = [[good, 4], [guard, 4]];
        assert_eq!(
            vectored(&file, good_then_bad.as_ptr() as u64, 2, None, true),
            4
        );
        let mut out = [0u8; 4];
        assert_eq!(guest::read(good, &mut out), 4);
        assert_eq!(&out, b"0123");

        // Connected PropSock partial writev / recv_iovecs.
        let sock = PropSock::new();
        *sock.state.lock().unwrap() = State::Sending(Vec::new());
        assert_eq!(send_iovecs(&sock, &[(guard, 4), (good, 4)]), -EFAULT);
        assert_eq!(send_iovecs(&sock, &[(good, 4), (guard, 4)]), 4);
        *sock.state.lock().unwrap() = State::Answered(b"WXYZ1234".to_vec());
        assert_eq!(recv_iovecs(&sock, &[(good, 4), (guard, 4)]), Ok(4));
        assert_eq!(guest::read(good, &mut out), 4);
        assert_eq!(&out, b"WXYZ");

        // Connected sendto / recvfrom / sendmsg / recvmsg fault and partial checks.
        assert_eq!(sendto_sock(&sock, [0, guard, 4, 0, 0, 0]), -EFAULT);
        assert_eq!(sendto_sock(&sock, [0, good, 4, 0, guard, 16]), -EISCONN);
        *sock.state.lock().unwrap() = State::Sending(Vec::new());
        assert_eq!(sendto_sock(&sock, [0, guard, 4, 0, 0, 0]), -EFAULT);
        assert_eq!(sendto_sock(&sock, [0, good, 4, 0, guard, 16]), -EFAULT);
        assert_eq!(sendto_sock(&sock, [0, guard - 2, 4, 0, 0, 0]), 2);

        *sock.state.lock().unwrap() = State::Answered(b"abcdefgh".to_vec());
        assert_eq!(recvfrom_sock(&sock, [0, guard, 4, 0, 0, 0]), -EFAULT);
        let mut sl = 16u32;
        assert_eq!(
            recvfrom_sock(&sock, [0, good, 4, 0, guard, (&raw mut sl) as u64]),
            -EFAULT
        );
        assert_eq!(
            recvfrom_sock(&sock, [0, good, 4, 0, good + 64, guard]),
            -EFAULT
        );

        let mut msg = [0u8; 56];
        let mut iov = [[good, 4], [guard, 4]];
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        msg[24..32].copy_from_slice(&2u64.to_ne_bytes());
        *sock.state.lock().unwrap() = State::Sending(Vec::new());
        assert_eq!(sendmsg_sock(&sock, guard), -EFAULT);
        assert_eq!(sendmsg_sock(&sock, msg.as_ptr() as u64), 4);
        msg[0..8].copy_from_slice(&guard.to_ne_bytes());
        msg[8..12].copy_from_slice(&16u32.to_ne_bytes());
        assert_eq!(sendmsg_sock(&sock, msg.as_ptr() as u64), -EFAULT);
        msg[0..12].fill(0);
        msg[32..40].copy_from_slice(&guard.to_ne_bytes());
        msg[40..48].copy_from_slice(&16u64.to_ne_bytes());
        assert_eq!(sendmsg_sock(&sock, msg.as_ptr() as u64), -EFAULT);

        msg[32..48].fill(0);
        *sock.state.lock().unwrap() = State::Answered(b"12345678".to_vec());
        assert_eq!(recvmsg_sock(&sock, msg.as_ptr() as u64), 4);
        assert_eq!(guest::read(good, &mut out), 4);
        assert_eq!(&out, b"1234");
        iov[0][0] = guard;
        msg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        assert_eq!(recvmsg_sock(&sock, msg.as_ptr() as u64), -EFAULT);

        // SAFETY: release our two pages.
        unsafe { libc::munmap(base, 2 * page) };
    }
}

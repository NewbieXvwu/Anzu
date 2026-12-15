// SPDX-License-Identifier: GPL-3.0-or-later
//! The one Unix-domain socket guests can use for now: a stream socket that
//! connects to `init`'s `/dev/socket/property_service`, which the runtime
//! answers itself ([`super::props`]). A connection carries one request and
//! its answer, then reads as closed by the peer, as `init` closes it.
//!
//! The socket is a runtime object that never blocks: the request is
//! handled in the `write` that completes it, so the answer is there by the
//! time the guest reads or polls. A read before the request is whole
//! answers it as `init` would at the end of input.

use std::sync::{Arc, Mutex};

use anzu_abi::errno::*;
use anzu_abi::uapi::{EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, MSG_PEEK};
use anzu_props::service::Step;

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
        // SAFETY: the guest passed `len` bytes at addr.
        let b = unsafe { std::slice::from_raw_parts(addr as *const u8, len as usize) };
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

    /// `read`, `recv` or `recvfrom` into `out`. With `peek` the reply stays
    /// unread, as `MSG_PEEK` asks (`recv(2)`).
    pub fn recv(&self, out: &mut [u8], peek: bool) -> Result<usize, i64> {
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
                if !peek {
                    left.drain(..n);
                }
                Ok(n)
            }
        }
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

/// `sendto(fd, buf, len, flags, dest, dest_len)`; a connected stream takes
/// no destination.
pub(super) fn sendto(a: [u64; 6]) -> i64 {
    let (_f, p) = match sock(a[0]) {
        Ok(s) => s,
        Err(e) => return -e,
    };
    if a[4] != 0 {
        return -EISCONN;
    }
    // SAFETY: the guest passed a buffer of len bytes.
    let b = unsafe { std::slice::from_raw_parts(a[1] as *const u8, a[2] as usize) };
    result(p.send(b))
}

/// `recvfrom(fd, buf, len, flags, src, src_len)`. The peer has no name,
/// so a source is reported as an unnamed `AF_UNIX` address. `MSG_PEEK`
/// leaves the reply for the reads that follow.
pub(super) fn recvfrom(a: [u64; 6]) -> i64 {
    let (_f, p) = match sock(a[0]) {
        Ok(s) => s,
        Err(e) => return -e,
    };
    // SAFETY: the guest passed a buffer of len bytes.
    let b = unsafe { std::slice::from_raw_parts_mut(a[1] as *mut u8, a[2] as usize) };
    let r = p.recv(b, a[3] & u64::from(MSG_PEEK) != 0);
    if r.is_ok() && a[4] != 0 && a[5] != 0 {
        // SAFETY: the guest passed room for an address and its length.
        unsafe {
            let room = *(a[5] as *const u32);
            if room >= 2 {
                *(a[4] as *mut u16) = AF_UNIX as u16;
            }
            *(a[5] as *mut u32) = 2;
        }
    }
    result(r)
}

/// `writev` on the socket: the `iovcnt` buffers at `iov`, in order.
pub(super) fn writev(p: &PropSock, iov: u64, iovcnt: u64) -> i64 {
    if iovcnt > 1024 {
        return -EINVAL;
    }
    // SAFETY: the guest passed iovcnt struct iovec.
    let iov = unsafe { std::slice::from_raw_parts(iov as *const [u64; 2], iovcnt as usize) };
    let mut bytes = Vec::new();
    for &[base, len] in iov {
        // SAFETY: each iovec names a guest buffer.
        bytes.extend_from_slice(unsafe {
            std::slice::from_raw_parts(base as *const u8, len as usize)
        });
    }
    result(p.send(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peek copies the answer without consuming it, and a normal read
    /// then gets it whole, followed by end of file.
    #[test]
    fn peek_leaves_the_reply() {
        let s = PropSock::new();
        *s.state.lock().unwrap() = State::Answered(vec![0x0b, 0, 0, 0]);
        let mut one = [0u8; 1];
        assert_eq!(s.recv(&mut one, true), Ok(1));
        assert_eq!(one, [0x0b]);
        let mut four = [0u8; 4];
        assert_eq!(s.recv(&mut four, true), Ok(4));
        assert_eq!(four, [0x0b, 0, 0, 0]);
        assert_eq!(s.recv(&mut four, true), Ok(4));
        assert_eq!(four, [0x0b, 0, 0, 0]);
        assert_eq!(s.recv(&mut four, false), Ok(4));
        assert_eq!(four, [0x0b, 0, 0, 0]);
        assert_eq!(s.recv(&mut four, false), Ok(0));
    }
}

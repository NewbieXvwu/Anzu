// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral in-process `AF_UNIX` sockets (`SOCK_STREAM`, `SOCK_DGRAM`,
//! and `SOCK_SEQPACKET`).
//!
//! Because all guest processes live in one host process, Unix-domain sockets
//! between guest processes are implemented directly in memory on top of
//! [`crate::waitq`] without host sockets.
//!
//! Semantics follow `man 7 unix`, `man 2 socket`, and `man 2 recvmsg`.
//! Ancillary data (`SCM_RIGHTS`, `SCM_CREDENTIALS`, `SO_PEERCRED`) is left as
//! a typed slot on queued messages for the follow-up issue (#78).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use anzu_abi::errno::{
    EADDRINUSE, EAFNOSUPPORT, EAGAIN, EBADF, ECONNREFUSED, ECONNRESET, EDESTADDRREQ, EINTR, EINVAL,
    EISCONN, EMSGSIZE, ENOPROTOOPT, ENOTCONN, EOPNOTSUPP, EPIPE, EPROTONOSUPPORT, EPROTOTYPE,
    ESOCKTNOSUPPORT,
};
use anzu_abi::uapi::{
    AF_UNIX, AF_UNSPEC, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, EPOLLRDNORM,
    EPOLLWRNORM, MSG_DONTWAIT, MSG_EOR, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, SHUT_RD,
    SHUT_RDWR, SHUT_WR, SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_PASSCRED, SO_RCVBUF, SO_RCVBUFFORCE,
    SO_SNDBUF, SO_SNDBUFFORCE, SO_TYPE, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET,
    SOCK_STREAM, SOL_SOCKET, sockaddr_un,
};

use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue, WaitResult, Waiter};

/// Default socket send/receive buffer size (Linux `rmem_default`/`wmem_default`).
pub const DEFAULT_BUF_SIZE: usize = 212_992;

/// Minimum raw value accepted for `SO_SNDBUF`/`SO_RCVBUF` before Linux's 2x doubling.
const MIN_BUF_INPUT: usize = 2048;

/// Maximum doubled buffer size allowed by `SO_SNDBUF`/`SO_RCVBUF`.
const MAX_BUF_SIZE: usize = 16 * 1024 * 1024;

/// Upper bound on `listen()` backlog.
const MAX_BACKLOG: usize = 4096;

/// Size of `sockaddr_un::sun_family` in bytes.
const SUN_FAMILY_LEN: usize = core::mem::size_of::<u16>();

/// Maximum bytes in `sockaddr_un::sun_path`.
const SUN_PATH_MAX: usize = 108;

/// Total size of `sockaddr_un` in bytes.
const SOCKADDR_UN_SIZE: usize = core::mem::size_of::<sockaddr_un>();

/// Mask for the base socket type bits in Linux `socket()` / `socketpair()`.
const SOCK_TYPE_MASK: u32 = 0xf;

/// Supported `AF_UNIX` socket types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    Stream,
    Dgram,
    Seqpacket,
}

impl SocketKind {
    /// Returns the Linux `SOCK_*` constant for this kind.
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Stream => SOCK_STREAM,
            Self::Dgram => SOCK_DGRAM,
            Self::Seqpacket => SOCK_SEQPACKET,
        }
    }

    const fn is_connection_oriented(self) -> bool {
        matches!(self, Self::Stream | Self::Seqpacket)
    }

    const fn preserves_boundaries(self) -> bool {
        matches!(self, Self::Dgram | Self::Seqpacket)
    }
}

/// An `AF_UNIX` socket address.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum UnixAddr {
    /// Unbound / unnamed socket (`addrlen == 2`).
    #[default]
    Unnamed,
    /// Abstract namespace socket (`sun_path[0] == 0`, exact byte length from `addrlen`).
    Abstract(Vec<u8>),
    /// Filesystem path socket, keyed by the resolved guest path supplied by the caller.
    Path(Vec<u8>),
}

impl UnixAddr {
    /// Parses a Linux `sockaddr_un` byte slice of length `addrlen`.
    ///
    /// Returns `Ok(None)` when `sun_family == AF_UNSPEC` (used on `SOCK_DGRAM`
    /// `connect` to dissolve an association) and `Ok(Some(addr))` for `AF_UNIX`.
    pub fn parse_raw(bytes: &[u8]) -> Result<Option<Self>, i64> {
        if !(SUN_FAMILY_LEN..=SOCKADDR_UN_SIZE).contains(&bytes.len()) {
            return Err(EINVAL);
        }
        let family = u16::from_ne_bytes([bytes[0], bytes[1]]) as u32;
        if family == AF_UNSPEC {
            return Ok(None);
        }
        if family != AF_UNIX {
            return Err(EAFNOSUPPORT);
        }
        let path_bytes = &bytes[SUN_FAMILY_LEN..];
        if path_bytes.is_empty() {
            return Ok(Some(Self::Unnamed));
        }
        if path_bytes[0] == 0 {
            return Ok(Some(Self::Abstract(path_bytes[1..].to_vec())));
        }
        let end = path_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_bytes.len());
        if end == 0 {
            return Ok(Some(Self::Unnamed));
        }
        Ok(Some(Self::Path(path_bytes[..end].to_vec())))
    }

    /// Parses a `sockaddr_un` struct with an explicit `addrlen`.
    pub fn from_sockaddr_un(addr: &sockaddr_un, addrlen: usize) -> Result<Option<Self>, i64> {
        if !(SUN_FAMILY_LEN..=SOCKADDR_UN_SIZE).contains(&addrlen) {
            return Err(EINVAL);
        }
        let mut raw = [0u8; SOCKADDR_UN_SIZE];
        raw[..2].copy_from_slice(&addr.sun_family.to_ne_bytes());
        for (i, &c) in addr.sun_path.iter().enumerate() {
            raw[2 + i] = c as u8;
        }
        Self::parse_raw(&raw[..addrlen])
    }

    /// Encodes this address as a Linux `(sockaddr_un, addrlen)` pair.
    ///
    /// Unnamed sockets report `addrlen == 2`. Abstract sockets report
    /// `2 + 1 + name.len()`. Path sockets report `2 + path.len() + 1` (NUL
    /// terminated, clamped to `sizeof(sockaddr_un)`).
    pub fn to_sockaddr_un(&self) -> (sockaddr_un, u32) {
        let mut sa = sockaddr_un {
            sun_family: AF_UNIX as u16,
            sun_path: [0; SUN_PATH_MAX],
        };
        match self {
            Self::Unnamed => (sa, SUN_FAMILY_LEN as u32),
            Self::Abstract(name) => {
                let n = name.len().min(SUN_PATH_MAX - 1);
                sa.sun_path[0] = 0;
                for (i, &b) in name[..n].iter().enumerate() {
                    sa.sun_path[1 + i] = b as core::ffi::c_char;
                }
                (sa, (SUN_FAMILY_LEN + 1 + n) as u32)
            }
            Self::Path(path) => {
                let n = path.len().min(SUN_PATH_MAX);
                for (i, &b) in path[..n].iter().enumerate() {
                    sa.sun_path[i] = b as core::ffi::c_char;
                }
                let addrlen = if n < SUN_PATH_MAX {
                    SUN_FAMILY_LEN + n + 1
                } else {
                    SOCKADDR_UN_SIZE
                };
                (sa, addrlen as u32)
            }
        }
    }
}

/// Placeholder for ancillary control data carried with a queued message.
///
/// Extended with `SCM_RIGHTS` and `SCM_CREDENTIALS` in #78.
#[derive(Debug, Default)]
pub struct Ancillary {}

impl Ancillary {
    /// Returns `true` when no ancillary data is attached.
    pub fn is_empty(&self) -> bool {
        true
    }
}

/// Error returned by `send` / `sendto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendError {
    /// Positive Linux errno (e.g. `EPIPE`, `EAGAIN`, `ENOTCONN`).
    pub errno: i64,
    /// `true` when the caller should raise `SIGPIPE` (`errno == EPIPE` and
    /// `MSG_NOSIGNAL` was not set).
    pub sigpipe: bool,
}

impl SendError {
    const fn plain(errno: i64) -> Self {
        Self {
            errno,
            sigpipe: false,
        }
    }

    const fn pipe(flags: u32) -> Self {
        Self {
            errno: EPIPE,
            sigpipe: (flags & MSG_NOSIGNAL) == 0,
        }
    }
}

/// Result of a successful `recv` / `recvfrom`.
#[derive(Debug)]
pub struct RecvResult {
    /// Byte count returned to the caller (for `MSG_TRUNC` on datagram or
    /// seqpacket sockets, this is the untruncated packet length).
    pub len: usize,
    /// Output message flags (e.g. `MSG_TRUNC`, `MSG_EOR`).
    pub flags: u32,
    /// Peer address for datagram receptions, if available.
    pub sender: Option<UnixAddr>,
    /// Ancillary data received with the message (populated in #78).
    pub ancillary: Ancillary,
}

/// Namespace registry mapping bound abstract names and resolved guest paths
/// to live [`UnixSocket`] endpoints.
#[derive(Default)]
pub struct UnixRegistry {
    state: Mutex<RegistryState>,
    autobind_seq: AtomicU64,
}

#[derive(Default)]
struct RegistryState {
    abstract_ns: HashMap<Vec<u8>, Weak<SocketInner>>,
    paths: HashMap<Vec<u8>, Weak<SocketInner>>,
}

impl UnixRegistry {
    /// Creates an empty registry.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Removes a resolved guest path binding from the registry (called when
    /// the guest unlinks the corresponding socket node).
    pub fn unlink_path(&self, path: &[u8]) -> bool {
        let mut st = self.state.lock().unwrap();
        st.paths.remove(path).is_some()
    }

    fn bind_abstract(&self, name: Vec<u8>, target: &Arc<SocketInner>) -> Result<(), i64> {
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.abstract_ns.get(&name)
            && let Some(live) = existing.upgrade()
            && !live.is_closed()
        {
            return Err(EADDRINUSE);
        }
        st.abstract_ns.insert(name, Arc::downgrade(target));
        Ok(())
    }

    fn autobind(&self, target: &Arc<SocketInner>) -> Vec<u8> {
        let mut st = self.state.lock().unwrap();
        loop {
            let n = self.autobind_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let name = format!("{n:05x}").into_bytes();
            let occupied = st
                .abstract_ns
                .get(&name)
                .and_then(Weak::upgrade)
                .is_some_and(|s| !s.is_closed());
            if !occupied {
                st.abstract_ns.insert(name.clone(), Arc::downgrade(target));
                return name;
            }
        }
    }

    fn bind_path(&self, path: Vec<u8>, target: &Arc<SocketInner>) -> Result<(), i64> {
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.paths.get(&path)
            && let Some(live) = existing.upgrade()
            && !live.is_closed()
        {
            return Err(EADDRINUSE);
        }
        st.paths.insert(path, Arc::downgrade(target));
        Ok(())
    }

    fn unbind(&self, addr: &UnixAddr, id: PollableId) {
        let mut st = self.state.lock().unwrap();
        match addr {
            UnixAddr::Abstract(name) => {
                let remove = st
                    .abstract_ns
                    .get(name)
                    .map(|w| w.upgrade().is_none_or(|s| s.id == id))
                    .unwrap_or(false);
                if remove {
                    st.abstract_ns.remove(name);
                }
            }
            UnixAddr::Path(path) => {
                let remove = st
                    .paths
                    .get(path)
                    .map(|w| w.upgrade().is_none_or(|s| s.id == id))
                    .unwrap_or(false);
                if remove {
                    st.paths.remove(path);
                }
            }
            UnixAddr::Unnamed => {}
        }
    }

    fn lookup(&self, addr: &UnixAddr) -> Option<Arc<SocketInner>> {
        let mut st = self.state.lock().unwrap();
        match addr {
            UnixAddr::Abstract(name) => {
                let found = st.abstract_ns.get(name).and_then(Weak::upgrade);
                match found {
                    Some(s) if !s.is_closed() => Some(s),
                    _ => {
                        st.abstract_ns.remove(name);
                        None
                    }
                }
            }
            UnixAddr::Path(path) => {
                let found = st.paths.get(path).and_then(Weak::upgrade);
                match found {
                    Some(s) if !s.is_closed() => Some(s),
                    _ => {
                        st.paths.remove(path);
                        None
                    }
                }
            }
            UnixAddr::Unnamed => None,
        }
    }
}

struct Message {
    data: Vec<u8>,
    offset: usize,
    sender: Option<UnixAddr>,
    #[allow(dead_code)]
    ancillary: Ancillary,
}

impl Message {
    fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }
}

enum ConnState {
    Unconnected,
    Listening {
        backlog: usize,
        pending: VecDeque<Arc<UnixSocket>>,
    },
    Connected {
        peer: Arc<SocketInner>,
    },
    /// Previously connected (`SOCK_STREAM`/`SOCK_SEQPACKET`) and peer closed.
    Disconnected,
}

struct SocketState {
    closed: bool,
    nonblock: bool,
    local_addr: UnixAddr,
    registry: Option<Arc<UnixRegistry>>,
    conn: ConnState,
    shut_rd: bool,
    shut_wr: bool,
    peer_shut_wr: bool,
    peer_shut_rd: bool,
    peer_closed: bool,
    pending_error: i64,
    sndbuf: usize,
    rcvbuf: usize,
    passcred: bool,
    recv_q: VecDeque<Message>,
    recv_bytes: usize,
}

struct SocketInner {
    id: PollableId,
    kind: SocketKind,
    state: Mutex<SocketState>,
    /// Readiness queue for `epoll`, `recv`, `accept4`, and `send` writers
    /// blocked on this socket's peer becoming writable.
    waitq: WaitQueue,
    /// Queue for writers blocked because THIS socket's receive buffer is full.
    peer_space_waitq: WaitQueue,
    /// Queue for `connect()` callers blocked because THIS listener's backlog is full.
    backlog_waitq: WaitQueue,
}

impl SocketInner {
    fn new(kind: SocketKind, nonblock: bool) -> Arc<Self> {
        Arc::new(Self {
            id: PollableId::next(),
            kind,
            state: Mutex::new(SocketState {
                closed: false,
                nonblock,
                local_addr: UnixAddr::Unnamed,
                registry: None,
                conn: ConnState::Unconnected,
                shut_rd: false,
                shut_wr: false,
                peer_shut_wr: false,
                peer_shut_rd: false,
                peer_closed: false,
                pending_error: 0,
                sndbuf: DEFAULT_BUF_SIZE,
                rcvbuf: DEFAULT_BUF_SIZE,
                passcred: false,
                recv_q: VecDeque::new(),
                recv_bytes: 0,
            }),
            waitq: WaitQueue::new(),
            peer_space_waitq: WaitQueue::new(),
            backlog_waitq: WaitQueue::new(),
        })
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    fn effective_limit(sender_sndbuf: usize, peer_rcvbuf: usize) -> usize {
        sender_sndbuf.min(peer_rcvbuf).max(1)
    }

    fn compute_poll_events(&self) -> u32 {
        // Snapshot the peer handle under our lock, then re-acquire in ID order
        // if we need to inspect the peer's buffer occupancy for EPOLLOUT.
        let (peer_opt, quick_events) = {
            let st = self.state.lock().unwrap();
            if st.closed {
                return EPOLLHUP;
            }
            match &st.conn {
                ConnState::Listening { pending, .. } => {
                    let mut ev = 0u32;
                    if !pending.is_empty() {
                        ev |= EPOLLIN | EPOLLRDNORM;
                    }
                    if st.shut_rd && st.shut_wr {
                        ev |= EPOLLHUP;
                    }
                    if st.pending_error != 0 {
                        ev |= EPOLLERR;
                    }
                    return ev;
                }
                ConnState::Connected { peer } => (Some(Arc::clone(peer)), None),
                ConnState::Unconnected | ConnState::Disconnected => {
                    let mut ev = 0u32;
                    if st.pending_error != 0 {
                        ev |= EPOLLERR;
                    }
                    match self.kind {
                        SocketKind::Dgram => {
                            if !st.recv_q.is_empty() || st.shut_rd {
                                ev |= EPOLLIN | EPOLLRDNORM;
                            }
                            if !st.shut_wr {
                                ev |= EPOLLOUT | EPOLLWRNORM;
                            }
                            if st.shut_rd && st.shut_wr {
                                ev |= EPOLLHUP;
                            }
                        }
                        SocketKind::Stream | SocketKind::Seqpacket => {
                            if matches!(st.conn, ConnState::Disconnected) {
                                // Peer closed: readable (EOF or pending data),
                                // writable (send fails immediately with EPIPE),
                                // RDHUP and HUP both raised (matches Linux 0x2015).
                                ev |= EPOLLIN
                                    | EPOLLRDNORM
                                    | EPOLLOUT
                                    | EPOLLWRNORM
                                    | EPOLLRDHUP
                                    | EPOLLHUP;
                            } else {
                                // Unconnected stream/seqpacket: Linux reports EPOLLOUT | EPOLLHUP
                                // until connected or listening.
                                if !st.recv_q.is_empty() || st.shut_rd {
                                    ev |= EPOLLIN | EPOLLRDNORM;
                                }
                                ev |= EPOLLOUT | EPOLLWRNORM | EPOLLHUP;
                            }
                        }
                    }
                    (None, Some(ev))
                }
            }
        };
        if let Some(ev) = quick_events {
            return ev;
        }
        let peer = peer_opt.unwrap();
        if self.id == peer.id {
            let st = self.state.lock().unwrap();
            return Self::events_with_peer(&st, &st, self.kind);
        }
        let (st, peer_st) = lock_pair(self, &peer);
        Self::events_with_peer(&st, &peer_st, self.kind)
    }

    fn events_with_peer(st: &SocketState, peer_st: &SocketState, kind: SocketKind) -> u32 {
        let mut ev = 0u32;
        if st.pending_error != 0 {
            ev |= EPOLLERR;
        }
        let rcv_done = st.shut_rd || st.peer_shut_wr || st.peer_closed || peer_st.closed;
        let snd_done = st.shut_wr || st.peer_shut_rd || st.peer_closed || peer_st.closed;

        if !st.recv_q.is_empty() || rcv_done {
            ev |= EPOLLIN | EPOLLRDNORM;
        }
        if st.peer_shut_wr || st.peer_closed || peer_st.closed {
            ev |= EPOLLRDHUP;
        }
        if rcv_done && snd_done {
            ev |= EPOLLHUP;
        }

        // On Linux, EPOLLOUT is set when the peer has space OR when writing
        // would fail immediately (EPIPE / peer closed / shutdown).
        let limit = Self::effective_limit(st.sndbuf, peer_st.rcvbuf);
        let has_space = peer_st.recv_bytes < limit;
        if snd_done || has_space {
            ev |= EPOLLOUT | EPOLLWRNORM;
        }

        // For SOCK_DGRAM, peer close on socketpair also sets EPOLLIN | EPOLLOUT | EPOLLHUP | EPOLLRDHUP.
        if kind == SocketKind::Dgram && (st.peer_closed || peer_st.closed) {
            ev |= EPOLLIN | EPOLLRDNORM | EPOLLOUT | EPOLLWRNORM | EPOLLHUP | EPOLLRDHUP;
        }
        ev
    }

    fn close(self: &Arc<Self>) {
        let (peer_opt, reg_and_addr, had_unread, pending_accepted) = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.closed = true;
            let had_unread = !st.recv_q.is_empty();
            st.recv_q.clear();
            st.recv_bytes = 0;

            let reg_and_addr = st.registry.take().map(|r| (r, st.local_addr.clone()));
            let mut pending_accepted = VecDeque::new();
            let peer_opt = match std::mem::replace(&mut st.conn, ConnState::Disconnected) {
                ConnState::Connected { peer } => Some(peer),
                ConnState::Listening { pending, .. } => {
                    pending_accepted = pending;
                    None
                }
                ConnState::Unconnected | ConnState::Disconnected => None,
            };
            (peer_opt, reg_and_addr, had_unread, pending_accepted)
        };

        if let Some((reg, addr)) = reg_and_addr {
            reg.unbind(&addr, self.id);
        }

        // Drop any unaccepted sockets in a listening queue; their Drop closes
        // them and notifies waiting clients.
        drop(pending_accepted);

        if let Some(peer) = peer_opt {
            if self.kind.is_connection_oriented() {
                let mut wake_mask =
                    EPOLLIN | EPOLLRDNORM | EPOLLOUT | EPOLLWRNORM | EPOLLRDHUP | EPOLLHUP;
                {
                    let mut pst = peer.state.lock().unwrap();
                    if !pst.closed {
                        pst.peer_closed = true;
                        pst.peer_shut_wr = true;
                        pst.peer_shut_rd = true;
                        if had_unread && pst.pending_error == 0 {
                            pst.pending_error = ECONNRESET;
                            wake_mask |= EPOLLERR;
                        }
                        if matches!(pst.conn, ConnState::Connected { ref peer } if peer.id == self.id)
                        {
                            pst.conn = ConnState::Disconnected;
                        }
                    }
                }
                peer.waitq.notify(wake_mask);
                peer.peer_space_waitq.notify(EPOLLOUT | EPOLLHUP);
            } else {
                // SOCK_DGRAM: mark peer_closed if peer was connected to us
                // (e.g. socketpair). Unconnected peers are unaffected.
                let mut notify_peer = false;
                {
                    let mut pst = peer.state.lock().unwrap();
                    if !pst.closed
                        && matches!(pst.conn, ConnState::Connected { ref peer } if peer.id == self.id)
                    {
                        pst.peer_closed = true;
                        pst.peer_shut_rd = true;
                        notify_peer = true;
                    }
                }
                if notify_peer {
                    peer.waitq.notify(
                        EPOLLIN | EPOLLRDNORM | EPOLLOUT | EPOLLWRNORM | EPOLLRDHUP | EPOLLHUP,
                    );
                }
            }
        }

        self.waitq.close();
        self.peer_space_waitq.close();
        self.backlog_waitq.close();
    }
}

/// Locks two distinct `SocketInner` mutexes in deterministic [`PollableId`]
/// order to prevent lock-order inversion deadlocks.
fn lock_pair<'a>(
    a: &'a SocketInner,
    b: &'a SocketInner,
) -> (
    std::sync::MutexGuard<'a, SocketState>,
    std::sync::MutexGuard<'a, SocketState>,
) {
    debug_assert_ne!(a.id, b.id);
    if a.id < b.id {
        let ga = a.state.lock().unwrap();
        let gb = b.state.lock().unwrap();
        (ga, gb)
    } else {
        let gb = b.state.lock().unwrap();
        let ga = a.state.lock().unwrap();
        (ga, gb)
    }
}

/// An open in-process `AF_UNIX` socket.
///
/// Closing the socket (explicitly via [`close`](Self::close) or when the last
/// `Arc<UnixSocket>` drops) notifies its peer and unregisters any abstract
/// binding.
pub struct UnixSocket {
    inner: Arc<SocketInner>,
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        self.inner.close();
    }
}

fn parse_socket_args(
    domain: u32,
    sock_type: u32,
    protocol: u32,
) -> Result<(SocketKind, bool, bool), i64> {
    if domain != AF_UNIX {
        return Err(EAFNOSUPPORT);
    }
    let known_flags = SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC;
    if (sock_type & !known_flags) != 0 {
        return Err(EINVAL);
    }
    let kind = match sock_type & SOCK_TYPE_MASK {
        SOCK_STREAM => SocketKind::Stream,
        SOCK_DGRAM => SocketKind::Dgram,
        SOCK_SEQPACKET => SocketKind::Seqpacket,
        _ => return Err(ESOCKTNOSUPPORT),
    };
    if protocol != 0 && protocol != AF_UNIX {
        return Err(EPROTONOSUPPORT);
    }
    let nonblock = (sock_type & SOCK_NONBLOCK) != 0;
    let cloexec = (sock_type & SOCK_CLOEXEC) != 0;
    Ok((kind, nonblock, cloexec))
}

impl UnixSocket {
    /// Creates an unbound `AF_UNIX` socket, matching Linux `socket(2)`.
    ///
    /// Returns `(socket, cloexec)`.
    pub fn socket(domain: u32, sock_type: u32, protocol: u32) -> Result<(Arc<Self>, bool), i64> {
        let (kind, nonblock, cloexec) = parse_socket_args(domain, sock_type, protocol)?;
        Ok((Self::new(kind, nonblock), cloexec))
    }

    /// Creates an unbound socket with an explicit [`SocketKind`] and non-blocking flag.
    pub fn new(kind: SocketKind, nonblock: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: SocketInner::new(kind, nonblock),
        })
    }

    /// Creates a connected pair of `AF_UNIX` sockets, matching Linux `socketpair(2)`.
    ///
    /// Returns `(end_a, end_b, cloexec)`.
    pub fn socketpair(
        domain: u32,
        sock_type: u32,
        protocol: u32,
    ) -> Result<(Arc<Self>, Arc<Self>, bool), i64> {
        let (kind, nonblock, cloexec) = parse_socket_args(domain, sock_type, protocol)?;
        let a = SocketInner::new(kind, nonblock);
        let b = SocketInner::new(kind, nonblock);
        a.state.lock().unwrap().conn = ConnState::Connected {
            peer: Arc::clone(&b),
        };
        b.state.lock().unwrap().conn = ConnState::Connected {
            peer: Arc::clone(&a),
        };
        Ok((
            Arc::new(Self { inner: a }),
            Arc::new(Self { inner: b }),
            cloexec,
        ))
    }

    /// Returns this socket's type (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`).
    pub fn kind(&self) -> SocketKind {
        self.inner.kind
    }

    /// Reports whether `O_NONBLOCK` / `SOCK_NONBLOCK` is enabled.
    pub fn is_nonblock(&self) -> bool {
        self.inner.state.lock().unwrap().nonblock
    }

    /// Updates the non-blocking mode (`fcntl(F_SETFL, O_NONBLOCK)`).
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.state.lock().unwrap().nonblock = nonblock;
    }

    /// Explicitly closes this socket, notifying its peer immediately.
    pub fn close(&self) {
        self.inner.close();
    }

    /// Binds this socket to `addr` in `registry`.
    ///
    /// Passing [`UnixAddr::Unnamed`] performs Linux-style abstract autobind.
    pub fn bind(&self, registry: &Arc<UnixRegistry>, addr: UnixAddr) -> Result<(), i64> {
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        if st.local_addr != UnixAddr::Unnamed {
            return Err(EINVAL);
        }
        let bound = match addr {
            UnixAddr::Unnamed => {
                let name = registry.autobind(&self.inner);
                UnixAddr::Abstract(name)
            }
            UnixAddr::Abstract(name) => {
                registry.bind_abstract(name.clone(), &self.inner)?;
                UnixAddr::Abstract(name)
            }
            UnixAddr::Path(path) => {
                registry.bind_path(path.clone(), &self.inner)?;
                UnixAddr::Path(path)
            }
        };
        st.local_addr = bound;
        st.registry = Some(Arc::clone(registry));
        Ok(())
    }

    /// Marks a bound `SOCK_STREAM` or `SOCK_SEQPACKET` socket as listening
    /// with the requested backlog.
    pub fn listen(&self, backlog: i32) -> Result<(), i64> {
        if !self.inner.kind.is_connection_oriented() {
            return Err(EOPNOTSUPP);
        }
        let limit = if backlog <= 0 {
            1
        } else {
            (backlog as usize).min(MAX_BACKLOG)
        };
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        if st.local_addr == UnixAddr::Unnamed {
            return Err(EINVAL);
        }
        match &mut st.conn {
            ConnState::Unconnected => {
                st.conn = ConnState::Listening {
                    backlog: limit,
                    pending: VecDeque::new(),
                };
                Ok(())
            }
            ConnState::Listening { backlog: b, .. } => {
                *b = limit;
                Ok(())
            }
            ConnState::Connected { .. } | ConnState::Disconnected => Err(EINVAL),
        }
    }

    /// Connects this socket to the socket bound at `addr` in `registry`.
    ///
    /// For `SOCK_STREAM` and `SOCK_SEQPACKET`, blocks (taking `waiter`) when
    /// the listener's backlog is full, or returns `EAGAIN` if non-blocking.
    pub fn connect(
        &self,
        registry: &Arc<UnixRegistry>,
        addr: &UnixAddr,
        waiter: Option<&Waiter>,
    ) -> Result<(), i64> {
        if *addr == UnixAddr::Unnamed {
            return Err(EINVAL);
        }
        if self.inner.kind == SocketKind::Dgram {
            let target = registry.lookup(addr).ok_or(ECONNREFUSED)?;
            if target.kind != SocketKind::Dgram {
                return Err(EPROTOTYPE);
            }
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            st.conn = ConnState::Connected { peer: target };
            st.peer_closed = false;
            st.peer_shut_rd = false;
            st.peer_shut_wr = false;
            drop(st);
            self.inner.waitq.notify(EPOLLOUT | EPOLLWRNORM);
            return Ok(());
        }

        // Connection-oriented (SOCK_STREAM / SOCK_SEQPACKET).
        let mut owned_waiter: Option<Waiter> = None;
        loop {
            let target = registry.lookup(addr).ok_or(ECONNREFUSED)?;
            if target.kind != self.inner.kind {
                return Err(EPROTOTYPE);
            }
            if target.id == self.inner.id {
                return Err(EINVAL);
            }

            let nonblock = {
                let st = self.inner.state.lock().unwrap();
                if st.closed {
                    return Err(EBADF);
                }
                match st.conn {
                    ConnState::Unconnected => {}
                    ConnState::Connected { .. } => return Err(EISCONN),
                    ConnState::Listening { .. } | ConnState::Disconnected => return Err(EINVAL),
                }
                st.nonblock
            };

            // Try to enqueue on the listener.
            match self.try_connect_once(&target) {
                Ok(()) => {
                    target.waitq.notify(EPOLLIN | EPOLLRDNORM);
                    self.inner.waitq.notify(EPOLLOUT | EPOLLWRNORM);
                    return Ok(());
                }
                Err(EAGAIN) => {
                    if nonblock {
                        return Err(EAGAIN);
                    }
                }
                Err(e) => return Err(e),
            }

            // Backlog is full: wait on listener's backlog_waitq.
            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };
            if w.is_interrupted() {
                return Err(EINTR);
            }
            w.reset_notified();
            let Some(key) = target.backlog_waitq.register(EPOLLOUT, false, w.callback()) else {
                return Err(ECONNREFUSED);
            };

            // Re-try after registering to avoid lost wakeups.
            match self.try_connect_once(&target) {
                Ok(()) => {
                    target.backlog_waitq.unregister(key);
                    target.waitq.notify(EPOLLIN | EPOLLRDNORM);
                    self.inner.waitq.notify(EPOLLOUT | EPOLLWRNORM);
                    return Ok(());
                }
                Err(EAGAIN) => {}
                Err(e) => {
                    target.backlog_waitq.unregister(key);
                    return Err(e);
                }
            }

            let wait_res = w.wait_timeout(None);
            target.backlog_waitq.unregister(key);
            if wait_res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    fn try_connect_once(&self, listener: &Arc<SocketInner>) -> Result<(), i64> {
        let (mut my_st, mut l_st) = lock_pair(&self.inner, listener);
        if my_st.closed {
            return Err(EBADF);
        }
        match my_st.conn {
            ConnState::Unconnected => {}
            ConnState::Connected { .. } => return Err(EISCONN),
            ConnState::Listening { .. } | ConnState::Disconnected => return Err(EINVAL),
        }
        if l_st.closed {
            return Err(ECONNREFUSED);
        }
        let listener_addr = l_st.local_addr.clone();
        let ConnState::Listening { backlog, pending } = &mut l_st.conn else {
            return Err(ECONNREFUSED);
        };
        if pending.len() >= *backlog {
            return Err(EAGAIN);
        }

        let server_inner = SocketInner::new(self.inner.kind, false);
        {
            let mut s_st = server_inner.state.lock().unwrap();
            s_st.local_addr = listener_addr;
            s_st.conn = ConnState::Connected {
                peer: Arc::clone(&self.inner),
            };
        }
        my_st.conn = ConnState::Connected {
            peer: Arc::clone(&server_inner),
        };
        pending.push_back(Arc::new(UnixSocket {
            inner: server_inner,
        }));
        Ok(())
    }

    /// Dissolves a `SOCK_DGRAM` socket's peer association (`connect` with `AF_UNSPEC`).
    pub fn disconnect(&self) -> Result<(), i64> {
        if self.inner.kind != SocketKind::Dgram {
            return Err(EAFNOSUPPORT);
        }
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        st.conn = ConnState::Unconnected;
        st.peer_closed = false;
        st.peer_shut_rd = false;
        st.peer_shut_wr = false;
        Ok(())
    }

    /// Accepts a pending connection from a listening socket (`accept4(2)`).
    ///
    /// Returns `(accepted_socket, peer_addr, cloexec)`.
    pub fn accept4(
        &self,
        flags: u32,
        waiter: Option<&Waiter>,
    ) -> Result<(Arc<Self>, UnixAddr, bool), i64> {
        if !self.inner.kind.is_connection_oriented() {
            return Err(EOPNOTSUPP);
        }
        if (flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC)) != 0 {
            return Err(EINVAL);
        }
        let child_nonblock = (flags & SOCK_NONBLOCK) != 0;
        let cloexec = (flags & SOCK_CLOEXEC) != 0;

        let mut owned_waiter: Option<Waiter> = None;
        loop {
            match self.try_accept_once(child_nonblock) {
                Ok((sock, peer_addr)) => {
                    self.inner.backlog_waitq.notify(EPOLLOUT);
                    return Ok((sock, peer_addr, cloexec));
                }
                Err(EAGAIN) => {
                    if self.is_nonblock() {
                        return Err(EAGAIN);
                    }
                }
                Err(e) => return Err(e),
            }

            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };
            if w.is_interrupted() {
                return Err(EINTR);
            }
            w.reset_notified();
            let Some(key) = self.inner.waitq.register(EPOLLIN, false, w.callback()) else {
                return Err(EBADF);
            };

            // Re-check after registering.
            match self.try_accept_once(child_nonblock) {
                Ok((sock, peer_addr)) => {
                    self.inner.waitq.unregister(key);
                    self.inner.backlog_waitq.notify(EPOLLOUT);
                    return Ok((sock, peer_addr, cloexec));
                }
                Err(EAGAIN) => {}
                Err(e) => {
                    self.inner.waitq.unregister(key);
                    return Err(e);
                }
            }

            let wait_res = w.wait_timeout(None);
            self.inner.waitq.unregister(key);
            if wait_res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    fn try_accept_once(&self, child_nonblock: bool) -> Result<(Arc<Self>, UnixAddr), i64> {
        let accepted = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            let ConnState::Listening { pending, .. } = &mut st.conn else {
                return Err(EINVAL);
            };
            match pending.pop_front() {
                Some(s) => s,
                None => return Err(EAGAIN),
            }
        };
        let peer_addr = {
            let mut a_st = accepted.inner.state.lock().unwrap();
            a_st.nonblock = child_nonblock;
            let peer = match &a_st.conn {
                ConnState::Connected { peer } => Some(Arc::clone(peer)),
                _ => None,
            };
            drop(a_st);
            match peer {
                Some(p) => p.state.lock().unwrap().local_addr.clone(),
                None => UnixAddr::Unnamed,
            }
        };
        Ok((accepted, peer_addr))
    }

    /// Shuts down part or all of a full-duplex connection (`shutdown(2)`).
    pub fn shutdown(&self, how: u32) -> Result<(), i64> {
        let (shut_rd, shut_wr) = match how {
            SHUT_RD => (true, false),
            SHUT_WR => (false, true),
            SHUT_RDWR => (true, true),
            _ => return Err(EINVAL),
        };

        let (peer_opt, self_wake, peer_wake) = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            if self.inner.kind.is_connection_oriented() {
                match st.conn {
                    ConnState::Connected { .. } => {}
                    ConnState::Listening { .. } => {
                        if shut_rd {
                            st.shut_rd = true;
                        }
                        if shut_wr {
                            st.shut_wr = true;
                        }
                        drop(st);
                        self.inner.waitq.notify(EPOLLIN | EPOLLHUP);
                        return Ok(());
                    }
                    ConnState::Unconnected | ConnState::Disconnected => return Err(ENOTCONN),
                }
            }
            if shut_rd {
                st.shut_rd = true;
            }
            if shut_wr {
                st.shut_wr = true;
            }
            let mut self_wake = 0u32;
            if shut_rd {
                self_wake |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
            }
            if shut_wr {
                self_wake |= EPOLLOUT | EPOLLWRNORM;
            }
            if st.shut_rd && st.shut_wr {
                self_wake |= EPOLLHUP;
            }
            let peer_opt = match &st.conn {
                ConnState::Connected { peer } => Some(Arc::clone(peer)),
                _ => None,
            };
            (peer_opt, self_wake, (shut_rd, shut_wr))
        };

        self.inner.waitq.notify(self_wake);

        if let Some(peer) = peer_opt
            && self.inner.kind.is_connection_oriented()
        {
            let mut pwake = 0u32;
            {
                let mut pst = peer.state.lock().unwrap();
                if peer_wake.0 {
                    pst.peer_shut_rd = true;
                    pwake |= EPOLLOUT | EPOLLWRNORM;
                }
                if peer_wake.1 {
                    pst.peer_shut_wr = true;
                    pwake |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
                }
                let peer_rcv_done = pst.shut_rd || pst.peer_shut_wr || pst.peer_closed;
                let peer_snd_done = pst.shut_wr || pst.peer_shut_rd || pst.peer_closed;
                if peer_rcv_done && peer_snd_done {
                    pwake |= EPOLLHUP;
                }
            }
            peer.waitq.notify(pwake);
            if peer_wake.0 {
                // Wake any writer on peer blocked on our receive buffer so it gets EPIPE.
                self.inner.peer_space_waitq.notify(EPOLLOUT | EPOLLHUP);
            }
        }
        Ok(())
    }

    /// Returns this socket's local address (`getsockname(2)`).
    pub fn getsockname(&self) -> UnixAddr {
        self.inner.state.lock().unwrap().local_addr.clone()
    }

    /// Returns the connected peer's address (`getpeername(2)`).
    pub fn getpeername(&self) -> Result<UnixAddr, i64> {
        let peer = {
            let st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            match &st.conn {
                ConnState::Connected { peer } => Arc::clone(peer),
                _ => return Err(ENOTCONN),
            }
        };
        let pst = peer.state.lock().unwrap();
        if pst.closed {
            return Err(ENOTCONN);
        }
        Ok(pst.local_addr.clone())
    }

    /// Sends data on a connected socket (`send(2)`).
    pub fn send(
        &self,
        data: &[u8],
        flags: u32,
        waiter: Option<&Waiter>,
    ) -> Result<usize, SendError> {
        self.sendto(data, flags, None, waiter)
    }

    /// Sends data, optionally to an explicit destination address for
    /// unconnected `SOCK_DGRAM` sockets (`sendto(2)`).
    pub fn sendto(
        &self,
        data: &[u8],
        flags: u32,
        dest: Option<(&Arc<UnixRegistry>, &UnixAddr)>,
        waiter: Option<&Waiter>,
    ) -> Result<usize, SendError> {
        let allowed_flags = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_EOR;
        if (flags & !allowed_flags) != 0 {
            return Err(SendError::plain(EINVAL));
        }

        let (peer, nonblock_sock, sender_addr) = {
            let st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(SendError::plain(EBADF));
            }
            if st.shut_wr {
                return Err(SendError::pipe(flags));
            }
            let target = match dest {
                Some((reg, addr)) => {
                    if self.inner.kind.is_connection_oriented() {
                        return match st.conn {
                            ConnState::Connected { .. } => Err(SendError::plain(EISCONN)),
                            _ => Err(SendError::plain(EOPNOTSUPP)),
                        };
                    }
                    if matches!(st.conn, ConnState::Connected { .. }) {
                        return Err(SendError::plain(EISCONN));
                    }
                    let t = reg.lookup(addr).ok_or(SendError::plain(ECONNREFUSED))?;
                    if t.kind != SocketKind::Dgram {
                        return Err(SendError::plain(EPROTOTYPE));
                    }
                    t
                }
                None => match &st.conn {
                    ConnState::Connected { peer } => Arc::clone(peer),
                    ConnState::Disconnected => {
                        return Err(SendError::pipe(flags));
                    }
                    ConnState::Unconnected | ConnState::Listening { .. } => {
                        let e = if self.inner.kind == SocketKind::Dgram {
                            EDESTADDRREQ
                        } else {
                            ENOTCONN
                        };
                        return Err(SendError::plain(e));
                    }
                },
            };
            let sender = if self.inner.kind == SocketKind::Dgram {
                Some(st.local_addr.clone())
            } else {
                None
            };
            (target, st.nonblock, sender)
        };

        let nonblock = nonblock_sock || (flags & MSG_DONTWAIT) != 0;
        let mut owned_waiter: Option<Waiter> = None;

        if self.inner.kind.preserves_boundaries() {
            loop {
                match self.try_send_packet(&peer, data, flags, &sender_addr) {
                    Ok(n) => {
                        peer.waitq.notify(EPOLLIN | EPOLLRDNORM);
                        return Ok(n);
                    }
                    Err(e) if e.errno == EAGAIN => {
                        if nonblock {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                }

                let w = match waiter {
                    Some(w) => w,
                    None => owned_waiter.get_or_insert_with(Waiter::new),
                };
                if w.is_interrupted() {
                    return Err(SendError::plain(EINTR));
                }
                w.reset_notified();
                let Some(key) = peer
                    .peer_space_waitq
                    .register(EPOLLOUT, false, w.callback())
                else {
                    return Err(SendError::pipe(flags));
                };

                match self.try_send_packet(&peer, data, flags, &sender_addr) {
                    Ok(n) => {
                        peer.peer_space_waitq.unregister(key);
                        peer.waitq.notify(EPOLLIN | EPOLLRDNORM);
                        return Ok(n);
                    }
                    Err(e) if e.errno == EAGAIN => {}
                    Err(e) => {
                        peer.peer_space_waitq.unregister(key);
                        return Err(e);
                    }
                }

                let res = w.wait_timeout(None);
                peer.peer_space_waitq.unregister(key);
                if res == WaitResult::Interrupted {
                    return Err(SendError::plain(EINTR));
                }
            }
        } else {
            // SOCK_STREAM: may send in chunks as buffer space becomes available.
            let mut sent = 0usize;
            loop {
                match self.try_send_stream(&peer, &data[sent..], flags) {
                    Ok(n) => {
                        sent += n;
                        if n > 0 {
                            peer.waitq.notify(EPOLLIN | EPOLLRDNORM);
                        }
                        if sent == data.len() || (nonblock && sent > 0) {
                            return Ok(sent);
                        }
                    }
                    Err(e) if e.errno == EAGAIN => {
                        if sent > 0 && nonblock {
                            return Ok(sent);
                        }
                        if nonblock {
                            return Err(e);
                        }
                    }
                    Err(e) => {
                        if sent > 0 {
                            return Ok(sent);
                        }
                        return Err(e);
                    }
                }

                let w = match waiter {
                    Some(w) => w,
                    None => owned_waiter.get_or_insert_with(Waiter::new),
                };
                if w.is_interrupted() {
                    return if sent > 0 {
                        Ok(sent)
                    } else {
                        Err(SendError::plain(EINTR))
                    };
                }
                w.reset_notified();
                let Some(key) = peer
                    .peer_space_waitq
                    .register(EPOLLOUT, false, w.callback())
                else {
                    return if sent > 0 {
                        Ok(sent)
                    } else {
                        Err(SendError::pipe(flags))
                    };
                };

                match self.try_send_stream(&peer, &data[sent..], flags) {
                    Ok(n) => {
                        peer.peer_space_waitq.unregister(key);
                        sent += n;
                        if n > 0 {
                            peer.waitq.notify(EPOLLIN | EPOLLRDNORM);
                        }
                        if sent == data.len() || (nonblock && sent > 0) {
                            return Ok(sent);
                        }
                        continue;
                    }
                    Err(e) if e.errno == EAGAIN => {}
                    Err(e) => {
                        peer.peer_space_waitq.unregister(key);
                        return if sent > 0 { Ok(sent) } else { Err(e) };
                    }
                }

                let res = w.wait_timeout(None);
                peer.peer_space_waitq.unregister(key);
                if res == WaitResult::Interrupted {
                    return if sent > 0 {
                        Ok(sent)
                    } else {
                        Err(SendError::plain(EINTR))
                    };
                }
            }
        }
    }

    fn try_send_packet(
        &self,
        peer: &Arc<SocketInner>,
        data: &[u8],
        flags: u32,
        sender: &Option<UnixAddr>,
    ) -> Result<usize, SendError> {
        if self.inner.id == peer.id {
            let mut st = self.inner.state.lock().unwrap();
            let meta = SenderMeta::from_state(&st);
            return Self::push_packet(meta, &mut st, data, flags, sender, self.inner.kind);
        }
        let (my_st, mut peer_st) = lock_pair(&self.inner, peer);
        let meta = SenderMeta::from_state(&my_st);
        Self::push_packet(meta, &mut peer_st, data, flags, sender, self.inner.kind)
    }

    fn push_packet(
        meta: SenderMeta,
        peer_st: &mut SocketState,
        data: &[u8],
        flags: u32,
        sender: &Option<UnixAddr>,
        kind: SocketKind,
    ) -> Result<usize, SendError> {
        if meta.closed {
            return Err(SendError::plain(EBADF));
        }
        if meta.shut_wr || meta.peer_shut_rd || meta.peer_closed || peer_st.closed {
            return Err(SendError::pipe(flags));
        }
        if kind == SocketKind::Seqpacket && peer_st.shut_rd {
            return Err(SendError::pipe(flags));
        }
        if kind == SocketKind::Dgram && peer_st.shut_rd {
            // Peer shut down reading on DGRAM: Linux fails with EPIPE.
            return Err(SendError::pipe(flags));
        }

        let limit = SocketInner::effective_limit(meta.sndbuf, peer_st.rcvbuf);
        if data.len() > limit {
            return Err(SendError::plain(EMSGSIZE));
        }
        let charge = data.len().max(1);
        if peer_st.recv_bytes + charge > limit {
            return Err(SendError::plain(EAGAIN));
        }
        peer_st.recv_q.push_back(Message {
            data: data.to_vec(),
            offset: 0,
            sender: sender.clone(),
            ancillary: Ancillary::default(),
        });
        peer_st.recv_bytes += charge;
        Ok(data.len())
    }

    fn try_send_stream(
        &self,
        peer: &Arc<SocketInner>,
        data: &[u8],
        flags: u32,
    ) -> Result<usize, SendError> {
        let (my_st, mut peer_st) = lock_pair(&self.inner, peer);
        if my_st.closed {
            return Err(SendError::plain(EBADF));
        }
        if my_st.shut_wr
            || my_st.peer_shut_rd
            || my_st.peer_closed
            || peer_st.closed
            || peer_st.shut_rd
        {
            return Err(SendError::pipe(flags));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let limit = SocketInner::effective_limit(my_st.sndbuf, peer_st.rcvbuf);
        let avail = limit.saturating_sub(peer_st.recv_bytes);
        if avail == 0 {
            return Err(SendError::plain(EAGAIN));
        }
        let chunk = data.len().min(avail);
        peer_st.recv_q.push_back(Message {
            data: data[..chunk].to_vec(),
            offset: 0,
            sender: None,
            ancillary: Ancillary::default(),
        });
        peer_st.recv_bytes += chunk;
        Ok(chunk)
    }

    /// Receives data from the socket (`recv(2)` / `recvfrom(2)`).
    ///
    /// Supports `MSG_DONTWAIT`, `MSG_PEEK`, `MSG_WAITALL` (stream), and
    /// `MSG_TRUNC` (datagram and seqpacket).
    pub fn recv(
        &self,
        buf: &mut [u8],
        flags: u32,
        waiter: Option<&Waiter>,
    ) -> Result<RecvResult, i64> {
        let allowed_flags = MSG_DONTWAIT | MSG_PEEK | MSG_WAITALL | MSG_TRUNC;
        if (flags & !allowed_flags) != 0 {
            return Err(EINVAL);
        }
        let peek = (flags & MSG_PEEK) != 0;
        let want_trunc_len = (flags & MSG_TRUNC) != 0;
        let waitall = (flags & MSG_WAITALL) != 0 && !peek && self.inner.kind == SocketKind::Stream;

        let mut owned_waiter: Option<Waiter> = None;
        let mut total_read = 0usize;

        loop {
            let attempt = self.try_recv_once(&mut buf[total_read..], peek, want_trunc_len);
            match attempt {
                Ok(RecvStep::Got {
                    copied,
                    reported_len,
                    out_flags,
                    sender,
                    ancillary,
                    freed_space,
                    peer_to_notify,
                }) => {
                    if freed_space {
                        self.inner.peer_space_waitq.notify(EPOLLOUT);
                        if let Some(peer) = peer_to_notify {
                            peer.waitq.notify(EPOLLOUT | EPOLLWRNORM);
                        }
                    }
                    if self.inner.kind == SocketKind::Stream {
                        total_read += copied;
                        if !waitall || total_read == buf.len() || copied == 0 {
                            return Ok(RecvResult {
                                len: total_read,
                                flags: out_flags,
                                sender: None,
                                ancillary,
                            });
                        }
                        // MSG_WAITALL: continue until buf is filled or EOF.
                        continue;
                    }
                    return Ok(RecvResult {
                        len: reported_len,
                        flags: out_flags,
                        sender,
                        ancillary,
                    });
                }
                Ok(RecvStep::Eof) => {
                    return Ok(RecvResult {
                        len: total_read,
                        flags: 0,
                        sender: None,
                        ancillary: Ancillary::default(),
                    });
                }
                Err(EAGAIN) => {
                    let nonblock = self.is_nonblock() || (flags & MSG_DONTWAIT) != 0;
                    if nonblock {
                        return if total_read > 0 {
                            Ok(RecvResult {
                                len: total_read,
                                flags: 0,
                                sender: None,
                                ancillary: Ancillary::default(),
                            })
                        } else {
                            Err(EAGAIN)
                        };
                    }
                }
                Err(e) => {
                    return if total_read > 0 {
                        Ok(RecvResult {
                            len: total_read,
                            flags: 0,
                            sender: None,
                            ancillary: Ancillary::default(),
                        })
                    } else {
                        Err(e)
                    };
                }
            }

            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };
            if w.is_interrupted() {
                return if total_read > 0 {
                    Ok(RecvResult {
                        len: total_read,
                        flags: 0,
                        sender: None,
                        ancillary: Ancillary::default(),
                    })
                } else {
                    Err(EINTR)
                };
            }
            w.reset_notified();
            let Some(key) = self.inner.waitq.register(EPOLLIN, false, w.callback()) else {
                return Err(EBADF);
            };

            // Re-check after registering so a concurrent send/close is not missed.
            match self.try_recv_once(&mut buf[total_read..], peek, want_trunc_len) {
                Ok(RecvStep::Got {
                    copied,
                    reported_len,
                    out_flags,
                    sender,
                    ancillary,
                    freed_space,
                    peer_to_notify,
                }) => {
                    self.inner.waitq.unregister(key);
                    if freed_space {
                        self.inner.peer_space_waitq.notify(EPOLLOUT);
                        if let Some(peer) = peer_to_notify {
                            peer.waitq.notify(EPOLLOUT | EPOLLWRNORM);
                        }
                    }
                    if self.inner.kind == SocketKind::Stream {
                        total_read += copied;
                        if !waitall || total_read == buf.len() || copied == 0 {
                            return Ok(RecvResult {
                                len: total_read,
                                flags: out_flags,
                                sender: None,
                                ancillary,
                            });
                        }
                        continue;
                    }
                    return Ok(RecvResult {
                        len: reported_len,
                        flags: out_flags,
                        sender,
                        ancillary,
                    });
                }
                Ok(RecvStep::Eof) => {
                    self.inner.waitq.unregister(key);
                    return Ok(RecvResult {
                        len: total_read,
                        flags: 0,
                        sender: None,
                        ancillary: Ancillary::default(),
                    });
                }
                Err(EAGAIN) => {}
                Err(e) => {
                    self.inner.waitq.unregister(key);
                    return if total_read > 0 {
                        Ok(RecvResult {
                            len: total_read,
                            flags: 0,
                            sender: None,
                            ancillary: Ancillary::default(),
                        })
                    } else {
                        Err(e)
                    };
                }
            }

            let res = w.wait_timeout(None);
            self.inner.waitq.unregister(key);
            if res == WaitResult::Interrupted {
                return if total_read > 0 {
                    Ok(RecvResult {
                        len: total_read,
                        flags: 0,
                        sender: None,
                        ancillary: Ancillary::default(),
                    })
                } else {
                    Err(EINTR)
                };
            }
        }
    }

    fn try_recv_once(
        &self,
        buf: &mut [u8],
        peek: bool,
        want_trunc_len: bool,
    ) -> Result<RecvStep, i64> {
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        if self.inner.kind.is_connection_oriented() {
            match st.conn {
                ConnState::Connected { .. } | ConnState::Disconnected => {}
                ConnState::Unconnected | ConnState::Listening { .. } => return Err(ENOTCONN),
            }
        }

        if st.recv_q.is_empty() {
            if st.pending_error != 0 {
                let err = st.pending_error;
                if !peek {
                    st.pending_error = 0;
                }
                return Err(err);
            }
            if st.shut_rd
                || (self.inner.kind.is_connection_oriented() && (st.peer_shut_wr || st.peer_closed))
            {
                return Ok(RecvStep::Eof);
            }
            return Err(EAGAIN);
        }

        let peer_to_notify = match &st.conn {
            ConnState::Connected { peer } => Some(Arc::clone(peer)),
            _ => None,
        };

        if self.inner.kind.preserves_boundaries() {
            let msg = if peek {
                let front = st.recv_q.front().unwrap();
                let real_len = front.data.len();
                let copied = real_len.min(buf.len());
                buf[..copied].copy_from_slice(&front.data[..copied]);
                let mut out_flags = 0u32;
                if real_len > buf.len() {
                    out_flags |= MSG_TRUNC;
                } else if self.inner.kind == SocketKind::Seqpacket {
                    out_flags |= MSG_EOR;
                }
                let reported_len = if want_trunc_len { real_len } else { copied };
                return Ok(RecvStep::Got {
                    copied,
                    reported_len,
                    out_flags,
                    sender: front.sender.clone(),
                    ancillary: Ancillary::default(),
                    freed_space: false,
                    peer_to_notify: None,
                });
            } else {
                st.recv_q.pop_front().unwrap()
            };
            let charge = msg.data.len().max(1);
            st.recv_bytes = st.recv_bytes.saturating_sub(charge);
            let real_len = msg.data.len();
            let copied = real_len.min(buf.len());
            buf[..copied].copy_from_slice(&msg.data[..copied]);
            let mut out_flags = 0u32;
            if real_len > buf.len() {
                out_flags |= MSG_TRUNC;
            } else if self.inner.kind == SocketKind::Seqpacket {
                out_flags |= MSG_EOR;
            }
            let reported_len = if want_trunc_len { real_len } else { copied };
            Ok(RecvStep::Got {
                copied,
                reported_len,
                out_flags,
                sender: msg.sender,
                ancillary: msg.ancillary,
                freed_space: true,
                peer_to_notify,
            })
        } else {
            // SOCK_STREAM
            if buf.is_empty() {
                return Ok(RecvStep::Got {
                    copied: 0,
                    reported_len: 0,
                    out_flags: 0,
                    sender: None,
                    ancillary: Ancillary::default(),
                    freed_space: false,
                    peer_to_notify: None,
                });
            }
            let mut copied = 0usize;
            if peek {
                for msg in &st.recv_q {
                    let avail = msg.remaining();
                    let take = avail.min(buf.len() - copied);
                    buf[copied..copied + take]
                        .copy_from_slice(&msg.data[msg.offset..msg.offset + take]);
                    copied += take;
                    if copied == buf.len() {
                        break;
                    }
                }
                return Ok(RecvStep::Got {
                    copied,
                    reported_len: copied,
                    out_flags: 0,
                    sender: None,
                    ancillary: Ancillary::default(),
                    freed_space: false,
                    peer_to_notify: None,
                });
            }

            while copied < buf.len() {
                let Some(front) = st.recv_q.front_mut() else {
                    break;
                };
                // In #78, stop before merging across a message boundary that carries ancillary data.
                if copied > 0 && !front.ancillary.is_empty() {
                    break;
                }
                let avail = front.remaining();
                let take = avail.min(buf.len() - copied);
                buf[copied..copied + take]
                    .copy_from_slice(&front.data[front.offset..front.offset + take]);
                front.offset += take;
                let finished = front.offset == front.data.len();
                copied += take;
                st.recv_bytes = st.recv_bytes.saturating_sub(take);
                if finished {
                    st.recv_q.pop_front();
                }
            }

            Ok(RecvStep::Got {
                copied,
                reported_len: copied,
                out_flags: 0,
                sender: None,
                ancillary: Ancillary::default(),
                freed_space: copied > 0,
                peer_to_notify,
            })
        }
    }

    /// Sets a socket option (`setsockopt(2)`).
    pub fn setsockopt(&self, level: u32, optname: u32, value: i32) -> Result<(), i64> {
        if level != SOL_SOCKET {
            return Err(ENOPROTOOPT);
        }
        let (peer_to_notify, notify_space) = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            match optname {
                SO_SNDBUF | SO_SNDBUFFORCE => {
                    let v = (value.max(0) as usize).max(MIN_BUF_INPUT);
                    st.sndbuf = v.saturating_mul(2).min(MAX_BUF_SIZE);
                    (None, false)
                }
                SO_RCVBUF | SO_RCVBUFFORCE => {
                    let v = (value.max(0) as usize).max(MIN_BUF_INPUT);
                    let old = st.rcvbuf;
                    st.rcvbuf = v.saturating_mul(2).min(MAX_BUF_SIZE);
                    let grew = st.rcvbuf > old;
                    let peer = if grew {
                        match &st.conn {
                            ConnState::Connected { peer } => Some(Arc::clone(peer)),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    (peer, grew)
                }
                SO_PASSCRED => {
                    st.passcred = value != 0;
                    (None, false)
                }
                SO_TYPE | SO_ERROR | SO_ACCEPTCONN | SO_DOMAIN => return Err(ENOPROTOOPT),
                _ => return Err(ENOPROTOOPT),
            }
        };
        if notify_space {
            self.inner.peer_space_waitq.notify(EPOLLOUT);
            if let Some(peer) = peer_to_notify {
                peer.waitq.notify(EPOLLOUT | EPOLLWRNORM);
            }
        }
        Ok(())
    }

    /// Reads a socket option (`getsockopt(2)`).
    ///
    /// Reading `SO_ERROR` clears the pending error, matching Linux.
    pub fn getsockopt(&self, level: u32, optname: u32) -> Result<i32, i64> {
        if level != SOL_SOCKET {
            return Err(ENOPROTOOPT);
        }
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        match optname {
            SO_SNDBUF => Ok(st.sndbuf.min(i32::MAX as usize) as i32),
            SO_RCVBUF => Ok(st.rcvbuf.min(i32::MAX as usize) as i32),
            SO_TYPE => Ok(self.inner.kind.as_u32() as i32),
            SO_ERROR => {
                let err = st.pending_error;
                st.pending_error = 0;
                Ok(err as i32)
            }
            SO_ACCEPTCONN => Ok(i32::from(matches!(st.conn, ConnState::Listening { .. }))),
            SO_DOMAIN => Ok(AF_UNIX as i32),
            SO_PASSCRED => Ok(i32::from(st.passcred)),
            _ => Err(ENOPROTOOPT),
        }
    }
}

#[derive(Clone, Copy)]
struct SenderMeta {
    closed: bool,
    shut_wr: bool,
    peer_shut_rd: bool,
    peer_closed: bool,
    sndbuf: usize,
}

impl SenderMeta {
    fn from_state(st: &SocketState) -> Self {
        Self {
            closed: st.closed,
            shut_wr: st.shut_wr,
            peer_shut_rd: st.peer_shut_rd,
            peer_closed: st.peer_closed,
            sndbuf: st.sndbuf,
        }
    }
}

enum RecvStep {
    Got {
        copied: usize,
        reported_len: usize,
        out_flags: u32,
        sender: Option<UnixAddr>,
        ancillary: Ancillary,
        freed_space: bool,
        peer_to_notify: Option<Arc<SocketInner>>,
    },
    Eof,
}

impl Pollable for UnixSocket {
    fn poll_id(&self) -> PollableId {
        self.inner.id
    }

    fn poll_events(&self) -> u32 {
        self.inner.compute_poll_events()
    }

    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey> {
        self.inner.waitq.register(mask, exclusive, callback)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.inner.waitq.unregister(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    use anzu_abi::uapi::{AF_INET, SOCK_RAW};

    use crate::epoll::{Epoll, EpollEvent};

    #[test]
    fn socket_creation_errors_and_flags() {
        assert_eq!(
            UnixSocket::socket(AF_INET, SOCK_STREAM, 0).err(),
            Some(EAFNOSUPPORT)
        );
        assert_eq!(
            UnixSocket::socket(AF_UNIX, SOCK_RAW, 0).err(),
            Some(ESOCKTNOSUPPORT)
        );
        assert_eq!(
            UnixSocket::socket(AF_UNIX, SOCK_STREAM, 6).err(),
            Some(EPROTONOSUPPORT)
        );
        assert_eq!(
            UnixSocket::socket(AF_UNIX, SOCK_STREAM | 0x4000, 0).err(),
            Some(EINVAL)
        );

        let (s, cloexec) =
            UnixSocket::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0).unwrap();
        assert_eq!(s.kind(), SocketKind::Seqpacket);
        assert!(s.is_nonblock());
        assert!(cloexec);
        assert_eq!(s.getsockname(), UnixAddr::Unnamed);
        let (_, addrlen) = s.getsockname().to_sockaddr_un();
        assert_eq!(addrlen, 2);
        assert_eq!(s.getpeername(), Err(ENOTCONN));
    }

    #[test]
    fn sockaddr_roundtrip_unnamed_abstract_and_path() {
        let (sa, len) = UnixAddr::Unnamed.to_sockaddr_un();
        assert_eq!(len, 2);
        assert_eq!(
            UnixAddr::from_sockaddr_un(&sa, len as usize),
            Ok(Some(UnixAddr::Unnamed))
        );

        // Abstract name with embedded NUL byte.
        let abs = UnixAddr::Abstract(b"anzu\0test".to_vec());
        let (sa, len) = abs.to_sockaddr_un();
        assert_eq!(len as usize, 2 + 1 + 9);
        assert_eq!(UnixAddr::from_sockaddr_un(&sa, len as usize), Ok(Some(abs)));

        let path = UnixAddr::Path(b"/dev/socket/property_service".to_vec());
        let (sa, len) = path.to_sockaddr_un();
        assert_eq!(len as usize, 2 + 28 + 1);
        assert_eq!(
            UnixAddr::from_sockaddr_un(&sa, len as usize),
            Ok(Some(path))
        );
    }

    #[test]
    fn socketpair_roundtrip_all_three_types() {
        for kind_flag in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
            let (a, b, cloexec) =
                UnixSocket::socketpair(AF_UNIX, kind_flag | SOCK_CLOEXEC, 0).unwrap();
            assert!(cloexec);
            assert_eq!(a.getsockname().to_sockaddr_un().1, 2);
            assert_eq!(a.getpeername().unwrap().to_sockaddr_un().1, 2);

            assert_eq!(a.send(b"hello", 0, None).unwrap(), 5);
            let mut buf = [0u8; 16];
            let r = b.recv(&mut buf, 0, None).unwrap();
            assert_eq!(&buf[..r.len], b"hello");

            assert_eq!(b.send(b"world!", 0, None).unwrap(), 6);
            let r = a.recv(&mut buf, 0, None).unwrap();
            assert_eq!(&buf[..r.len], b"world!");
        }
    }

    #[test]
    fn bind_listen_connect_accept_abstract_and_path() {
        let reg = UnixRegistry::new();

        // Abstract stream server.
        let (srv, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        let abs = UnixAddr::Abstract(b"anzu-srv".to_vec());
        srv.bind(&reg, abs.clone()).unwrap();
        // Duplicate bind -> EADDRINUSE.
        let (dup, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        assert_eq!(dup.bind(&reg, abs.clone()), Err(EADDRINUSE));
        // Connect before listen -> ECONNREFUSED.
        let (cli, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        assert_eq!(cli.connect(&reg, &abs, None), Err(ECONNREFUSED));
        // Wrong type -> EPROTOTYPE.
        srv.listen(4).unwrap();
        let (dg, _) = UnixSocket::socket(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        assert_eq!(dg.connect(&reg, &abs, None), Err(EPROTOTYPE));

        cli.connect(&reg, &abs, None).unwrap();
        let (acc, peer_addr, cloexec) = srv.accept4(SOCK_NONBLOCK | SOCK_CLOEXEC, None).unwrap();
        assert!(acc.is_nonblock());
        assert!(cloexec);
        assert_eq!(peer_addr, UnixAddr::Unnamed);
        assert_eq!(acc.getsockname(), abs);
        assert_eq!(cli.getpeername(), Ok(abs.clone()));

        cli.send(b"ping", 0, None).unwrap();
        let mut buf = [0u8; 8];
        let r = acc.recv(&mut buf, 0, None).unwrap();
        assert_eq!(&buf[..r.len], b"ping");

        // Closing abstract listener releases name.
        srv.close();
        let (cli2, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        assert_eq!(cli2.connect(&reg, &abs, None), Err(ECONNREFUSED));
        dup.bind(&reg, abs).unwrap();

        // Path-bound seqpacket server.
        let path = UnixAddr::Path(b"/dev/socket/testd".to_vec());
        let (psrv, _) = UnixSocket::socket(AF_UNIX, SOCK_SEQPACKET, 0).unwrap();
        psrv.bind(&reg, path.clone()).unwrap();
        psrv.listen(2).unwrap();
        let (pcli, _) = UnixSocket::socket(AF_UNIX, SOCK_SEQPACKET, 0).unwrap();
        pcli.connect(&reg, &path, None).unwrap();
        let (pacc, _, _) = psrv.accept4(0, None).unwrap();
        pcli.send(b"one", 0, None).unwrap();
        pcli.send(b"two", 0, None).unwrap();
        let r1 = pacc.recv(&mut buf, 0, None).unwrap();
        assert_eq!(&buf[..r1.len], b"one");
        let r2 = pacc.recv(&mut buf, 0, None).unwrap();
        assert_eq!(&buf[..r2.len], b"two");

        assert!(reg.unlink_path(b"/dev/socket/testd"));
        let (pcli2, _) = UnixSocket::socket(AF_UNIX, SOCK_SEQPACKET, 0).unwrap();
        assert_eq!(pcli2.connect(&reg, &path, None), Err(ECONNREFUSED));
    }

    #[test]
    fn backlog_full_nonblocking_eagain_and_blocking_wakeup() {
        let reg = UnixRegistry::new();
        let addr = UnixAddr::Abstract(b"backlog-test".to_vec());
        let (srv, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        srv.bind(&reg, addr.clone()).unwrap();
        srv.listen(1).unwrap();

        let (c1, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        c1.connect(&reg, &addr, None).unwrap();

        // Backlog is now full: non-blocking client gets EAGAIN.
        let (c2_nb, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0).unwrap();
        assert_eq!(c2_nb.connect(&reg, &addr, None), Err(EAGAIN));

        // Blocking client waits until accept4 drains a slot.
        let (c3, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        let reg_c = Arc::clone(&reg);
        let addr_c = addr.clone();
        let c3_t = Arc::clone(&c3);
        let handle = thread::spawn(move || c3_t.connect(&reg_c, &addr_c, None));
        thread::sleep(Duration::from_millis(20));

        let (_a1, _, _) = srv.accept4(0, None).unwrap();
        handle.join().unwrap().unwrap();
        let (_a3, _, _) = srv.accept4(0, None).unwrap();
    }

    #[test]
    fn boundaries_peek_trunc_and_waitall() {
        // Datagram & seqpacket preserve message boundaries, MSG_PEEK, MSG_TRUNC.
        for kind in [SOCK_DGRAM, SOCK_SEQPACKET] {
            let (a, b, _) = UnixSocket::socketpair(AF_UNIX, kind, 0).unwrap();
            a.send(b"abcdef", 0, None).unwrap();
            a.send(b"", 0, None).unwrap();
            a.send(b"xy", 0, None).unwrap();

            // MSG_PEEK does not consume.
            let mut small = [0u8; 4];
            let r = b.recv(&mut small, MSG_PEEK, None).unwrap();
            assert_eq!(r.len, 4);
            assert_eq!(&small, b"abcd");
            assert_ne!(r.flags & MSG_TRUNC, 0);

            // MSG_TRUNC returns real length while copying at most buf.len().
            let r = b.recv(&mut small, MSG_TRUNC, None).unwrap();
            assert_eq!(r.len, 6);
            assert_eq!(&small, b"abcd");
            assert_ne!(r.flags & MSG_TRUNC, 0);

            // Zero-length packet is preserved as a separate message.
            let r = b.recv(&mut small, 0, None).unwrap();
            assert_eq!(r.len, 0);
            assert_eq!(r.flags & MSG_TRUNC, 0);

            let r = b.recv(&mut small, 0, None).unwrap();
            assert_eq!(r.len, 2);
            assert_eq!(&small[..2], b"xy");
        }

        // Unconnected SOCK_DGRAM sendto/recvfrom delivers sender address.
        let reg = UnixRegistry::new();
        let (d1, _) = UnixSocket::socket(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let (d2, _) = UnixSocket::socket(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let a1 = UnixAddr::Abstract(b"dg-1".to_vec());
        let a2 = UnixAddr::Abstract(b"dg-2".to_vec());
        d1.bind(&reg, a1.clone()).unwrap();
        d2.bind(&reg, a2.clone()).unwrap();
        d1.sendto(b"dgram", 0, Some((&reg, &a2)), None).unwrap();
        let mut buf = [0u8; 16];
        let r = d2.recv(&mut buf, 0, None).unwrap();
        assert_eq!(&buf[..r.len], b"dgram");
        assert_eq!(r.sender, Some(a1));

        // Stream MSG_PEEK and MSG_WAITALL across multiple sends from another thread.
        let (sa, sb, _) = UnixSocket::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        sa.send(b"123", 0, None).unwrap();
        let mut pbuf = [0u8; 8];
        let pr = sb.recv(&mut pbuf, MSG_PEEK, None).unwrap();
        assert_eq!(&pbuf[..pr.len], b"123");

        let sa_t = Arc::clone(&sa);
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            sa_t.send(b"4567", 0, None).unwrap();
            thread::sleep(Duration::from_millis(15));
            sa_t.send(b"89", 0, None).unwrap();
        });
        let mut full = [0u8; 9];
        let r = sb.recv(&mut full, MSG_WAITALL, None).unwrap();
        writer.join().unwrap();
        assert_eq!(r.len, 9);
        assert_eq!(&full, b"123456789");
    }

    #[test]
    fn shutdown_peer_close_epipe_eof_and_econnreset() {
        // SHUT_WR causes EOF after draining queued data; SHUT_RD causes EPIPE on peer.
        let (a, b, _) = UnixSocket::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        a.send(b"last", 0, None).unwrap();
        a.shutdown(SHUT_WR).unwrap();
        assert_eq!(
            a.send(b"nope", 0, None),
            Err(SendError {
                errno: EPIPE,
                sigpipe: true
            })
        );
        assert_eq!(
            a.send(b"nope", MSG_NOSIGNAL, None),
            Err(SendError {
                errno: EPIPE,
                sigpipe: false
            })
        );

        let mut buf = [0u8; 8];
        assert_eq!(b.recv(&mut buf, 0, None).unwrap().len, 4);
        assert_eq!(b.recv(&mut buf, 0, None).unwrap().len, 0); // EOF

        b.shutdown(SHUT_RD).unwrap();
        assert_eq!(b.recv(&mut buf, 0, None).unwrap().len, 0);

        // Clean close -> peer gets EOF, no ECONNRESET.
        let (c, d, _) = UnixSocket::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        d.close();
        assert_eq!(c.recv(&mut buf, 0, None).unwrap().len, 0);
        assert_eq!(c.getsockopt(SOL_SOCKET, SO_ERROR), Ok(0));

        // Close with unread data in closing socket's receive queue -> peer gets ECONNRESET.
        let (e, f, _) = UnixSocket::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        e.send(b"unread-by-f", 0, None).unwrap();
        f.close();
        assert_ne!(e.poll_events() & EPOLLERR, 0);
        assert_eq!(e.recv(&mut buf, 0, None).err(), Some(ECONNRESET));
        // Subsequent recv returns EOF because error was consumed.
        assert_eq!(e.recv(&mut buf, 0, None).unwrap().len, 0);
    }

    #[test]
    fn sockopts_doubling_and_plain_options() {
        let reg = UnixRegistry::new();
        let (s, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_TYPE), Ok(SOCK_STREAM as i32));
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_DOMAIN), Ok(AF_UNIX as i32));
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_ACCEPTCONN), Ok(0));
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_PASSCRED), Ok(0));
        assert_eq!(
            s.getsockopt(SOL_SOCKET, SO_SNDBUF),
            Ok(DEFAULT_BUF_SIZE as i32)
        );
        assert_eq!(
            s.getsockopt(SOL_SOCKET, SO_RCVBUF),
            Ok(DEFAULT_BUF_SIZE as i32)
        );

        s.setsockopt(SOL_SOCKET, SO_SNDBUF, 4096).unwrap();
        s.setsockopt(SOL_SOCKET, SO_RCVBUF, 4096).unwrap();
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_SNDBUF), Ok(8192));
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_RCVBUF), Ok(8192));

        s.setsockopt(SOL_SOCKET, SO_PASSCRED, 1).unwrap();
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_PASSCRED), Ok(1));

        s.bind(&reg, UnixAddr::Abstract(b"opt-srv".to_vec()))
            .unwrap();
        s.listen(1).unwrap();
        assert_eq!(s.getsockopt(SOL_SOCKET, SO_ACCEPTCONN), Ok(1));

        assert_eq!(s.getsockopt(SOL_SOCKET, 9999), Err(ENOPROTOOPT));
        assert_eq!(s.setsockopt(SOL_SOCKET, SO_TYPE, 1), Err(ENOPROTOOPT));
    }

    #[test]
    fn blocking_writer_released_by_reader_and_eintr() {
        let (a, b, _) = UnixSocket::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        // Set small receive buffer (2048 -> doubled to 4096).
        b.setsockopt(SOL_SOCKET, SO_RCVBUF, 2048).unwrap();
        assert_eq!(b.getsockopt(SOL_SOCKET, SO_RCVBUF), Ok(4096));

        let payload = vec![0x5au8; 16 * 1024];
        let a_t = Arc::clone(&a);
        let payload_t = payload.clone();
        let writer = thread::spawn(move || a_t.send(&payload_t, 0, None));

        // Give writer time to fill the 4 KiB buffer and block.
        thread::sleep(Duration::from_millis(20));

        let mut received = Vec::new();
        let mut chunk = [0u8; 1024];
        while received.len() < payload.len() {
            let r = b.recv(&mut chunk, 0, None).unwrap();
            received.extend_from_slice(&chunk[..r.len]);
        }
        assert_eq!(writer.join().unwrap().unwrap(), payload.len());
        assert_eq!(received, payload);

        // EINTR on blocking recv.
        let w = Arc::new(Waiter::new());
        let intr = w.interrupter();
        let b_t = Arc::clone(&b);
        let w_t = Arc::clone(&w);
        let reader = thread::spawn(move || {
            let mut tmp = [0u8; 8];
            b_t.recv(&mut tmp, 0, Some(&w_t)).err()
        });
        thread::sleep(Duration::from_millis(15));
        intr.interrupt();
        assert_eq!(reader.join().unwrap(), Some(EINTR));

        // EINTR on blocking send when buffer is full.
        a.send(&[1u8; 4096], 0, None).unwrap();
        let w2 = Arc::new(Waiter::new());
        let intr2 = w2.interrupter();
        let a_t2 = Arc::clone(&a);
        let w2_t = Arc::clone(&w2);
        let writer2 = thread::spawn(move || a_t2.send(&[2u8; 64], 0, Some(&w2_t)));
        thread::sleep(Duration::from_millis(15));
        intr2.interrupt();
        assert_eq!(writer2.join().unwrap(), Err(SendError::plain(EINTR)));
    }

    #[test]
    fn epoll_readiness_for_listener_and_connected_sockets() {
        let ep = Epoll::create1(0).unwrap();
        let reg = UnixRegistry::new();
        let addr = UnixAddr::Abstract(b"epoll-unix".to_vec());

        let (srv, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        srv.bind(&reg, addr.clone()).unwrap();
        srv.listen(4).unwrap();

        ep.ctl_add(
            1,
            &(srv.clone() as Arc<dyn Pollable>),
            EpollEvent {
                events: EPOLLIN,
                data: 100,
            },
        )
        .unwrap();
        let mut out = [EpollEvent { events: 0, data: 0 }; 4];
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 0);

        let (cli, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        cli.connect(&reg, &addr, None).unwrap();

        // Listener becomes readable when a connection is queued.
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_eq!(out[0].data, 100);
        assert_ne!(out[0].events & EPOLLIN, 0);

        let (acc, _, _) = srv.accept4(0, None).unwrap();
        ep.ctl_del(1, &(srv.clone() as Arc<dyn Pollable>)).unwrap();

        ep.ctl_add(
            2,
            &(acc.clone() as Arc<dyn Pollable>),
            EpollEvent {
                events: EPOLLIN | EPOLLOUT | EPOLLRDHUP,
                data: 200,
            },
        )
        .unwrap();

        // Initially writable only.
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_eq!(
            out[0].events & (EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLHUP),
            EPOLLOUT
        );

        // Sending makes accepted end readable.
        cli.send(b"hi", 0, None).unwrap();
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_eq!(out[0].events & (EPOLLIN | EPOLLOUT), EPOLLIN | EPOLLOUT);

        let mut buf = [0u8; 8];
        acc.recv(&mut buf, 0, None).unwrap();

        // Peer SHUT_WR raises EPOLLIN | EPOLLRDHUP (not EPOLLHUP).
        cli.shutdown(SHUT_WR).unwrap();
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_ne!(out[0].events & EPOLLIN, 0);
        assert_ne!(out[0].events & EPOLLRDHUP, 0);
        assert_eq!(out[0].events & EPOLLHUP, 0);

        // Peer close raises EPOLLHUP.
        cli.close();
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_ne!(out[0].events & EPOLLHUP, 0);
    }

    #[test]
    fn threaded_two_process_seqpacket_exchange() {
        let reg = UnixRegistry::new();
        let addr = UnixAddr::Path(b"/dev/socket/threaded_seq".to_vec());
        let (srv, _) = UnixSocket::socket(AF_UNIX, SOCK_SEQPACKET, 0).unwrap();
        srv.bind(&reg, addr.clone()).unwrap();
        srv.listen(4).unwrap();

        let srv_t = Arc::clone(&srv);
        let server_thread = thread::spawn(move || {
            let (conn, _, _) = srv_t.accept4(0, None).unwrap();
            let mut buf = [0u8; 64];
            for i in 0..10u8 {
                let r = conn.recv(&mut buf, 0, None).unwrap();
                assert_eq!(r.len, 4);
                assert_eq!(buf[0], i);
                conn.send(&[i, buf[1], buf[2], buf[3]], 0, None).unwrap();
            }
            // Expect clean EOF.
            assert_eq!(conn.recv(&mut buf, 0, None).unwrap().len, 0);
        });

        let reg_c = Arc::clone(&reg);
        let addr_c = addr.clone();
        let client_thread = thread::spawn(move || {
            let (cli, _) = UnixSocket::socket(AF_UNIX, SOCK_SEQPACKET, 0).unwrap();
            cli.connect(&reg_c, &addr_c, None).unwrap();
            let mut buf = [0u8; 64];
            for i in 0..10u8 {
                cli.send(&[i, 1, 2, 3], 0, None).unwrap();
                let r = cli.recv(&mut buf, 0, None).unwrap();
                assert_eq!(&buf[..r.len], &[i, 1, 2, 3]);
            }
            cli.close();
        });

        client_thread.join().unwrap();
        server_thread.join().unwrap();
    }
}

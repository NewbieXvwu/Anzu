// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral Linux `AF_NETLINK` socket core and `NETLINK_KOBJECT_UEVENT`
//! broadcast hub.
//!
//! Provides:
//! - [`NetlinkHub`]: per-protocol registry of bound netlink sockets and
//!   [`NetlinkProtocol`] unicast handlers, plus multicast broadcast and
//!   `NETLINK_KOBJECT_UEVENT` generation.
//! - [`NetlinkSocket`]: `AF_NETLINK` `SOCK_RAW`/`SOCK_DGRAM` socket with
//!   `bind` (auto port ID assignment and multicast group bitmask),
//!   `NETLINK_ADD_MEMBERSHIP` / `NETLINK_DROP_MEMBERSHIP` / `NETLINK_NO_ENOBUFS`,
//!   `SO_RCVBUF` / `SO_RCVBUFFORCE` / `SO_PASSCRED`, `getsockname`,
//!   datagram `recvmsg` (`MSG_PEEK`, `MSG_TRUNC`, `MSG_DONTWAIT`, `ENOBUFS`,
//!   `SCM_CREDENTIALS`), `sendmsg`, and [`Pollable`] integration with `epoll`.
//! - Uevent message formatting ([`format_uevent_message`]) and sysfs `uevent`
//!   file rendering ([`format_uevent_file`]).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use anzu_abi::errno::{
    EADDRINUSE, EAGAIN, ECONNREFUSED, EINTR, EINVAL, ENOBUFS, ENOPROTOOPT, EPROTONOSUPPORT,
    ESOCKTNOSUPPORT,
};
use anzu_abi::uapi::{
    AF_NETLINK, EPOLLERR, EPOLLIN, EPOLLOUT, EPOLLRDNORM, EPOLLWRNORM, MSG_DONTWAIT, MSG_PEEK,
    MSG_TRUNC, NETLINK_ADD_MEMBERSHIP, NETLINK_DROP_MEMBERSHIP, NETLINK_KOBJECT_UEVENT,
    NETLINK_NO_ENOBUFS, SO_PASSCRED, SO_RCVBUF, SO_RCVBUFFORCE, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOCK_RAW, SOL_SOCKET, sockaddr_nl, ucred,
};

use crate::waitq::{
    Pollable, PollableId, WaitCallback, WaitEvent, WaitKey, WaitQueue, WaitResult, Waiter,
};

/// `SOL_NETLINK` socket option level (`include/linux/socket.h`).
pub const SOL_NETLINK: u32 = 270;

/// Maximum number of netlink protocol numbers (`MAX_LINKS` in `linux/netlink.h`).
pub const MAX_LINKS: u32 = 32;

/// Multicast group 1 used by kernel kobject uevent broadcasts.
pub const UEVENT_MCAST_GROUP: u32 = 1;

/// Default receive buffer limit in bytes (matches Linux's 208 KiB default).
pub const DEFAULT_RCVBUF: usize = 212_992;

/// Minimum receive buffer limit enforced by `SO_RCVBUF`.
pub const MIN_RCVBUF: usize = 256;

/// Maximum receive buffer limit for unprivileged `SO_RCVBUF`.
pub const MAX_RCVBUF: usize = 4 * 1024 * 1024;

/// Maximum receive buffer limit for `SO_RCVBUFFORCE`.
pub const MAX_RCVBUF_FORCE: usize = 16 * 1024 * 1024;

/// Kernel sender credentials (`pid = 0, uid = 0, gid = 0`).
pub const KERNEL_UCRED: ucred = ucred {
    pid: 0,
    uid: 0,
    gid: 0,
};

/// Handler for unicast netlink messages sent to the kernel (`nl_pid == 0`) on
/// a specific netlink protocol (for example `NETLINK_ROUTE`).
pub trait NetlinkProtocol: Send + Sync {
    /// Processes a unicast request sent from `sender_pid` and returns zero or
    /// more response datagrams to enqueue back to the sender from kernel port 0.
    fn handle_unicast(&self, sender_pid: u32, payload: &[u8]) -> Result<Vec<Vec<u8>>, i64>;
}

/// Default handler for `NETLINK_KOBJECT_UEVENT`: uevent sockets are
/// broadcast-only, so unicast sends to kernel port 0 produce no replies.
struct UeventProtocol;

impl NetlinkProtocol for UeventProtocol {
    fn handle_unicast(&self, _sender_pid: u32, _payload: &[u8]) -> Result<Vec<Vec<u8>>, i64> {
        Ok(Vec::new())
    }
}

/// A queued netlink datagram waiting to be read by a [`NetlinkSocket`].
#[derive(Clone, Debug)]
struct Datagram {
    payload: Vec<u8>,
    sender_pid: u32,
    sender_groups: u32,
    cred: ucred,
}

/// Result of [`NetlinkSocket::recvmsg`].
#[derive(Clone, Debug)]
pub struct RecvMsg {
    /// Bytes copied into the caller's buffer, or the full datagram length when
    /// `MSG_TRUNC` was passed.
    pub len: usize,
    /// Address of the sender (`nl_pid == 0` for kernel broadcasts/replies).
    pub sender: sockaddr_nl,
    /// Output `msg_flags` (`MSG_TRUNC` set when the datagram exceeded the
    /// caller's buffer).
    pub flags: u32,
    /// Sender credentials (`SCM_CREDENTIALS`), present only when `SO_PASSCRED`
    /// is enabled on the receiving socket.
    pub cred: Option<ucred>,
}

struct SocketState {
    bound: bool,
    nl_pid: u32,
    groups: u64,
    nonblock: bool,
    cloexec: bool,
    passcred: bool,
    no_enobufs: bool,
    rcvbuf: usize,
    queued_bytes: usize,
    enobufs_pending: bool,
    queue: VecDeque<Datagram>,
    /// Reply datagrams from a port-zero handler that did not fit in `rcvbuf`
    /// when the request was sent. They move into `queue` in order as the
    /// reader frees space, as Linux continues a dump from `recvmsg`.
    deferred: VecDeque<Datagram>,
}

struct SocketInner {
    poll_id: PollableId,
    protocol: u32,
    state: Mutex<SocketState>,
    waitq: WaitQueue,
}

impl SocketInner {
    fn poll_events(&self) -> u32 {
        let st = self.state.lock().unwrap();
        let mut ev = EPOLLOUT | EPOLLWRNORM;
        if !st.queue.is_empty() {
            ev |= EPOLLIN | EPOLLRDNORM;
        }
        if st.enobufs_pending {
            ev |= EPOLLERR;
        }
        ev
    }

    fn enqueue(&self, dgram: Datagram) -> Result<(), i64> {
        let notify_ev = {
            let mut st = self.state.lock().unwrap();
            let msg_len = dgram.payload.len();
            if st.queued_bytes.saturating_add(msg_len) > st.rcvbuf {
                if !st.no_enobufs {
                    st.enobufs_pending = true;
                    Some(EPOLLERR)
                } else {
                    None
                }
            } else {
                st.queued_bytes += msg_len;
                st.queue.push_back(dgram);
                Some(EPOLLIN | EPOLLRDNORM)
            }
        };
        match notify_ev {
            Some(ev) if ev & EPOLLERR != 0 => {
                self.waitq.notify(ev);
                Err(ENOBUFS)
            }
            Some(ev) => {
                self.waitq.notify(ev);
                Ok(())
            }
            None => Err(ENOBUFS),
        }
    }

    /// Queues the replies of a port-zero handler in order. A reply that does
    /// not fit in the receive buffer now is kept in `deferred` and moved into
    /// `queue` as the reader frees space, as Linux continues a dump from
    /// `recvmsg`. A multipart reply therefore completes in order instead of
    /// silently losing its tail under receive pressure, with or without
    /// `NETLINK_NO_ENOBUFS`. Multicast and peer datagrams keep the overflow
    /// report-and-drop behavior of [`enqueue`](Self::enqueue).
    fn enqueue_replies(&self, replies: Vec<Vec<u8>>) {
        let mut notify = 0u32;
        {
            let mut st = self.state.lock().unwrap();
            for reply in replies {
                let dgram = Datagram {
                    payload: reply,
                    sender_pid: 0,
                    sender_groups: 0,
                    cred: KERNEL_UCRED,
                };
                // The first datagram is admitted even when it alone exceeds
                // `rcvbuf`, as Linux `netlink_attachskb` admits the first skb
                // so that an empty queue always makes progress.
                let fits = st.deferred.is_empty()
                    && (st.queue.is_empty()
                        || st.queued_bytes.saturating_add(dgram.payload.len()) <= st.rcvbuf);
                if fits {
                    st.queued_bytes = st.queued_bytes.saturating_add(dgram.payload.len());
                    st.queue.push_back(dgram);
                    notify |= EPOLLIN | EPOLLRDNORM;
                } else {
                    st.deferred.push_back(dgram);
                }
            }
        }
        if notify != 0 {
            self.waitq.notify(notify);
        }
    }

    /// Moves deferred replies into `queue` while they fit, preserving order.
    /// A reply is always admitted into an empty queue (Linux first-skb rule),
    /// so a multipart reply larger than `rcvbuf` still drains completely.
    fn promote_deferred(st: &mut SocketState) {
        while let Some(next) = st.deferred.front() {
            let fits = st.queue.is_empty()
                || st.queued_bytes.saturating_add(next.payload.len()) <= st.rcvbuf;
            if !fits {
                break;
            }
            let dgram = st.deferred.pop_front().unwrap();
            st.queued_bytes = st.queued_bytes.saturating_add(dgram.payload.len());
            st.queue.push_back(dgram);
        }
    }
}

struct ProtocolTable {
    handler: Arc<dyn NetlinkProtocol>,
    /// Bound sockets keyed by their assigned `nl_pid`.
    bound: HashMap<u32, Weak<SocketInner>>,
    /// All sockets (bound or unbound) so multicast membership added via
    /// `NETLINK_ADD_MEMBERSHIP` before `bind` still receives broadcasts.
    sockets: Vec<Weak<SocketInner>>,
    next_auto_pid: u32,
}

impl ProtocolTable {
    fn new(handler: Arc<dyn NetlinkProtocol>) -> Self {
        Self {
            handler,
            bound: HashMap::new(),
            sockets: Vec::new(),
            next_auto_pid: 0x8000_0001,
        }
    }

    fn gc(&mut self) {
        self.bound.retain(|_, w| w.strong_count() > 0);
        self.sockets.retain(|w| w.strong_count() > 0);
    }

    fn alloc_auto_pid(&mut self, preferred: u32) -> u32 {
        self.gc();
        if preferred != 0 && !self.bound.contains_key(&preferred) {
            return preferred;
        }
        loop {
            let candidate = self.next_auto_pid;
            self.next_auto_pid = self.next_auto_pid.wrapping_add(1);
            if self.next_auto_pid == 0 {
                self.next_auto_pid = 0x8000_0001;
            }
            if candidate != 0 && !self.bound.contains_key(&candidate) {
                return candidate;
            }
        }
    }
}

/// Process-wide netlink hub managing protocols, bound port IDs, multicast
/// broadcasts, and kernel uevent sequence numbers.
pub struct NetlinkHub {
    protocols: Mutex<HashMap<u32, ProtocolTable>>,
    seqnum: AtomicU64,
}

impl NetlinkHub {
    /// Creates a new [`NetlinkHub`] with `NETLINK_KOBJECT_UEVENT` registered
    /// by default.
    pub fn new() -> Arc<Self> {
        let hub = Arc::new(Self {
            protocols: Mutex::new(HashMap::new()),
            seqnum: AtomicU64::new(1),
        });
        hub.register_protocol(NETLINK_KOBJECT_UEVENT, Arc::new(UeventProtocol));
        hub
    }

    /// Registers a protocol handler for `protocol` (for example
    /// `NETLINK_ROUTE`).
    pub fn register_protocol(&self, protocol: u32, handler: Arc<dyn NetlinkProtocol>) {
        let mut map = self.protocols.lock().unwrap();
        if let Some(tbl) = map.get_mut(&protocol) {
            tbl.handler = handler;
        } else {
            map.insert(protocol, ProtocolTable::new(handler));
        }
    }

    /// Creates an `AF_NETLINK` socket for `protocol` with `sock_type`
    /// (`SOCK_RAW` or `SOCK_DGRAM`, optionally OR'd with `SOCK_NONBLOCK` and
    /// `SOCK_CLOEXEC`).
    pub fn socket(self: &Arc<Self>, sock_type: u32, protocol: u32) -> Result<NetlinkSocket, i64> {
        let base_type = sock_type & 0xff;
        let flags = sock_type & !0xff;

        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        if base_type != SOCK_RAW && base_type != SOCK_DGRAM {
            return Err(ESOCKTNOSUPPORT);
        }
        if protocol >= MAX_LINKS {
            return Err(EPROTONOSUPPORT);
        }

        let inner = Arc::new(SocketInner {
            poll_id: PollableId::next(),
            protocol,
            state: Mutex::new(SocketState {
                bound: false,
                nl_pid: 0,
                groups: 0,
                nonblock: flags & SOCK_NONBLOCK != 0,
                cloexec: flags & SOCK_CLOEXEC != 0,
                passcred: false,
                no_enobufs: false,
                rcvbuf: DEFAULT_RCVBUF,
                queued_bytes: 0,
                enobufs_pending: false,
                queue: VecDeque::new(),
                deferred: VecDeque::new(),
            }),
            waitq: WaitQueue::new(),
        });

        {
            let mut map = self.protocols.lock().unwrap();
            let tbl = map.get_mut(&protocol).ok_or(EPROTONOSUPPORT)?;
            tbl.gc();
            tbl.sockets.push(Arc::downgrade(&inner));
        }

        Ok(NetlinkSocket {
            hub: Arc::clone(self),
            inner,
        })
    }

    /// Broadcasts `payload` on `protocol` to every socket subscribed to
    /// 1-based multicast `group`. Returns the number of sockets that accepted
    /// the datagram without overflowing.
    pub fn broadcast(
        &self,
        protocol: u32,
        group: u32,
        payload: &[u8],
        sender_pid: u32,
        cred: ucred,
    ) -> usize {
        if group == 0 || group > 64 {
            return 0;
        }
        let bit = 1u64 << (group - 1);
        let group_mask_u32 = if group <= 32 { 1u32 << (group - 1) } else { 0 };

        let targets: Vec<Arc<SocketInner>> = {
            let mut map = self.protocols.lock().unwrap();
            let Some(tbl) = map.get_mut(&protocol) else {
                return 0;
            };
            tbl.gc();
            tbl.sockets.iter().filter_map(Weak::upgrade).collect()
        };

        let mut delivered = 0;
        for sock in targets {
            let subscribed = sock.state.lock().unwrap().groups & bit != 0;
            if !subscribed {
                continue;
            }
            let dgram = Datagram {
                payload: payload.to_vec(),
                sender_pid,
                sender_groups: group_mask_u32,
                cred,
            };
            if sock.enqueue(dgram).is_ok() {
                delivered += 1;
            }
        }
        delivered
    }

    /// Broadcasts a kernel `NETLINK_KOBJECT_UEVENT` message to multicast group
    /// 1 (`UEVENT_MCAST_GROUP`) with `KERNEL_UCRED` (uid 0) and a monotonically
    /// increasing `SEQNUM`. Returns the assigned sequence number.
    pub fn uevent(
        &self,
        action: &str,
        devpath: &str,
        subsystem: &str,
        env: &[(&str, &str)],
    ) -> u64 {
        let seq = self.seqnum.fetch_add(1, Ordering::Relaxed);
        let msg = format_uevent_message(action, devpath, subsystem, seq, env);
        self.broadcast(
            NETLINK_KOBJECT_UEVENT,
            UEVENT_MCAST_GROUP,
            &msg,
            0,
            KERNEL_UCRED,
        );
        seq
    }
}

/// Formats a Linux `NETLINK_KOBJECT_UEVENT` datagram payload:
/// `action@devpath\0`, followed by `ACTION=`, `DEVPATH=`, `SUBSYSTEM=`,
/// `SEQNUM=`, and each `(key, value)` pair from `env`, each NUL-terminated.
pub fn format_uevent_message(
    action: &str,
    devpath: &str,
    subsystem: &str,
    seqnum: u64,
    env: &[(&str, &str)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + env.len() * 24);
    out.extend_from_slice(action.as_bytes());
    out.push(b'@');
    out.extend_from_slice(devpath.as_bytes());
    out.push(0);

    let mut push_kv = |k: &str, v: &str| {
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    };

    push_kv("ACTION", action);
    push_kv("DEVPATH", devpath);
    push_kv("SUBSYSTEM", subsystem);
    let seq_str = seqnum.to_string();
    push_kv("SEQNUM", &seq_str);
    for &(k, v) in env {
        push_kv(k, v);
    }
    out
}

/// Renders the contents of a `/sys/.../uevent` attribute file for a device
/// (each `KEY=VALUE` pair terminated by `\n`).
pub fn format_uevent_file(env: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for &(k, v) in env {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

/// A host-neutral Linux `AF_NETLINK` socket.
pub struct NetlinkSocket {
    hub: Arc<NetlinkHub>,
    inner: Arc<SocketInner>,
}

impl NetlinkSocket {
    /// Netlink protocol number (`NETLINK_KOBJECT_UEVENT`, `NETLINK_ROUTE`, …).
    pub fn protocol(&self) -> u32 {
        self.inner.protocol
    }

    /// Returns `true` if `SOCK_NONBLOCK` / `O_NONBLOCK` is set.
    pub fn is_nonblock(&self) -> bool {
        self.inner.state.lock().unwrap().nonblock
    }

    /// Updates the non-blocking flag.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.state.lock().unwrap().nonblock = nonblock;
    }

    /// Returns `true` if `SOCK_CLOEXEC` was passed at creation.
    pub fn is_cloexec(&self) -> bool {
        self.inner.state.lock().unwrap().cloexec
    }

    /// Binds this socket to `addr` (`bind(2)`).
    ///
    /// - `addr.nl_family` must be `AF_NETLINK`, else `EINVAL`.
    /// - If `addr.nl_pid == 0`, automatically assigns `caller_pid` if free,
    ///   otherwise a unique unused port ID.
    /// - If `addr.nl_pid != 0` and already bound by another socket on the same
    ///   protocol, returns `EADDRINUSE`.
    /// - Updates the low 32 multicast groups from `addr.nl_groups`.
    pub fn bind(&self, addr: sockaddr_nl, caller_pid: u32) -> Result<(), i64> {
        if u32::from(addr.nl_family) != AF_NETLINK {
            return Err(EINVAL);
        }

        let mut map = self.hub.protocols.lock().unwrap();
        let tbl = map.get_mut(&self.inner.protocol).ok_or(EPROTONOSUPPORT)?;
        tbl.gc();

        let mut st = self.inner.state.lock().unwrap();
        if st.bound {
            if addr.nl_pid != 0 && addr.nl_pid != st.nl_pid {
                return Err(EINVAL);
            }
            st.groups = (st.groups & !u64::from(u32::MAX)) | u64::from(addr.nl_groups);
            return Ok(());
        }

        let assigned = if addr.nl_pid == 0 {
            tbl.alloc_auto_pid(caller_pid)
        } else {
            if tbl.bound.contains_key(&addr.nl_pid) {
                return Err(EADDRINUSE);
            }
            addr.nl_pid
        };

        tbl.bound.insert(assigned, Arc::downgrade(&self.inner));
        st.bound = true;
        st.nl_pid = assigned;
        st.groups = (st.groups & !u64::from(u32::MAX)) | u64::from(addr.nl_groups);
        Ok(())
    }

    /// Returns the socket's current `sockaddr_nl` (`getsockname(2)`).
    pub fn getsockname(&self) -> sockaddr_nl {
        let st = self.inner.state.lock().unwrap();
        sockaddr_nl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: st.nl_pid,
            nl_groups: (st.groups & u64::from(u32::MAX)) as u32,
        }
    }

    /// Sets a `SOL_SOCKET` or `SOL_NETLINK` option (`setsockopt(2)`).
    pub fn setsockopt_u32(&self, level: u32, optname: u32, val: u32) -> Result<(), i64> {
        match (level, optname) {
            (SOL_NETLINK, NETLINK_ADD_MEMBERSHIP) => {
                if val == 0 {
                    return Ok(());
                }
                if val > 64 {
                    return Err(EINVAL);
                }
                self.inner.state.lock().unwrap().groups |= 1u64 << (val - 1);
                Ok(())
            }
            (SOL_NETLINK, NETLINK_DROP_MEMBERSHIP) => {
                if val == 0 {
                    return Ok(());
                }
                if val > 64 {
                    return Err(EINVAL);
                }
                self.inner.state.lock().unwrap().groups &= !(1u64 << (val - 1));
                Ok(())
            }
            (SOL_NETLINK, NETLINK_NO_ENOBUFS) => {
                self.inner.state.lock().unwrap().no_enobufs = val != 0;
                Ok(())
            }
            (SOL_SOCKET, SO_PASSCRED) => {
                self.inner.state.lock().unwrap().passcred = val != 0;
                Ok(())
            }
            (SOL_SOCKET, SO_RCVBUF) => {
                let bytes = (val as usize).clamp(MIN_RCVBUF, MAX_RCVBUF);
                self.inner.state.lock().unwrap().rcvbuf = bytes;
                Ok(())
            }
            (SOL_SOCKET, SO_RCVBUFFORCE) => {
                let bytes = (val as usize).clamp(MIN_RCVBUF, MAX_RCVBUF_FORCE);
                self.inner.state.lock().unwrap().rcvbuf = bytes;
                Ok(())
            }
            _ => Err(ENOPROTOOPT),
        }
    }

    /// Reads a `SOL_SOCKET` or `SOL_NETLINK` option (`getsockopt(2)`).
    pub fn getsockopt_u32(&self, level: u32, optname: u32) -> Result<u32, i64> {
        let st = self.inner.state.lock().unwrap();
        match (level, optname) {
            (SOL_SOCKET, SO_PASSCRED) => Ok(u32::from(st.passcred)),
            (SOL_SOCKET, SO_RCVBUF) => {
                Ok((st.rcvbuf.saturating_mul(2)).min(u32::MAX as usize) as u32)
            }
            (SOL_NETLINK, NETLINK_NO_ENOBUFS) => Ok(u32::from(st.no_enobufs)),
            _ => Err(ENOPROTOOPT),
        }
    }

    /// Sends a netlink datagram (`sendmsg(2)`).
    ///
    /// Auto-binds the socket if unbound. Messages addressed to port 0 are
    /// dispatched to the protocol's [`NetlinkProtocol`] handler and any
    /// returned response datagrams are enqueued back onto this socket.
    pub fn sendmsg(
        &self,
        dst: Option<sockaddr_nl>,
        payload: &[u8],
        caller_pid: u32,
        caller_cred: ucred,
    ) -> Result<usize, i64> {
        let dest = match dst {
            Some(a) => {
                if u32::from(a.nl_family) != AF_NETLINK {
                    return Err(EINVAL);
                }
                a
            }
            None => sockaddr_nl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            },
        };

        // Ensure socket has a port ID (autobind if unbound).
        if !self.inner.state.lock().unwrap().bound {
            self.bind(
                sockaddr_nl {
                    nl_family: AF_NETLINK as u16,
                    nl_pad: 0,
                    nl_pid: 0,
                    nl_groups: 0,
                },
                caller_pid,
            )?;
        }
        let my_pid = self.inner.state.lock().unwrap().nl_pid;

        if dest.nl_pid == 0 {
            let handler = {
                let map = self.hub.protocols.lock().unwrap();
                let tbl = map.get(&self.inner.protocol).ok_or(EPROTONOSUPPORT)?;
                Arc::clone(&tbl.handler)
            };
            let replies = handler.handle_unicast(my_pid, payload)?;
            self.inner.enqueue_replies(replies);
            return Ok(payload.len());
        }

        // Unicast to another bound socket in the same protocol.
        let peer = {
            let mut map = self.hub.protocols.lock().unwrap();
            let tbl = map.get_mut(&self.inner.protocol).ok_or(EPROTONOSUPPORT)?;
            tbl.gc();
            tbl.bound
                .get(&dest.nl_pid)
                .and_then(Weak::upgrade)
                .ok_or(ECONNREFUSED)?
        };
        peer.enqueue(Datagram {
            payload: payload.to_vec(),
            sender_pid: my_pid,
            sender_groups: 0,
            cred: caller_cred,
        })?;
        Ok(payload.len())
    }

    /// Receives a datagram (`recvmsg(2)`), supporting `MSG_PEEK`, `MSG_TRUNC`,
    /// `MSG_DONTWAIT`, `ENOBUFS` overflow reporting, and `SO_PASSCRED`.
    pub fn recvmsg(
        &self,
        buf: &mut [u8],
        flags: u32,
        waiter: Option<&Arc<Waiter>>,
    ) -> Result<RecvMsg, i64> {
        let peek = flags & MSG_PEEK != 0;
        let trunc = flags & MSG_TRUNC != 0;
        let dontwait = flags & MSG_DONTWAIT != 0;

        loop {
            match self.try_recvmsg(buf, peek, trunc) {
                Ok(msg) => return Ok(msg),
                Err(EAGAIN) => {
                    if dontwait || self.is_nonblock() {
                        return Err(EAGAIN);
                    }
                    let Some(w) = waiter else {
                        return Err(EAGAIN);
                    };
                    let w_cb = Arc::clone(w);
                    let key = self.inner.waitq.register(
                        EPOLLIN | EPOLLERR,
                        false,
                        Arc::new(move |ev| match ev {
                            WaitEvent::Ready(_) | WaitEvent::Closed => w_cb.notify(),
                        }),
                    );
                    // Re-check after registering to avoid lost wakeups.
                    match self.try_recvmsg(buf, peek, trunc) {
                        Ok(msg) => {
                            if let Some(k) = key {
                                self.inner.waitq.unregister(k);
                            }
                            return Ok(msg);
                        }
                        Err(EAGAIN) => {}
                        Err(e) => {
                            if let Some(k) = key {
                                self.inner.waitq.unregister(k);
                            }
                            return Err(e);
                        }
                    }
                    let res = w.wait_timeout(None);
                    if let Some(k) = key {
                        self.inner.waitq.unregister(k);
                    }
                    if res == WaitResult::Interrupted {
                        return Err(EINTR);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn try_recvmsg(&self, buf: &mut [u8], peek: bool, trunc: bool) -> Result<RecvMsg, i64> {
        let mut st = self.inner.state.lock().unwrap();
        if st.enobufs_pending {
            st.enobufs_pending = false;
            return Err(ENOBUFS);
        }
        let dgram = if peek {
            st.queue.front().cloned()
        } else {
            let popped = st.queue.pop_front();
            if let Some(ref d) = popped {
                st.queued_bytes = st.queued_bytes.saturating_sub(d.payload.len());
                // The reader freed space: continue the deferred multipart reply.
                SocketInner::promote_deferred(&mut st);
            }
            popped
        };
        let Some(dgram) = dgram else {
            return Err(EAGAIN);
        };

        let real_len = dgram.payload.len();
        let copy_len = real_len.min(buf.len());
        buf[..copy_len].copy_from_slice(&dgram.payload[..copy_len]);
        let out_flags = if copy_len < real_len { MSG_TRUNC } else { 0 };
        let reported_len = if trunc { real_len } else { copy_len };
        let cred = if st.passcred { Some(dgram.cred) } else { None };

        Ok(RecvMsg {
            len: reported_len,
            sender: sockaddr_nl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: dgram.sender_pid,
                nl_groups: dgram.sender_groups,
            },
            flags: out_flags,
            cred,
        })
    }
}

impl Drop for NetlinkSocket {
    fn drop(&mut self) {
        let (bound, nl_pid) = {
            let st = self.inner.state.lock().unwrap();
            (st.bound, st.nl_pid)
        };
        if bound {
            let mut map = self.hub.protocols.lock().unwrap();
            if let Some(tbl) = map.get_mut(&self.inner.protocol)
                && tbl
                    .bound
                    .get(&nl_pid)
                    .and_then(Weak::upgrade)
                    .is_some_and(|s| Arc::ptr_eq(&s, &self.inner))
            {
                tbl.bound.remove(&nl_pid);
            }
        }
        self.inner.waitq.close();
    }
}

impl Pollable for NetlinkSocket {
    fn poll_id(&self) -> PollableId {
        self.inner.poll_id
    }

    fn poll_events(&self) -> u32 {
        self.inner.poll_events()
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
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use anzu_abi::uapi::NETLINK_AUDIT;

    use crate::epoll::{Epoll, EpollEvent};

    fn nl_addr(pid: u32, groups: u32) -> sockaddr_nl {
        sockaddr_nl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: pid,
            nl_groups: groups,
        }
    }

    #[test]
    fn socket_validation_bind_and_auto_port_id() {
        let hub = NetlinkHub::new();

        // Unsupported socket type, unknown flags, unsupported protocol.
        assert_eq!(
            hub.socket(1 /* SOCK_STREAM */, NETLINK_KOBJECT_UEVENT)
                .err(),
            Some(ESOCKTNOSUPPORT)
        );
        assert_eq!(
            hub.socket(SOCK_DGRAM | 0x4000_0000, NETLINK_KOBJECT_UEVENT)
                .err(),
            Some(EINVAL)
        );
        assert_eq!(
            hub.socket(SOCK_DGRAM, NETLINK_AUDIT).err(),
            Some(EPROTONOSUPPORT)
        );
        assert_eq!(
            hub.socket(SOCK_DGRAM, MAX_LINKS).err(),
            Some(EPROTONOSUPPORT)
        );

        // First auto-bind gets caller_pid; second gets a distinct non-zero ID.
        let s1 = hub
            .socket(
                SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                NETLINK_KOBJECT_UEVENT,
            )
            .unwrap();
        assert!(s1.is_nonblock());
        assert!(s1.is_cloexec());
        s1.bind(nl_addr(0, 1), 1234).unwrap();
        let a1 = s1.getsockname();
        assert_eq!(a1.nl_family, AF_NETLINK as u16);
        assert_eq!(a1.nl_pid, 1234);
        assert_eq!(a1.nl_groups, 1);

        let s2 = hub.socket(SOCK_RAW, NETLINK_KOBJECT_UEVENT).unwrap();
        // Explicit collision -> EADDRINUSE.
        assert_eq!(s2.bind(nl_addr(1234, 0), 1234), Err(EADDRINUSE));
        // Wrong family -> EINVAL.
        let bad = sockaddr_nl {
            nl_family: 2,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        assert_eq!(s2.bind(bad, 1234), Err(EINVAL));

        // Auto-bind assigns a distinct port ID.
        s2.bind(nl_addr(0, 0), 1234).unwrap();
        let a2 = s2.getsockname();
        assert_ne!(a2.nl_pid, 0);
        assert_ne!(a2.nl_pid, 1234);

        // Dropping s1 frees port 1234 for reuse.
        drop(s1);
        let s3 = hub.socket(SOCK_DGRAM, NETLINK_KOBJECT_UEVENT).unwrap();
        s3.bind(nl_addr(1234, 0), 1234).unwrap();
        assert_eq!(s3.getsockname().nl_pid, 1234);
    }

    #[test]
    fn group_membership_and_broadcast_to_multiple_sockets() {
        let hub = NetlinkHub::new();

        // Socket A subscribes via bind(nl_groups = 1).
        let sa = hub
            .socket(SOCK_DGRAM | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT)
            .unwrap();
        sa.bind(nl_addr(0, 1), 100).unwrap();

        // Socket B subscribes via NETLINK_ADD_MEMBERSHIP(1).
        let sb = hub
            .socket(SOCK_DGRAM | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT)
            .unwrap();
        sb.bind(nl_addr(0, 0), 101).unwrap();
        sb.setsockopt_u32(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, 1)
            .unwrap();

        // Socket C does not subscribe.
        let sc = hub
            .socket(SOCK_DGRAM | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT)
            .unwrap();
        sc.bind(nl_addr(0, 0), 102).unwrap();

        let seq1 = hub.uevent(
            "add",
            "/devices/virtual/misc/binder",
            "misc",
            &[("MAJOR", "10"), ("MINOR", "63"), ("DEVNAME", "binder")],
        );
        assert_eq!(seq1, 1);

        let mut buf = [0u8; 512];
        let ma = sa.recvmsg(&mut buf, 0, None).unwrap();
        assert_eq!(ma.sender.nl_pid, 0);
        assert_eq!(ma.sender.nl_groups, 1);
        assert!(ma.cred.is_none());

        let mb = sb.recvmsg(&mut buf, 0, None).unwrap();
        assert_eq!(mb.len, ma.len);
        assert_eq!(sc.recvmsg(&mut buf, 0, None).err(), Some(EAGAIN));

        // Drop membership on B -> stops receiving broadcasts.
        sb.setsockopt_u32(SOL_NETLINK, NETLINK_DROP_MEMBERSHIP, 1)
            .unwrap();
        let seq2 = hub.uevent("change", "/devices/virtual/misc/binder", "misc", &[]);
        assert_eq!(seq2, 2);

        assert!(sa.recvmsg(&mut buf, 0, None).is_ok());
        assert_eq!(sb.recvmsg(&mut buf, 0, None).err(), Some(EAGAIN));
    }

    #[test]
    fn uevent_exact_bytes_for_block_and_binder_and_passcred() {
        let hub = NetlinkHub::new();
        let s = hub
            .socket(SOCK_DGRAM | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT)
            .unwrap();
        s.bind(nl_addr(0, 1), 200).unwrap();

        // Block device without SO_PASSCRED -> no credentials attached.
        let seq1 = hub.uevent(
            "add",
            "/devices/platform/block/vda",
            "block",
            &[
                ("MAJOR", "253"),
                ("MINOR", "0"),
                ("DEVNAME", "vda"),
                ("DEVTYPE", "disk"),
            ],
        );
        let expected_block = concat!(
            "add@/devices/platform/block/vda\0",
            "ACTION=add\0",
            "DEVPATH=/devices/platform/block/vda\0",
            "SUBSYSTEM=block\0",
            "SEQNUM=1\0",
            "MAJOR=253\0",
            "MINOR=0\0",
            "DEVNAME=vda\0",
            "DEVTYPE=disk\0",
        )
        .as_bytes();
        assert_eq!(seq1, 1);

        let mut buf = [0u8; 512];
        let r1 = s.recvmsg(&mut buf, 0, None).unwrap();
        assert_eq!(&buf[..r1.len], expected_block);
        assert!(r1.cred.is_none());

        // Enable SO_PASSCRED -> binder device carries KERNEL_UCRED (uid 0).
        s.setsockopt_u32(SOL_SOCKET, SO_PASSCRED, 1).unwrap();
        assert_eq!(s.getsockopt_u32(SOL_SOCKET, SO_PASSCRED), Ok(1));

        let binder_env = &[("MAJOR", "10"), ("MINOR", "63"), ("DEVNAME", "binder")];
        let seq2 = hub.uevent("add", "/devices/virtual/misc/binder", "misc", binder_env);
        assert_eq!(seq2, 2);

        let expected_binder = concat!(
            "add@/devices/virtual/misc/binder\0",
            "ACTION=add\0",
            "DEVPATH=/devices/virtual/misc/binder\0",
            "SUBSYSTEM=misc\0",
            "SEQNUM=2\0",
            "MAJOR=10\0",
            "MINOR=63\0",
            "DEVNAME=binder\0",
        )
        .as_bytes();
        let r2 = s.recvmsg(&mut buf, 0, None).unwrap();
        assert_eq!(&buf[..r2.len], expected_binder);
        let cred = r2.cred.expect("SO_PASSCRED should attach credentials");
        assert_eq!((cred.pid, cred.uid, cred.gid), (0, 0, 0));

        // Verify sysfs uevent file helper for the same device.
        assert_eq!(
            format_uevent_file(binder_env),
            "MAJOR=10\nMINOR=63\nDEVNAME=binder\n"
        );
    }

    #[test]
    fn overflow_enobufs_and_msg_peek_trunc() {
        let hub = NetlinkHub::new();
        let s = hub
            .socket(SOCK_DGRAM | SOCK_NONBLOCK, NETLINK_KOBJECT_UEVENT)
            .unwrap();
        s.bind(nl_addr(0, 1), 300).unwrap();

        // Set a small receive buffer (MIN_RCVBUF = 256 bytes).
        s.setsockopt_u32(SOL_SOCKET, SO_RCVBUF, 256).unwrap();
        assert_eq!(s.getsockopt_u32(SOL_SOCKET, SO_RCVBUF), Ok(512));

        // First message fits; repeating enough times overflows the 256-byte limit.
        let payload = [b'x'; 100];
        assert_eq!(
            hub.broadcast(NETLINK_KOBJECT_UEVENT, 1, &payload, 0, KERNEL_UCRED),
            1
        );
        assert_eq!(
            hub.broadcast(NETLINK_KOBJECT_UEVENT, 1, &payload, 0, KERNEL_UCRED),
            1
        );
        assert_eq!(
            hub.broadcast(NETLINK_KOBJECT_UEVENT, 1, &payload, 0, KERNEL_UCRED),
            0
        );

        // Next recvmsg reports ENOBUFS once, then queued messages remain readable.
        let mut small = [0u8; 16];
        assert_eq!(s.recvmsg(&mut small, 0, None).err(), Some(ENOBUFS));

        // MSG_PEEK + MSG_TRUNC reports real length (100) and does not consume.
        let peeked = s.recvmsg(&mut small, MSG_PEEK | MSG_TRUNC, None).unwrap();
        assert_eq!(peeked.len, 100);
        assert_eq!(peeked.flags, MSG_TRUNC);
        assert_eq!(&small, &[b'x'; 16]);

        // Plain recvmsg with short buffer copies 16 bytes, reports 16, sets MSG_TRUNC.
        let short = s.recvmsg(&mut small, 0, None).unwrap();
        assert_eq!(short.len, 16);
        assert_eq!(short.flags, MSG_TRUNC);

        // Second message read in full.
        let mut big = [0u8; 128];
        let full = s.recvmsg(&mut big, 0, None).unwrap();
        assert_eq!(full.len, 100);
        assert_eq!(full.flags, 0);
        assert_eq!(s.recvmsg(&mut big, 0, None).err(), Some(EAGAIN));
    }

    #[test]
    fn epoll_readiness_and_unicast_protocol_handler() {
        struct EchoProto;
        impl NetlinkProtocol for EchoProto {
            fn handle_unicast(
                &self,
                _sender_pid: u32,
                payload: &[u8],
            ) -> Result<Vec<Vec<u8>>, i64> {
                Ok(vec![payload.to_vec()])
            }
        }

        let hub = NetlinkHub::new();
        hub.register_protocol(0 /* NETLINK_ROUTE */, Arc::new(EchoProto));

        let s = Arc::new(hub.socket(SOCK_DGRAM | SOCK_NONBLOCK, 0).unwrap());
        let ep = Epoll::create1(0).unwrap();
        ep.ctl_add(
            4,
            &(s.clone() as Arc<dyn Pollable>),
            EpollEvent {
                events: EPOLLIN,
                data: 0xabcd,
            },
        )
        .unwrap();

        let mut evs = [EpollEvent { events: 0, data: 0 }; 4];
        assert_eq!(ep.wait(&mut evs, Some(Duration::ZERO), None).unwrap(), 0);

        // Sending unicast to kernel triggers EchoProto reply and wakes epoll.
        let sent = s.sendmsg(None, b"hello-nl", 500, KERNEL_UCRED).unwrap();
        assert_eq!(sent, 8);
        assert_eq!(s.getsockname().nl_pid, 500);

        assert_eq!(ep.wait(&mut evs, Some(Duration::ZERO), None).unwrap(), 1);
        assert_eq!(evs[0].data, 0xabcd);
        assert_ne!(evs[0].events & EPOLLIN, 0);

        let mut buf = [0u8; 32];
        let r = s.recvmsg(&mut buf, 0, None).unwrap();
        assert_eq!(&buf[..r.len], b"hello-nl");
        assert_eq!(r.sender.nl_pid, 0);
        assert_eq!(ep.wait(&mut evs, Some(Duration::ZERO), None).unwrap(), 0);
    }

    const RCVBUF: u32 = 256;
    const RECORD_LEN: usize = 120;
    const TERMINAL_LEN: usize = 20;
    const DRAIN_DEADLINE: Duration = Duration::from_secs(3);

    /// One ordered record of a multipart reply.
    fn record(index: u8) -> Vec<u8> {
        let mut bytes = vec![b'r'; RECORD_LEN];
        bytes[0] = b'R';
        bytes[1] = index;
        bytes
    }

    /// The terminal datagram a dump consumer waits for (its `NLMSG_DONE`).
    fn terminal() -> Vec<u8> {
        let mut bytes = vec![0u8; TERMINAL_LEN];
        bytes[..4].copy_from_slice(b"DONE");
        bytes
    }

    /// A datagram queued before the request, to prefill the receive buffer.
    fn prefill(index: u8) -> Vec<u8> {
        let mut bytes = vec![b'p'; RECORD_LEN];
        bytes[0] = b'P';
        bytes[1] = index;
        bytes
    }

    /// Three ordered records and a terminal datagram. Each datagram fits the
    /// 256-byte receive buffer on its own, but all four (380 bytes) exceed it,
    /// so the tail cannot be queued until the reader drains earlier datagrams.
    fn multipart_replies() -> Vec<Vec<u8>> {
        vec![record(0), record(1), record(2), terminal()]
    }

    /// A port-zero handler that answers every request with a multipart reply.
    struct MultipartProto;

    impl NetlinkProtocol for MultipartProto {
        fn handle_unicast(&self, _sender_pid: u32, _payload: &[u8]) -> Result<Vec<Vec<u8>>, i64> {
            Ok(multipart_replies())
        }
    }

    fn multipart_fixture(no_enobufs: bool) -> (Arc<NetlinkHub>, NetlinkSocket) {
        let hub = NetlinkHub::new();
        hub.register_protocol(0 /* NETLINK_ROUTE */, Arc::new(MultipartProto));
        let sock = hub.socket(SOCK_DGRAM, 0).unwrap();
        sock.bind(nl_addr(0, 0), 0x306).unwrap();
        sock.setsockopt_u32(SOL_SOCKET, SO_RCVBUF, RCVBUF).unwrap();
        sock.setsockopt_u32(SOL_NETLINK, NETLINK_NO_ENOBUFS, u32::from(no_enobufs))
            .unwrap();
        assert_eq!(
            sock.getsockopt_u32(SOL_NETLINK, NETLINK_NO_ENOBUFS),
            Ok(u32::from(no_enobufs))
        );
        (hub, sock)
    }

    fn read_datagram(
        sock: &NetlinkSocket,
        waiter: &Arc<Waiter>,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<Vec<u8>, i64> {
        let msg = sock.recvmsg(buf, flags, Some(waiter))?;
        assert_eq!(
            msg.flags & MSG_TRUNC,
            0,
            "test buffer is smaller than a datagram"
        );
        Ok(buf[..msg.len].to_vec())
    }

    fn receive_next(
        sock: &NetlinkSocket,
        waiter: &Arc<Waiter>,
        buf: &mut [u8],
        peek: bool,
    ) -> Result<Vec<u8>, i64> {
        if !peek {
            return read_datagram(sock, waiter, buf, 0);
        }
        let peeked = read_datagram(sock, waiter, buf, MSG_PEEK)?;
        let consumed = read_datagram(sock, waiter, buf, 0)?;
        assert_eq!(
            peeked, consumed,
            "MSG_PEEK must neither consume nor change the datagram"
        );
        Ok(consumed)
    }

    #[derive(Debug)]
    enum DrainOutcome {
        Terminal,
        Error(i64),
        Deadline,
    }

    /// Reads datagrams with a blocking reader and a watchdog deadline. Stops at
    /// the terminal datagram, at the first receive error, or when the deadline
    /// interrupts the blocked read.
    fn drain_with_deadline(
        sock: &NetlinkSocket,
        peek: bool,
        deadline: Duration,
    ) -> (Vec<Vec<u8>>, DrainOutcome) {
        let waiter = Arc::new(Waiter::new());
        let interrupter = waiter.interrupter();
        let (cancel_tx, cancel_rx) = mpsc::channel::<()>();
        let watchdog = thread::spawn(move || {
            if cancel_rx.recv_timeout(deadline).is_err() {
                interrupter.interrupt();
                true
            } else {
                false
            }
        });

        let mut received = Vec::new();
        let mut buf = [0u8; 512];
        let mut outcome = loop {
            match receive_next(sock, &waiter, &mut buf, peek) {
                Ok(bytes) => {
                    let done = bytes == terminal();
                    received.push(bytes);
                    if done {
                        break DrainOutcome::Terminal;
                    }
                }
                Err(err) => break DrainOutcome::Error(err),
            }
        };
        let _ = cancel_tx.send(());
        let timed_out = watchdog.join().unwrap();
        if timed_out && matches!(outcome, DrainOutcome::Error(EINTR)) {
            outcome = DrainOutcome::Deadline;
        }
        (received, outcome)
    }

    fn run_multipart_case(no_enobufs: bool, prefill_queue: bool, peek: bool) {
        let (hub, sock) = multipart_fixture(no_enobufs);
        let mut expected = Vec::new();
        if prefill_queue {
            sock.setsockopt_u32(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, 1)
                .unwrap();
            for index in 0..2u8 {
                let message = prefill(index);
                assert_eq!(hub.broadcast(0, 1, &message, 0, KERNEL_UCRED), 1);
                expected.push(message);
            }
        }

        let request = b"dump";
        let sent = sock.sendmsg(Some(nl_addr(0, 0)), request, 0x306, KERNEL_UCRED);
        let sent = match sent {
            Ok(len) => len,
            Err(err) => {
                // A request may also fail visibly instead of completing.
                assert_eq!(
                    err, ENOBUFS,
                    "sendmsg failed with {err} instead of accepting the request \
                     (no_enobufs={no_enobufs}, prefill={prefill_queue}, peek={peek})"
                );
                return;
            }
        };
        assert_eq!(sent, request.len());
        expected.extend(multipart_replies());

        let (received, outcome) = drain_with_deadline(&sock, peek, DRAIN_DEADLINE);
        let allow_visible_failure = !no_enobufs;
        match outcome {
            DrainOutcome::Terminal => {
                assert_eq!(
                    received, expected,
                    "multipart replies must arrive in order, exactly once \
                     (no_enobufs={no_enobufs}, prefill={prefill_queue}, peek={peek})"
                );
                let mut buf = [0u8; 512];
                assert_eq!(
                    sock.recvmsg(&mut buf, MSG_DONTWAIT, None).err(),
                    Some(EAGAIN),
                    "a reply datagram was delivered more than once"
                );
            }
            DrainOutcome::Error(err) => {
                assert!(
                    allow_visible_failure && err == ENOBUFS,
                    "drain failed with {err} after {} of {} datagrams \
                     (no_enobufs={no_enobufs}, prefill={prefill_queue}, peek={peek})",
                    received.len(),
                    expected.len()
                );
            }
            DrainOutcome::Deadline => {
                panic!(
                    "timed out after {DRAIN_DEADLINE:?} with {} of {} datagrams; \
                     the terminal datagram was never reported \
                     (no_enobufs={no_enobufs}, prefill={prefill_queue}, peek={peek})",
                    received.len(),
                    expected.len()
                );
            }
        }
    }

    /// A port-zero handler returning ordered records plus a terminal datagram
    /// can fill the receive buffer. With `NETLINK_NO_ENOBUFS` there is no
    /// overflow error to report, so the reader must receive every datagram in
    /// order as it drains the queue. With overflow notifications enabled,
    /// ordered completion or a visible `ENOBUFS` failure is acceptable.
    #[test]
    fn unicast_multipart_replies_drain_in_order_under_receive_pressure() {
        run_multipart_case(true, false, false);
    }

    /// Overflow notifications enabled: either all replies arrive in order or
    /// the reader sees an explicit `ENOBUFS`.
    #[test]
    fn unicast_multipart_replies_complete_or_fail_visibly_with_notifications() {
        run_multipart_case(false, false, false);
    }

    /// A queue prefilled with earlier datagrams delivers them before the
    /// request's replies, without losing the reply tail.
    #[test]
    fn unicast_multipart_replies_drain_in_order_after_prefilled_queue() {
        run_multipart_case(true, true, false);
    }

    /// `MSG_PEEK` must not consume or duplicate datagrams while draining.
    #[test]
    fn unicast_multipart_replies_drain_in_order_with_msg_peek() {
        run_multipart_case(true, false, true);
    }

    /// Overflow notifications, a prefilled queue and `MSG_PEEK` together.
    #[test]
    fn unicast_multipart_replies_drain_with_notifications_prefill_and_peek() {
        run_multipart_case(false, true, true);
    }

    /// A reply larger than the whole receive buffer is admitted to an empty
    /// queue, as Linux `netlink_attachskb` always accepts the first skb, so
    /// the reader makes progress instead of waiting for room that never comes.
    #[test]
    fn unicast_reply_larger_than_rcvbuf_is_admitted() {
        struct OversizedProto;
        impl NetlinkProtocol for OversizedProto {
            fn handle_unicast(
                &self,
                _sender_pid: u32,
                _payload: &[u8],
            ) -> Result<Vec<Vec<u8>>, i64> {
                Ok(vec![vec![b'x'; RECORD_LEN * 3]])
            }
        }

        let hub = NetlinkHub::new();
        hub.register_protocol(0 /* NETLINK_ROUTE */, Arc::new(OversizedProto));
        let sock = hub.socket(SOCK_DGRAM | SOCK_NONBLOCK, 0).unwrap();
        sock.bind(nl_addr(0, 0), 0x306).unwrap();
        sock.setsockopt_u32(SOL_SOCKET, SO_RCVBUF, RCVBUF).unwrap();
        sock.setsockopt_u32(SOL_NETLINK, NETLINK_NO_ENOBUFS, 1)
            .unwrap();

        let sent = sock.sendmsg(Some(nl_addr(0, 0)), b"big", 0x306, KERNEL_UCRED);
        assert_eq!(sent, Ok(3));
        let mut buf = [0u8; 512];
        let msg = sock.recvmsg(&mut buf, 0, None).unwrap();
        assert_eq!(msg.len, RECORD_LEN * 3);
        assert_eq!(msg.flags, 0);
        assert_eq!(
            sock.recvmsg(&mut buf, MSG_DONTWAIT, None).err(),
            Some(EAGAIN)
        );
    }
}

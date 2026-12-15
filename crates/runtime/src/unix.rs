// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral in-process `AF_UNIX` sockets (`SOCK_STREAM`, `SOCK_DGRAM`,
//! and `SOCK_SEQPACKET`) with `SCM_RIGHTS`, `SCM_CREDENTIALS`, `SO_PEERCRED`,
//! and `SO_PEERSEC`.
//!
//! Because all guest processes live in one host process, Unix-domain sockets
//! between guest processes are implemented directly in memory on top of
//! [`crate::waitq`] without host sockets.
//!
//! # Breaking cycles of sockets in flight
//!
//! A socket sent over itself (or a cycle of sockets `A -> B -> A` sitting in
//! receive queues) creates an `Arc<UnixSocket<F>>` reference cycle that plain
//! reference counting cannot free. To break such cycles without leaking:
//!
//! 1. File types that can hold a [`UnixSocket`] implement [`UnixFile::as_unix_socket`].
//! 2. Whenever a file referencing a `UnixSocket<F>` is queued in `SCM_RIGHTS`,
//!    that socket's atomic `inflight` counter is incremented and a `Weak<UnixSocket<F>>`
//!    is recorded in a per-`F` inflight table; dequeuing or dropping the message
//!    decrements `inflight`.
//! 3. [`collect_garbage`] implements Linux's mark-and-sweep reachability rule:
//!    any inflight socket with `Arc::strong_count > inflight` has at least one
//!    handle outside receive queues and is a root; BFS marks all sockets reachable
//!    from roots through `recv_q`s; any remaining unmarked inflight socket is part
//!    of an unreachable cycle, so its `recv_q` is drained outside locks, breaking
//!    the `Arc` cycle and dropping all cyclic sockets and carried files.
//! 4. [`UnixSocket::close`] drains `recv_q` immediately and triggers
//!    [`collect_garbage`]; dropping any [`UnixSocket`] also triggers
//!    [`collect_garbage`] whenever inflight sockets exist.
//!
//! Semantics follow `man 7 unix`, `man 2 socket`, `man 2 recvmsg`, and `man 3 cmsg`.

use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use anzu_abi::errno::{
    EADDRINUSE, EAFNOSUPPORT, EAGAIN, EBADF, ECONNREFUSED, ECONNRESET, EDESTADDRREQ, EINTR, EINVAL,
    EISCONN, EMSGSIZE, ENOPROTOOPT, ENOTCONN, EOPNOTSUPP, EPERM, EPIPE, EPROTONOSUPPORT,
    EPROTOTYPE, ESOCKTNOSUPPORT,
};
use anzu_abi::uapi::{
    AF_UNIX, AF_UNSPEC, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, EPOLLRDNORM,
    EPOLLWRNORM, MSG_CMSG_CLOEXEC, MSG_CTRUNC, MSG_DONTWAIT, MSG_EOR, MSG_NOSIGNAL, MSG_PEEK,
    MSG_TRUNC, MSG_WAITALL, SHUT_RD, SHUT_RDWR, SHUT_WR, SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR,
    SO_PASSCRED, SO_RCVBUF, SO_RCVBUFFORCE, SO_SNDBUF, SO_SNDBUFFORCE, SO_TYPE, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_NONBLOCK, SOCK_SEQPACKET, SOCK_STREAM, SOL_SOCKET, sockaddr_un, ucred,
};

use crate::cmsg::{ControlWriter, SCM_MAX_FD, parse_control};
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

/// Default Linux `SO_PEERCRED` value for an unconnected socket.
const UNCONNECTED_UCRED: ucred = ucred {
    pid: 0,
    uid: u32::MAX,
    gid: u32::MAX,
};

/// File type that can be passed over [`UnixSocket`] via `SCM_RIGHTS`.
///
/// Types that may contain an `Arc<UnixSocket<Self>>` should override
/// [`as_unix_socket`](Self::as_unix_socket) so [`collect_garbage`] can break
/// reference cycles of sockets in flight.
pub trait UnixFile: Send + Sync + 'static {
    /// Returns the underlying `Arc<UnixSocket<Self>>` if this file handle
    /// refers to a Unix-domain socket.
    fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>>
    where
        Self: Sized,
    {
        None
    }
}

impl UnixFile for () {}

/// Caller identity supplied to `socketpair`, `bind`/`listen`, `connect`, and
/// `sendmsg` for `SO_PEERCRED`, `SO_PEERSEC`, and `SCM_CREDENTIALS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerCreds {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    /// `true` if the caller has `CAP_SYS_ADMIN` / root privileges and may
    /// send arbitrary credentials in explicit `SCM_CREDENTIALS`.
    pub is_root: bool,
    /// Security label returned by `SO_PEERSEC` (SELinux enforcement is off).
    pub sec_label: String,
}

impl Default for CallerCreds {
    fn default() -> Self {
        Self {
            pid: 0,
            uid: 0,
            gid: 0,
            is_root: true,
            sec_label: String::new(),
        }
    }
}

impl CallerCreds {
    /// Creates caller credentials with `is_root = (uid == 0)` and an empty security label.
    pub fn new(pid: i32, uid: u32, gid: u32) -> Self {
        Self {
            pid,
            uid,
            gid,
            is_root: uid == 0,
            sec_label: String::new(),
        }
    }

    /// Creates caller credentials with an explicit security label for `SO_PEERSEC`.
    pub fn with_label(pid: i32, uid: u32, gid: u32, sec_label: impl Into<String>) -> Self {
        Self {
            pid,
            uid,
            gid,
            is_root: uid == 0,
            sec_label: sec_label.into(),
        }
    }

    /// Converts these credentials to a Linux [`ucred`].
    pub const fn as_ucred(&self) -> ucred {
        ucred {
            pid: self.pid,
            uid: self.uid,
            gid: self.gid,
        }
    }
}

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

/// Ancillary control data carried with a queued `AF_UNIX` message.
#[derive(Debug)]
pub struct Ancillary<F: UnixFile = ()> {
    /// Files transferred via `SCM_RIGHTS`.
    pub rights: Vec<F>,
    /// Sender credentials (`SCM_CREDENTIALS`), either explicit or captured from
    /// the sending caller.
    pub creds: Option<ucred>,
}

impl<F: UnixFile> Default for Ancillary<F> {
    fn default() -> Self {
        Self {
            rights: Vec::new(),
            creds: None,
        }
    }
}

impl<F: UnixFile> Ancillary<F> {
    /// Returns `true` when no `SCM_RIGHTS` files are attached.
    pub fn has_rights(&self) -> bool {
        !self.rights.is_empty()
    }

    /// Returns `true` when neither rights nor credentials are attached.
    pub fn is_empty(&self) -> bool {
        self.rights.is_empty() && self.creds.is_none()
    }
}

/// Wrapper around an in-flight `F` that maintains the target socket's
/// `inflight` reference count automatically on creation and drop.
struct InflightFile<F: UnixFile> {
    file: Option<F>,
}

impl<F: UnixFile> InflightFile<F> {
    fn new(file: F) -> Self {
        if let Some(sock) = file.as_unix_socket() {
            let bucket = gc_bucket::<F>();
            bucket.inflight_mutating.fetch_add(1, Ordering::SeqCst);
            bucket.inflight_seq.fetch_add(1, Ordering::SeqCst);
            sock.inner.inflight.fetch_add(1, Ordering::SeqCst);
            bucket.inflight_seq.fetch_add(1, Ordering::SeqCst);
            bucket.inflight_mutating.fetch_sub(1, Ordering::SeqCst);
            register_inflight(sock);
        }
        Self { file: Some(file) }
    }

    fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<F>>> {
        self.file.as_ref().and_then(UnixFile::as_unix_socket)
    }

    fn into_inner(mut self) -> F {
        let f = self.file.take().unwrap();
        if let Some(sock) = f.as_unix_socket() {
            let bucket = gc_bucket::<F>();
            bucket.inflight_mutating.fetch_add(1, Ordering::SeqCst);
            bucket.inflight_seq.fetch_add(1, Ordering::SeqCst);
            sock.inner.inflight.fetch_sub(1, Ordering::SeqCst);
            bucket.inflight_seq.fetch_add(1, Ordering::SeqCst);
            bucket.inflight_mutating.fetch_sub(1, Ordering::SeqCst);
        }
        f
    }
}

impl<F: UnixFile> Drop for InflightFile<F> {
    fn drop(&mut self) {
        if let Some(f) = self.file.take() {
            if let Some(sock) = f.as_unix_socket() {
                let bucket = gc_bucket::<F>();
                let inner = Arc::clone(&sock.inner);
                bucket.inflight_dropping.fetch_add(1, Ordering::SeqCst);
                bucket.inflight_seq.fetch_add(1, Ordering::SeqCst);
                inner.inflight.fetch_sub(1, Ordering::SeqCst);
                drop(f);
                bucket.inflight_seq.fetch_add(1, Ordering::SeqCst);
                bucket.inflight_dropping.fetch_sub(1, Ordering::SeqCst);
                if bucket.gc_retry.swap(false, Ordering::SeqCst) {
                    collect_garbage::<F>();
                }
            } else {
                drop(f);
            }
        }
    }
}

struct GcState {
    running: bool,
    pending: bool,
}

struct InflightBucket<F: UnixFile> {
    entries: Mutex<HashMap<PollableId, Weak<UnixSocket<F>>>>,
    gc_state: Mutex<GcState>,
    /// Monotonic counter bumped before and after every `InflightFile`
    /// creation, dequeue (`into_inner`), and drop so a GC pass can detect
    /// concurrent inflight count / `Arc::strong_count` transitions.
    inflight_seq: AtomicU64,
    /// Number of short atomic `InflightFile::new` / `into_inner` updates in
    /// progress.
    inflight_mutating: AtomicUsize,
    /// Number of `InflightFile::drop` transitions in progress (which drop the
    /// carried `F` and may re-enter `collect_garbage`).
    inflight_dropping: AtomicUsize,
    /// Set when a GC pass defers because an `InflightFile::drop` is active,
    /// asking the finishing drop to trigger a follow-up pass.
    gc_retry: AtomicBool,
}

impl<F: UnixFile> InflightBucket<F> {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            gc_state: Mutex::new(GcState {
                running: false,
                pending: false,
            }),
            inflight_seq: AtomicU64::new(0),
            inflight_mutating: AtomicUsize::new(0),
            inflight_dropping: AtomicUsize::new(0),
            gc_retry: AtomicBool::new(false),
        }
    }
}

fn gc_bucket<F: UnixFile>() -> Arc<InflightBucket<F>> {
    static BUCKETS: OnceLock<Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>> = OnceLock::new();
    let map = BUCKETS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    let entry = guard
        .entry(TypeId::of::<F>())
        .or_insert_with(|| Arc::new(InflightBucket::<F>::new()));
    Arc::clone(entry)
        .downcast::<InflightBucket<F>>()
        .expect("TypeId bucket mismatch")
}

fn register_inflight<F: UnixFile>(sock: &Arc<UnixSocket<F>>) {
    let bucket = gc_bucket::<F>();
    let mut entries = bucket.entries.lock().unwrap();
    entries.insert(sock.inner.id, Arc::downgrade(sock));
}

/// Runs the `AF_UNIX` cycle garbage collector for file type `F`.
///
/// Any socket currently in flight whose every remaining `Arc<UnixSocket<F>>`
/// reference lives inside receive queues of unreachable sockets has its
/// receive queue drained outside locks, breaking self-send and multi-socket
/// cycles.
///
/// Only one pass runs at a time per file type `F`, so temporary `Arc` upgrades
/// from one pass never inflate another pass's reachability count. Any caller
/// (same-thread reentrant or cross-thread) that finds a pass already running
/// marks the bucket `pending` and returns `0` immediately without blocking;
/// the active owner loops and runs another full pass until `pending` is false.
///
/// Returns the number of cyclic sockets whose receive queues were drained.
pub fn collect_garbage<F: UnixFile>() -> usize {
    let bucket = gc_bucket::<F>();
    {
        let mut st = bucket.gc_state.lock().unwrap_or_else(|e| e.into_inner());
        if st.running {
            st.pending = true;
            return 0;
        }
        st.running = true;
        st.pending = false;
    }

    struct RunningGuard<'a, F: UnixFile>(&'a InflightBucket<F>);
    impl<F: UnixFile> Drop for RunningGuard<'_, F> {
        fn drop(&mut self) {
            let mut st = self.0.gc_state.lock().unwrap_or_else(|e| e.into_inner());
            st.running = false;
        }
    }
    let guard = RunningGuard(&bucket);

    let mut total_collected = 0usize;
    loop {
        let (collected, retry) = run_gc_pass(&bucket);
        total_collected += collected;
        if retry {
            std::thread::yield_now();
            continue;
        }

        let mut st = bucket.gc_state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.pending {
            st.running = false;
            std::mem::forget(guard);
            return total_collected;
        }
        st.pending = false;
    }
}

#[cfg(test)]
type GcClassifyHook = Box<dyn FnMut(PollableId)>;

#[cfg(test)]
std::thread_local! {
    static GC_CLASSIFY_HOOK: std::cell::RefCell<Option<GcClassifyHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
fn run_gc_classify_hook(id: PollableId) {
    let hook = GC_CLASSIFY_HOOK.with(|cell| cell.borrow_mut().take());
    if let Some(mut f) = hook {
        f(id);
    }
}

fn run_gc_pass<F: UnixFile>(bucket: &InflightBucket<F>) -> (usize, bool) {
    // Wait out any brief `InflightFile::new`/`into_inner` atomic transition,
    // and defer to the finishing `InflightFile::drop` when one is active (which
    // may be running on this very thread via a reentrant `Drop` impl).
    let seq_start = loop {
        if bucket.inflight_dropping.load(Ordering::SeqCst) != 0 {
            bucket.gc_retry.store(true, Ordering::SeqCst);
            if bucket.inflight_dropping.load(Ordering::SeqCst) != 0 {
                return (0, false);
            }
            bucket.gc_retry.store(false, Ordering::SeqCst);
        }
        let s = bucket.inflight_seq.load(Ordering::SeqCst);
        if bucket.inflight_mutating.load(Ordering::SeqCst) == 0
            && bucket.inflight_dropping.load(Ordering::SeqCst) == 0
            && bucket.inflight_seq.load(Ordering::SeqCst) == s
        {
            break s;
        }
        std::hint::spin_loop();
    };

    // Snapshot all tracked inflight sockets without calling `Weak::upgrade`
    // while holding `bucket.entries`, so dropping a temporary `Arc` can never
    // re-enter `close()` with `bucket.entries` locked.
    let tracked: Vec<(PollableId, Weak<UnixSocket<F>>)> = {
        let mut entries = bucket.entries.lock().unwrap();
        entries.retain(|_, w| w.strong_count() > 0);
        if entries.is_empty() {
            return (0, false);
        }
        entries
            .iter()
            .map(|(&id, w)| (id, Weak::clone(w)))
            .collect()
    };

    // Upgrade each tracked socket and classify external roots. Because GC
    // passes on `bucket` are serialized, no other pass holds temporary strong
    // references to these sockets. Revalidating `inflight_seq` after BFS
    // ensures no concurrent `InflightFile` creation, dequeue, or drop could
    // tear `(inflight, strong_count)` or move a right out of a reachable queue.
    let mut all_live: HashMap<PollableId, Arc<UnixSocket<F>>> = HashMap::new();
    let mut zero_inflight: Vec<(PollableId, Arc<UnixSocket<F>>)> = Vec::new();
    let mut reachable: HashSet<PollableId> = HashSet::new();
    let mut queue: VecDeque<PollableId> = VecDeque::new();

    for (id, weak) in &tracked {
        let Some(arc) = weak.upgrade() else {
            continue;
        };
        let inflight = arc.inner.inflight.load(Ordering::SeqCst);
        if inflight == 0 {
            zero_inflight.push((*id, arc));
            continue;
        }
        #[cfg(test)]
        run_gc_classify_hook(*id);
        let other_strong = Arc::strong_count(&arc).saturating_sub(1);
        if other_strong > inflight {
            reachable.insert(*id);
            queue.push_back(*id);
        }
        all_live.insert(*id, arc);
    }

    // BFS from all external roots through queued SCM_RIGHTS sockets.
    while let Some(id) = queue.pop_front() {
        let Some(sock) = all_live.get(&id) else {
            continue;
        };
        let st = sock.inner.state.lock().unwrap();
        for msg in &st.recv_q {
            for inf in &msg.rights {
                if let Some(child) = inf.as_unix_socket() {
                    let cid = child.inner.id;
                    if reachable.insert(cid) {
                        queue.push_back(cid);
                    }
                }
            }
        }
    }

    // Revalidate that no inflight handle was created, dequeued, or dropped
    // during classification and traversal before draining any receive queue.
    if bucket.inflight_mutating.load(Ordering::SeqCst) != 0
        || bucket.inflight_dropping.load(Ordering::SeqCst) != 0
        || bucket.inflight_seq.load(Ordering::SeqCst) != seq_start
    {
        drop(all_live);
        drop(zero_inflight);
        if bucket.inflight_dropping.load(Ordering::SeqCst) != 0 {
            bucket.gc_retry.store(true, Ordering::SeqCst);
            if bucket.inflight_dropping.load(Ordering::SeqCst) != 0 {
                return (0, false);
            }
            bucket.gc_retry.store(false, Ordering::SeqCst);
        }
        return (0, true);
    }

    // Drain recv_q of every unreachable tracked socket to break the cycle.
    let mut drained_msgs: Vec<Message<F>> = Vec::new();
    let mut collected = 0usize;
    for (id, sock) in &all_live {
        if reachable.contains(id) {
            continue;
        }
        let mut st = sock.inner.state.lock().unwrap();
        if !st.recv_q.is_empty() {
            drained_msgs.extend(st.recv_q.drain(..));
            st.recv_bytes = 0;
            collected += 1;
        }
    }

    // Drop our temporary strong handles and drained messages outside all locks.
    drop(all_live);
    drop(drained_msgs);

    // Prune now-dead entries and entries that still have zero inflight refs.
    // Keep `zero_inflight` alive across the lock so no `Arc` drops while
    // `bucket.entries` is held.
    {
        let mut entries = bucket.entries.lock().unwrap();
        for (id, arc) in &zero_inflight {
            if arc.inner.inflight.load(Ordering::SeqCst) == 0 {
                entries.remove(id);
            }
        }
        entries.retain(|_, w| w.strong_count() > 0);
    }
    drop(zero_inflight);

    (collected, false)
}

/// Error returned by `send` / `sendto` / `sendmsg`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendError {
    /// Positive Linux errno (e.g. `EPIPE`, `EAGAIN`, `ENOTCONN`, `EPERM`).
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
pub struct RecvResult<F: UnixFile = ()> {
    /// Byte count returned to the caller (for `MSG_TRUNC` on datagram or
    /// seqpacket sockets, this is the untruncated packet length).
    pub len: usize,
    /// Output message flags (e.g. `MSG_TRUNC`, `MSG_EOR`).
    pub flags: u32,
    /// Peer address for datagram receptions, if available.
    pub sender: Option<UnixAddr>,
    /// Ancillary data received with the message.
    pub ancillary: Ancillary<F>,
}

/// Result of a successful `recvmsg`.
#[derive(Debug)]
pub struct RecvMsgResult {
    /// Payload byte count returned to the caller.
    pub len: usize,
    /// Bytes written to the caller's control buffer (`msg_controllen`).
    pub control_len: usize,
    /// Output `msg_flags` (`MSG_TRUNC`, `MSG_CTRUNC`, `MSG_EOR`).
    pub flags: u32,
    /// Sender address for datagram receptions, if available.
    pub sender: Option<UnixAddr>,
}

/// Namespace registry mapping bound abstract names and resolved guest paths
/// to live [`UnixSocket`] endpoints.
pub struct UnixRegistry<F: UnixFile = ()> {
    state: Mutex<RegistryState<F>>,
    autobind_seq: AtomicU64,
}

impl<F: UnixFile> Default for UnixRegistry<F> {
    fn default() -> Self {
        Self {
            state: Mutex::new(RegistryState {
                abstract_ns: HashMap::new(),
                paths: HashMap::new(),
            }),
            autobind_seq: AtomicU64::new(0),
        }
    }
}

struct RegistryState<F: UnixFile> {
    abstract_ns: HashMap<Vec<u8>, Weak<SocketInner<F>>>,
    paths: HashMap<Vec<u8>, Weak<SocketInner<F>>>,
}

impl<F: UnixFile> UnixRegistry<F> {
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

    fn bind_abstract(&self, name: Vec<u8>, target: &Arc<SocketInner<F>>) -> Result<(), i64> {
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

    fn autobind(&self, target: &Arc<SocketInner<F>>) -> Vec<u8> {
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

    fn bind_path(&self, path: Vec<u8>, target: &Arc<SocketInner<F>>) -> Result<(), i64> {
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

    fn lookup(&self, addr: &UnixAddr) -> Option<Arc<SocketInner<F>>> {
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

struct Message<F: UnixFile> {
    data: Vec<u8>,
    offset: usize,
    sender: Option<UnixAddr>,
    rights: Vec<InflightFile<F>>,
    creds: Option<ucred>,
}

impl<F: UnixFile> Message<F> {
    fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }

    fn has_rights(&self) -> bool {
        !self.rights.is_empty()
    }

    fn take_rights(&mut self) -> Vec<F> {
        self.rights
            .drain(..)
            .map(InflightFile::into_inner)
            .collect()
    }
}

enum ConnState<F: UnixFile> {
    Unconnected,
    Listening {
        backlog: usize,
        pending: VecDeque<Arc<UnixSocket<F>>>,
    },
    Connected {
        peer: Arc<SocketInner<F>>,
    },
    /// Previously connected (`SOCK_STREAM`/`SOCK_SEQPACKET`) and peer closed.
    Disconnected,
}

struct SocketState<F: UnixFile> {
    closed: bool,
    nonblock: bool,
    local_addr: UnixAddr,
    registry: Option<Arc<UnixRegistry<F>>>,
    conn: ConnState<F>,
    local_cred: ucred,
    local_sec: String,
    peer_cred: Option<ucred>,
    peer_sec: Option<String>,
    shut_rd: bool,
    shut_wr: bool,
    peer_shut_wr: bool,
    peer_shut_rd: bool,
    peer_closed: bool,
    pending_error: i64,
    sndbuf: usize,
    rcvbuf: usize,
    passcred: bool,
    recv_q: VecDeque<Message<F>>,
    recv_bytes: usize,
}

struct SocketInner<F: UnixFile> {
    id: PollableId,
    kind: SocketKind,
    inflight: AtomicUsize,
    state: Mutex<SocketState<F>>,
    /// Readiness queue for `epoll`, `recv`, `accept4`, and peer-writable wakeups.
    waitq: WaitQueue,
    /// Queue for writers blocked because THIS socket's receive buffer is full.
    peer_space_waitq: WaitQueue,
    /// Queue for `connect()` callers blocked because THIS listener's backlog is full.
    backlog_waitq: WaitQueue,
}

impl<F: UnixFile> SocketInner<F> {
    fn new(kind: SocketKind, nonblock: bool, creds: &CallerCreds) -> Arc<Self> {
        Arc::new(Self {
            id: PollableId::next(),
            kind,
            inflight: AtomicUsize::new(0),
            state: Mutex::new(SocketState {
                closed: false,
                nonblock,
                local_addr: UnixAddr::Unnamed,
                registry: None,
                conn: ConnState::Unconnected,
                local_cred: creds.as_ucred(),
                local_sec: creds.sec_label.clone(),
                peer_cred: None,
                peer_sec: None,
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
                                ev |= EPOLLIN
                                    | EPOLLRDNORM
                                    | EPOLLOUT
                                    | EPOLLWRNORM
                                    | EPOLLRDHUP
                                    | EPOLLHUP;
                            } else {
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

    fn events_with_peer(st: &SocketState<F>, peer_st: &SocketState<F>, kind: SocketKind) -> u32 {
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

        let limit = Self::effective_limit(st.sndbuf, peer_st.rcvbuf);
        let has_space = peer_st.recv_bytes < limit;
        if snd_done || has_space {
            ev |= EPOLLOUT | EPOLLWRNORM;
        }

        if kind == SocketKind::Dgram && (st.peer_closed || peer_st.closed) {
            ev |= EPOLLIN | EPOLLRDNORM | EPOLLOUT | EPOLLWRNORM | EPOLLHUP | EPOLLRDHUP;
        }
        ev
    }

    fn close(self: &Arc<Self>) {
        let (peer_opt, reg_and_addr, had_unread, pending_accepted, dropped_msgs) = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.closed = true;
            let had_unread = !st.recv_q.is_empty();
            let dropped_msgs: Vec<Message<F>> = st.recv_q.drain(..).collect();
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
            (
                peer_opt,
                reg_and_addr,
                had_unread,
                pending_accepted,
                dropped_msgs,
            )
        };

        // Drop drained messages (releasing any in-flight SCM_RIGHTS files) outside locks.
        drop(dropped_msgs);

        if let Some((reg, addr)) = reg_and_addr {
            reg.unbind(&addr, self.id);
        }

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

        // Break any cycles of sockets in flight that became unreachable.
        collect_garbage::<F>();
    }
}

/// Locks two distinct `SocketInner` mutexes in deterministic [`PollableId`]
/// order to prevent lock-order inversion deadlocks.
fn lock_pair<'a, F: UnixFile>(
    a: &'a SocketInner<F>,
    b: &'a SocketInner<F>,
) -> (
    std::sync::MutexGuard<'a, SocketState<F>>,
    std::sync::MutexGuard<'a, SocketState<F>>,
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

/// An open in-process `AF_UNIX` socket generic over the transferred file type `F`.
///
/// Closing the socket (explicitly via [`close`](Self::close) or when the last
/// `Arc<UnixSocket<F>>` drops) drains its receive queue, notifies its peer,
/// unregisters any binding, and runs [`collect_garbage`].
pub struct UnixSocket<F: UnixFile = ()> {
    inner: Arc<SocketInner<F>>,
}

impl<F: UnixFile> Drop for UnixSocket<F> {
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

impl<F: UnixFile> UnixSocket<F> {
    /// Creates an unbound `AF_UNIX` socket, matching Linux `socket(2)`.
    ///
    /// Returns `(socket, cloexec)`.
    pub fn socket(domain: u32, sock_type: u32, protocol: u32) -> Result<(Arc<Self>, bool), i64> {
        Self::socket_with_creds(domain, sock_type, protocol, &CallerCreds::default())
    }

    /// Creates an unbound `AF_UNIX` socket recording the creator's credentials
    /// and security label (used as `SO_PEERCRED` / `SO_PEERSEC` when this socket
    /// becomes a listener).
    pub fn socket_with_creds(
        domain: u32,
        sock_type: u32,
        protocol: u32,
        creds: &CallerCreds,
    ) -> Result<(Arc<Self>, bool), i64> {
        let (kind, nonblock, cloexec) = parse_socket_args(domain, sock_type, protocol)?;
        Ok((Self::new_with_creds(kind, nonblock, creds), cloexec))
    }

    /// Creates an unbound socket with an explicit [`SocketKind`] and non-blocking flag.
    pub fn new(kind: SocketKind, nonblock: bool) -> Arc<Self> {
        Self::new_with_creds(kind, nonblock, &CallerCreds::default())
    }

    /// Creates an unbound socket with explicit kind, non-blocking flag, and credentials.
    pub fn new_with_creds(kind: SocketKind, nonblock: bool, creds: &CallerCreds) -> Arc<Self> {
        Arc::new(Self {
            inner: SocketInner::new(kind, nonblock, creds),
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
        Self::socketpair_with_creds(domain, sock_type, protocol, &CallerCreds::default())
    }

    /// Creates a connected pair of `AF_UNIX` sockets recording `creds` as
    /// `SO_PEERCRED` and `SO_PEERSEC` on both ends.
    pub fn socketpair_with_creds(
        domain: u32,
        sock_type: u32,
        protocol: u32,
        creds: &CallerCreds,
    ) -> Result<(Arc<Self>, Arc<Self>, bool), i64> {
        let (kind, nonblock, cloexec) = parse_socket_args(domain, sock_type, protocol)?;
        let a = SocketInner::new(kind, nonblock, creds);
        let b = SocketInner::new(kind, nonblock, creds);
        {
            let mut ast = a.state.lock().unwrap();
            ast.conn = ConnState::Connected {
                peer: Arc::clone(&b),
            };
            ast.peer_cred = Some(creds.as_ucred());
            ast.peer_sec = Some(creds.sec_label.clone());
        }
        {
            let mut bst = b.state.lock().unwrap();
            bst.conn = ConnState::Connected {
                peer: Arc::clone(&a),
            };
            bst.peer_cred = Some(creds.as_ucred());
            bst.peer_sec = Some(creds.sec_label.clone());
        }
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

    /// Explicitly closes this socket, releasing queued files and notifying its peer.
    pub fn close(&self) {
        self.inner.close();
    }

    /// Binds this socket to `addr` in `registry`.
    ///
    /// Passing [`UnixAddr::Unnamed`] performs Linux-style abstract autobind.
    pub fn bind(&self, registry: &Arc<UnixRegistry<F>>, addr: UnixAddr) -> Result<(), i64> {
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
        self.listen_with_creds(backlog, None)
    }

    /// Like [`listen`](Self::listen), optionally updating the listener's
    /// credentials/security label recorded for connecting peers' `SO_PEERCRED`
    /// and `SO_PEERSEC`.
    pub fn listen_with_creds(&self, backlog: i32, creds: Option<&CallerCreds>) -> Result<(), i64> {
        if !self.inner.kind.is_connection_oriented() {
            return Err(EOPNOTSUPP);
        }
        let limit = if backlog == 0 {
            1
        } else {
            ((backlog as u32) as usize).min(MAX_BACKLOG)
        };
        let mut st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        if st.local_addr == UnixAddr::Unnamed {
            return Err(EINVAL);
        }
        if let Some(c) = creds {
            st.local_cred = c.as_ucred();
            st.local_sec = c.sec_label.clone();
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
    pub fn connect(
        &self,
        registry: &Arc<UnixRegistry<F>>,
        addr: &UnixAddr,
        waiter: Option<&Waiter>,
    ) -> Result<(), i64> {
        let local_creds = {
            let st = self.inner.state.lock().unwrap();
            CallerCreds {
                pid: st.local_cred.pid,
                uid: st.local_cred.uid,
                gid: st.local_cred.gid,
                is_root: st.local_cred.uid == 0,
                sec_label: st.local_sec.clone(),
            }
        };
        self.connect_with_creds(registry, addr, &local_creds, waiter)
    }

    /// Connects this socket to `addr`, recording `creds` as the client's
    /// credentials for the server's `SO_PEERCRED` and `SO_PEERSEC`.
    pub fn connect_with_creds(
        &self,
        registry: &Arc<UnixRegistry<F>>,
        addr: &UnixAddr,
        creds: &CallerCreds,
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
            let (target_cred, target_sec) = {
                let tst = target.state.lock().unwrap();
                (tst.local_cred, tst.local_sec.clone())
            };
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            st.local_cred = creds.as_ucred();
            st.local_sec = creds.sec_label.clone();
            st.peer_cred = Some(target_cred);
            st.peer_sec = Some(target_sec);
            st.conn = ConnState::Connected { peer: target };
            st.peer_closed = false;
            st.peer_shut_rd = false;
            st.peer_shut_wr = false;
            drop(st);
            self.inner.waitq.notify(EPOLLOUT | EPOLLWRNORM);
            return Ok(());
        }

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

            match self.try_connect_once(&target, creds) {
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

            match self.try_connect_once(&target, creds) {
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

    fn try_connect_once(
        &self,
        listener: &Arc<SocketInner<F>>,
        client_creds: &CallerCreds,
    ) -> Result<(), i64> {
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
        let listener_cred = l_st.local_cred;
        let listener_sec = l_st.local_sec.clone();
        let listener_passcred = l_st.passcred;
        let ConnState::Listening { backlog, pending } = &mut l_st.conn else {
            return Err(ECONNREFUSED);
        };
        if pending.len() >= *backlog {
            return Err(EAGAIN);
        }

        let listener_caller = CallerCreds {
            pid: listener_cred.pid,
            uid: listener_cred.uid,
            gid: listener_cred.gid,
            is_root: listener_cred.uid == 0,
            sec_label: listener_sec.clone(),
        };
        let server_inner = SocketInner::new(self.inner.kind, false, &listener_caller);
        {
            let mut s_st = server_inner.state.lock().unwrap();
            s_st.local_addr = listener_addr;
            s_st.passcred = listener_passcred;
            s_st.peer_cred = Some(client_creds.as_ucred());
            s_st.peer_sec = Some(client_creds.sec_label.clone());
            s_st.conn = ConnState::Connected {
                peer: Arc::clone(&self.inner),
            };
        }
        my_st.local_cred = client_creds.as_ucred();
        my_st.local_sec = client_creds.sec_label.clone();
        my_st.peer_cred = Some(listener_cred);
        my_st.peer_sec = Some(listener_sec);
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
        st.peer_cred = None;
        st.peer_sec = None;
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

    /// Returns the peer's credentials captured at `socketpair` or `connect`
    /// time (`getsockopt(SOL_SOCKET, SO_PEERCRED)`).
    ///
    /// Unconnected sockets return `{ pid: 0, uid: u32::MAX, gid: u32::MAX }`,
    /// matching Linux.
    pub fn getsockopt_peercred(&self) -> Result<ucred, i64> {
        let st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        Ok(st.peer_cred.unwrap_or(UNCONNECTED_UCRED))
    }

    /// Returns the peer's security label captured at `socketpair` or `connect`
    /// time (`getsockopt(SOL_SOCKET, SO_PEERSEC)`).
    pub fn getsockopt_peersec(&self) -> Result<String, i64> {
        let st = self.inner.state.lock().unwrap();
        if st.closed {
            return Err(EBADF);
        }
        st.peer_sec.clone().ok_or(ENOTCONN)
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
        dest: Option<(&Arc<UnixRegistry<F>>, &UnixAddr)>,
        waiter: Option<&Waiter>,
    ) -> Result<usize, SendError> {
        let default_cred = {
            let st = self.inner.state.lock().unwrap();
            st.local_cred
        };
        self.send_internal(data, flags, dest, Vec::new(), Some(default_cred), waiter)
    }

    /// Sends data with Linux `msg_control` ancillary data (`sendmsg(2)`).
    ///
    /// `resolve_fd` converts guest descriptor numbers from `SCM_RIGHTS` into
    /// owned `F` values; `caller` validates explicit `SCM_CREDENTIALS` (`EPERM`
    /// for a non-root false claim) and supplies automatic credentials for
    /// `SO_PASSCRED` receivers.
    #[allow(clippy::too_many_arguments)]
    pub fn sendmsg<R>(
        &self,
        data: &[u8],
        control: &[u8],
        flags: u32,
        dest: Option<(&Arc<UnixRegistry<F>>, &UnixAddr)>,
        caller: &CallerCreds,
        mut resolve_fd: R,
        waiter: Option<&Waiter>,
    ) -> Result<usize, SendError>
    where
        R: FnMut(i32) -> Result<F, i64>,
    {
        let parsed = parse_control(control).map_err(SendError::plain)?;
        if parsed.fds.len() > SCM_MAX_FD {
            return Err(SendError::plain(EINVAL));
        }

        let effective_cred = match parsed.creds {
            Some(claimed) => {
                if !caller.is_root
                    && (claimed.pid != caller.pid
                        || claimed.uid != caller.uid
                        || claimed.gid != caller.gid)
                {
                    return Err(SendError::plain(EPERM));
                }
                claimed
            }
            None => caller.as_ucred(),
        };

        let mut files = Vec::with_capacity(parsed.fds.len());
        for fd in parsed.fds {
            let f = resolve_fd(fd).map_err(SendError::plain)?;
            files.push(f);
        }

        self.send_internal(data, flags, dest, files, Some(effective_cred), waiter)
    }

    fn send_internal(
        &self,
        data: &[u8],
        flags: u32,
        dest: Option<(&Arc<UnixRegistry<F>>, &UnixAddr)>,
        rights: Vec<F>,
        creds: Option<ucred>,
        waiter: Option<&Waiter>,
    ) -> Result<usize, SendError> {
        let allowed_flags = MSG_DONTWAIT | MSG_NOSIGNAL | MSG_EOR;
        if (flags & !allowed_flags) != 0 {
            return Err(SendError::plain(EINVAL));
        }
        if rights.len() > SCM_MAX_FD {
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
        let mut pending_rights: Option<Vec<F>> = Some(rights);

        if self.inner.kind.preserves_boundaries() {
            loop {
                match self.try_send_packet(
                    &peer,
                    data,
                    flags,
                    &sender_addr,
                    &mut pending_rights,
                    creds,
                ) {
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

                match self.try_send_packet(
                    &peer,
                    data,
                    flags,
                    &sender_addr,
                    &mut pending_rights,
                    creds,
                ) {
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
            // SOCK_STREAM: rights attach to the first byte chunk sent.
            let mut sent = 0usize;
            loop {
                match self.try_send_stream(&peer, &data[sent..], flags, &mut pending_rights, creds)
                {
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

                match self.try_send_stream(&peer, &data[sent..], flags, &mut pending_rights, creds)
                {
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
        peer: &Arc<SocketInner<F>>,
        data: &[u8],
        flags: u32,
        sender: &Option<UnixAddr>,
        pending_rights: &mut Option<Vec<F>>,
        creds: Option<ucred>,
    ) -> Result<usize, SendError> {
        if self.inner.id == peer.id {
            let mut st = self.inner.state.lock().unwrap();
            let meta = SenderMeta::from_state(&st);
            return Self::push_packet(
                meta,
                &mut st,
                data,
                flags,
                sender,
                pending_rights,
                creds,
                self.inner.kind,
            );
        }
        let (my_st, mut peer_st) = lock_pair(&self.inner, peer);
        let meta = SenderMeta::from_state(&my_st);
        Self::push_packet(
            meta,
            &mut peer_st,
            data,
            flags,
            sender,
            pending_rights,
            creds,
            self.inner.kind,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn push_packet(
        meta: SenderMeta,
        peer_st: &mut SocketState<F>,
        data: &[u8],
        flags: u32,
        sender: &Option<UnixAddr>,
        pending_rights: &mut Option<Vec<F>>,
        creds: Option<ucred>,
        kind: SocketKind,
    ) -> Result<usize, SendError> {
        if meta.closed {
            return Err(SendError::plain(EBADF));
        }
        if meta.shut_wr || meta.peer_shut_rd || meta.peer_closed || peer_st.closed {
            return Err(SendError::pipe(flags));
        }
        if (kind == SocketKind::Seqpacket || kind == SocketKind::Dgram) && peer_st.shut_rd {
            return Err(SendError::pipe(flags));
        }

        let limit = SocketInner::<F>::effective_limit(meta.sndbuf, peer_st.rcvbuf);
        if data.len() > limit {
            return Err(SendError::plain(EMSGSIZE));
        }
        let charge = data.len().max(1);
        if peer_st.recv_bytes + charge > limit {
            return Err(SendError::plain(EAGAIN));
        }
        let rights = pending_rights
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(InflightFile::new)
            .collect();
        peer_st.recv_q.push_back(Message {
            data: data.to_vec(),
            offset: 0,
            sender: sender.clone(),
            rights,
            creds,
        });
        peer_st.recv_bytes += charge;
        Ok(data.len())
    }

    fn try_send_stream(
        &self,
        peer: &Arc<SocketInner<F>>,
        data: &[u8],
        flags: u32,
        pending_rights: &mut Option<Vec<F>>,
        creds: Option<ucred>,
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
        let limit = SocketInner::<F>::effective_limit(my_st.sndbuf, peer_st.rcvbuf);
        let avail = limit.saturating_sub(peer_st.recv_bytes);
        if avail == 0 {
            return Err(SendError::plain(EAGAIN));
        }
        let chunk = data.len().min(avail);
        let rights = pending_rights
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(InflightFile::new)
            .collect();
        peer_st.recv_q.push_back(Message {
            data: data[..chunk].to_vec(),
            offset: 0,
            sender: None,
            rights,
            creds,
        });
        peer_st.recv_bytes += chunk;
        Ok(chunk)
    }

    /// Receives data from the socket (`recv(2)` / `recvfrom(2)`).
    ///
    /// Any ancillary rights attached to the message are returned in
    /// [`RecvResult::ancillary`].
    pub fn recv(
        &self,
        buf: &mut [u8],
        flags: u32,
        waiter: Option<&Waiter>,
    ) -> Result<RecvResult<F>, i64> {
        let allowed_flags = MSG_DONTWAIT | MSG_PEEK | MSG_WAITALL | MSG_TRUNC;
        if (flags & !allowed_flags) != 0 {
            return Err(EINVAL);
        }
        self.recv_internal(buf, flags, waiter)
    }

    /// Receives data and encodes ancillary data (`SCM_CREDENTIALS` when
    /// `SO_PASSCRED` is enabled, and `SCM_RIGHTS` via `install_fd`) into
    /// `control` (`recvmsg(2)`).
    ///
    /// Supports `MSG_DONTWAIT`, `MSG_PEEK`, `MSG_WAITALL`, `MSG_TRUNC`, and
    /// `MSG_CMSG_CLOEXEC`. If `control` is too small, sets `MSG_CTRUNC` in
    /// [`RecvMsgResult::flags`] and drops any files that did not fit.
    pub fn recvmsg<I>(
        &self,
        buf: &mut [u8],
        control: &mut [u8],
        flags: u32,
        mut install_fd: I,
        waiter: Option<&Waiter>,
    ) -> Result<RecvMsgResult, i64>
    where
        I: FnMut(F, bool) -> Result<i32, i64>,
    {
        let allowed_flags = MSG_DONTWAIT | MSG_PEEK | MSG_WAITALL | MSG_TRUNC | MSG_CMSG_CLOEXEC;
        if (flags & !allowed_flags) != 0 {
            return Err(EINVAL);
        }
        let cmsg_cloexec = (flags & MSG_CMSG_CLOEXEC) != 0;
        let passcred = self.inner.state.lock().unwrap().passcred;

        let res = self.recv_internal(buf, flags & !MSG_CMSG_CLOEXEC, waiter)?;
        let mut out_flags = res.flags;
        let mut writer = ControlWriter::new(control);

        if passcred && let Some(cred) = res.ancillary.creds {
            writer.push_credentials(cred);
        }
        if !res.ancillary.rights.is_empty() {
            writer.push_rights(res.ancillary.rights, |f| install_fd(f, cmsg_cloexec));
        }

        let (control_len, truncated) = writer.finish();
        if truncated {
            out_flags |= MSG_CTRUNC;
        }
        Ok(RecvMsgResult {
            len: res.len,
            control_len,
            flags: out_flags,
            sender: res.sender,
        })
    }

    fn recv_internal(
        &self,
        buf: &mut [u8],
        flags: u32,
        waiter: Option<&Waiter>,
    ) -> Result<RecvResult<F>, i64> {
        let peek = (flags & MSG_PEEK) != 0;
        let want_trunc_len = (flags & MSG_TRUNC) != 0;
        let waitall = (flags & MSG_WAITALL) != 0 && !peek && self.inner.kind == SocketKind::Stream;

        let mut owned_waiter: Option<Waiter> = None;
        let mut total_read = 0usize;
        let mut carried_ancillary = Ancillary::default();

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
                    stopped_at_ancillary,
                }) => {
                    if freed_space {
                        self.inner.peer_space_waitq.notify(EPOLLOUT);
                        if let Some(peer) = peer_to_notify {
                            peer.waitq.notify(EPOLLOUT | EPOLLWRNORM);
                        }
                    }
                    if self.inner.kind == SocketKind::Stream {
                        if total_read == 0 {
                            carried_ancillary = ancillary;
                        }
                        total_read += copied;
                        if !waitall
                            || total_read == buf.len()
                            || copied == 0
                            || stopped_at_ancillary
                            || carried_ancillary.has_rights()
                        {
                            return Ok(RecvResult {
                                len: total_read,
                                flags: out_flags,
                                sender: None,
                                ancillary: carried_ancillary,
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
                    return Ok(RecvResult {
                        len: total_read,
                        flags: 0,
                        sender: None,
                        ancillary: carried_ancillary,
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
                                ancillary: carried_ancillary,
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
                            ancillary: carried_ancillary,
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
                        ancillary: carried_ancillary,
                    })
                } else {
                    Err(EINTR)
                };
            }
            w.reset_notified();
            let Some(key) = self.inner.waitq.register(EPOLLIN, false, w.callback()) else {
                return Err(EBADF);
            };

            match self.try_recv_once(&mut buf[total_read..], peek, want_trunc_len) {
                Ok(RecvStep::Got {
                    copied,
                    reported_len,
                    out_flags,
                    sender,
                    ancillary,
                    freed_space,
                    peer_to_notify,
                    stopped_at_ancillary,
                }) => {
                    self.inner.waitq.unregister(key);
                    if freed_space {
                        self.inner.peer_space_waitq.notify(EPOLLOUT);
                        if let Some(peer) = peer_to_notify {
                            peer.waitq.notify(EPOLLOUT | EPOLLWRNORM);
                        }
                    }
                    if self.inner.kind == SocketKind::Stream {
                        if total_read == 0 {
                            carried_ancillary = ancillary;
                        }
                        total_read += copied;
                        if !waitall
                            || total_read == buf.len()
                            || copied == 0
                            || stopped_at_ancillary
                            || carried_ancillary.has_rights()
                        {
                            return Ok(RecvResult {
                                len: total_read,
                                flags: out_flags,
                                sender: None,
                                ancillary: carried_ancillary,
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
                        ancillary: carried_ancillary,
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
                            ancillary: carried_ancillary,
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
                        ancillary: carried_ancillary,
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
    ) -> Result<RecvStep<F>, i64> {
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
            if peek {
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
                    ancillary: Ancillary {
                        rights: Vec::new(),
                        creds: front.creds,
                    },
                    freed_space: false,
                    peer_to_notify: None,
                    stopped_at_ancillary: false,
                });
            }

            let mut msg = st.recv_q.pop_front().unwrap();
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
            let rights = msg.take_rights();
            let creds = msg.creds;
            return Ok(RecvStep::Got {
                copied,
                reported_len,
                out_flags,
                sender: msg.sender,
                ancillary: Ancillary { rights, creds },
                freed_space: true,
                peer_to_notify,
                stopped_at_ancillary: false,
            });
        }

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
                stopped_at_ancillary: false,
            });
        }

        let passcred = st.passcred;
        if peek {
            let mut copied = 0usize;
            let mut first_creds: Option<ucred> = None;
            let mut first_had_rights = false;
            for (idx, msg) in st.recv_q.iter().enumerate() {
                if idx == 0 {
                    first_creds = msg.creds;
                    first_had_rights = msg.has_rights();
                } else if msg.has_rights()
                    || first_had_rights
                    || (passcred && !ucred_eq(first_creds, msg.creds))
                {
                    break;
                }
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
                ancillary: Ancillary {
                    rights: Vec::new(),
                    creds: first_creds,
                },
                freed_space: false,
                peer_to_notify: None,
                stopped_at_ancillary: false,
            });
        }

        let mut copied = 0usize;
        let mut taken_rights: Vec<F> = Vec::new();
        let mut taken_creds: Option<ucred> = None;
        let mut stopped_at_ancillary = false;

        while copied < buf.len() {
            let Some(front) = st.recv_q.front_mut() else {
                break;
            };
            if copied > 0 {
                // Never merge rights across sends, and stop when credentials
                // change while SO_PASSCRED is active.
                if front.has_rights()
                    || !taken_rights.is_empty()
                    || (passcred && !ucred_eq(taken_creds, front.creds))
                {
                    stopped_at_ancillary = true;
                    break;
                }
            } else {
                taken_creds = front.creds;
                if front.has_rights() {
                    // Rights travel with the first byte of the send.
                    taken_rights = front.take_rights();
                }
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
                if !taken_rights.is_empty() {
                    // Do not merge subsequent sends into a read that carried SCM_RIGHTS.
                    stopped_at_ancillary = true;
                    break;
                }
            }
        }

        Ok(RecvStep::Got {
            copied,
            reported_len: copied,
            out_flags: 0,
            sender: None,
            ancillary: Ancillary {
                rights: taken_rights,
                creds: taken_creds,
            },
            freed_space: copied > 0,
            peer_to_notify,
            stopped_at_ancillary,
        })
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

fn ucred_eq(a: Option<ucred>, b: Option<ucred>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x.pid == y.pid && x.uid == y.uid && x.gid == y.gid,
        _ => false,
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
    fn from_state<F: UnixFile>(st: &SocketState<F>) -> Self {
        Self {
            closed: st.closed,
            shut_wr: st.shut_wr,
            peer_shut_rd: st.peer_shut_rd,
            peer_closed: st.peer_closed,
            sndbuf: st.sndbuf,
        }
    }
}

enum RecvStep<F: UnixFile> {
    Got {
        copied: usize,
        reported_len: usize,
        out_flags: u32,
        sender: Option<UnixAddr>,
        ancillary: Ancillary<F>,
        freed_space: bool,
        peer_to_notify: Option<Arc<SocketInner<F>>>,
        stopped_at_ancillary: bool,
    },
    Eof,
}

impl<F: UnixFile> Pollable for UnixSocket<F> {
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
    use std::sync::atomic::AtomicUsize;
    use std::thread;
    use std::time::Duration;

    use anzu_abi::uapi::{AF_INET, SOCK_RAW};

    use crate::cmsg::{CMSG_HDRLEN, encode_credentials, encode_rights};
    use crate::epoll::{Epoll, EpollEvent};
    use crate::fdtable::FdTable;

    #[test]
    fn socket_creation_errors_and_flags() {
        assert_eq!(
            UnixSocket::<()>::socket(AF_INET, SOCK_STREAM, 0).err(),
            Some(EAFNOSUPPORT)
        );
        assert_eq!(
            UnixSocket::<()>::socket(AF_UNIX, SOCK_RAW, 0).err(),
            Some(ESOCKTNOSUPPORT)
        );
        assert_eq!(
            UnixSocket::<()>::socket(AF_UNIX, SOCK_STREAM, 6).err(),
            Some(EPROTONOSUPPORT)
        );
        assert_eq!(
            UnixSocket::<()>::socket(AF_UNIX, SOCK_STREAM | 0x4000, 0).err(),
            Some(EINVAL)
        );

        let (s, cloexec) =
            UnixSocket::<()>::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)
                .unwrap();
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
                UnixSocket::<()>::socketpair(AF_UNIX, kind_flag | SOCK_CLOEXEC, 0).unwrap();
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
        let reg = UnixRegistry::<()>::new();

        let (srv, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        let abs = UnixAddr::Abstract(b"anzu-srv".to_vec());
        srv.bind(&reg, abs.clone()).unwrap();
        let (dup, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        assert_eq!(dup.bind(&reg, abs.clone()), Err(EADDRINUSE));
        let (cli, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        assert_eq!(cli.connect(&reg, &abs, None), Err(ECONNREFUSED));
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

        srv.close();
        let (cli2, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        assert_eq!(cli2.connect(&reg, &abs, None), Err(ECONNREFUSED));
        dup.bind(&reg, abs).unwrap();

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
        let reg = UnixRegistry::<()>::new();
        let addr = UnixAddr::Abstract(b"backlog-test".to_vec());
        let (srv, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        srv.bind(&reg, addr.clone()).unwrap();
        srv.listen(1).unwrap();

        let (c1, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        c1.connect(&reg, &addr, None).unwrap();

        let (c2_nb, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0).unwrap();
        assert_eq!(c2_nb.connect(&reg, &addr, None), Err(EAGAIN));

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
        for kind in [SOCK_DGRAM, SOCK_SEQPACKET] {
            let (a, b, _) = UnixSocket::<()>::socketpair(AF_UNIX, kind, 0).unwrap();
            a.send(b"abcdef", 0, None).unwrap();
            a.send(b"", 0, None).unwrap();
            a.send(b"xy", 0, None).unwrap();

            let mut small = [0u8; 4];
            let r = b.recv(&mut small, MSG_PEEK, None).unwrap();
            assert_eq!(r.len, 4);
            assert_eq!(&small, b"abcd");
            assert_ne!(r.flags & MSG_TRUNC, 0);

            let r = b.recv(&mut small, MSG_TRUNC, None).unwrap();
            assert_eq!(r.len, 6);
            assert_eq!(&small, b"abcd");
            assert_ne!(r.flags & MSG_TRUNC, 0);

            let r = b.recv(&mut small, 0, None).unwrap();
            assert_eq!(r.len, 0);
            assert_eq!(r.flags & MSG_TRUNC, 0);

            let r = b.recv(&mut small, 0, None).unwrap();
            assert_eq!(r.len, 2);
            assert_eq!(&small[..2], b"xy");
        }

        let reg = UnixRegistry::<()>::new();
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

        let (sa, sb, _) = UnixSocket::<()>::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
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
        let (a, b, _) = UnixSocket::<()>::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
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
        assert_eq!(b.recv(&mut buf, 0, None).unwrap().len, 0);

        b.shutdown(SHUT_RD).unwrap();
        assert_eq!(b.recv(&mut buf, 0, None).unwrap().len, 0);

        let (c, d, _) = UnixSocket::<()>::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        d.close();
        assert_eq!(c.recv(&mut buf, 0, None).unwrap().len, 0);
        assert_eq!(c.getsockopt(SOL_SOCKET, SO_ERROR), Ok(0));

        let (e, f, _) = UnixSocket::<()>::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        e.send(b"unread-by-f", 0, None).unwrap();
        f.close();
        assert_ne!(e.poll_events() & EPOLLERR, 0);
        assert_eq!(e.recv(&mut buf, 0, None).err(), Some(ECONNRESET));
        assert_eq!(e.recv(&mut buf, 0, None).unwrap().len, 0);
    }

    #[test]
    fn sockopts_doubling_and_plain_options() {
        let reg = UnixRegistry::<()>::new();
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
        let (a, b, _) = UnixSocket::<()>::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        b.setsockopt(SOL_SOCKET, SO_RCVBUF, 2048).unwrap();
        assert_eq!(b.getsockopt(SOL_SOCKET, SO_RCVBUF), Ok(4096));

        let payload = vec![0x5au8; 16 * 1024];
        let a_t = Arc::clone(&a);
        let payload_t = payload.clone();
        let writer = thread::spawn(move || a_t.send(&payload_t, 0, None));

        thread::sleep(Duration::from_millis(20));

        let mut received = Vec::new();
        let mut chunk = [0u8; 1024];
        while received.len() < payload.len() {
            let r = b.recv(&mut chunk, 0, None).unwrap();
            received.extend_from_slice(&chunk[..r.len]);
        }
        assert_eq!(writer.join().unwrap().unwrap(), payload.len());
        assert_eq!(received, payload);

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
        let reg = UnixRegistry::<()>::new();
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

        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_eq!(
            out[0].events & (EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLHUP),
            EPOLLOUT
        );

        cli.send(b"hi", 0, None).unwrap();
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_eq!(out[0].events & (EPOLLIN | EPOLLOUT), EPOLLIN | EPOLLOUT);

        let mut buf = [0u8; 8];
        acc.recv(&mut buf, 0, None).unwrap();

        cli.shutdown(SHUT_WR).unwrap();
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_ne!(out[0].events & EPOLLIN, 0);
        assert_ne!(out[0].events & EPOLLRDHUP, 0);
        assert_eq!(out[0].events & EPOLLHUP, 0);

        cli.close();
        assert_eq!(ep.wait(&mut out, Some(Duration::ZERO), None).unwrap(), 1);
        assert_ne!(out[0].events & EPOLLHUP, 0);
    }

    #[test]
    fn threaded_two_process_seqpacket_exchange() {
        let reg = UnixRegistry::<()>::new();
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

    // ---- #78 tests: SCM_RIGHTS, SCM_CREDENTIALS, SO_PEERCRED, SO_PEERSEC, GC ----

    struct DropTag {
        id: u32,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for DropTag {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Clone)]
    enum TestFile {
        Regular(Arc<DropTag>),
        #[expect(dead_code)]
        Socket(Arc<UnixSocket<TestFile>>),
    }

    impl UnixFile for TestFile {
        fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>> {
            match self {
                Self::Socket(s) => Some(s),
                Self::Regular(_) => None,
            }
        }
    }

    #[test]
    fn scm_rights_pass_one_and_several_with_cloexec() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut sender_fds = FdTable::<TestFile>::default();
        let mut recv_fds = FdTable::<TestFile>::default();

        let fd1 = sender_fds
            .insert(
                TestFile::Regular(Arc::new(DropTag {
                    id: 10,
                    drops: Arc::clone(&drops),
                })),
                false,
            )
            .unwrap();
        let fd2 = sender_fds
            .insert(
                TestFile::Regular(Arc::new(DropTag {
                    id: 20,
                    drops: Arc::clone(&drops),
                })),
                false,
            )
            .unwrap();
        let fd3 = sender_fds
            .insert(
                TestFile::Regular(Arc::new(DropTag {
                    id: 30,
                    drops: Arc::clone(&drops),
                })),
                false,
            )
            .unwrap();

        let (a, b, _) = UnixSocket::<TestFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let caller = CallerCreds::new(100, 1000, 1000);

        // Pass a single file without MSG_CMSG_CLOEXEC.
        let c1 = encode_rights(&[fd1]);
        a.sendmsg(
            b"one",
            &c1,
            0,
            None,
            &caller,
            |fd| sender_fds.get(fd).cloned().ok_or(EBADF),
            None,
        )
        .unwrap();

        let mut buf = [0u8; 16];
        let mut cbuf = [0u8; 128];
        let r1 = b
            .recvmsg(
                &mut buf,
                &mut cbuf,
                0,
                |file, cloexec| recv_fds.insert(file, cloexec),
                None,
            )
            .unwrap();
        assert_eq!(&buf[..r1.len], b"one");
        assert_eq!(r1.flags & MSG_CTRUNC, 0);
        let parsed1 = parse_control(&cbuf[..r1.control_len]).unwrap();
        assert_eq!(parsed1.fds.len(), 1);
        assert_eq!(recv_fds.cloexec(parsed1.fds[0]), Some(false));

        // Pass several files with MSG_CMSG_CLOEXEC; sender closes its copies while in flight.
        let c2 = encode_rights(&[fd2, fd3]);
        a.sendmsg(
            b"two",
            &c2,
            0,
            None,
            &caller,
            |fd| sender_fds.get(fd).cloned().ok_or(EBADF),
            None,
        )
        .unwrap();
        sender_fds.remove(fd2);
        sender_fds.remove(fd3);
        // Files in flight still hold their references!
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        let r2 = b
            .recvmsg(
                &mut buf,
                &mut cbuf,
                MSG_CMSG_CLOEXEC,
                |file, cloexec| recv_fds.insert(file, cloexec),
                None,
            )
            .unwrap();
        let parsed2 = parse_control(&cbuf[..r2.control_len]).unwrap();
        assert_eq!(parsed2.fds.len(), 2);
        for &rfd in &parsed2.fds {
            assert_eq!(recv_fds.cloexec(rfd), Some(true));
        }
        match recv_fds.get(parsed2.fds[0]).unwrap() {
            TestFile::Regular(tag) => assert_eq!(tag.id, 20),
            _ => panic!("expected regular file"),
        }
        match recv_fds.get(parsed2.fds[1]).unwrap() {
            TestFile::Regular(tag) => assert_eq!(tag.id, 30),
            _ => panic!("expected regular file"),
        }
    }

    #[test]
    fn scm_rights_ctrunc_releases_dropped_files_and_enforces_max_fd() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (a, b, _) = UnixSocket::<TestFile>::socketpair(AF_UNIX, SOCK_SEQPACKET, 0).unwrap();
        let caller = CallerCreds::new(200, 1000, 1000);

        let f1 = TestFile::Regular(Arc::new(DropTag {
            id: 1,
            drops: Arc::clone(&drops),
        }));
        let f2 = TestFile::Regular(Arc::new(DropTag {
            id: 2,
            drops: Arc::clone(&drops),
        }));
        let f3 = TestFile::Regular(Arc::new(DropTag {
            id: 3,
            drops: Arc::clone(&drops),
        }));
        let mut owned = [Some(f1), Some(f2), Some(f3)];

        let ctrl = encode_rights(&[0, 1, 2]);
        a.sendmsg(
            b"abc",
            &ctrl,
            0,
            None,
            &caller,
            |fd| owned[fd as usize].take().ok_or(EBADF),
            None,
        )
        .unwrap();
        assert_eq!(drops.load(Ordering::SeqCst), 0);

        // Control buffer holds only 1 fd (CMSG_HDRLEN + 4 = 20 bytes); remaining 2 drop!
        let mut buf = [0u8; 8];
        let mut cbuf = [0u8; CMSG_HDRLEN + 4];
        let mut recv_fds = FdTable::<TestFile>::default();
        let r = b
            .recvmsg(
                &mut buf,
                &mut cbuf,
                0,
                |file, cloexec| recv_fds.insert(file, cloexec),
                None,
            )
            .unwrap();
        assert_ne!(r.flags & MSG_CTRUNC, 0);
        let parsed = parse_control(&cbuf[..r.control_len]).unwrap();
        assert_eq!(parsed.fds.len(), 1);
        assert_eq!(drops.load(Ordering::SeqCst), 2);

        // Exceeding SCM_MAX_FD (253) fails with EINVAL.
        let too_many: Vec<i32> = (0..=(SCM_MAX_FD as i32)).collect();
        let big_ctrl = encode_rights(&too_many);
        let err = a
            .sendmsg(
                b"x",
                &big_ctrl,
                0,
                None,
                &caller,
                |_| {
                    Ok(TestFile::Regular(Arc::new(DropTag {
                        id: 99,
                        drops: Arc::clone(&drops),
                    })))
                },
                None,
            )
            .unwrap_err();
        assert_eq!(err.errno, EINVAL);
    }

    #[test]
    fn stream_rights_travel_with_first_byte_and_do_not_merge_across_sends() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (a, b, _) = UnixSocket::<TestFile>::socketpair(AF_UNIX, SOCK_STREAM, 0).unwrap();
        let caller = CallerCreds::new(300, 1000, 1000);

        let make = |id| {
            TestFile::Regular(Arc::new(DropTag {
                id,
                drops: Arc::clone(&drops),
            }))
        };
        let mut fds = [Some(make(1)), Some(make(2))];

        // Two consecutive stream sends, each carrying one file.
        a.sendmsg(
            b"abc",
            &encode_rights(&[0]),
            0,
            None,
            &caller,
            |fd| fds[fd as usize].take().ok_or(EBADF),
            None,
        )
        .unwrap();
        a.sendmsg(
            b"def",
            &encode_rights(&[1]),
            0,
            None,
            &caller,
            |fd| fds[fd as usize].take().ok_or(EBADF),
            None,
        )
        .unwrap();

        let mut recv_fds = FdTable::<TestFile>::default();
        let mut cbuf = [0u8; 64];

        // Reading 1 byte takes the first send's right with the first byte ("a").
        let mut one = [0u8; 1];
        let r1 = b
            .recvmsg(&mut one, &mut cbuf, 0, |f, c| recv_fds.insert(f, c), None)
            .unwrap();
        assert_eq!(&one[..r1.len], b"a");
        let p1 = parse_control(&cbuf[..r1.control_len]).unwrap();
        assert_eq!(p1.fds.len(), 1);
        match recv_fds.get(p1.fds[0]).unwrap() {
            TestFile::Regular(t) => assert_eq!(t.id, 1),
            _ => panic!("expected tag 1"),
        }

        // Next read gets "bc" with NO rights and stops before "def" (which carries tag 2).
        let mut big = [0u8; 16];
        let r2 = b
            .recvmsg(&mut big, &mut cbuf, 0, |f, c| recv_fds.insert(f, c), None)
            .unwrap();
        assert_eq!(&big[..r2.len], b"bc");
        assert_eq!(r2.control_len, 0);

        // Next read gets "def" with tag 2.
        let r3 = b
            .recvmsg(&mut big, &mut cbuf, 0, |f, c| recv_fds.insert(f, c), None)
            .unwrap();
        assert_eq!(&big[..r3.len], b"def");
        let p3 = parse_control(&cbuf[..r3.control_len]).unwrap();
        assert_eq!(p3.fds.len(), 1);
        match recv_fds.get(p3.fds[0]).unwrap() {
            TestFile::Regular(t) => assert_eq!(t.id, 2),
            _ => panic!("expected tag 2"),
        }
    }

    #[test]
    fn scm_credentials_explicit_automatic_and_eperm_on_spoof() {
        let (a, b, _) = UnixSocket::<()>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        b.setsockopt(SOL_SOCKET, SO_PASSCRED, 1).unwrap();

        let nonroot = CallerCreds::new(501, 1000, 2000);
        let root = CallerCreds::new(1, 0, 0);

        // Automatic credentials when receiver has SO_PASSCRED enabled.
        a.sendmsg(b"auto", &[], 0, None, &nonroot, |_| Err(EBADF), None)
            .unwrap();
        let mut buf = [0u8; 16];
        let mut cbuf = [0u8; 64];
        let r = b
            .recvmsg(&mut buf, &mut cbuf, 0, |_, _| Err(EBADF), None)
            .unwrap();
        let parsed = parse_control(&cbuf[..r.control_len]).unwrap();
        let cred = parsed.creds.unwrap();
        assert_eq!((cred.pid, cred.uid, cred.gid), (501, 1000, 2000));

        // Explicit matching credentials from non-root succeed.
        let own = encode_credentials(ucred {
            pid: 501,
            uid: 1000,
            gid: 2000,
        });
        a.sendmsg(b"own", &own, 0, None, &nonroot, |_| Err(EBADF), None)
            .unwrap();
        let r = b
            .recvmsg(&mut buf, &mut cbuf, 0, |_, _| Err(EBADF), None)
            .unwrap();
        let cred = parse_control(&cbuf[..r.control_len])
            .unwrap()
            .creds
            .unwrap();
        assert_eq!((cred.pid, cred.uid, cred.gid), (501, 1000, 2000));

        // Non-root claiming another pid/uid/gid fails with EPERM.
        let fake = encode_credentials(ucred {
            pid: 501,
            uid: 0,
            gid: 2000,
        });
        let err = a
            .sendmsg(b"spoof", &fake, 0, None, &nonroot, |_| Err(EBADF), None)
            .unwrap_err();
        assert_eq!(err.errno, EPERM);

        // Root may send arbitrary credentials.
        let spoof_by_root = encode_credentials(ucred {
            pid: 999,
            uid: 1001,
            gid: 1002,
        });
        a.sendmsg(
            b"root",
            &spoof_by_root,
            0,
            None,
            &root,
            |_| Err(EBADF),
            None,
        )
        .unwrap();
        let r = b
            .recvmsg(&mut buf, &mut cbuf, 0, |_, _| Err(EBADF), None)
            .unwrap();
        let cred = parse_control(&cbuf[..r.control_len])
            .unwrap()
            .creds
            .unwrap();
        assert_eq!((cred.pid, cred.uid, cred.gid), (999, 1001, 1002));
    }

    #[test]
    fn so_peercred_and_so_peersec_on_socketpair_and_accept() {
        let pair_creds = CallerCreds::with_label(42, 1000, 1001, "u:r:untrusted_app:s0");
        let (a, b, _) =
            UnixSocket::<()>::socketpair_with_creds(AF_UNIX, SOCK_STREAM, 0, &pair_creds).unwrap();
        let ca = a.getsockopt_peercred().unwrap();
        let cb = b.getsockopt_peercred().unwrap();
        assert_eq!((ca.pid, ca.uid, ca.gid), (42, 1000, 1001));
        assert_eq!((cb.pid, cb.uid, cb.gid), (42, 1000, 1001));
        assert_eq!(a.getsockopt_peersec().unwrap(), "u:r:untrusted_app:s0");
        assert_eq!(b.getsockopt_peersec().unwrap(), "u:r:untrusted_app:s0");

        let reg = UnixRegistry::<()>::new();
        let addr = UnixAddr::Abstract(b"peercred-srv".to_vec());
        let srv_creds = CallerCreds::with_label(1, 0, 0, "u:r:init:s0");
        let cli_creds = CallerCreds::with_label(777, 10123, 10123, "u:r:system_server:s0");

        let (srv, _) = UnixSocket::socket_with_creds(AF_UNIX, SOCK_STREAM, 0, &srv_creds).unwrap();
        // Unconnected socket reports Linux's {0, -1, -1} peercred.
        let unconn = srv.getsockopt_peercred().unwrap();
        assert_eq!(
            (unconn.pid, unconn.uid, unconn.gid),
            (0, u32::MAX, u32::MAX)
        );

        srv.bind(&reg, addr.clone()).unwrap();
        srv.listen(4).unwrap();

        let (cli, _) = UnixSocket::socket(AF_UNIX, SOCK_STREAM, 0).unwrap();
        cli.connect_with_creds(&reg, &addr, &cli_creds, None)
            .unwrap();
        let (acc, _, _) = srv.accept4(0, None).unwrap();

        let acc_peer = acc.getsockopt_peercred().unwrap();
        assert_eq!(
            (acc_peer.pid, acc_peer.uid, acc_peer.gid),
            (777, 10123, 10123)
        );
        assert_eq!(acc.getsockopt_peersec().unwrap(), "u:r:system_server:s0");

        let cli_peer = cli.getsockopt_peercred().unwrap();
        assert_eq!((cli_peer.pid, cli_peer.uid, cli_peer.gid), (1, 0, 0));
        assert_eq!(cli.getsockopt_peersec().unwrap(), "u:r:init:s0");
    }

    #[test]
    fn self_sent_socket_and_cycle_are_collected_without_leaking() {
        // Use a file type local to this test so parallel tests sharing
        // `TestFile` cannot trigger a collection between `drop(a)` and `drop(b)`
        // or steal the return count of the explicit `collect_garbage()` call.
        #[derive(Clone)]
        enum IsolatedFile {
            Regular(#[allow(dead_code)] Arc<DropTag>),
            Socket(Arc<UnixSocket<Self>>),
        }

        impl UnixFile for IsolatedFile {
            fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>> {
                match self {
                    Self::Socket(s) => Some(s),
                    Self::Regular(_) => None,
                }
            }
        }

        // 1. Self-sent socket: `a` sent via `b` into `a`'s own receive queue.
        let (a, b, _) = UnixSocket::<IsolatedFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let weak_a = Arc::downgrade(&a);
        let drops = Arc::new(AtomicUsize::new(0));
        let tag = IsolatedFile::Regular(Arc::new(DropTag {
            id: 7,
            drops: Arc::clone(&drops),
        }));
        let caller = CallerCreds::new(10, 0, 0);

        let mut to_send = [Some(IsolatedFile::Socket(Arc::clone(&a))), Some(tag)];
        b.sendmsg(
            b"self",
            &encode_rights(&[0, 1]),
            0,
            None,
            &caller,
            |fd| to_send[fd as usize].take().ok_or(EBADF),
            None,
        )
        .unwrap();

        // Drop external handle to `a` first: `a` is still referenced inside its own recv_q.
        drop(a);
        assert!(weak_a.upgrade().is_some());
        // Dropping `b` triggers automatic garbage collection which breaks `a`'s self-cycle!
        drop(b);
        assert!(weak_a.upgrade().is_none());
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // 2. Two-socket cycle: `p1` queued inside `p2` and `p2` queued inside `p1`.
        let (p1, q1, _) = UnixSocket::<IsolatedFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let (p2, q2, _) = UnixSocket::<IsolatedFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let weak_p1 = Arc::downgrade(&p1);
        let weak_p2 = Arc::downgrade(&p2);

        let mut s1 = [Some(IsolatedFile::Socket(Arc::clone(&p2)))];
        q1.sendmsg(
            b"1",
            &encode_rights(&[0]),
            0,
            None,
            &caller,
            |_| s1[0].take().ok_or(EBADF),
            None,
        )
        .unwrap();
        let mut s2 = [Some(IsolatedFile::Socket(Arc::clone(&p1)))];
        q2.sendmsg(
            b"2",
            &encode_rights(&[0]),
            0,
            None,
            &caller,
            |_| s2[0].take().ok_or(EBADF),
            None,
        )
        .unwrap();

        // Even if q1 and q2 drop before p1 and p2, explicit collect_garbage breaks the cycle.
        drop(q1);
        drop(q2);
        drop(p1);
        drop(p2);
        assert!(collect_garbage::<IsolatedFile>() >= 2);
        assert!(weak_p1.upgrade().is_none());
        assert!(weak_p2.upgrade().is_none());
    }

    #[test]
    fn reentrant_drop_during_gc_runs_followup_pass() {
        // Dropping a carried file inside cycle 1 releases the last external
        // handle to cycle 2 and drops a peer socket, re-entering
        // `collect_garbage` on the same thread. The follow-up pass must break
        // cycle 2 before the outer `drop(b1)` returns.
        type DropHook = Box<dyn FnOnce() + Send>;

        struct RunOnDrop(Mutex<Option<DropHook>>);
        impl Drop for RunOnDrop {
            fn drop(&mut self) {
                if let Some(f) = self.0.lock().unwrap().take() {
                    f();
                }
            }
        }

        #[derive(Clone)]
        enum ReentrantFile {
            Socket(Arc<UnixSocket<Self>>),
            OnDrop(#[allow(dead_code)] Arc<RunOnDrop>),
        }

        impl UnixFile for ReentrantFile {
            fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>> {
                match self {
                    Self::Socket(s) => Some(s),
                    Self::OnDrop(_) => None,
                }
            }
        }

        let caller = CallerCreds::new(11, 0, 0);

        // Cycle 2: `a2` queued inside `a2`, initially kept alive by an external handle
        // owned by the hook inside cycle 1.
        let (a2, b2, _) = UnixSocket::<ReentrantFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let weak_a2 = Arc::downgrade(&a2);
        let mut s2 = [Some(ReentrantFile::Socket(Arc::clone(&a2)))];
        b2.sendmsg(
            b"c2",
            &encode_rights(&[0]),
            0,
            None,
            &caller,
            |_| s2[0].take().ok_or(EBADF),
            None,
        )
        .unwrap();

        let hook = Arc::new(RunOnDrop(Mutex::new(Some(Box::new(move || {
            drop(a2);
            drop(b2);
        })))));

        // Cycle 1: `a1` queued inside `a1`, carrying `hook`.
        let (a1, b1, _) = UnixSocket::<ReentrantFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let weak_a1 = Arc::downgrade(&a1);
        let mut s1 = [
            Some(ReentrantFile::Socket(Arc::clone(&a1))),
            Some(ReentrantFile::OnDrop(hook)),
        ];
        b1.sendmsg(
            b"c1",
            &encode_rights(&[0, 1]),
            0,
            None,
            &caller,
            |fd| s1[fd as usize].take().ok_or(EBADF),
            None,
        )
        .unwrap();

        drop(a1);
        drop(b1);

        assert!(weak_a1.upgrade().is_none());
        assert!(weak_a2.upgrade().is_none());
    }

    #[test]
    fn cross_thread_request_during_running_pass_is_collected_before_owner_returns() {
        use std::sync::Barrier;

        struct GateDrop {
            entered_pass: Arc<Barrier>,
            second_thread_done: Arc<Barrier>,
        }
        impl Drop for GateDrop {
            fn drop(&mut self) {
                // Tell the second thread that pass 1 is actively running, then
                // hold pass 1 open until the second thread has dropped its
                // cycle and returned from `collect_garbage` without blocking.
                self.entered_pass.wait();
                self.second_thread_done.wait();
            }
        }

        #[derive(Clone)]
        enum PendingFile {
            Socket(Arc<UnixSocket<Self>>),
            Gate(#[allow(dead_code)] Arc<GateDrop>),
        }

        impl UnixFile for PendingFile {
            fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>> {
                match self {
                    Self::Socket(s) => Some(s),
                    Self::Gate(_) => None,
                }
            }
        }

        let caller = CallerCreds::new(12, 0, 0);
        let entered_pass = Arc::new(Barrier::new(2));
        let second_thread_done = Arc::new(Barrier::new(2));

        // Cycle 1 carries `GateDrop`, which pauses inside pass 1 while `running == true`.
        let (a1, b1, _) = UnixSocket::<PendingFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let weak_a1 = Arc::downgrade(&a1);
        let gate = Arc::new(GateDrop {
            entered_pass: Arc::clone(&entered_pass),
            second_thread_done: Arc::clone(&second_thread_done),
        });
        let mut s1 = [
            Some(PendingFile::Socket(Arc::clone(&a1))),
            Some(PendingFile::Gate(gate)),
        ];
        b1.sendmsg(
            b"c1",
            &encode_rights(&[0, 1]),
            0,
            None,
            &caller,
            |fd| s1[fd as usize].take().ok_or(EBADF),
            None,
        )
        .unwrap();

        // Thread 2 waits until thread 1 is inside pass 1, creates cycle 2,
        // drops `a2` and `b2` (requesting GC non-blockingly while pass 1 runs),
        // and then releases thread 1.
        let entered_for_t2 = Arc::clone(&entered_pass);
        let done_for_t2 = Arc::clone(&second_thread_done);
        let t2 = std::thread::spawn(move || {
            let caller = CallerCreds::new(13, 0, 0);
            let (a2, b2, _) =
                UnixSocket::<PendingFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
            let weak_a2 = Arc::downgrade(&a2);
            let mut s2 = [Some(PendingFile::Socket(Arc::clone(&a2)))];
            b2.sendmsg(
                b"c2",
                &encode_rights(&[0]),
                0,
                None,
                &caller,
                |_| s2[0].take().ok_or(EBADF),
                None,
            )
            .unwrap();

            entered_for_t2.wait();
            drop(a2);
            // Must return immediately (marking `pending = true`) without
            // deadlocking against thread 1 waiting at `second_thread_done`.
            drop(b2);
            done_for_t2.wait();
            weak_a2
        });

        drop(a1);
        // Owner runs pass 1, sees `pending = true` from thread 2, runs pass 2,
        // and only then returns.
        drop(b1);

        let weak_a2 = t2.join().unwrap();
        assert!(weak_a1.upgrade().is_none());
        assert!(weak_a2.upgrade().is_none());
    }

    #[test]
    fn concurrent_inflight_drop_between_reads_preserves_live_payload() {
        use std::sync::Barrier;

        #[derive(Clone)]
        enum InterleaveFile {
            Socket(Arc<UnixSocket<InterleaveFile>>),
        }

        impl UnixFile for InterleaveFile {
            fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>> {
                let Self::Socket(s) = self;
                Some(s)
            }
        }

        let caller = CallerCreds::new(77, 0, 0);
        // `live_rx` holds a live external handle and a queued payload, plus one
        // in-flight reference sitting in `carrier_rx`'s receive queue.
        let (live_rx, live_tx, _) =
            UnixSocket::<InterleaveFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        live_tx.send(b"precious", 0, None).unwrap();

        let (carrier_rx, carrier_tx, _) =
            UnixSocket::<InterleaveFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let mut rights = [Some(InterleaveFile::Socket(Arc::clone(&live_rx)))];
        carrier_tx
            .sendmsg(
                b"carry",
                &encode_rights(&[0]),
                0,
                None,
                &caller,
                |_| rights[0].take().ok_or(EBADF),
                None,
            )
            .unwrap();
        drop(carrier_tx);

        let start_drop = Arc::new(Barrier::new(2));
        let drop_done = Arc::new(Barrier::new(2));
        let start_drop_t = Arc::clone(&start_drop);
        let drop_done_t = Arc::clone(&drop_done);
        let dropper = std::thread::spawn(move || {
            start_drop_t.wait();
            drop(carrier_rx);
            drop_done_t.wait();
        });

        let target_id = live_rx.inner.id;
        let triggered = Arc::new(AtomicBool::new(false));
        let triggered_hook = Arc::clone(&triggered);
        GC_CLASSIFY_HOOK.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move |id| {
                assert_eq!(id, target_id);
                triggered_hook.store(true, Ordering::SeqCst);
                start_drop.wait();
                drop_done.wait();
            }));
        });

        let drained = collect_garbage::<InterleaveFile>();
        dropper.join().unwrap();
        assert!(triggered.load(Ordering::SeqCst));
        assert_eq!(drained, 0);

        let mut buf = [0u8; 16];
        let res = live_rx.recv(&mut buf, MSG_DONTWAIT, None).unwrap();
        assert_eq!(&buf[..res.len], b"precious");
        drop(live_tx);
        drop(live_rx);
    }

    #[test]
    fn concurrent_cycle_drops_collect_every_socket() {
        use std::sync::Barrier;

        #[derive(Clone)]
        enum StressFile {
            Regular(#[expect(dead_code)] Arc<DropTag>),
            Socket(Arc<UnixSocket<StressFile>>),
        }

        impl UnixFile for StressFile {
            fn as_unix_socket(&self) -> Option<&Arc<UnixSocket<Self>>> {
                match self {
                    Self::Socket(s) => Some(s),
                    Self::Regular(_) => None,
                }
            }
        }

        const THREADS: usize = 8;
        const ROUNDS: usize = 32;

        // Keep one externally reachable socket with an in-flight socket in its
        // receive queue for the entire stress run to prove concurrent GC passes
        // never falsely drain live sockets.
        let caller = CallerCreds::new(42, 0, 0);
        let (live_rx, live_tx, _) =
            UnixSocket::<StressFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let (carried, carried_peer, _) =
            UnixSocket::<StressFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
        let live_drops = Arc::new(AtomicUsize::new(0));
        let mut live_send = [
            Some(StressFile::Socket(Arc::clone(&carried))),
            Some(StressFile::Regular(Arc::new(DropTag {
                id: 99,
                drops: Arc::clone(&live_drops),
            }))),
        ];
        live_tx
            .sendmsg(
                b"alive",
                &encode_rights(&[0, 1]),
                0,
                None,
                &caller,
                |fd| live_send[fd as usize].take().ok_or(EBADF),
                None,
            )
            .unwrap();
        drop(carried);

        let barrier = Arc::new(Barrier::new(THREADS));
        let total_drops = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(THREADS);

        for tid in 0..THREADS {
            let barrier = Arc::clone(&barrier);
            let total_drops = Arc::clone(&total_drops);
            handles.push(std::thread::spawn(move || {
                let caller = CallerCreds::new(100 + tid as i32, 0, 0);
                let mut weaks: Vec<Weak<UnixSocket<StressFile>>> = Vec::new();
                for round in 0..ROUNDS {
                    if round % 2 == 0 {
                        // Self-sent cycle broken automatically by `drop(b)`.
                        let (a, b, _) =
                            UnixSocket::<StressFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
                        weaks.push(Arc::downgrade(&a));
                        let tag = StressFile::Regular(Arc::new(DropTag {
                            id: round as u32,
                            drops: Arc::clone(&total_drops),
                        }));
                        let mut files = [Some(StressFile::Socket(Arc::clone(&a))), Some(tag)];
                        b.sendmsg(
                            b"self",
                            &encode_rights(&[0, 1]),
                            0,
                            None,
                            &caller,
                            |fd| files[fd as usize].take().ok_or(EBADF),
                            None,
                        )
                        .unwrap();

                        drop(a);
                        barrier.wait();
                        drop(b);
                    } else {
                        // Two-socket cycle broken by dropping a peer after both
                        // cycle members drop, exercising concurrent `collect_garbage`.
                        let (p1, q1, _) =
                            UnixSocket::<StressFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
                        let (p2, q2, _) =
                            UnixSocket::<StressFile>::socketpair(AF_UNIX, SOCK_DGRAM, 0).unwrap();
                        weaks.push(Arc::downgrade(&p1));
                        weaks.push(Arc::downgrade(&p2));
                        let tag = StressFile::Regular(Arc::new(DropTag {
                            id: round as u32,
                            drops: Arc::clone(&total_drops),
                        }));
                        let mut f1 = [Some(StressFile::Socket(Arc::clone(&p2))), Some(tag)];
                        q1.sendmsg(
                            b"1",
                            &encode_rights(&[0, 1]),
                            0,
                            None,
                            &caller,
                            |fd| f1[fd as usize].take().ok_or(EBADF),
                            None,
                        )
                        .unwrap();
                        let mut f2 = [Some(StressFile::Socket(Arc::clone(&p1)))];
                        q2.sendmsg(
                            b"2",
                            &encode_rights(&[0]),
                            0,
                            None,
                            &caller,
                            |_| f2[0].take().ok_or(EBADF),
                            None,
                        )
                        .unwrap();

                        drop(p1);
                        drop(p2);
                        drop(q1);
                        barrier.wait();
                        drop(q2);
                    }
                }
                weaks
            }));
        }

        let mut all_weaks = Vec::new();
        for h in handles {
            all_weaks.extend(h.join().unwrap());
        }

        // After every participating thread has returned (including whichever
        // thread owned the final pending pass), every cyclic socket and drop
        // tag must already be freed without calling `collect_garbage` again.
        for (idx, w) in all_weaks.iter().enumerate() {
            assert!(w.upgrade().is_none(), "cyclic socket #{idx} leaked");
        }
        assert_eq!(total_drops.load(Ordering::SeqCst), THREADS * ROUNDS);
        assert_eq!(live_drops.load(Ordering::SeqCst), 0);

        // Verify the live socket kept its queued message and rights intact.
        let mut buf = [0u8; 16];
        let mut ctrl = [0u8; 128];
        let mut received = Vec::new();
        let res = live_rx
            .recvmsg(
                &mut buf,
                &mut ctrl,
                0,
                |f, _| {
                    received.push(f);
                    Ok(received.len() as i32 - 1)
                },
                None,
            )
            .unwrap();
        assert_eq!(&buf[..res.len], b"alive");
        assert_eq!(received.len(), 2);
        drop(received);
        drop(carried_peer);
        drop(live_tx);
        drop(live_rx);
        assert_eq!(live_drops.load(Ordering::SeqCst), 1);
    }
}

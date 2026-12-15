// SPDX-License-Identifier: GPL-3.0-or-later

//! `/dev/binder` backed by [`rsbinder_broker`].
//!
//! Each open file descriptor is a [`Proc`] with its own receive area; each
//! guest thread calling `ioctl` on it is a [`Thread`]. Guest memory and file
//! descriptors cross through [`Host`].
//!
//! Routing (thread selection, nested calls, handle translation, reference
//! counts, death notifications, oneway ordering) lives in
//! [`rsbinder_broker::Broker`]. Freezing (`BINDER_FREEZE`,
//! `BINDER_GET_FROZEN_INFO`, freeze notifications) and scatter-gather buffers
//! (`BINDER_TYPE_PTR`, `BINDER_TYPE_FDA`) are handled here at the front end
//! until upstream `rsbinder-broker` carries them natively.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use rsbinder_broker::broker as rb;
use rsbinder_broker::broker::{Action, Broker, Peer};
use rsbinder_broker::wire::{
    FromBroker, HEADER_LEN, Header, MAX_RECEIVE_LIMIT, NOTHING_TO_RETURN, Node, Offsets, Outgoing,
    REPLY_WANTS_COMPLETE, ToBroker, VERSION,
};

use crate::object::{Object, walk};
use crate::uapi::*;
use crate::{Command, Error, Ioctl, ReadBuffer, Return, WriteCursor};

/// What the device needs from the runtime, for the process making a call.
pub trait Host {
    /// A file as the runtime holds one, passed from one process to another.
    type File;

    /// Reads guest memory.
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Error>;

    /// Writes guest memory, the receive area included.
    fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), Error>;

    /// The file behind descriptor `fd` of the sending process, to send.
    fn take_file(&mut self, fd: u32) -> Option<Self::File>;

    /// Installs a received file in the receiving process; its new descriptor.
    fn install_file(&mut self, file: Self::File) -> Option<u32>;
}

/// An open `/dev/binder`: one guest process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Proc(rb::ProcessId);

/// A guest thread of a [`Proc`], named by its thread id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Thread {
    pub proc: Proc,
    pub tid: i32,
}

/// The security context a context manager that asked for one receives with
/// each call, until the runtime knows the caller's.
pub const DEFAULT_SECURITY_CONTEXT: &str = "u:r:untrusted_app:s0";

/// The binder device.
pub struct Device<F> {
    state: Mutex<State<F>>,
    wake: Condvar,
    /// Called whenever readers may have new work, for `poll` and `epoll`.
    waker: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

/// A binder node identified by its owning process and local `ptr`.
type NodeKey = (rb::ProcessId, u64);

/// Shadow reference state for one handle held by a process.
#[derive(Clone, Copy, Debug)]
struct HandleRef {
    node: NodeKey,
    strong: u32,
    weak: u32,
}

/// Bookkeeping for one delivered parcel buffer until `BC_FREE_BUFFER`.
struct BufferRecord {
    broker_id: u64,
    handles: Vec<(u32, bool)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FreezeState {
    Thawed,
    /// Waiting for outstanding synchronous transactions to drain before
    /// settling into [`FreezeState::Frozen`].
    Freezing,
    Frozen,
}

impl FreezeState {
    fn blocks_new_calls(self) -> bool {
        !matches!(self, FreezeState::Thawed)
    }

    fn is_frozen(self) -> bool {
        matches!(self, FreezeState::Frozen)
    }
}

struct State<F> {
    broker: Broker<F>,
    procs: HashMap<rb::ProcessId, ProcState>,
    threads: HashMap<Thread, ThreadState<F>>,
    by_id: HashMap<rb::ThreadId, Thread>,
    /// Frames the broker wrote to a process's connection: the answers to
    /// the process frames this module sends, read right after each.
    answers: Vec<(rb::ProcessId, Answer)>,
    /// Current context manager process (owner of handle 0).
    context_manager: Option<rb::ProcessId>,
    /// Whether a known binder node accepts file descriptors.
    node_accepts_fds: HashMap<NodeKey, bool>,
    /// Sidecar metadata for parcels accepted by the broker and not yet
    /// delivered through `Action::ToThread`.
    pending_parcels: VecDeque<PendingParcel<F>>,
    /// Registered freeze notification watches across all processes.
    freeze_watches: Vec<FreezeWatch>,
    next_parcel_id: u64,
}

struct ProcState {
    pid: i32,
    /// The receive area, once mapped. The broker is greeted then, since the
    /// mapping's size is the receive limit.
    area: Option<Area>,
    max_threads: u32,
    context: Vec<u8>,
    /// It is the context manager and wants `BR_TRANSACTION_SEC_CTX`.
    wants_secctx: bool,
    /// Deliveries in the receive area, by their guest address, with the
    /// broker's buffer id and handle references held until `BC_FREE_BUFFER`.
    buffers: HashMap<u64, BufferRecord>,
    /// Shadow map from handles held by this process to their node and refcounts.
    handle_nodes: HashMap<u32, HandleRef>,
    freeze: FreezeState,
    sync_recv: bool,
    async_recv: bool,
    /// Active synchronous calls targeting this process (not yet replied/failed).
    sync_to: usize,
    /// Active synchronous calls sent by this process awaiting a reply.
    sync_from: usize,
    /// Process-wide local returns (`BR_FROZEN_BINDER`, etc.).
    proc_inbox: VecDeque<Return>,
}

impl ProcState {
    fn has_outstanding_sync(&self) -> bool {
        self.sync_to > 0 || self.sync_from > 0
    }
}

struct ThreadState<F> {
    id: rb::ThreadId,
    inbox: VecDeque<Inbound<F>>,
    /// Frames read from the broker, for `Wait`.
    read: u64,
    interrupted: bool,
    closed: bool,
    error: ExtendedError,
    /// Stack of target processes for active outgoing synchronous calls.
    sync_outgoing: Vec<rb::ProcessId>,
    /// Stack of `(caller_proc, call_flags)` for synchronous calls currently
    /// being handled by this thread.
    handling: Vec<(rb::ProcessId, u32)>,
}

struct PendingParcel<F> {
    id: u64,
    from_proc: rb::ProcessId,
    to_proc: rb::ProcessId,
    reply: bool,
    target_ptr: u64,
    sender_pid: i32,
    code: u32,
    flags: u32,
    data_len: usize,
    broker_offsets: Vec<u8>,
    non_broker_bytes: Vec<u8>,
    /// For each offset in `broker_offsets`, the `NodeKey` of a binder/handle
    /// object (`None` for `Object::Fd`).
    broker_obj_nodes: Vec<Option<NodeKey>>,
    sg: Option<SgPayload<F>>,
}

struct SgPayload<F> {
    full_offsets: Vec<u8>,
    buffers_size: u64,
    sg_data: Vec<u8>,
    fda_files: Vec<F>,
}

struct FreezeWatch {
    watcher: rb::ProcessId,
    handle: u32,
    cookie: u64,
    target: rb::ProcessId,
    sent: bool,
    last_sent_frozen: bool,
    pending_resend: bool,
    cleared: bool,
}

enum Answer {
    Status(i32),
    NodeInfo { status: i32, strong: u32, weak: u32 },
    Other,
}

struct Delivery<F> {
    reply: bool,
    buffer: u64,
    target: Node,
    code: u32,
    flags: u32,
    sender_pid: i32,
    sender_euid: u32,
    data: Vec<u8>,
    offsets: Vec<u8>,
    files: Vec<F>,
    sg: Option<SgPayload<F>>,
    held_handles: Vec<(u32, bool)>,
}

enum Inbound<F> {
    /// From the broker, counted for `Wait`.
    Frame(Item<F>),
    /// Made here.
    Local(Return),
}

enum Item<F> {
    Return(Return),
    SpawnLooper,
    Delivery(Delivery<F>),
    Ignore,
}

/// The receive area of a process, and what is taken in it.
struct Area {
    base: u64,
    len: usize,
    /// Offset to length.
    used: BTreeMap<usize, usize>,
}

impl Area {
    fn alloc(&mut self, len: usize) -> Option<u64> {
        let len = len.max(8).next_multiple_of(8);
        let mut at = 0;
        for (&start, &size) in &self.used {
            if start - at >= len {
                break;
            }
            at = start + size;
        }
        if at + len > self.len {
            return None;
        }
        self.used.insert(at, len);
        Some(self.base + at as u64)
    }

    fn free(&mut self, addr: u64) -> bool {
        addr.checked_sub(self.base)
            .and_then(|o| self.used.remove(&(o as usize)))
            .is_some()
    }
}

impl<F> Default for Device<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> Device<F> {
    pub fn new() -> Self {
        Device {
            state: Mutex::new(State {
                broker: Broker::new(),
                procs: HashMap::new(),
                threads: HashMap::new(),
                by_id: HashMap::new(),
                answers: Vec::new(),
                context_manager: None,
                node_accepts_fds: HashMap::new(),
                pending_parcels: VecDeque::new(),
                freeze_watches: Vec::new(),
                next_parcel_id: 1,
            }),
            wake: Condvar::new(),
            waker: OnceLock::new(),
        }
    }

    /// Sets what is called whenever a reader may have new work, so that a
    /// host can wake its `poll` and `epoll` waiters, which then ask
    /// [`Device::poll`]. It may be called with the device's lock held, so
    /// it must not call back into the device; only the first call counts.
    pub fn set_waker(&self, waker: impl Fn() + Send + Sync + 'static) {
        let _ = self.waker.set(Box::new(waker));
    }

    fn notify(&self) {
        self.wake.notify_all();
        if let Some(w) = self.waker.get() {
            w();
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<F>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A process opened the device. `context` is the security context a
    /// context manager is given for its calls.
    pub fn open(&self, pid: i32, euid: u32, context: &str) -> Proc {
        let mut st = self.lock();
        // Every guest process is in the runtime's own process, so each may
        // try to be the context manager; the first one is.
        let id = st.broker.connect(Peer { pid, euid }, true);
        st.procs.insert(
            id,
            ProcState {
                pid,
                area: None,
                max_threads: 0,
                context: context.as_bytes().to_vec(),
                wants_secctx: false,
                buffers: HashMap::new(),
                handle_nodes: HashMap::new(),
                freeze: FreezeState::Thawed,
                sync_recv: false,
                async_recv: false,
                sync_to: 0,
                sync_from: 0,
                proc_inbox: VecDeque::new(),
            },
        );
        Proc(id)
    }

    /// The process mapped its receive area: `len` bytes at guest address
    /// `base`, which the runtime has mapped and the device writes through
    /// [`Host::write`]. Once per process, as the driver allows.
    pub fn mmap(&self, proc: Proc, base: u64, len: usize) -> Result<(), Error> {
        let mut st = self.lock();
        let p = st.procs.get_mut(&proc.0).ok_or(Error::Invalid)?;
        if p.area.is_some() || len == 0 {
            return Err(Error::Invalid);
        }
        let len = len.min(MAX_RECEIVE_LIMIT as usize);
        p.area = Some(Area {
            base,
            len,
            used: BTreeMap::new(),
        });
        let max_threads = p.max_threads;
        let hello = ToBroker::Hello {
            version: VERSION,
            receive_limit: len as u32,
        };
        st.process_frame(proc.0, hello)?;
        st.process_frame(proc.0, ToBroker::SetMaxThreads(max_threads))?;
        Ok(())
    }

    /// The process closed the device, or died: the driver's release.
    pub fn close(&self, proc: Proc) {
        let mut st = self.lock();
        let mut out = Vec::new();
        st.broker.process_closed(proc.0, &mut out);
        st.apply(out, None);
        if st.context_manager == Some(proc.0) {
            st.context_manager = None;
        }
        st.node_accepts_fds.retain(|(owner, _), _| *owner != proc.0);
        st.pending_parcels.retain(|p| p.to_proc != proc.0);
        st.freeze_watches
            .retain(|w| w.watcher != proc.0 && w.target != proc.0);
        let gone: Vec<Thread> = st
            .threads
            .keys()
            .filter(|t| t.proc == proc)
            .copied()
            .collect();
        for t in gone {
            if let Some(ts) = st.threads.remove(&t) {
                st.by_id.remove(&ts.id);
                for target in ts.sync_outgoing {
                    if let Some(tp) = st.procs.get_mut(&target) {
                        tp.sync_to = tp.sync_to.saturating_sub(1);
                    }
                }
            }
        }
        st.procs.remove(&proc.0);
        drop(st);
        self.notify();
    }

    /// Wakes `thread` from a blocking read with `EINTR`, for a signal.
    pub fn interrupt(&self, thread: Thread) {
        if let Some(ts) = self.lock().threads.get_mut(&thread) {
            ts.interrupted = true;
        }
        self.notify();
    }

    /// Whether `thread` has something to read now, for `poll`. Like a
    /// looper under the driver, a polling thread takes work for its whole
    /// process, so the broker is told it reads.
    pub fn poll(&self, thread: Thread) -> Result<bool, Error> {
        let mut st = self.lock();
        st.ensure_thread(thread)?;
        let freeze = st.procs.get(&thread.proc.0).ok_or(Error::Invalid)?.freeze;
        if freeze.is_frozen() {
            return Ok(false);
        }
        st.drop_ignored(thread);
        if freeze == FreezeState::Thawed {
            st.offer_wait(thread)?;
            st.drop_ignored(thread);
        }
        let ready = st.has_deliverable_work(thread);
        drop(st);
        self.notify();
        Ok(ready)
    }

    /// An `ioctl` on the device from `thread`; `arg` is the guest address
    /// of its argument.
    pub fn ioctl<H: Host<File = F>>(
        &self,
        thread: Thread,
        host: &mut H,
        request: u32,
        arg: u64,
        nonblock: bool,
    ) -> Result<i64, Error> {
        let req = Ioctl::from_request(request)?;
        let mut buf = vec![0u8; req.arg_size()];
        if req != Ioctl::Version && req != Ioctl::ThreadExit {
            host.read(arg, &mut buf)?;
        }
        let u32_arg = || u32::from_le_bytes(buf[..4].try_into().unwrap());
        match req {
            Ioctl::WriteRead => {
                let mut bwr = WriteRead::decode(&buf);
                let result = self.write_read(thread, host, &mut bwr, nonblock);
                host.write(arg, &bwr.to_vec())?;
                result.map(|()| 0)
            }
            Ioctl::Version => {
                let v = Version {
                    protocol_version: BINDER_CURRENT_PROTOCOL_VERSION,
                };
                host.write(arg, &v.to_vec())?;
                Ok(0)
            }
            Ioctl::SetMaxThreads => {
                let max = u32_arg();
                let mut st = self.lock();
                let p = st.procs.get_mut(&thread.proc.0).ok_or(Error::Invalid)?;
                p.max_threads = max;
                if p.area.is_some() {
                    st.process_frame(thread.proc.0, ToBroker::SetMaxThreads(max))?;
                }
                Ok(0)
            }
            Ioctl::SetContextMgr | Ioctl::SetContextMgrExt => {
                let flags = if req == Ioctl::SetContextMgrExt {
                    FlatBinderObject::decode(&buf).flags
                } else {
                    0
                };
                let mut st = self.lock();
                if st
                    .procs
                    .get(&thread.proc.0)
                    .and_then(|p| p.area.as_ref())
                    .is_none()
                {
                    return Err(Error::Invalid);
                }
                match st.process_frame(thread.proc.0, ToBroker::SetContextManager { flags })? {
                    Answer::Status(0) => {}
                    Answer::Status(s) if s == -(anzu_abi::errno::EBUSY as i32) => {
                        return Err(Error::Busy);
                    }
                    Answer::Status(s) if s == -(anzu_abi::errno::EPERM as i32) => {
                        return Err(Error::Permission);
                    }
                    _ => return Err(Error::Invalid),
                }
                st.context_manager = Some(thread.proc.0);
                st.node_accepts_fds.insert(
                    (thread.proc.0, 0),
                    flags & FLAT_BINDER_FLAG_ACCEPTS_FDS != 0,
                );
                if let Some(p) = st.procs.get_mut(&thread.proc.0) {
                    p.wants_secctx = flags & FLAT_BINDER_FLAG_TXN_SECURITY_CTX != 0;
                }
                Ok(0)
            }
            Ioctl::ThreadExit => {
                self.thread_exit(thread);
                Ok(0)
            }
            Ioctl::GetNodeInfoForRef => {
                let mut info = NodeInfoForRef::decode(&buf);
                let mut st = self.lock();
                let frame = ToBroker::NodeInfoForRef {
                    handle: info.handle,
                };
                let Answer::NodeInfo {
                    status,
                    strong,
                    weak,
                } = st.process_frame(thread.proc.0, frame)?
                else {
                    return Err(Error::Invalid);
                };
                if status == -(anzu_abi::errno::EPERM as i32) {
                    return Err(Error::Permission);
                }
                if status != 0 {
                    return Err(Error::Invalid);
                }
                info.strong_count = strong;
                info.weak_count = weak;
                drop(st);
                host.write(arg, &info.to_vec())?;
                Ok(0)
            }
            Ioctl::GetNodeDebugInfo => {
                // The broker does not list nodes: report the end of the list.
                host.write(arg, &NodeDebugInfo::default().to_vec())?;
                Ok(0)
            }
            Ioctl::GetExtendedError => {
                let mut st = self.lock();
                st.ensure_thread(thread)?;
                let ts = st.threads.get_mut(&thread).ok_or(Error::Invalid)?;
                let e = std::mem::replace(
                    &mut ts.error,
                    ExtendedError {
                        id: 0,
                        command: BR_OK,
                        param: 0,
                    },
                );
                drop(st);
                host.write(arg, &e.to_vec())?;
                Ok(0)
            }
            Ioctl::EnableOnewaySpamDetection | Ioctl::SetIdleTimeout | Ioctl::SetIdlePriority => {
                Ok(0)
            }
            Ioctl::Freeze => {
                let info = FreezeInfo::decode(&buf);
                self.freeze(info).map(|()| 0)
            }
            Ioctl::GetFrozenInfo => {
                let mut info = FrozenStatusInfo::decode(&buf);
                let st = self.lock();
                let target = st.proc_by_pid(info.pid as i32).ok_or(Error::Invalid)?;
                let p = &st.procs[&target];
                info.sync_recv = u32::from(p.sync_recv);
                info.async_recv = u32::from(p.async_recv);
                drop(st);
                host.write(arg, &info.to_vec())?;
                Ok(0)
            }
        }
    }

    fn freeze(&self, info: FreezeInfo) -> Result<(), Error> {
        let mut st = self.lock();
        let target = st.proc_by_pid(info.pid as i32).ok_or(Error::Invalid)?;

        if info.enable == 0 {
            let was_frozen = {
                let p = st.procs.get_mut(&target).ok_or(Error::Invalid)?;
                let prev = p.freeze.is_frozen();
                p.freeze = FreezeState::Thawed;
                p.sync_recv = false;
                p.async_recv = false;
                prev
            };
            if was_frozen {
                st.notify_freeze_watchers(target, false);
            }
            drop(st);
            self.notify();
            return Ok(());
        }

        // Freeze request (`enable != 0`).
        match st.procs.get(&target).ok_or(Error::Invalid)?.freeze {
            FreezeState::Frozen => return Ok(()),
            FreezeState::Freezing => return Err(Error::Again),
            FreezeState::Thawed => {}
        }

        {
            let p = st.procs.get_mut(&target).ok_or(Error::Invalid)?;
            p.freeze = FreezeState::Freezing;
            p.sync_recv = false;
            p.async_recv = false;
        }

        let deadline = if info.timeout_ms == 0 {
            None
        } else {
            Some(Instant::now() + Duration::from_millis(u64::from(info.timeout_ms)))
        };

        loop {
            let Some(p) = st.procs.get(&target) else {
                return Err(Error::Invalid);
            };
            if !p.has_outstanding_sync() {
                if let Some(p) = st.procs.get_mut(&target) {
                    p.freeze = FreezeState::Frozen;
                }
                st.notify_freeze_watchers(target, true);
                drop(st);
                self.notify();
                return Ok(());
            }

            let Some(dl) = deadline else {
                if let Some(p) = st.procs.get_mut(&target) {
                    p.freeze = FreezeState::Thawed;
                    p.sync_recv = false;
                    p.async_recv = false;
                }
                drop(st);
                self.notify();
                return Err(Error::Again);
            };

            let now = Instant::now();
            if now >= dl {
                if let Some(p) = st.procs.get_mut(&target) {
                    p.freeze = FreezeState::Thawed;
                    p.sync_recv = false;
                    p.async_recv = false;
                }
                drop(st);
                self.notify();
                return Err(Error::Again);
            }

            let (guard, timeout) = self
                .wake
                .wait_timeout(st, dl - now)
                .unwrap_or_else(|e| e.into_inner());
            st = guard;
            if timeout.timed_out()
                && st
                    .procs
                    .get(&target)
                    .is_some_and(ProcState::has_outstanding_sync)
            {
                if let Some(p) = st.procs.get_mut(&target) {
                    p.freeze = FreezeState::Thawed;
                    p.sync_recv = false;
                    p.async_recv = false;
                }
                drop(st);
                self.notify();
                return Err(Error::Again);
            }
        }
    }

    /// `BINDER_THREAD_EXIT`.
    pub fn thread_exit(&self, thread: Thread) {
        let mut st = self.lock();
        if let Some(ts) = st.threads.remove(&thread) {
            st.by_id.remove(&ts.id);
            let outgoing = ts.sync_outgoing;
            let mut out = Vec::new();
            st.broker.thread_closed(ts.id, &mut out);
            st.apply(out, None);
            for target in outgoing {
                if let Some(fp) = st.procs.get_mut(&thread.proc.0) {
                    fp.sync_from = fp.sync_from.saturating_sub(1);
                }
                if let Some(tp) = st.procs.get_mut(&target) {
                    tp.sync_to = tp.sync_to.saturating_sub(1);
                }
            }
        }
        drop(st);
        self.notify();
    }

    /// `BINDER_WRITE_READ`. `bwr` is updated in place, also when an error
    /// is returned, as the driver copies it back either way.
    pub fn write_read<H: Host<File = F>>(
        &self,
        thread: Thread,
        host: &mut H,
        bwr: &mut WriteRead,
        nonblock: bool,
    ) -> Result<(), Error> {
        let mut st = self.lock();
        if st
            .procs
            .get(&thread.proc.0)
            .and_then(|p| p.area.as_ref())
            .is_none()
        {
            return Err(Error::Invalid);
        }
        st.ensure_thread(thread)?;

        if bwr.write_size > bwr.write_consumed {
            let len = usize::try_from(bwr.write_size).map_err(|_| Error::Fault)?;
            let mut buf = vec![0u8; len];
            host.read(bwr.write_buffer, &mut buf)?;
            let mut cursor = WriteCursor::new(&buf, bwr.write_consumed)?;
            let result = loop {
                match cursor.next_command() {
                    None => break Ok(()),
                    Some(Err(e)) => break Err(e),
                    Some(Ok(cmd)) => match st.command(thread, host, cmd) {
                        Ok(()) => cursor.commit(),
                        Err(e) => break Err(e),
                    },
                }
            };
            bwr.write_consumed = cursor.consumed();
            self.notify();
            result?;
        }

        if bwr.read_size > bwr.read_consumed {
            let len = usize::try_from(bwr.read_size).map_err(|_| Error::Fault)?;
            let mut buf = vec![0u8; len];
            let start = usize::try_from(bwr.read_consumed).map_err(|_| Error::Fault)?;
            if start > 0 {
                host.read(bwr.read_buffer, &mut buf[..start.min(len)])?;
            }
            loop {
                let freeze = st
                    .procs
                    .get(&thread.proc.0)
                    .map(|p| p.freeze)
                    .ok_or(Error::Invalid)?;
                if !freeze.is_frozen() {
                    let mut rb = ReadBuffer::new(&mut buf, bwr.read_consumed)?;
                    let wrote = st.fill(thread, host, &mut rb)?;
                    if wrote {
                        let end = rb.consumed() as usize;
                        host.write(bwr.read_buffer, &buf[..end])?;
                        bwr.read_consumed = end as u64;
                        break;
                    }
                    if freeze == FreezeState::Thawed {
                        st.offer_wait(thread)?;
                        self.notify();
                        if st.has_deliverable_work(thread) {
                            continue;
                        }
                    }
                }
                let ts = st.threads.get_mut(&thread).ok_or(Error::Invalid)?;
                if nonblock || std::mem::take(&mut ts.interrupted) {
                    // The broker keeps Wait active until delivery. Its ExitLooper
                    // withdraws that offer without clearing looper membership.
                    if !ts.closed {
                        st.thread_frame(thread, ToBroker::ExitLooper, Vec::new())?;
                    }
                    return Err(if nonblock {
                        Error::Again
                    } else {
                        Error::Interrupted
                    });
                }
                st = self.wake.wait(st).unwrap_or_else(|e| e.into_inner());
            }
        }
        Ok(())
    }
}

impl<F> State<F> {
    fn proc_by_pid(&self, pid: i32) -> Option<rb::ProcessId> {
        self.procs
            .iter()
            .find_map(|(&id, p)| (p.pid == pid).then_some(id))
    }

    fn resolve_handle(&self, proc: rb::ProcessId, handle: u32) -> Option<NodeKey> {
        if handle == 0 {
            return self.context_manager.map(|cm| (cm, 0));
        }
        self.procs
            .get(&proc)
            .and_then(|p| p.handle_nodes.get(&handle).map(|r| r.node))
    }

    fn resolve_strong_handle(&self, proc: rb::ProcessId, handle: u32) -> Option<NodeKey> {
        if handle == 0 {
            return self.context_manager.map(|cm| (cm, 0));
        }
        self.procs
            .get(&proc)
            .and_then(|p| p.handle_nodes.get(&handle))
            .filter(|r| r.strong > 0)
            .map(|r| r.node)
    }

    fn update_handle_count(
        &mut self,
        proc: rb::ProcessId,
        handle: u32,
        increment: bool,
        strong: bool,
    ) {
        if increment && handle == 0 {
            if let Some(cm) = self.context_manager
                && cm != proc
                && let Some(p) = self.procs.get_mut(&proc)
            {
                let key = (cm, 0);
                match p.handle_nodes.get_mut(&0) {
                    Some(entry) if entry.node == key => {
                        if strong {
                            entry.strong = entry.strong.saturating_add(1);
                        } else {
                            entry.weak = entry.weak.saturating_add(1);
                        }
                    }
                    None => {
                        p.handle_nodes.insert(
                            0,
                            HandleRef {
                                node: key,
                                strong: u32::from(strong),
                                weak: u32::from(!strong),
                            },
                        );
                    }
                    Some(_) => {}
                }
            }
            return;
        }
        let mut removed = false;
        if let Some(p) = self.procs.get_mut(&proc)
            && let Some(entry) = p.handle_nodes.get_mut(&handle)
        {
            if strong && entry.strong == 0 {
                return;
            }
            if increment {
                if strong {
                    entry.strong = entry.strong.saturating_add(1);
                } else {
                    entry.weak = entry.weak.saturating_add(1);
                }
            } else {
                if strong {
                    entry.strong = entry.strong.saturating_sub(1);
                } else {
                    entry.weak = entry.weak.saturating_sub(1);
                }
                if entry.strong == 0 && entry.weak == 0 {
                    p.handle_nodes.remove(&handle);
                    removed = true;
                }
            }
        }
        if removed {
            self.freeze_watches
                .retain(|w| !(w.watcher == proc && w.handle == handle));
        }
    }

    fn release_buffer_handles(&mut self, proc: rb::ProcessId, handles: &[(u32, bool)]) {
        for &(handle, strong) in handles {
            self.update_handle_count(proc, handle, false, strong);
        }
    }

    fn has_deliverable_work(&self, thread: Thread) -> bool {
        let Some(p) = self.procs.get(&thread.proc.0) else {
            return false;
        };
        if p.freeze.is_frozen() {
            return false;
        }
        if !p.proc_inbox.is_empty() {
            return true;
        }
        let Some(ts) = self.threads.get(&thread) else {
            return false;
        };
        if p.freeze == FreezeState::Freezing {
            ts.inbox.iter().any(is_allowed_while_freezing)
        } else {
            !ts.inbox.is_empty()
        }
    }

    fn process_frame(&mut self, proc: rb::ProcessId, frame: ToBroker<'_>) -> Result<Answer, Error> {
        let mut out = Vec::new();
        self.broker
            .process_frame(proc, frame, &mut out)
            .map_err(|_| Error::Invalid)?;
        self.apply(out, None);
        let mut answer = Answer::Other;
        self.answers.retain_mut(|(p, a)| {
            if *p == proc {
                answer = std::mem::replace(a, Answer::Other);
                false
            } else {
                true
            }
        });
        Ok(answer)
    }

    fn thread_frame(
        &mut self,
        thread: Thread,
        frame: ToBroker<'_>,
        files: Vec<F>,
    ) -> Result<(), Error> {
        let id = self.threads.get(&thread).ok_or(Error::Invalid)?.id;
        let mut out = Vec::new();
        let r = self.broker.thread_frame(id, frame, files, &mut out);
        self.apply(out, None);
        r.map_err(|_| Error::Invalid)
    }

    fn ensure_thread(&mut self, thread: Thread) -> Result<(), Error> {
        if self.threads.contains_key(&thread) {
            return Ok(());
        }
        let mut out = Vec::new();
        let id = self
            .broker
            .process_frame(thread.proc.0, ToBroker::AddThread, &mut out)
            .map_err(|_| Error::Invalid)?
            .ok_or(Error::Invalid)?;
        self.threads.insert(
            thread,
            ThreadState {
                id,
                inbox: VecDeque::new(),
                read: 0,
                interrupted: false,
                closed: false,
                error: ExtendedError {
                    id: 0,
                    command: BR_OK,
                    param: 0,
                },
                sync_outgoing: Vec::new(),
                handling: Vec::new(),
            },
        );
        self.by_id.insert(id, thread);
        self.apply(out, None);
        Ok(())
    }

    /// Tells the broker the thread reads with nothing in hand, so that work
    /// for its process may come to it.
    /// Takes the work for `thread` that returns nothing, so that `poll`
    /// says readable only when a read returns something, as on Linux.
    fn drop_ignored(&mut self, thread: Thread) {
        if let Some(ts) = self.threads.get_mut(&thread) {
            let before = ts.inbox.len();
            ts.inbox
                .retain(|i| !matches!(i, Inbound::Frame(Item::Ignore)));
            ts.read += (before - ts.inbox.len()) as u64;
        }
    }

    fn offer_wait(&mut self, thread: Thread) -> Result<(), Error> {
        let ts = self.threads.get(&thread).ok_or(Error::Invalid)?;
        if ts.closed {
            return Ok(());
        }
        let consumed = ts.read;
        self.thread_frame(thread, ToBroker::Wait { consumed }, Vec::new())
    }

    /// Carries out what the broker decided. If `pending_frozen_for` is set,
    /// `TransactionComplete` sent to that thread is rewritten to
    /// `BR_TRANSACTION_PENDING_FROZEN`.
    fn apply(&mut self, out: Vec<Action<F>>, pending_frozen_for: Option<rb::ThreadId>) {
        for action in out {
            match action {
                Action::ToProcess { process, frames } => {
                    for (header, body) in frames_of(&frames) {
                        let answer = match FromBroker::decode(header, body) {
                            Ok(FromBroker::Status(s)) => Answer::Status(s),
                            Ok(FromBroker::NodeInfo {
                                status,
                                strong,
                                weak,
                            }) => Answer::NodeInfo {
                                status,
                                strong,
                                weak,
                            },
                            _ => Answer::Other,
                        };
                        self.answers.push((process, answer));
                    }
                }
                Action::ToThread {
                    thread,
                    frames,
                    descriptors,
                    ..
                } => {
                    let Some(key) = self.by_id.get(&thread).copied() else {
                        continue;
                    };
                    let mut files = Some(descriptors);
                    for (header, body) in frames_of(&frames) {
                        let Ok(frame) = FromBroker::decode(header, body) else {
                            if let Some(ts) = self.threads.get_mut(&key) {
                                ts.inbox.push_back(Inbound::Frame(Item::Ignore));
                            }
                            continue;
                        };
                        let mut item = item_of(frame, &mut files);
                        if pending_frozen_for == Some(thread)
                            && matches!(item, Item::Return(Return::TransactionComplete))
                        {
                            item = Item::Return(Return::TransactionPendingFrozen);
                        }

                        match &mut item {
                            Item::Delivery(d) => {
                                let matched = self.take_matching_parcel(key.proc.0, d);
                                if let Some(meta) = matched {
                                    // Record handle -> NodeKey and refcounts for every translated handle.
                                    d.held_handles = self.record_received_handles(
                                        key.proc.0,
                                        &d.data,
                                        &d.offsets,
                                        &meta.broker_obj_nodes,
                                    );
                                    if let Some(sg) = meta.sg {
                                        d.sg = Some(sg);
                                    }
                                    if !d.reply
                                        && d.flags & TF_ONE_WAY == 0
                                        && let Some(ts) = self.threads.get_mut(&key)
                                    {
                                        ts.handling.push((meta.from_proc, d.flags));
                                    }
                                } else if !d.reply
                                    && d.flags & TF_ONE_WAY == 0
                                    && let Some(caller_proc) = self.proc_by_pid(d.sender_pid)
                                    && let Some(ts) = self.threads.get_mut(&key)
                                {
                                    ts.handling.push((caller_proc, d.flags));
                                }

                                if d.reply {
                                    self.finish_sync_call(key);
                                }
                            }
                            Item::Return(Return::DeadReply | Return::FailedReply) => {
                                self.finish_sync_call(key);
                            }
                            _ => {}
                        }

                        if let Some(ts) = self.threads.get_mut(&key) {
                            ts.inbox.push_back(Inbound::Frame(item));
                        }
                    }
                }
                Action::CloseThread(thread) => {
                    if let Some(key) = self.by_id.remove(&thread)
                        && let Some(ts) = self.threads.get_mut(&key)
                    {
                        ts.closed = true;
                    }
                }
            }
        }
    }

    fn finish_sync_call(&mut self, caller: Thread) {
        let target = self
            .threads
            .get_mut(&caller)
            .and_then(|ts| ts.sync_outgoing.pop());
        if let Some(target) = target {
            if let Some(fp) = self.procs.get_mut(&caller.proc.0) {
                fp.sync_from = fp.sync_from.saturating_sub(1);
            }
            if let Some(tp) = self.procs.get_mut(&target) {
                tp.sync_to = tp.sync_to.saturating_sub(1);
            }
        }
    }

    fn take_matching_parcel(
        &mut self,
        to_proc: rb::ProcessId,
        d: &Delivery<F>,
    ) -> Option<PendingParcel<F>> {
        let non_broker = extract_non_broker_bytes(&d.data, &d.offsets);
        let pos = self.pending_parcels.iter().position(|p| {
            p.to_proc == to_proc
                && p.reply == d.reply
                && p.target_ptr == d.target.ptr
                && p.sender_pid == d.sender_pid
                && p.code == d.code
                && p.flags == d.flags
                && p.data_len == d.data.len()
                && p.broker_offsets == d.offsets
                && p.non_broker_bytes == non_broker
        })?;
        self.pending_parcels.remove(pos)
    }

    fn record_received_handles(
        &mut self,
        to_proc: rb::ProcessId,
        data: &[u8],
        broker_offsets: &[u8],
        obj_nodes: &[Option<NodeKey>],
    ) -> Vec<(u32, bool)> {
        let Ok(located) = walk(data, broker_offsets, 0) else {
            return Vec::new();
        };
        let Some(p) = self.procs.get_mut(&to_proc) else {
            return Vec::new();
        };
        let mut held = Vec::new();
        for (loc, node) in located.iter().zip(obj_nodes.iter()) {
            if let (Object::Handle { weak, handle, .. }, Some(key)) = (loc.object, *node) {
                let strong = !weak;
                let entry = p.handle_nodes.entry(handle).or_insert(HandleRef {
                    node: key,
                    strong: 0,
                    weak: 0,
                });
                entry.node = key;
                if strong {
                    entry.strong = entry.strong.saturating_add(1);
                } else {
                    entry.weak = entry.weak.saturating_add(1);
                }
                held.push((handle, strong));
            }
        }
        held
    }

    fn notify_freeze_watchers(&mut self, target: rb::ProcessId, is_frozen: bool) {
        let mut notifications: Vec<(rb::ProcessId, FrozenStateInfo)> = Vec::new();
        for w in &mut self.freeze_watches {
            if w.target != target || w.cleared {
                continue;
            }
            if w.sent {
                w.pending_resend = true;
            } else if w.last_sent_frozen != is_frozen {
                w.sent = true;
                w.last_sent_frozen = is_frozen;
                notifications.push((
                    w.watcher,
                    FrozenStateInfo {
                        cookie: w.cookie,
                        is_frozen: u32::from(is_frozen),
                        reserved: 0,
                    },
                ));
            }
        }
        for (watcher, info) in notifications {
            if let Some(p) = self.procs.get_mut(&watcher) {
                p.proc_inbox.push_back(Return::FrozenBinder(info));
            }
        }
    }

    fn fail(&mut self, thread: Thread, command: u32, errno: i64) {
        if let Some(ts) = self.threads.get_mut(&thread) {
            ts.error = ExtendedError {
                id: 0,
                command,
                param: -(errno as i32),
            };
            ts.inbox.push_back(Inbound::Local(Return::FailedReply));
        }
    }

    /// Carries out one command of a write.
    fn command<H: Host<File = F>>(
        &mut self,
        thread: Thread,
        host: &mut H,
        cmd: Command,
    ) -> Result<(), Error> {
        let proc = thread.proc.0;
        let node = |p: PtrCookie| Node {
            ptr: p.ptr,
            cookie: p.cookie,
        };
        let frame = match cmd {
            Command::Transaction(tr) => return self.transact(thread, host, tr, 0, false),
            Command::Reply(tr) => return self.transact(thread, host, tr, 0, true),
            Command::TransactionSg(sg) => {
                return self.transact(thread, host, sg.transaction_data, sg.buffers_size, false);
            }
            Command::ReplySg(sg) => {
                return self.transact(thread, host, sg.transaction_data, sg.buffers_size, true);
            }
            Command::FreeBuffer(addr) => {
                let p = self.procs.get_mut(&proc).ok_or(Error::Invalid)?;
                let rec = p.buffers.remove(&addr);
                if let Some(area) = p.area.as_mut() {
                    area.free(addr);
                }
                match rec {
                    // An address the process was not given is passed over, as the driver does.
                    None => return Ok(()),
                    Some(rec) => {
                        self.release_buffer_handles(proc, &rec.handles);
                        if rec.broker_id == NOTHING_TO_RETURN {
                            return Ok(());
                        }
                        ToBroker::FreeBuffer(rec.broker_id)
                    }
                }
            }
            Command::IncRefs(h) => {
                self.update_handle_count(proc, h, true, false);
                ToBroker::IncRefs(h)
            }
            Command::Acquire(h) => {
                self.update_handle_count(proc, h, true, true);
                ToBroker::Acquire(h)
            }
            Command::Release(h) => {
                self.update_handle_count(proc, h, false, true);
                ToBroker::Release(h)
            }
            Command::DecRefs(h) => {
                self.update_handle_count(proc, h, false, false);
                ToBroker::DecRefs(h)
            }
            Command::IncRefsDone(p) => ToBroker::IncRefsDone(node(p)),
            Command::AcquireDone(p) => ToBroker::AcquireDone(node(p)),
            Command::RegisterLooper => ToBroker::RegisterLooper,
            Command::EnterLooper => ToBroker::EnterLooper,
            Command::ExitLooper => ToBroker::ExitLooper,
            Command::RequestDeathNotification(hc) => ToBroker::RequestDeathNotification {
                handle: hc.handle,
                cookie: hc.cookie,
            },
            Command::ClearDeathNotification(hc) => ToBroker::ClearDeathNotification {
                handle: hc.handle,
                cookie: hc.cookie,
            },
            Command::DeadBinderDone(cookie) => ToBroker::DeadBinderDone { cookie },
            Command::RequestFreezeNotification(hc) => {
                self.request_freeze_notification(thread, hc);
                return Ok(());
            }
            Command::ClearFreezeNotification(hc) => {
                self.clear_freeze_notification(thread, hc);
                return Ok(());
            }
            Command::FreezeNotificationDone(cookie) => {
                self.freeze_notification_done(thread, cookie);
                return Ok(());
            }
        };
        self.thread_frame(thread, frame, Vec::new())
    }

    fn request_freeze_notification(&mut self, thread: Thread, hc: HandleCookie) {
        let watcher = thread.proc.0;
        let Some((target, _)) = self.resolve_handle(watcher, hc.handle) else {
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.inbox.push_back(Inbound::Local(Return::Error(
                    -(anzu_abi::errno::EINVAL as i32),
                )));
            }
            return;
        };
        let Some(tp) = self.procs.get(&target) else {
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.inbox.push_back(Inbound::Local(Return::Error(
                    -(anzu_abi::errno::EINVAL as i32),
                )));
            }
            return;
        };
        if self
            .freeze_watches
            .iter()
            .any(|w| w.watcher == watcher && w.handle == hc.handle && w.cookie == hc.cookie)
        {
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.inbox.push_back(Inbound::Local(Return::Error(
                    -(anzu_abi::errno::EINVAL as i32),
                )));
            }
            return;
        }
        let is_frozen = tp.freeze.is_frozen();
        self.freeze_watches.push(FreezeWatch {
            watcher,
            handle: hc.handle,
            cookie: hc.cookie,
            target,
            sent: true,
            last_sent_frozen: is_frozen,
            pending_resend: false,
            cleared: false,
        });
        if let Some(ts) = self.threads.get_mut(&thread) {
            ts.inbox
                .push_back(Inbound::Local(Return::FrozenBinder(FrozenStateInfo {
                    cookie: hc.cookie,
                    is_frozen: u32::from(is_frozen),
                    reserved: 0,
                })));
        }
    }

    fn clear_freeze_notification(&mut self, thread: Thread, hc: HandleCookie) {
        let watcher = thread.proc.0;
        let Some(idx) = self
            .freeze_watches
            .iter()
            .position(|w| w.watcher == watcher && w.handle == hc.handle && w.cookie == hc.cookie)
        else {
            return;
        };
        if !self.freeze_watches[idx].sent {
            self.freeze_watches.remove(idx);
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.inbox
                    .push_back(Inbound::Local(Return::ClearFreezeNotificationDone(
                        hc.cookie,
                    )));
            }
        } else {
            self.freeze_watches[idx].cleared = true;
        }
    }

    fn freeze_notification_done(&mut self, thread: Thread, cookie: u64) {
        let watcher = thread.proc.0;
        let Some(idx) = self
            .freeze_watches
            .iter()
            .position(|w| w.watcher == watcher && w.cookie == cookie && w.sent)
        else {
            return;
        };
        self.freeze_watches[idx].sent = false;
        if self.freeze_watches[idx].cleared {
            self.freeze_watches.remove(idx);
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.inbox
                    .push_back(Inbound::Local(Return::ClearFreezeNotificationDone(cookie)));
            }
            return;
        }
        if self.freeze_watches[idx].pending_resend {
            self.freeze_watches[idx].pending_resend = false;
            let target = self.freeze_watches[idx].target;
            let now_frozen = self
                .procs
                .get(&target)
                .is_some_and(|p| p.freeze.is_frozen());
            if now_frozen != self.freeze_watches[idx].last_sent_frozen {
                self.freeze_watches[idx].sent = true;
                self.freeze_watches[idx].last_sent_frozen = now_frozen;
                if let Some(ts) = self.threads.get_mut(&thread) {
                    ts.inbox
                        .push_back(Inbound::Local(Return::FrozenBinder(FrozenStateInfo {
                            cookie,
                            is_frozen: u32::from(now_frozen),
                            reserved: 0,
                        })));
                }
            }
        }
    }

    fn transact<H: Host<File = F>>(
        &mut self,
        thread: Thread,
        host: &mut H,
        tr: TransactionData,
        buffers_size: u64,
        reply: bool,
    ) -> Result<(), Error> {
        let command = if reply {
            if buffers_size > 0 {
                BC_REPLY_SG
            } else {
                BC_REPLY
            }
        } else if buffers_size > 0 {
            BC_TRANSACTION_SG
        } else {
            BC_TRANSACTION
        };
        let (Ok(data_len), Ok(offsets_len)) =
            (u32::try_from(tr.data_size), u32::try_from(tr.offsets_size))
        else {
            self.fail(thread, command, anzu_abi::errno::EINVAL);
            return Ok(());
        };
        let mut data = vec![0u8; data_len as usize];
        let mut offsets = vec![0u8; offsets_len as usize];
        if host.read(tr.buffer, &mut data).is_err() || host.read(tr.offsets, &mut offsets).is_err()
        {
            self.fail(thread, command, anzu_abi::errno::EFAULT);
            return Ok(());
        }
        let objects = match walk(&data, &offsets, buffers_size) {
            Ok(objects) => objects,
            Err(e) => {
                self.fail(thread, command, e.errno());
                return Ok(());
            }
        };

        let from_proc = thread.proc.0;
        let oneway = !reply && (tr.flags & TF_ONE_WAY != 0);

        // Determine target process and whether the target accepts fds.
        let (target_proc, target_ptr, target_accepts_fds) = if reply {
            match self
                .threads
                .get(&thread)
                .and_then(|ts| ts.handling.last().copied())
            {
                Some((caller_proc, call_flags)) => {
                    (Some(caller_proc), 0, call_flags & TF_ACCEPT_FDS != 0)
                }
                None => (None, 0, false),
            }
        } else {
            match self.resolve_strong_handle(from_proc, tr.handle()) {
                Some(key) => {
                    let accepts = self.node_accepts_fds.get(&key).copied().unwrap_or(false);
                    (Some(key.0), key.1, accepts)
                }
                None => (None, 0, false),
            }
        };

        // Check target freeze state for non-reply transactions.
        let target_frozen = if !reply {
            target_proc
                .and_then(|tp| self.procs.get(&tp))
                .is_some_and(|p| p.freeze.blocks_new_calls())
        } else {
            false
        };

        if target_frozen && !oneway {
            if let Some(tp) = target_proc
                && let Some(p) = self.procs.get_mut(&tp)
            {
                p.sync_recv = true;
            }
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.error = ExtendedError {
                    id: 0,
                    command: BR_FROZEN_REPLY,
                    param: -(anzu_abi::errno::EAGAIN as i32),
                };
                ts.inbox.push_back(Inbound::Local(Return::FrozenReply));
            }
            return Ok(());
        }

        // Gather scatter-gather buffers and FDA file descriptors if present.
        let has_sg = objects
            .iter()
            .any(|o| matches!(o.object, Object::Buffer { .. } | Object::FdArray { .. }));

        let sg_payload = if has_sg {
            if buffers_size > u64::from(MAX_RECEIVE_LIMIT) {
                self.fail(thread, command, anzu_abi::errno::ENOSPC);
                return Ok(());
            }
            let used_sg = objects
                .iter()
                .filter_map(|o| match o.object {
                    Object::Buffer { length, .. } => {
                        let start = o.sg_offset?;
                        let len = usize::try_from(length).ok()?;
                        start.checked_add(len.next_multiple_of(8))
                    }
                    _ => None,
                })
                .max()
                .unwrap_or(0);
            let mut sg_data = vec![0u8; used_sg];
            for o in &objects {
                if let Object::Buffer { buffer, length, .. } = o.object {
                    let len = usize::try_from(length).map_err(|_| Error::Invalid)?;
                    if len > 0 {
                        let start = o.sg_offset.ok_or(Error::Invalid)?;
                        if host.read(buffer, &mut sg_data[start..start + len]).is_err() {
                            self.fail(thread, command, anzu_abi::errno::EFAULT);
                            return Ok(());
                        }
                    }
                }
            }
            let mut fda_files = Vec::new();
            for o in &objects {
                if let Object::FdArray {
                    num_fds,
                    parent,
                    parent_offset,
                } = o.object
                {
                    if num_fds > 0 && !target_accepts_fds {
                        self.fail(thread, command, anzu_abi::errno::EPERM);
                        return Ok(());
                    }
                    let parent_sg = objects[parent as usize].sg_offset.ok_or(Error::Invalid)?;
                    let base = parent_sg + parent_offset as usize;
                    for k in 0..num_fds as usize {
                        let at = base + k * 4;
                        let fd = u32::from_le_bytes(sg_data[at..at + 4].try_into().unwrap());
                        match host.take_file(fd) {
                            Some(f) => fda_files.push(f),
                            None => {
                                self.fail(thread, command, anzu_abi::errno::EBADF);
                                return Ok(());
                            }
                        }
                    }
                }
            }
            Some(SgPayload {
                full_offsets: offsets.clone(),
                buffers_size,
                sg_data,
                fda_files,
            })
        } else {
            None
        };

        // Partition objects into broker-visible (`BINDER`, `HANDLE`, `FD`) and SG.
        let mut broker_files = Vec::new();
        let mut broker_offsets = Vec::new();
        let mut broker_obj_nodes = Vec::new();
        for o in &objects {
            match o.object {
                Object::Binder { ptr, flags, .. } => {
                    let key = (from_proc, ptr);
                    self.node_accepts_fds
                        .entry(key)
                        .or_insert(flags & FLAT_BINDER_FLAG_ACCEPTS_FDS != 0);
                    broker_offsets.extend_from_slice(&(o.offset as u64).to_le_bytes());
                    broker_obj_nodes.push(Some(key));
                }
                Object::Handle { handle, .. } => {
                    let key = self.resolve_handle(from_proc, handle);
                    broker_offsets.extend_from_slice(&(o.offset as u64).to_le_bytes());
                    broker_obj_nodes.push(key);
                }
                Object::Fd { fd, .. } => {
                    match host.take_file(fd) {
                        Some(f) => broker_files.push(f),
                        None => {
                            self.fail(thread, command, anzu_abi::errno::EBADF);
                            return Ok(());
                        }
                    }
                    broker_offsets.extend_from_slice(&(o.offset as u64).to_le_bytes());
                    broker_obj_nodes.push(None);
                }
                Object::Buffer { .. } | Object::FdArray { .. } => {}
            }
        }

        let mut flags = tr.flags;
        // Even an empty reply ends a read on the replier. Let the broker
        // order its completion and decide whether to request another looper.
        if reply {
            flags |= REPLY_WANTS_COMPLETE;
        }

        // Push sidecar metadata before invoking the broker so `apply` can
        // immediately pair it with a synchronous delivery.
        let parcel_id = if let Some(to_proc) = target_proc {
            let id = self.next_parcel_id;
            self.next_parcel_id += 1;
            // Oneway deliveries carry pid zero and may overtake work for a different node.
            let sender_pid = if reply || oneway {
                0
            } else {
                self.procs.get(&from_proc).map_or(0, |p| p.pid)
            };
            let delivered_flags = if reply {
                flags & !REPLY_WANTS_COMPLETE
            } else {
                flags
            };
            let non_broker_bytes = extract_non_broker_bytes(&data, &broker_offsets);
            self.pending_parcels.push_back(PendingParcel {
                id,
                from_proc,
                to_proc,
                reply,
                target_ptr,
                sender_pid,
                code: tr.code,
                flags: delivered_flags,
                data_len: data.len(),
                broker_offsets: broker_offsets.clone(),
                non_broker_bytes,
                broker_obj_nodes,
                sg: sg_payload,
            });
            Some(id)
        } else {
            None
        };

        let outgoing = Outgoing {
            handle: tr.handle(),
            code: tr.code,
            flags,
            data: &data,
            offsets: Offsets::from_le_bytes(&broker_offsets).ok_or(Error::Invalid)?,
            fd_count: broker_files.len() as u16,
        };
        let frame = if reply {
            ToBroker::Reply(outgoing)
        } else {
            ToBroker::Transaction(outgoing)
        };

        let thread_id = self.threads.get(&thread).ok_or(Error::Invalid)?.id;
        let mut out = Vec::new();
        let broker_res = self
            .broker
            .thread_frame(thread_id, frame, broker_files, &mut out);

        let rejected = action_rejects_thread(&out, thread_id);

        if rejected {
            if let Some(id) = parcel_id {
                self.pending_parcels.retain(|p| p.id != id);
            }
        } else if reply {
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.handling.pop();
            }
        } else if oneway {
            if target_frozen
                && let Some(tp) = target_proc
                && let Some(p) = self.procs.get_mut(&tp)
            {
                p.async_recv = true;
            }
        } else if let Some(tp) = target_proc {
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.sync_outgoing.push(tp);
            }
            if let Some(fp) = self.procs.get_mut(&from_proc) {
                fp.sync_from += 1;
            }
            if let Some(p) = self.procs.get_mut(&tp) {
                p.sync_to += 1;
            }
        }

        let pending_frozen_for = if !rejected && oneway && target_frozen {
            Some(thread_id)
        } else {
            None
        };

        self.apply(out, pending_frozen_for);
        broker_res.map_err(|_| Error::Invalid)?;

        Ok(())
    }

    /// Moves what waits for the thread into its read buffer; whether
    /// anything beyond the leading `BR_NOOP` was written.
    fn fill<H: Host<File = F>>(
        &mut self,
        thread: Thread,
        host: &mut H,
        rb: &mut ReadBuffer<'_>,
    ) -> Result<bool, Error> {
        let start = rb.consumed();
        let mut spawn = false;
        let freeze = self
            .procs
            .get(&thread.proc.0)
            .map(|p| p.freeze)
            .ok_or(Error::Invalid)?;
        if freeze.is_frozen() {
            return Ok(false);
        }

        // Process-wide local notifications (such as `BR_FROZEN_BINDER`).
        while rb.has_room_for_work() {
            let next = self
                .procs
                .get_mut(&thread.proc.0)
                .and_then(|p| p.proc_inbox.pop_front());
            let Some(r) = next else {
                break;
            };
            let _ = rb.push(&r);
        }

        loop {
            if !rb.has_room_for_work() {
                break;
            }
            let next = {
                let Some(ts) = self.threads.get_mut(&thread) else {
                    break;
                };
                if freeze == FreezeState::Freezing {
                    ts.inbox
                        .iter()
                        .position(is_allowed_while_freezing)
                        .and_then(|idx| ts.inbox.remove(idx))
                } else {
                    ts.inbox.pop_front()
                }
            };
            let Some(next) = next else {
                break;
            };
            let item = match next {
                Inbound::Local(r) => Item::Return(r),
                Inbound::Frame(item) => {
                    if let Some(ts) = self.threads.get_mut(&thread) {
                        ts.read += 1;
                    }
                    item
                }
            };
            match item {
                Item::Ignore => {}
                Item::SpawnLooper => spawn = true,
                Item::Return(r) => {
                    let _ = rb.push(&r);
                    if matches!(r, Return::DeadBinder(_)) {
                        break;
                    }
                }
                Item::Delivery(d) => {
                    let r = self.deliver(thread, host, d)?;
                    let _ = rb.push(&r);
                    break;
                }
            }
        }
        if spawn {
            rb.spawn_looper();
        }
        Ok(spawn || rb.consumed() > start)
    }

    /// Puts a delivery in the receiving process's area and makes its return.
    fn deliver<H: Host<File = F>>(
        &mut self,
        thread: Thread,
        host: &mut H,
        d: Delivery<F>,
    ) -> Result<Return, Error> {
        let p = self.procs.get_mut(&thread.proc.0).ok_or(Error::Invalid)?;
        let secctx = !d.reply && p.wants_secctx && d.target == (Node { ptr: 0, cookie: 0 });
        let (offsets_bytes, buffers_size, mut sg_data, fda_files) = match d.sg {
            Some(sg) => (sg.full_offsets, sg.buffers_size, sg.sg_data, sg.fda_files),
            None => (d.offsets, 0, Vec::new(), Vec::new()),
        };
        let data_room = d.data.len().next_multiple_of(8);
        let offsets_room = offsets_bytes.len().next_multiple_of(8);
        let sg_room = sg_data.len().next_multiple_of(8);
        let ctx_len = if secctx { p.context.len() + 1 } else { 0 };
        let area = p.area.as_mut().ok_or(Error::Invalid)?;
        let Some(addr) = area.alloc(data_room + offsets_room + sg_room + ctx_len) else {
            // The broker counted room this area does not have in one piece.
            self.release_buffer_handles(thread.proc.0, &d.held_handles);
            if d.buffer != NOTHING_TO_RETURN {
                let mut out = Vec::new();
                let frame = ToBroker::FreeBuffer(d.buffer);
                let _ = self.broker.process_frame(thread.proc.0, frame, &mut out);
                self.apply(out, None);
            }
            return Ok(Return::Error(-(anzu_abi::errno::ENOMEM as i32)));
        };
        let context = p.context.clone();
        let mut data = d.data;
        let offsets_at = addr + data_room as u64;
        let sg_base = offsets_at + offsets_room as u64;

        // Walk all objects (including SG buffers and FDA arrays) to install
        // descriptors and apply target-address fixups.
        let mut files = d.files.into_iter();
        let mut fda_iter = fda_files.into_iter();
        let located = walk(&data, &offsets_bytes, buffers_size).unwrap_or_default();
        for o in &located {
            match o.object {
                Object::Fd { cookie, .. } => {
                    let fd = files
                        .next()
                        .and_then(|f| host.install_file(f))
                        .unwrap_or(u32::MAX);
                    Object::Fd { fd, cookie }.encode(&mut data[o.offset..]);
                }
                Object::Buffer {
                    flags,
                    length,
                    parent,
                    parent_offset,
                    ..
                } => {
                    let sg_off = o.sg_offset.unwrap_or(0);
                    let buf_addr = sg_base + sg_off as u64;
                    Object::Buffer {
                        flags,
                        buffer: buf_addr,
                        length,
                        parent,
                        parent_offset,
                    }
                    .encode(&mut data[o.offset..]);
                    if flags & BINDER_BUFFER_FLAG_HAS_PARENT != 0
                        && let Some(parent_sg) =
                            located.get(parent as usize).and_then(|p| p.sg_offset)
                    {
                        let fix_at = parent_sg + parent_offset as usize;
                        if fix_at + 8 <= sg_data.len() {
                            sg_data[fix_at..fix_at + 8].copy_from_slice(&buf_addr.to_le_bytes());
                        }
                    }
                }
                Object::FdArray {
                    num_fds,
                    parent,
                    parent_offset,
                } => {
                    if let Some(parent_sg) = located.get(parent as usize).and_then(|p| p.sg_offset)
                    {
                        let base = parent_sg + parent_offset as usize;
                        for k in 0..num_fds as usize {
                            let fd = fda_iter
                                .next()
                                .and_then(|f| host.install_file(f))
                                .unwrap_or(u32::MAX);
                            let at = base + k * 4;
                            if at + 4 <= sg_data.len() {
                                sg_data[at..at + 4].copy_from_slice(&fd.to_le_bytes());
                            }
                        }
                    }
                }
                Object::Binder { .. } | Object::Handle { .. } => {}
            }
        }

        host.write(addr, &data)?;
        host.write(offsets_at, &offsets_bytes)?;
        if !sg_data.is_empty() {
            host.write(sg_base, &sg_data)?;
        }
        let mut ctx_at = 0;
        if secctx {
            ctx_at = sg_base + sg_room as u64;
            let mut c = context;
            c.push(0);
            host.write(ctx_at, &c)?;
        }
        if let Some(p) = self.procs.get_mut(&thread.proc.0) {
            p.buffers.insert(
                addr,
                BufferRecord {
                    broker_id: d.buffer,
                    handles: d.held_handles,
                },
            );
        }
        let tr = TransactionData {
            target: d.target.ptr,
            cookie: d.target.cookie,
            code: d.code,
            flags: d.flags,
            sender_pid: d.sender_pid,
            sender_euid: d.sender_euid,
            data_size: data.len() as u64,
            offsets_size: offsets_bytes.len() as u64,
            buffer: addr,
            offsets: offsets_at,
        };
        Ok(if d.reply {
            Return::Reply(tr)
        } else if secctx {
            Return::TransactionSecCtx(TransactionDataSecctx {
                transaction_data: tr,
                secctx: ctx_at,
            })
        } else {
            Return::Transaction(tr)
        })
    }
}

fn is_allowed_while_freezing<F>(item: &Inbound<F>) -> bool {
    match item {
        Inbound::Local(_) => true,
        Inbound::Frame(Item::Delivery(d)) => d.reply,
        Inbound::Frame(_) => true,
    }
}

/// Whether `out` immediately rejects a call/reply on `thread` with
/// `BR_FAILED_REPLY` or `BR_DEAD_REPLY`.
fn action_rejects_thread<F>(out: &[Action<F>], thread: rb::ThreadId) -> bool {
    for action in out {
        if let Action::ToThread {
            thread: t, frames, ..
        } = action
            && *t == thread
        {
            for (header, body) in frames_of(frames) {
                if matches!(
                    FromBroker::decode(header, body),
                    Ok(FromBroker::FailedReply | FromBroker::DeadReply)
                ) {
                    return true;
                }
            }
        }
    }
    false
}

/// Extracts every byte of `data` that lies outside the 24-byte binder/fd
/// objects listed in `broker_offsets`. `rsbinder-broker` leaves these bytes
/// verbatim when translating handles.
fn extract_non_broker_bytes(data: &[u8], broker_offsets: &[u8]) -> Vec<u8> {
    const BROKER_OBJ_SIZE: usize = FlatBinderObject::SIZE;
    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    for chunk in broker_offsets.as_chunks::<8>().0 {
        let off = u64::from_le_bytes(*chunk) as usize;
        if off >= pos && off <= data.len() {
            out.extend_from_slice(&data[pos..off]);
            pos = (off + BROKER_OBJ_SIZE).min(data.len());
        }
    }
    if pos < data.len() {
        out.extend_from_slice(&data[pos..]);
    }
    out
}

fn item_of<F>(frame: FromBroker<'_>, files: &mut Option<Vec<F>>) -> Item<F> {
    let pc = |n: Node| PtrCookie {
        ptr: n.ptr,
        cookie: n.cookie,
    };
    match frame {
        FromBroker::TransactionComplete => Item::Return(Return::TransactionComplete),
        FromBroker::DeadReply => Item::Return(Return::DeadReply),
        FromBroker::FailedReply => Item::Return(Return::FailedReply),
        FromBroker::Error(e) => Item::Return(Return::Error(e)),
        FromBroker::SpawnLooper => Item::SpawnLooper,
        FromBroker::IncRefs(n) => Item::Return(Return::IncRefs(pc(n))),
        FromBroker::Acquire(n) => Item::Return(Return::Acquire(pc(n))),
        FromBroker::Release(n) => Item::Return(Return::Release(pc(n))),
        FromBroker::DecRefs(n) => Item::Return(Return::DecRefs(pc(n))),
        FromBroker::DeadBinder { cookie } => Item::Return(Return::DeadBinder(cookie)),
        FromBroker::ClearDeathNotificationDone { cookie } => {
            Item::Return(Return::ClearDeathNotificationDone(cookie))
        }
        FromBroker::Transaction(i) | FromBroker::Reply(i) => Item::Delivery(Delivery {
            reply: matches!(frame, FromBroker::Reply(_)),
            buffer: i.buffer,
            target: i.target,
            code: i.code,
            flags: i.flags,
            sender_pid: i.sender_pid,
            sender_euid: i.sender_euid,
            data: i.data.to_vec(),
            offsets: i.offsets.as_le_bytes().to_vec(),
            files: if i.fd_count > 0 {
                files.take().unwrap_or_default()
            } else {
                Vec::new()
            },
            sg: None,
            held_handles: Vec::new(),
        }),
        FromBroker::HelloOk { .. }
        | FromBroker::ThreadOk
        | FromBroker::Status(_)
        | FromBroker::NodeInfo { .. }
        | FromBroker::State { .. } => Item::Ignore,
    }
}

/// Splits back-to-back frames into their headers and bodies.
fn frames_of(mut bytes: &[u8]) -> impl Iterator<Item = (Header, &[u8])> {
    std::iter::from_fn(move || {
        let head: [u8; HEADER_LEN] = bytes.get(..HEADER_LEN)?.try_into().ok()?;
        let header = Header::decode(head).ok()?;
        let end = HEADER_LEN + header.body_len as usize;
        let body = bytes.get(HEADER_LEN..end)?;
        bytes = &bytes[end..];
        Some((header, body))
    })
}

#[cfg(test)]
mod tests;

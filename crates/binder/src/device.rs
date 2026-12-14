// SPDX-License-Identifier: GPL-3.0-or-later
//! `/dev/binder` as one device shared by every guest process: the kernel
//! protocol of this crate's other modules on top of `rsbinder-broker`'s
//! routing state.
//!
//! The broker decides everything that crosses processes: which thread a call
//! goes to, handle translation, reference counts, death notices, oneway
//! ordering and the request for more loopers. It speaks frames, so this
//! module turns each `BC_*` command into a frame and each frame it sends
//! back into `BR_*` returns, copies a transaction's data into its receiver's
//! receive area, and hands file descriptors over as the runtime's own
//! objects. It runs the broker in-process, behind one lock, with no
//! sockets.
//!
//! Beyond the broker, done here: `BR_TRANSACTION_SEC_CTX` for a context
//! manager that asked for it, extended errors, and the ioctls libbinder
//! calls that have no frame. Not supported: scatter-gather objects (the
//! broker fails their transaction) and freezing (`EINVAL`, as on a driver
//! without it).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard};

use rsbinder_broker::broker::{self as rb, Action, Broker, Peer};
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
}

struct State<F> {
    broker: Broker<F>,
    procs: HashMap<rb::ProcessId, ProcState>,
    threads: HashMap<Thread, ThreadState<F>>,
    by_id: HashMap<rb::ThreadId, Thread>,
    /// Frames the broker wrote to a process's connection: the answers to
    /// the process frames this module sends, read right after each.
    answers: Vec<(rb::ProcessId, Answer)>,
}

struct ProcState {
    /// The receive area, once mapped. The broker is greeted then, since the
    /// mapping's size is the receive limit.
    area: Option<Area>,
    max_threads: u32,
    context: Vec<u8>,
    /// It is the context manager and wants `BR_TRANSACTION_SEC_CTX`.
    wants_secctx: bool,
    /// Deliveries in the receive area, by their guest address, with the
    /// broker's number for each.
    buffers: HashMap<u64, u64>,
}

struct ThreadState<F> {
    id: rb::ThreadId,
    inbox: VecDeque<Inbound<F>>,
    /// Frames read from the broker, for `Wait`.
    read: u64,
    interrupted: bool,
    closed: bool,
    error: ExtendedError,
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
            }),
            wake: Condvar::new(),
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
                area: None,
                max_threads: 0,
                context: context.as_bytes().to_vec(),
                wants_secctx: false,
                buffers: HashMap::new(),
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
        st.apply(out);
        st.procs.remove(&proc.0);
        let gone: Vec<Thread> = st
            .threads
            .keys()
            .filter(|t| t.proc == proc)
            .copied()
            .collect();
        for t in gone {
            if let Some(ts) = st.threads.remove(&t) {
                st.by_id.remove(&ts.id);
            }
        }
        drop(st);
        self.wake.notify_all();
    }

    /// Wakes `thread` from a blocking read with `EINTR`, for a signal.
    pub fn interrupt(&self, thread: Thread) {
        if let Some(ts) = self.lock().threads.get_mut(&thread) {
            ts.interrupted = true;
        }
        self.wake.notify_all();
    }

    /// Whether `thread` has something to read now, for `poll`. Like a
    /// looper under the driver, a polling thread takes work for its whole
    /// process, so the broker is told it reads.
    pub fn poll(&self, thread: Thread) -> Result<bool, Error> {
        let mut st = self.lock();
        st.ensure_thread(thread)?;
        st.offer_wait(thread)?;
        let ready = !st.threads[&thread].inbox.is_empty();
        drop(st);
        self.wake.notify_all();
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
            Ioctl::Freeze | Ioctl::GetFrozenInfo => Err(Error::Invalid),
        }
    }

    /// `BINDER_THREAD_EXIT`.
    pub fn thread_exit(&self, thread: Thread) {
        let mut st = self.lock();
        if let Some(ts) = st.threads.remove(&thread) {
            st.by_id.remove(&ts.id);
            let mut out = Vec::new();
            st.broker.thread_closed(ts.id, &mut out);
            st.apply(out);
        }
        drop(st);
        self.wake.notify_all();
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
            self.wake.notify_all();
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
                let mut rb = ReadBuffer::new(&mut buf, bwr.read_consumed)?;
                let wrote = st.fill(thread, host, &mut rb)?;
                if wrote {
                    let end = rb.consumed() as usize;
                    host.write(bwr.read_buffer, &buf[..end])?;
                    bwr.read_consumed = end as u64;
                    break;
                }
                st.offer_wait(thread)?;
                self.wake.notify_all();
                if !st.threads.get(&thread).is_some_and(|t| t.inbox.is_empty()) {
                    continue;
                }
                if nonblock {
                    return Err(Error::Again);
                }
                let ts = st.threads.get_mut(&thread).ok_or(Error::Invalid)?;
                if std::mem::take(&mut ts.interrupted) {
                    return Err(Error::Interrupted);
                }
                st = self.wake.wait(st).unwrap_or_else(|e| e.into_inner());
            }
        }
        Ok(())
    }
}

impl<F> State<F> {
    fn process_frame(&mut self, proc: rb::ProcessId, frame: ToBroker<'_>) -> Result<Answer, Error> {
        let mut out = Vec::new();
        self.broker
            .process_frame(proc, frame, &mut out)
            .map_err(|_| Error::Invalid)?;
        self.apply(out);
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
        self.apply(out);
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
            },
        );
        self.by_id.insert(id, thread);
        self.apply(out);
        Ok(())
    }

    /// Tells the broker the thread reads with nothing in hand, so that work
    /// for its process may come to it.
    fn offer_wait(&mut self, thread: Thread) -> Result<(), Error> {
        let ts = self.threads.get(&thread).ok_or(Error::Invalid)?;
        if ts.closed {
            return Ok(());
        }
        let consumed = ts.read;
        self.thread_frame(thread, ToBroker::Wait { consumed }, Vec::new())
    }

    /// Carries out what the broker decided.
    fn apply(&mut self, out: Vec<Action<F>>) {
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
                    let Some(ts) = self.threads.get_mut(&key) else {
                        continue;
                    };
                    let mut files = Some(descriptors);
                    for (header, body) in frames_of(&frames) {
                        let Ok(frame) = FromBroker::decode(header, body) else {
                            ts.inbox.push_back(Inbound::Frame(Item::Ignore));
                            continue;
                        };
                        let item = item_of(frame, &mut files);
                        ts.inbox.push_back(Inbound::Frame(item));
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
                let id = p.buffers.remove(&addr);
                if let Some(area) = p.area.as_mut() {
                    area.free(addr);
                }
                match id {
                    // An address the process was not given is passed over, as the driver does.
                    None | Some(NOTHING_TO_RETURN) => return Ok(()),
                    Some(id) => ToBroker::FreeBuffer(id),
                }
            }
            Command::IncRefs(h) => ToBroker::IncRefs(h),
            Command::Acquire(h) => ToBroker::Acquire(h),
            Command::Release(h) => ToBroker::Release(h),
            Command::DecRefs(h) => ToBroker::DecRefs(h),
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
            Command::RequestFreezeNotification(_)
            | Command::ClearFreezeNotification(_)
            | Command::FreezeNotificationDone(_) => return Err(Error::Invalid),
        };
        self.thread_frame(thread, frame, Vec::new())
    }

    fn transact<H: Host<File = F>>(
        &mut self,
        thread: Thread,
        host: &mut H,
        tr: TransactionData,
        buffers_size: u64,
        reply: bool,
    ) -> Result<(), Error> {
        let command = if reply { BC_REPLY } else { BC_TRANSACTION };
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
        let mut files = Vec::new();
        for o in &objects {
            if let Object::Fd { fd, .. } = o.object {
                match host.take_file(fd) {
                    Some(f) => files.push(f),
                    None => {
                        self.fail(thread, command, anzu_abi::errno::EBADF);
                        return Ok(());
                    }
                }
            }
        }
        let mut flags = tr.flags;
        if reply && !objects.is_empty() {
            flags |= REPLY_WANTS_COMPLETE;
        }
        let outgoing = Outgoing {
            handle: tr.handle(),
            code: tr.code,
            flags,
            data: &data,
            offsets: Offsets::from_le_bytes(&offsets).ok_or(Error::Invalid)?,
            fd_count: files.len() as u16,
        };
        let frame = if reply {
            ToBroker::Reply(outgoing)
        } else {
            ToBroker::Transaction(outgoing)
        };
        self.thread_frame(thread, frame, files)?;
        if reply && objects.is_empty() {
            // The broker sends nothing for this: the sender says it itself.
            if let Some(ts) = self.threads.get_mut(&thread) {
                ts.inbox
                    .push_back(Inbound::Local(Return::TransactionComplete));
            }
        }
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
        loop {
            if !rb.has_room_for_work() {
                break;
            }
            let Some(ts) = self.threads.get_mut(&thread) else {
                break;
            };
            let Some(next) = ts.inbox.pop_front() else {
                break;
            };
            let item = match next {
                Inbound::Local(r) => Item::Return(r),
                Inbound::Frame(item) => {
                    ts.read += 1;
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
        let data_room = d.data.len().next_multiple_of(8);
        let offsets_room = d.offsets.len().next_multiple_of(8);
        let ctx_len = if secctx { p.context.len() + 1 } else { 0 };
        let area = p.area.as_mut().ok_or(Error::Invalid)?;
        let Some(addr) = area.alloc(data_room + offsets_room + ctx_len) else {
            // The broker counted room this area does not have in one piece.
            if d.buffer != NOTHING_TO_RETURN {
                let mut out = Vec::new();
                let frame = ToBroker::FreeBuffer(d.buffer);
                let _ = self.broker.process_frame(thread.proc.0, frame, &mut out);
                self.apply(out);
            }
            return Ok(Return::Error(-(anzu_abi::errno::ENOMEM as i32)));
        };
        let context = p.context.clone();
        let mut data = d.data;
        // Install the files and write their new numbers into the objects.
        let mut files = d.files.into_iter();
        for o in walk(&data, &d.offsets, 1 << 40).unwrap_or_default() {
            if let Object::Fd { cookie, .. } = o.object {
                let fd = files
                    .next()
                    .and_then(|f| host.install_file(f))
                    .unwrap_or(u32::MAX);
                Object::Fd { fd, cookie }.encode(&mut data[o.offset..]);
            }
        }
        host.write(addr, &data)?;
        let offsets_at = addr + data_room as u64;
        host.write(offsets_at, &d.offsets)?;
        let mut ctx_at = 0;
        if secctx {
            ctx_at = offsets_at + offsets_room as u64;
            let mut c = context;
            c.push(0);
            host.write(ctx_at, &c)?;
        }
        if let Some(p) = self.procs.get_mut(&thread.proc.0) {
            p.buffers.insert(addr, d.buffer);
        }
        let tr = TransactionData {
            target: d.target.ptr,
            cookie: d.target.cookie,
            code: d.code,
            flags: d.flags,
            sender_pid: d.sender_pid,
            sender_euid: d.sender_euid,
            data_size: data.len() as u64,
            offsets_size: d.offsets.len() as u64,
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

// SPDX-License-Identifier: GPL-3.0-or-later
//! Processes that speak the driver protocol to one [`Device`], as libbinder
//! would: a context manager, a service and a client.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::*;

const MEM_BASE: u64 = 0x1000_0000;
const REGION: u64 = 0x10_0000;
const AREA_AT: u64 = 0x8_0000;
const AREA_LEN: usize = 0x4_0000;
/// Where each process keeps its `BINDER_WRITE_READ` buffers, apart from the parcels.
const IO_AT: u64 = 0x7_0000;

/// Guest memory shared by every process, as in Anzu's one address space.
type Mem = Arc<Mutex<Vec<u8>>>;

/// One guest process's view: memory, a descriptor table, and scratch space.
struct FakeHost {
    mem: Mem,
    files: HashMap<u32, String>,
    next_fd: u32,
}

impl Host for FakeHost {
    type File = String;
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Error> {
        let mem = self.mem.lock().unwrap();
        let at = addr.checked_sub(MEM_BASE).ok_or(Error::Fault)? as usize;
        buf.copy_from_slice(mem.get(at..at + buf.len()).ok_or(Error::Fault)?);
        Ok(())
    }
    fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), Error> {
        let mut mem = self.mem.lock().unwrap();
        let at = addr.checked_sub(MEM_BASE).ok_or(Error::Fault)? as usize;
        mem.get_mut(at..at + buf.len())
            .ok_or(Error::Fault)?
            .copy_from_slice(buf);
        Ok(())
    }
    fn take_file(&mut self, fd: u32) -> Option<String> {
        self.files.get(&fd).cloned()
    }
    fn install_file(&mut self, file: String) -> Option<u32> {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.files.insert(fd, file);
        Some(fd)
    }
}

/// A received transaction: its header, data and objects.
#[derive(Debug)]
struct Got {
    tr: TransactionData,
    data: Vec<u8>,
    objects: Vec<Object>,
}

/// One single-threaded guest process.
struct P {
    dev: Arc<Device<String>>,
    proc: Proc,
    thread: Thread,
    host: FakeHost,
    region: u64,
    scratch: u64,
}

impl P {
    fn new(dev: &Arc<Device<String>>, mem: &Mem, pid: i32) -> P {
        let region = MEM_BASE + pid as u64 * REGION;
        let proc = dev.open(pid, 1000 + pid as u32, DEFAULT_SECURITY_CONTEXT);
        dev.mmap(proc, region + AREA_AT, AREA_LEN).unwrap();
        P {
            dev: dev.clone(),
            proc,
            thread: Thread { proc, tid: pid },
            host: FakeHost {
                mem: mem.clone(),
                files: HashMap::new(),
                next_fd: 10,
            },
            region,
            scratch: region,
        }
    }

    fn put(&mut self, bytes: &[u8]) -> u64 {
        let at = self.scratch;
        self.host.write(at, bytes).unwrap();
        self.scratch += bytes.len().max(8).next_multiple_of(8) as u64;
        assert!(self.scratch < self.region + IO_AT);
        at
    }

    fn get(&mut self, addr: u64, len: usize) -> Vec<u8> {
        let mut b = vec![0; len];
        self.host.read(addr, &mut b).unwrap();
        b
    }

    /// One `BINDER_WRITE_READ`: writes `cmds`, then reads unless `read` is false.
    fn talk(&mut self, cmds: &[Command], read: bool, nonblock: bool) -> Result<Vec<Return>, Error> {
        let mut w = Vec::new();
        for c in cmds {
            c.encode(&mut w);
        }
        let write_buffer = self.region + IO_AT;
        let read_buffer = write_buffer + 0x1000;
        self.host.write(write_buffer, &w).unwrap();
        self.host.write(read_buffer, &[0; 512]).unwrap();
        let mut bwr = WriteRead {
            write_size: w.len() as u64,
            write_consumed: 0,
            write_buffer,
            read_size: if read { 512 } else { 0 },
            read_consumed: 0,
            read_buffer,
        };
        self.dev
            .write_read(self.thread, &mut self.host, &mut bwr, nonblock)?;
        assert_eq!(bwr.write_consumed, w.len() as u64);
        let got = self.get(read_buffer, bwr.read_consumed as usize);
        Ok(Return::decode_all(&got).unwrap())
    }

    /// Writes `cmds` and reads everything there is, without blocking,
    /// dropping the `BR_NOOP`s.
    fn drain(&mut self, cmds: &[Command]) -> Vec<Return> {
        let mut all = Vec::new();
        let mut first = Some(cmds);
        loop {
            match self.talk(first.take().unwrap_or(&[]), true, true) {
                Ok(r) => all.extend(r.into_iter().filter(|r| *r != Return::Noop)),
                Err(Error::Again) => return all,
                Err(e) => panic!("{e:?}"),
            }
        }
    }

    /// A transaction's parcel: `data` with `objects` written into it.
    fn parcel(&mut self, data: &[u8], objects: &[(usize, Object)]) -> (u64, u64, usize, usize) {
        let mut data = data.to_vec();
        let mut offsets = Vec::new();
        for &(at, o) in objects {
            if data.len() < at + o.size() {
                data.resize(at + o.size(), 0);
            }
            o.encode(&mut data[at..]);
            offsets.extend((at as u64).to_le_bytes());
        }
        let d = self.put(&data);
        let o = self.put(&offsets);
        (d, o, data.len(), offsets.len())
    }

    fn call(
        &mut self,
        handle: u32,
        code: u32,
        flags: u32,
        data: &[u8],
        objects: &[(usize, Object)],
    ) -> Command {
        Command::Transaction(self.tr(handle, code, flags, data, objects))
    }

    fn reply(&mut self, data: &[u8], objects: &[(usize, Object)]) -> Command {
        Command::Reply(self.tr(0, 0, 0, data, objects))
    }

    fn tr(
        &mut self,
        handle: u32,
        code: u32,
        flags: u32,
        data: &[u8],
        objects: &[(usize, Object)],
    ) -> TransactionData {
        let (buffer, offsets, data_size, offsets_size) = self.parcel(data, objects);
        TransactionData {
            target: handle as u64,
            code,
            flags,
            data_size: data_size as u64,
            offsets_size: offsets_size as u64,
            buffer,
            offsets,
            ..Default::default()
        }
    }

    fn open_got(&mut self, tr: TransactionData) -> Got {
        let data = self.get(tr.buffer, tr.data_size as usize);
        let offsets = self.get(tr.offsets, tr.offsets_size as usize);
        let objects = walk(&data, &offsets, 1 << 40)
            .unwrap()
            .into_iter()
            .map(|o| o.object)
            .collect();
        Got { tr, data, objects }
    }

    fn ioctl(&mut self, request: u32, arg: &[u8]) -> (Result<i64, Error>, Vec<u8>) {
        self.scratch = self.region;
        let at = self.put(arg);
        let r = self
            .dev
            .ioctl(self.thread, &mut self.host, request, at, true);
        (r, self.get(at, arg.len()))
    }
}

/// Picks the deliveries out of what a process read.
fn deliveries(rs: &[Return]) -> Vec<(bool, TransactionData, u64)> {
    rs.iter()
        .filter_map(|r| match *r {
            Return::Transaction(t) => Some((false, t, 0)),
            Return::TransactionSecCtx(t) => Some((false, t.transaction_data, t.secctx)),
            Return::Reply(t) => Some((true, t, 0)),
            _ => None,
        })
        .collect()
}

fn only_delivery(p: &mut P, rs: &[Return]) -> (bool, Got, u64) {
    let d = deliveries(rs);
    assert_eq!(d.len(), 1, "{rs:?}");
    let (reply, tr, secctx) = d[0];
    (reply, p.open_got(tr), secctx)
}

const ADD_SERVICE: u32 = 3;
const GET_SERVICE: u32 = 1;
const ECHO: u32 = 7;
const NODE: u64 = 0x5000;

fn binder(ptr: u64, flags: u32) -> Object {
    Object::Binder {
        weak: false,
        flags,
        ptr,
        cookie: ptr + 8,
    }
}

fn handle(h: u32) -> Object {
    Object::Handle {
        weak: false,
        flags: 0,
        handle: h,
        cookie: 0,
    }
}

/// A context manager and a service registered with it; the client looked
/// the service up and holds handle `client_handle` to it.
struct World {
    mem: Mem,
    dev: Arc<Device<String>>,
    sm: P,
    svc: P,
    client: P,
    client_handle: u32,
}

fn acks(rs: &[Return]) -> Vec<Command> {
    rs.iter()
        .filter_map(|r| match *r {
            Return::IncRefs(pc) => Some(Command::IncRefsDone(pc)),
            Return::Acquire(pc) => Some(Command::AcquireDone(pc)),
            _ => None,
        })
        .collect()
}

fn world() -> World {
    let mem: Mem = Arc::new(Mutex::new(vec![0; 8 * REGION as usize]));
    let dev = Arc::new(Device::<String>::new());
    let mut sm = P::new(&dev, &mem, 1);
    let ctx = FlatBinderObject {
        flags: FLAT_BINDER_FLAG_TXN_SECURITY_CTX,
        ..Default::default()
    };
    assert_eq!(sm.ioctl(BINDER_SET_CONTEXT_MGR_EXT, &ctx.to_vec()).0, Ok(0));
    assert_eq!(
        sm.talk(&[Command::EnterLooper], true, true),
        Err(Error::Again)
    );

    // The service registers its node under a name.
    let mut svc = P::new(&dev, &mem, 2);
    let add = svc.call(
        0,
        ADD_SERVICE,
        0,
        b"echo\0\0\0\0",
        &[(8, binder(NODE, FLAT_BINDER_FLAG_ACCEPTS_FDS))],
    );
    assert_eq!(svc.talk(&[add], true, true), Err(Error::Again));

    let rs = sm.drain(&[]);
    let (reply, got, secctx) = only_delivery(&mut sm, &rs);
    assert!(!reply);
    assert_eq!(got.tr.code, ADD_SERVICE);
    assert_eq!(got.tr.sender_pid, 2);
    assert_eq!(&got.data[..4], b"echo");
    let ctx = sm.get(secctx, DEFAULT_SECURITY_CONTEXT.len() + 1);
    assert_eq!(&ctx[..ctx.len() - 1], DEFAULT_SECURITY_CONTEXT.as_bytes());
    let Object::Handle {
        handle: sm_handle, ..
    } = got.objects[0]
    else {
        panic!("{:?}", got.objects)
    };
    let ok = sm.reply(b"ok", &[]);
    let rs = sm.drain(&[
        Command::Acquire(sm_handle),
        Command::FreeBuffer(got.tr.buffer),
        ok,
    ]);
    assert!(rs.contains(&Return::TransactionComplete), "{rs:?}");

    let rs = svc.drain(&[]);
    assert!(rs.contains(&Return::TransactionComplete), "{rs:?}");
    let (reply, got, _) = only_delivery(&mut svc, &rs);
    assert!(reply);
    assert_eq!(got.data, b"ok");
    let mut cmds = acks(&rs);
    cmds.push(Command::FreeBuffer(got.tr.buffer));
    cmds.push(Command::EnterLooper);
    svc.drain(&cmds);

    // The client looks the service up.
    let mut client = P::new(&dev, &mem, 3);
    let get = client.call(0, GET_SERVICE, 0, b"echo", &[]);
    assert_eq!(client.talk(&[get], true, true), Err(Error::Again));
    let rs = sm.drain(&[]);
    let (_, got, _) = only_delivery(&mut sm, &rs);
    assert_eq!(got.tr.code, GET_SERVICE);
    let found = sm.reply(b"", &[(0, handle(sm_handle))]);
    let rs = sm.drain(&[Command::FreeBuffer(got.tr.buffer), found]);
    assert!(rs.contains(&Return::TransactionComplete), "{rs:?}");
    let rs = client.drain(&[]);
    let (reply, got, _) = only_delivery(&mut client, &rs);
    assert!(reply);
    let Object::Handle {
        handle: client_handle,
        ..
    } = got.objects[0]
    else {
        panic!()
    };
    client.drain(&[
        Command::Acquire(client_handle),
        Command::FreeBuffer(got.tr.buffer),
    ]);
    // The service is told its node gained references, if it was not already.
    let rs = svc.drain(&[]);
    svc.drain(&acks(&rs));

    World {
        mem,
        dev,
        sm,
        svc,
        client,
        client_handle,
    }
}

#[test]
fn a_client_finds_a_service_and_calls_it() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    assert_eq!(client_handle, 1);

    // The call carries a file; the reply carries a binder of the service's.
    client.host.files.insert(5, "file-a".into());
    let fd = Object::Fd { fd: 5, cookie: 0 };
    let call = client.call(
        client_handle,
        ECHO,
        TF_ACCEPT_FDS,
        b"hi\0\0\0\0\0\0",
        &[(8, fd)],
    );
    assert_eq!(client.talk(&[call], true, true), Err(Error::Again));

    let rs = svc.drain(&[]);
    let (reply, got, _) = only_delivery(&mut svc, &rs);
    assert!(!reply);
    assert_eq!(
        (got.tr.target, got.tr.cookie, got.tr.code),
        (NODE, NODE + 8, ECHO)
    );
    assert_eq!(got.tr.sender_pid, 3);
    assert_eq!(&got.data[..2], b"hi");
    let Object::Fd { fd: new_fd, .. } = got.objects[0] else {
        panic!()
    };
    assert_eq!(
        svc.host.files.get(&new_fd).map(String::as_str),
        Some("file-a")
    );

    let back = svc.reply(b"hi back\0", &[(8, binder(0x6000, 0))]);
    let rs = svc.drain(&[Command::FreeBuffer(got.tr.buffer), back]);
    assert!(rs.contains(&Return::TransactionComplete), "{rs:?}");
    // The new node's first references come to the service, as on the driver.
    assert!(
        rs.iter()
            .any(|r| matches!(r, Return::IncRefs(pc) if pc.ptr == 0x6000)),
        "{rs:?}"
    );

    let rs = client.drain(&[]);
    assert!(rs.contains(&Return::TransactionComplete), "{rs:?}");
    let (reply, got, _) = only_delivery(&mut client, &rs);
    assert!(reply);
    assert_eq!(&got.data[..7], b"hi back");
    assert_eq!(got.objects, [handle(2)]);
}

#[test]
fn oneway_calls_to_a_node_come_one_at_a_time_in_order() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    let a = client.call(client_handle, 1, TF_ONE_WAY, b"first", &[]);
    let b = client.call(client_handle, 2, TF_ONE_WAY, b"second", &[]);
    let rs = client.drain(&[a, b]);
    assert_eq!(
        rs,
        [Return::TransactionComplete, Return::TransactionComplete]
    );

    let rs = svc.drain(&[]);
    let (_, got, _) = only_delivery(&mut svc, &rs);
    assert_eq!((got.tr.code, got.tr.flags & TF_ONE_WAY), (1, TF_ONE_WAY));
    assert_eq!(got.tr.sender_pid, 0, "a oneway call names no caller");
    // The second waits until the first's buffer is returned.
    let rs = svc.drain(&[Command::FreeBuffer(got.tr.buffer)]);
    let (_, got, _) = only_delivery(&mut svc, &rs);
    assert_eq!(got.data, b"second");
}

#[test]
fn a_nested_call_comes_back_to_the_waiting_caller() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    // The client sends a callback object of its own and waits for the reply.
    let call = client.call(client_handle, ECHO, 0, b"", &[(0, binder(0x7000, 0))]);
    assert_eq!(client.talk(&[call], true, true), Err(Error::Again));

    let rs = svc.drain(&[]);
    let (_, got, _) = only_delivery(&mut svc, &rs);
    let Object::Handle { handle: cb, .. } = got.objects[0] else {
        panic!()
    };
    // A different looper is available, but the callback belongs on the stack.
    let caller = client.thread;
    client.thread.tid = 33;
    client.talk(&[Command::EnterLooper], false, true).unwrap();
    assert_eq!(client.dev.poll(client.thread), Ok(false));
    // While handling it, the service calls the callback.
    let nested = svc.call(cb, 9, 0, b"ping", &[]);
    assert_eq!(svc.talk(&[nested], true, true), Err(Error::Again));

    assert_eq!(client.dev.poll(client.thread), Ok(false));
    client.thread = caller;
    // It comes to the client's thread that waits for its reply.
    let rs = client.drain(&[]);
    let (reply, inner, _) = only_delivery(&mut client, &rs);
    assert!(!reply);
    assert_eq!((inner.tr.target, inner.tr.code), (0x7000, 9));
    let mut cmds = acks(&rs);
    cmds.push(Command::FreeBuffer(inner.tr.buffer));
    cmds.push(client.reply(b"pong", &[]));
    client.drain(&cmds);

    let rs = svc.drain(&[]);
    assert!(matches!(
        rs.as_slice(),
        [Return::TransactionComplete, Return::Reply(_)]
    ));
    let (reply, pong, _) = only_delivery(&mut svc, &rs);
    assert!(reply);
    assert_eq!(pong.data, b"pong");
    let done = svc.reply(b"done", &[]);
    svc.drain(&[
        Command::FreeBuffer(pong.tr.buffer),
        Command::FreeBuffer(got.tr.buffer),
        done,
    ]);

    let rs = client.drain(&[]);
    let (reply, outer, _) = only_delivery(&mut client, &rs);
    assert!(reply);
    assert_eq!(outer.data, b"done");
}

#[test]
fn a_dead_server_fails_its_calls_and_sends_death_notices() {
    let World {
        dev,
        svc,
        mut client,
        client_handle,
        ..
    } = world();
    let death = Command::RequestDeathNotification(HandleCookie {
        handle: client_handle,
        cookie: 0xdead,
    });
    let call = client.call(client_handle, ECHO, 0, b"", &[]);
    assert_eq!(client.talk(&[death, call], true, true), Err(Error::Again));

    dev.close(svc.proc);
    let rs = client.drain(&[]);
    assert!(rs.contains(&Return::DeadReply), "{rs:?}");
    let rs = if rs.contains(&Return::DeadBinder(0xdead)) {
        rs
    } else {
        client.drain(&[])
    };
    assert!(rs.contains(&Return::DeadBinder(0xdead)), "{rs:?}");
    // Answered, it is done; a call to the dead handle fails at once.
    let call = client.call(client_handle, ECHO, 0, b"", &[]);
    let rs = client.drain(&[Command::DeadBinderDone(0xdead), call]);
    assert!(rs.contains(&Return::DeadReply), "{rs:?}");
}

#[test]
fn a_node_is_released_when_its_last_reference_goes() {
    let World {
        mut sm,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    client.drain(&[
        Command::Release(client_handle),
        Command::DecRefs(client_handle),
    ]);
    // The context manager still holds it: nothing yet.
    let rs = svc.drain(&[]);
    assert!(
        !rs.iter().any(|r| matches!(r, Return::Release(_))),
        "{rs:?}"
    );
    sm.drain(&[Command::Release(1), Command::DecRefs(1)]);
    let rs = svc.drain(&[]);
    let node = PtrCookie {
        ptr: NODE,
        cookie: NODE + 8,
    };
    assert!(rs.contains(&Return::Release(node)), "{rs:?}");
    assert!(rs.contains(&Return::DecRefs(node)), "{rs:?}");
}

#[test]
fn a_blocking_read_waits_for_work_and_can_be_interrupted() {
    let World {
        mem,
        dev,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    let waiter = std::thread::spawn(move || {
        let rs = svc.talk(&[], true, false).unwrap();
        let (_, got, _) = only_delivery(&mut svc, &rs);
        assert_eq!(got.data, b"wake");
        // A second blocking read ends with EINTR when interrupted.
        let blocked = svc.thread;
        let dev = svc.dev.clone();
        let interrupter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            dev.interrupt(blocked);
        });
        let free = Command::FreeBuffer(got.tr.buffer);
        let r = svc.talk(&[free], true, false);
        interrupter.join().unwrap();
        r
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    let call = client.call(client_handle, ECHO, TF_ONE_WAY, b"wake", &[]);
    client.drain(&[call]);
    assert_eq!(waiter.join().unwrap(), Err(Error::Interrupted));
    drop((mem, dev));
}

#[test]
fn ioctls_libbinder_makes() {
    let World {
        mut sm, mut client, ..
    } = world();
    let (r, out) = client.ioctl(BINDER_VERSION, &[0; 4]);
    assert_eq!(r, Ok(0));
    assert_eq!(Version::decode(&out).protocol_version, 8);
    assert_eq!(
        client.ioctl(BINDER_SET_MAX_THREADS, &15u32.to_le_bytes()).0,
        Ok(0)
    );
    assert_eq!(
        client
            .ioctl(BINDER_ENABLE_ONEWAY_SPAM_DETECTION, &1u32.to_le_bytes())
            .0,
        Ok(0)
    );
    assert_eq!(client.ioctl(BINDER_FREEZE, &[0; 12]).0, Err(Error::Invalid));
    assert_eq!(client.ioctl(0x5401, &[0; 4]).0, Err(Error::Invalid));
    let ctx = FlatBinderObject::default().to_vec();
    assert_eq!(
        client.ioctl(BINDER_SET_CONTEXT_MGR_EXT, &ctx).0,
        Err(Error::Busy)
    );

    let info = NodeInfoForRef {
        handle: 1,
        ..Default::default()
    };
    let (r, out) = sm.ioctl(BINDER_GET_NODE_INFO_FOR_REF, &info.to_vec());
    assert_eq!(r, Ok(0));
    let info = NodeInfoForRef::decode(&out);
    assert!(info.strong_count >= 1, "{info:?}");

    // A transaction with a descriptor the sender does not have fails, and
    // the extended error says why.
    let bad = client.call(0, 1, 0, b"", &[(0, Object::Fd { fd: 99, cookie: 0 })]);
    assert_eq!(client.drain(&[bad]), [Return::FailedReply]);
    let (r, out) = client.ioctl(BINDER_GET_EXTENDED_ERROR, &[0; 12]);
    assert_eq!(r, Ok(0));
    let e = ExtendedError::decode(&out);
    assert_eq!(
        (e.command, e.param),
        (BC_TRANSACTION, -(anzu_abi::errno::EBADF as i32))
    );
    let (_, out) = client.ioctl(BINDER_GET_EXTENDED_ERROR, &[0; 12]);
    assert_eq!(ExtendedError::decode(&out).command, BR_OK);
}

#[test]
fn spawn_looper_is_asked_for_when_no_thread_is_free() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    assert_eq!(
        svc.ioctl(BINDER_SET_MAX_THREADS, &4u32.to_le_bytes()).0,
        Ok(0)
    );
    let call = client.call(client_handle, ECHO, TF_ONE_WAY, b"x", &[]);
    client.drain(&[call]);
    let rs = svc.drain(&[]);
    assert_eq!(rs.first(), Some(&Return::SpawnLooper), "{rs:?}");
}

#[test]
fn before_mmap_and_after_close() {
    let dev = Arc::new(Device::<String>::new());
    let mem: Mem = Arc::new(Mutex::new(vec![0; 2 * REGION as usize]));
    let proc = dev.open(1, 0, "");
    let mut host = FakeHost {
        mem,
        files: HashMap::new(),
        next_fd: 0,
    };
    let thread = Thread { proc, tid: 1 };
    let mut bwr = WriteRead::default();
    assert_eq!(
        dev.write_read(thread, &mut host, &mut bwr, true),
        Err(Error::Invalid)
    );
    dev.mmap(proc, MEM_BASE + AREA_AT, AREA_LEN).unwrap();
    assert_eq!(
        dev.mmap(proc, MEM_BASE + AREA_AT, AREA_LEN),
        Err(Error::Invalid)
    );
    dev.close(proc);
    assert_eq!(
        dev.write_read(thread, &mut host, &mut bwr, true),
        Err(Error::Invalid)
    );
}

impl P {
    fn freeze_pid(&mut self, pid: i32, enable: u32, timeout_ms: u32) -> Result<i64, Error> {
        let info = FreezeInfo {
            pid: pid as u32,
            enable,
            timeout_ms,
        };
        self.ioctl(BINDER_FREEZE, &info.to_vec()).0
    }

    fn frozen_info(&mut self, pid: i32) -> Result<FrozenStatusInfo, Error> {
        let info = FrozenStatusInfo {
            pid: pid as u32,
            sync_recv: 0,
            async_recv: 0,
        };
        let (res, out) = self.ioctl(BINDER_GET_FROZEN_INFO, &info.to_vec());
        res.map(|_| FrozenStatusInfo::decode(&out))
    }

    fn call_sg(
        &mut self,
        handle: u32,
        code: u32,
        flags: u32,
        data: &[u8],
        objects: &[(usize, Object)],
        buffers_size: u64,
    ) -> Command {
        Command::TransactionSg(TransactionDataSg {
            transaction_data: self.tr(handle, code, flags, data, objects),
            buffers_size,
        })
    }

    fn reply_sg(&mut self, data: &[u8], objects: &[(usize, Object)], buffers_size: u64) -> Command {
        Command::ReplySg(TransactionDataSg {
            transaction_data: self.tr(0, 0, 0, data, objects),
            buffers_size,
        })
    }
}

#[test]
fn frozen_process_rejects_sync_holds_oneway_and_reports_frozen_info() {
    let World {
        mut sm,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();

    // Freeze svc (pid 2).
    assert_eq!(sm.freeze_pid(2, 1, 0), Ok(0));
    let info = sm.frozen_info(2).unwrap();
    assert_eq!((info.sync_recv, info.async_recv), (0, 0));

    // Sync call to frozen svc fails with BR_FROZEN_REPLY + extended error.
    let sync_call = client.call(client_handle, ECHO, 0, b"sync", &[]);
    assert_eq!(client.drain(&[sync_call]), [Return::FrozenReply]);
    let (r, out) = client.ioctl(BINDER_GET_EXTENDED_ERROR, &[0; 12]);
    assert_eq!(r, Ok(0));
    let ext = ExtendedError::decode(&out);
    assert_eq!(
        (ext.command, ext.param),
        (BR_FROZEN_REPLY, -(anzu_abi::errno::EAGAIN as i32))
    );

    // Two oneway calls to frozen svc are held and report BR_TRANSACTION_PENDING_FROZEN.
    let ow1 = client.call(client_handle, ECHO, TF_ONE_WAY, b"first", &[]);
    let ow2 = client.call(client_handle, ECHO, TF_ONE_WAY, b"second", &[]);
    assert_eq!(client.drain(&[ow1]), [Return::TransactionPendingFrozen]);
    assert_eq!(client.drain(&[ow2]), [Return::TransactionPendingFrozen]);

    // While frozen, svc sees neither poll readiness nor queued deliveries.
    assert_eq!(svc.dev.poll(svc.thread), Ok(false));
    assert!(svc.drain(&[]).is_empty());

    // BINDER_GET_FROZEN_INFO reports both sync_recv and async_recv.
    let info = sm.frozen_info(2).unwrap();
    assert_eq!((info.sync_recv, info.async_recv), (1, 1));

    // Thaw svc: flags clear, poll becomes ready, both oneway calls arrive in order.
    assert_eq!(sm.freeze_pid(2, 0, 0), Ok(0));
    let info = sm.frozen_info(2).unwrap();
    assert_eq!((info.sync_recv, info.async_recv), (0, 0));
    assert_eq!(svc.dev.poll(svc.thread), Ok(true));

    let rs = svc.drain(&[]);
    let (reply, got1, _) = only_delivery(&mut svc, &rs);
    assert!(!reply);
    assert_eq!(got1.data, b"first");

    let rs = svc.drain(&[Command::FreeBuffer(got1.tr.buffer)]);
    let (reply, got2, _) = only_delivery(&mut svc, &rs);
    assert!(!reply);
    assert_eq!(got2.data, b"second");
    svc.drain(&[Command::FreeBuffer(got2.tr.buffer)]);
}

#[test]
fn freeze_waits_for_in_flight_sync_call_and_times_out_if_busy() {
    let World {
        dev,
        mut sm,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();

    // Start a sync call and deliver it to svc without replying yet.
    let sync_call = client.call(client_handle, ECHO, 0, b"busy", &[]);
    assert!(client.talk(&[sync_call], false, true).is_ok());
    let rs = svc.drain(&[]);
    let (_, got, _) = only_delivery(&mut svc, &rs);

    // Zero timeout and short timeout fail with EAGAIN while sync call is in flight.
    assert_eq!(sm.freeze_pid(2, 1, 0), Err(Error::Again));
    assert_eq!(sm.freeze_pid(2, 1, 20), Err(Error::Again));

    // Spawn a thread that freezes with a generous timeout while svc replies.
    let dev2 = dev.clone();
    let sm_thread = sm.thread;
    let mem2 = sm.host.mem.clone();
    let freeze_arg_addr = sm.put(
        &FreezeInfo {
            pid: 2,
            enable: 1,
            timeout_ms: 1000,
        }
        .to_vec(),
    );
    let freezer = std::thread::spawn(move || {
        let mut host = FakeHost {
            mem: mem2,
            files: HashMap::new(),
            next_fd: 100,
        };
        dev2.ioctl(sm_thread, &mut host, BINDER_FREEZE, freeze_arg_addr, false)
    });

    std::thread::sleep(std::time::Duration::from_millis(20));
    let reply = svc.reply(b"done", &[]);
    svc.drain(&[Command::FreeBuffer(got.tr.buffer), reply]);

    assert_eq!(freezer.join().unwrap(), Ok(0));

    // Client receives the completed reply, and any new sync call now fails frozen.
    let rs = client.drain(&[]);
    let (is_reply, got_reply, _) = only_delivery(&mut client, &rs);
    assert!(is_reply);
    assert_eq!(got_reply.data, b"done");

    let next = client.call(client_handle, ECHO, 0, b"after", &[]);
    assert_eq!(client.drain(&[next]), [Return::FrozenReply]);
}

#[test]
fn freeze_notifications_report_state_coalesce_and_clear() {
    let World {
        mut sm,
        mut client,
        client_handle,
        ..
    } = world();

    let cookie = 0xfeed_face_u64;
    let req = Command::RequestFreezeNotification(HandleCookie {
        handle: client_handle,
        cookie,
    });
    // Registration immediately reports the current (unfrozen) state.
    assert_eq!(
        client.drain(&[req]),
        [Return::FrozenBinder(FrozenStateInfo {
            cookie,
            is_frozen: 0,
            reserved: 0,
        })]
    );

    // Acknowledge initial state, then freeze svc -> receives is_frozen = 1.
    assert!(
        client
            .drain(&[Command::FreezeNotificationDone(cookie)])
            .is_empty()
    );
    assert_eq!(sm.freeze_pid(2, 1, 0), Ok(0));
    assert_eq!(
        client.drain(&[]),
        [Return::FrozenBinder(FrozenStateInfo {
            cookie,
            is_frozen: 1,
            reserved: 0,
        })]
    );

    // Thaw before DONE -> held until client sends DONE.
    assert_eq!(sm.freeze_pid(2, 0, 0), Ok(0));
    assert!(client.drain(&[]).is_empty());
    assert_eq!(
        client.drain(&[Command::FreezeNotificationDone(cookie)]),
        [Return::FrozenBinder(FrozenStateInfo {
            cookie,
            is_frozen: 0,
            reserved: 0,
        })]
    );

    // Clear while unacknowledged -> BR_CLEAR_FREEZE_NOTIFICATION_DONE waits for DONE.
    let clear = Command::ClearFreezeNotification(HandleCookie {
        handle: client_handle,
        cookie,
    });
    assert!(client.drain(&[clear]).is_empty());
    assert_eq!(
        client.drain(&[Command::FreezeNotificationDone(cookie)]),
        [Return::ClearFreezeNotificationDone(cookie)]
    );

    // No further notifications after clearing.
    assert_eq!(sm.freeze_pid(2, 1, 0), Ok(0));
    assert!(client.drain(&[]).is_empty());
}

#[test]
fn blocking_read_on_frozen_process_wakes_only_on_thaw() {
    let World {
        dev,
        mut sm,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();

    // Freeze svc, send a oneway call, then block svc reading in a thread.
    assert_eq!(sm.freeze_pid(2, 1, 0), Ok(0));
    let ow = client.call(client_handle, ECHO, TF_ONE_WAY, b"wake-on-thaw", &[]);
    assert_eq!(client.drain(&[ow]), [Return::TransactionPendingFrozen]);

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done2 = done.clone();
    let reader = std::thread::spawn(move || {
        let rs = svc.talk(&[], true, false).unwrap();
        done2.store(true, std::sync::atomic::Ordering::SeqCst);
        let (_, got, _) = only_delivery(&mut svc, &rs);
        got.data
    });

    std::thread::sleep(std::time::Duration::from_millis(25));
    assert!(
        !done.load(std::sync::atomic::Ordering::SeqCst),
        "frozen process must not wake before thaw"
    );

    let _ = &dev;
    assert_eq!(sm.freeze_pid(2, 0, 0), Ok(0));
    assert_eq!(reader.join().unwrap(), b"wake-on-thaw");
}

#[test]
fn scatter_gather_copies_nested_buffers_and_translates_fda() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();

    // Client installs 3 files: two for the FDA inside the child buffer, one regular FD.
    let fda_fd0 = client.host.install_file("fda-zero".into()).unwrap();
    let fda_fd1 = client.host.install_file("fda-one".into()).unwrap();
    let plain_fd = client.host.install_file("plain-file".into()).unwrap();

    // Child buffer (16 bytes): [magic(4), fda_fd0(4), fda_fd1(4), tail(4)]
    let mut child_bytes = Vec::new();
    child_bytes.extend_from_slice(b"CHD!");
    child_bytes.extend_from_slice(&fda_fd0.to_le_bytes());
    child_bytes.extend_from_slice(&fda_fd1.to_le_bytes());
    child_bytes.extend_from_slice(b"END!");
    let child_src = client.put(&child_bytes);

    // Parent buffer (24 bytes): [header(8), placeholder ptr(8), footer(8)]
    let mut parent_bytes = Vec::new();
    parent_bytes.extend_from_slice(b"PARENT00");
    parent_bytes.extend_from_slice(&0xdead_beef_u64.to_le_bytes());
    parent_bytes.extend_from_slice(b"FOOTER00");
    let parent_src = client.put(&parent_bytes);

    // Parcel with 5 objects: Binder, parent PTR, child PTR (parent=1, off=8),
    // FDA (parent=2, off=4, num_fds=2), and a regular FD.
    let objs = [
        (0, binder(0x7000, FLAT_BINDER_FLAG_ACCEPTS_FDS)),
        (
            24,
            Object::Buffer {
                flags: 0,
                buffer: parent_src,
                length: 24,
                parent: 0,
                parent_offset: 0,
            },
        ),
        (
            64,
            Object::Buffer {
                flags: BINDER_BUFFER_FLAG_HAS_PARENT,
                buffer: child_src,
                length: 16,
                parent: 1,
                parent_offset: 8,
            },
        ),
        (
            104,
            Object::FdArray {
                num_fds: 2,
                parent: 2,
                parent_offset: 4,
            },
        ),
        (
            136,
            Object::Fd {
                fd: plain_fd,
                cookie: 0x55,
            },
        ),
    ];

    let call = client.call_sg(client_handle, ECHO, TF_ACCEPT_FDS, b"", &objs, 40);
    assert!(client.talk(&[call], false, true).is_ok());

    let rs = svc.drain(&[]);
    let (reply, got, _) = only_delivery(&mut svc, &rs);
    assert!(!reply);
    assert_eq!(got.objects.len(), 5);

    // Object 0: binder translated to a handle in svc.
    assert!(matches!(got.objects[0], Object::Handle { weak: false, .. }));

    // Object 1: parent PTR rewritten into svc's receive area.
    let Object::Buffer {
        buffer: recv_parent_addr,
        length: 24,
        ..
    } = got.objects[1]
    else {
        panic!("expected parent buffer object: {:?}", got.objects[1]);
    };
    let area_start = svc.region + AREA_AT;
    let area_end = area_start + AREA_LEN as u64;
    assert!((area_start..area_end).contains(&recv_parent_addr));

    // Object 2: child PTR rewritten into svc's receive area, and parent offset 8 fixed up.
    let Object::Buffer {
        buffer: recv_child_addr,
        length: 16,
        ..
    } = got.objects[2]
    else {
        panic!("expected child buffer object: {:?}", got.objects[2]);
    };
    assert!((area_start..area_end).contains(&recv_child_addr));

    let recv_parent = svc.get(recv_parent_addr, 24);
    assert_eq!(&recv_parent[..8], b"PARENT00");
    assert_eq!(
        u64::from_le_bytes(recv_parent[8..16].try_into().unwrap()),
        recv_child_addr
    );
    assert_eq!(&recv_parent[16..24], b"FOOTER00");

    // Object 3: FDA patched child buffer offset 4 with two newly installed fds.
    let recv_child = svc.get(recv_child_addr, 16);
    assert_eq!(&recv_child[..4], b"CHD!");
    let got_fd0 = u32::from_le_bytes(recv_child[4..8].try_into().unwrap());
    let got_fd1 = u32::from_le_bytes(recv_child[8..12].try_into().unwrap());
    assert_eq!(&recv_child[12..16], b"END!");
    assert_eq!(
        svc.host.files.get(&got_fd0).map(String::as_str),
        Some("fda-zero")
    );
    assert_eq!(
        svc.host.files.get(&got_fd1).map(String::as_str),
        Some("fda-one")
    );

    // Object 4: regular FD installed too.
    let Object::Fd {
        fd: got_plain,
        cookie: 0x55,
    } = got.objects[4]
    else {
        panic!("expected plain fd object: {:?}", got.objects[4]);
    };
    assert_eq!(
        svc.host.files.get(&got_plain).map(String::as_str),
        Some("plain-file")
    );

    // Reply back using BC_REPLY_SG with a buffer + FDA (allowed by TF_ACCEPT_FDS).
    let reply_fd = svc.host.install_file("reply-fda".into()).unwrap();
    let mut rbuf = Vec::new();
    rbuf.extend_from_slice(b"RPLY");
    rbuf.extend_from_slice(&reply_fd.to_le_bytes());
    let rbuf_src = svc.put(&rbuf);
    let reply_objs = [
        (
            0,
            Object::Buffer {
                flags: 0,
                buffer: rbuf_src,
                length: 8,
                parent: 0,
                parent_offset: 0,
            },
        ),
        (
            40,
            Object::FdArray {
                num_fds: 1,
                parent: 0,
                parent_offset: 4,
            },
        ),
    ];
    let rep = svc.reply_sg(b"", &reply_objs, 8);
    let rs = svc.drain(&[Command::FreeBuffer(got.tr.buffer), rep]);
    assert!(rs.contains(&Return::TransactionComplete), "{rs:?}");

    let rs = client.drain(&[]);
    let (is_reply, got_reply, _) = only_delivery(&mut client, &rs);
    assert!(is_reply);
    let Object::Buffer {
        buffer: client_rbuf_addr,
        length: 8,
        ..
    } = got_reply.objects[0]
    else {
        panic!("expected reply buffer object: {:?}", got_reply.objects);
    };
    let recv_rbuf = client.get(client_rbuf_addr, 8);
    assert_eq!(&recv_rbuf[..4], b"RPLY");
    let recv_rfd = u32::from_le_bytes(recv_rbuf[4..8].try_into().unwrap());
    assert_eq!(
        client.host.files.get(&recv_rfd).map(String::as_str),
        Some("reply-fda")
    );
    client.drain(&[Command::FreeBuffer(got_reply.tr.buffer)]);
}

#[test]
fn scatter_gather_fda_rejected_when_target_disallows_fds() {
    let dev = Arc::new(Device::<String>::new());
    let mem: Mem = Arc::new(Mutex::new(vec![0; 4 * REGION as usize]));
    let mut sm = P::new(&dev, &mem, 1);
    let mut svc = P::new(&dev, &mem, 2);
    let mut client = P::new(&dev, &mem, 3);

    // Context manager registered WITHOUT FLAT_BINDER_FLAG_ACCEPTS_FDS.
    let ctx = FlatBinderObject::default().to_vec();
    assert_eq!(sm.ioctl(BINDER_SET_CONTEXT_MGR_EXT, &ctx).0, Ok(0));

    // Register svc node WITHOUT FLAT_BINDER_FLAG_ACCEPTS_FDS.
    let add = svc.call(0, ADD_SERVICE, 0, b"nofds\0", &[(8, binder(NODE, 0))]);
    assert!(svc.talk(&[add], false, true).is_ok());
    let rs = sm.drain(&[]);
    let (_, got, _) = only_delivery(&mut sm, &rs);
    let Object::Handle { handle: h_svc, .. } = got.objects[0] else {
        panic!("expected handle");
    };
    let rep = sm.reply(b"", &[]);
    sm.drain(&[
        Command::IncRefs(h_svc),
        Command::Acquire(h_svc),
        Command::FreeBuffer(got.tr.buffer),
        rep,
    ]);
    svc.drain(&[]);

    // Client looks up svc.
    let get = client.call(0, GET_SERVICE, 0, b"nofds\0", &[]);
    assert!(client.talk(&[get], false, true).is_ok());
    let rs = sm.drain(&[]);
    let (_, got, _) = only_delivery(&mut sm, &rs);
    let rep = sm.reply(b"", &[(0, handle(h_svc))]);
    sm.drain(&[Command::FreeBuffer(got.tr.buffer), rep]);
    let rs = client.drain(&[]);
    let (_, got, _) = only_delivery(&mut client, &rs);
    let Object::Handle {
        handle: client_handle,
        ..
    } = got.objects[0]
    else {
        panic!("expected handle");
    };
    client.drain(&[Command::FreeBuffer(got.tr.buffer)]);

    // Sending an FDA to a node without ACCEPTS_FDS fails with BR_FAILED_REPLY (-EPERM).
    let fd = client.host.install_file("secret".into()).unwrap();
    let src = client.put(&fd.to_le_bytes());
    let objs = [
        (
            0,
            Object::Buffer {
                flags: 0,
                buffer: src,
                length: 4,
                parent: 0,
                parent_offset: 0,
            },
        ),
        (
            40,
            Object::FdArray {
                num_fds: 1,
                parent: 0,
                parent_offset: 0,
            },
        ),
    ];
    let bad = client.call_sg(client_handle, ECHO, 0, b"", &objs, 8);
    assert_eq!(client.drain(&[bad]), [Return::FailedReply]);
    let (_, out) = client.ioctl(BINDER_GET_EXTENDED_ERROR, &[0; 12]);
    let ext = ExtendedError::decode(&out);
    assert_eq!(
        (ext.command, ext.param),
        (BC_TRANSACTION_SG, -(anzu_abi::errno::EPERM as i32))
    );

    // Oversized buffers_size fails cleanly instead of panicking.
    let huge_objs = [(
        0,
        Object::Buffer {
            flags: 0,
            buffer: src,
            length: 4,
            parent: 0,
            parent_offset: 0,
        },
    )];
    let huge = client.call_sg(client_handle, ECHO, 0, b"", &huge_objs, 1 << 40);
    assert_eq!(client.drain(&[huge]), [Return::FailedReply]);
}

#[test]
fn poll_says_readable_only_when_a_read_returns_something() {
    let World {
        dev,
        mut sm,
        mut client,
        client_handle,
        ..
    } = world();
    sm.drain(&[]);
    assert_eq!(dev.poll(sm.thread), Ok(false));
    let call = client.call(client_handle, ECHO, TF_ONE_WAY, b"x", &[]);
    client.drain(&[call]);
    assert_eq!(dev.poll(sm.thread), Ok(false));
    assert!(sm.drain(&[]).is_empty());
}

#[test]
fn a_new_context_manager_that_polls_has_nothing_to_read() {
    let mem: Mem = Arc::new(Mutex::new(vec![0; 8 * REGION as usize]));
    let dev = Arc::new(Device::<String>::new());
    let mut sm = P::new(&dev, &mem, 1);
    let ctx = FlatBinderObject {
        flags: FLAT_BINDER_FLAG_TXN_SECURITY_CTX,
        ..Default::default()
    };
    assert_eq!(sm.ioctl(BINDER_SET_CONTEXT_MGR_EXT, &ctx.to_vec()).0, Ok(0));
    assert_eq!(sm.talk(&[Command::EnterLooper], false, false), Ok(vec![]));
    assert_eq!(dev.poll(sm.thread), Ok(false));
    assert_eq!(dev.poll(sm.thread), Ok(false));
}

#[test]
fn nonblocking_read_does_not_reserve_the_next_call() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    assert_eq!(svc.talk(&[], true, true), Err(Error::Again));
    let call = client.call(client_handle, ECHO, 0, b"", &[]);
    assert_eq!(client.talk(&[call], true, true), Err(Error::Again));

    svc.thread.tid = 22;
    let rs = svc.talk(&[Command::EnterLooper], true, true).unwrap();
    assert_eq!(deliveries(&rs)[0].1.code, ECHO);
}

#[test]
fn interrupted_read_does_not_reserve_the_next_call() {
    let World {
        dev,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    dev.interrupt(svc.thread);
    assert_eq!(svc.talk(&[], true, false), Err(Error::Interrupted));
    let call = client.call(client_handle, ECHO, 0, b"", &[]);
    client.talk(&[call], false, true).unwrap();
    svc.thread.tid = 22;
    let rs = svc.talk(&[Command::EnterLooper], true, true).unwrap();
    assert_eq!(deliveries(&rs)[0].1.code, ECHO);
}

#[test]
fn thread_exit_fails_the_call_on_its_stack() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    let call = client.call(client_handle, ECHO, 0, b"", &[]);
    assert_eq!(client.talk(&[call], true, true), Err(Error::Again));
    assert_eq!(deliveries(&svc.drain(&[]))[0].1.code, ECHO);
    assert_eq!(svc.ioctl(BINDER_THREAD_EXIT, &[0; 4]).0, Ok(0));
    assert_eq!(
        client.talk(&[], true, true).unwrap(),
        [Return::Noop, Return::TransactionComplete, Return::DeadReply]
    );
    assert_eq!(client.talk(&[], true, true), Err(Error::Again));
}

#[test]
fn held_oneway_keeps_its_own_payload_when_another_node_overtakes_it() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    // Get a second node in the same service process.
    let lookup = client.call(client_handle, GET_SERVICE, 0, b"", &[]);
    client.drain(&[lookup]);
    let request = deliveries(&svc.drain(&[]))[0].1;
    let other = NODE + 0x100;
    let reply = svc.reply(b"", &[(0, binder(other, 0))]);
    svc.drain(&[Command::FreeBuffer(request.buffer), reply]);
    let rs = client.drain(&[]);
    let (_, got, _) = only_delivery(&mut client, &rs);
    let Object::Handle { handle: second, .. } = got.objects[0] else {
        panic!()
    };
    client.drain(&[Command::Acquire(second), Command::FreeBuffer(got.tr.buffer)]);
    let refs = svc.drain(&[]);
    svc.drain(&acks(&refs));

    // Both queued parcels use identical inline bytes, including the pointer.
    // Each must retain the bytes captured at submission time.
    let first = client.call(client_handle, 1, TF_ONE_WAY, b"", &[]);
    let src = client.put(b"held");
    let objects = [(
        0,
        Object::Buffer {
            flags: 0,
            buffer: src,
            length: 4,
            parent: 0,
            parent_offset: 0,
        },
    )];
    let held = client.call_sg(client_handle, ECHO, TF_ONE_WAY, b"", &objects, 8);
    client.drain(&[first, held]);
    client.host.write(src, b"fast").unwrap();
    let fast = client.call_sg(second, ECHO, TF_ONE_WAY, b"", &objects, 8);
    let sync = client.call(client_handle, 3, 0, b"", &[]);
    client.drain(&[fast, sync]);

    let rs = svc.talk(&[], true, true).unwrap();
    let first = deliveries(&rs)[0].1;
    assert_eq!(first.code, 1);
    let check = |svc: &mut P, rs: &[Return], target, bytes: &[u8]| {
        let (_, got, _) = only_delivery(svc, rs);
        assert_eq!(got.tr.target, target);
        let [Object::Buffer { buffer, .. }] = got.objects.as_slice() else {
            panic!("missing buffer")
        };
        assert_eq!(svc.get(*buffer, 4), bytes);
    };
    let rs = svc.talk(&[], true, true).unwrap();
    check(&mut svc, &rs, other, b"fast");
    let rs = svc.talk(&[], true, true).unwrap();
    assert_eq!(deliveries(&rs)[0].1.code, 3);
    let reply = svc.reply(b"", &[]);
    assert_eq!(svc.drain(&[reply]), [Return::TransactionComplete]);
    let rs = svc.drain(&[Command::FreeBuffer(first.buffer)]);
    check(&mut svc, &rs, NODE, b"held");
}

#[test]
fn looper_requests_a_worker_on_plain_reply_completion() {
    let World {
        mut client,
        mut svc,
        client_handle,
        ..
    } = world();
    let call = client.call(client_handle, ECHO, 0, b"", &[]);
    client.drain(&[call]);
    let rs = svc.talk(&[], true, true).unwrap();
    assert!(matches!(
        rs.as_slice(),
        [Return::Noop, Return::Transaction(_)]
    ));
    assert_eq!(
        svc.ioctl(BINDER_SET_MAX_THREADS, &1u32.to_le_bytes()).0,
        Ok(0)
    );
    let reply = svc.reply(b"", &[]);
    assert_eq!(
        svc.talk(&[reply], true, true).unwrap(),
        [Return::SpawnLooper, Return::TransactionComplete]
    );
    let rs = client.talk(&[], true, true).unwrap();
    assert!(matches!(
        rs.as_slice(),
        [Return::Noop, Return::TransactionComplete, Return::Reply(_)]
    ));
}

#[test]
fn spawn_waits_for_the_last_idle_looper_and_respects_registration() {
    let World {
        mut client,
        mut svc,
        client_handle,
        ..
    } = world();
    assert_eq!(
        svc.ioctl(BINDER_SET_MAX_THREADS, &1u32.to_le_bytes()).0,
        Ok(0)
    );
    let main = svc.thread;
    assert_eq!(svc.dev.poll(main), Ok(false));
    svc.thread.tid = 22;
    svc.talk(&[Command::EnterLooper], false, true).unwrap();
    assert_eq!(svc.dev.poll(svc.thread), Ok(false));

    let mut send = |svc: &mut P, prefix| {
        let call = client.call(client_handle, ECHO, TF_ONE_WAY, b"", &[]);
        assert_eq!(client.drain(&[call]), [Return::TransactionComplete]);
        let rs = svc.talk(&[], true, true).unwrap();
        assert_eq!(rs[0], prefix);
        let tr = deliveries(&rs)[0].1;
        svc.talk(&[Command::FreeBuffer(tr.buffer)], false, true)
            .unwrap();
    };
    let spare = svc.thread;
    svc.thread = main;
    send(&mut svc, Return::Noop);
    svc.thread = spare;
    svc.talk(&[Command::ExitLooper], false, true).unwrap();
    svc.thread = main;
    send(&mut svc, Return::SpawnLooper);
    send(&mut svc, Return::Noop); // Request still pending.
    svc.thread.tid = 23;
    svc.talk(&[Command::RegisterLooper], false, true).unwrap();
    send(&mut svc, Return::Noop); // Pool at its limit.
    assert_eq!(
        svc.ioctl(BINDER_SET_MAX_THREADS, &2u32.to_le_bytes()).0,
        Ok(0)
    );
    send(&mut svc, Return::SpawnLooper);
}

fn weak_binder(ptr: u64, flags: u32) -> Object {
    Object::Binder {
        weak: true,
        flags,
        ptr,
        cookie: ptr + 8,
    }
}

#[test]
fn weak_and_strong_ref_transitions_and_done_acks() {
    let World {
        mut sm,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();

    // 1. Weak-only binder object: owner receives BR_INCREFS only (no BR_ACQUIRE),
    //    stays alive until BC_INCREFS_DONE, then receives BR_DECREFS when last ref goes.
    let weak_ptr = 0x8100;
    let weak_pc = PtrCookie {
        ptr: weak_ptr,
        cookie: weak_ptr + 8,
    };
    let send_weak = svc.call(
        0,
        ADD_SERVICE,
        TF_ONE_WAY,
        b"",
        &[(0, weak_binder(weak_ptr, 0))],
    );
    let rs = svc.drain(&[send_weak]);
    assert!(rs.contains(&Return::IncRefs(weak_pc)), "{rs:?}");
    assert!(
        !rs.iter()
            .any(|r| matches!(r, Return::Acquire(pc) if *pc == weak_pc)),
        "{rs:?}"
    );

    let rs = sm.drain(&[]);
    let (_, got, _) = only_delivery(&mut sm, &rs);
    let Object::Handle {
        weak: true,
        handle: wh,
        ..
    } = got.objects[0]
    else {
        panic!("expected weak handle, got {:?}", got.objects);
    };
    // Acquire on a weak-only handle is ignored; transacting to it fails with BR_FAILED_REPLY.
    let bad_call = sm.call(wh, ECHO, 0, b"", &[]);
    let rs = sm.drain(&[
        Command::IncRefs(wh),
        Command::Acquire(wh),
        Command::FreeBuffer(got.tr.buffer),
        bad_call,
    ]);
    assert!(rs.contains(&Return::FailedReply), "{rs:?}");

    // Drop the weak handle before svc sends BC_INCREFS_DONE: BR_DECREFS must wait for done.
    sm.drain(&[Command::DecRefs(wh), Command::DecRefs(wh)]); // second DecRefs is underflow, ignored
    assert!(
        !svc.drain(&[]).contains(&Return::DecRefs(weak_pc)),
        "BR_DECREFS must not arrive before BC_INCREFS_DONE"
    );
    // Wrong cookie on BC_INCREFS_DONE is ignored.
    let wrong_done = Command::IncRefsDone(PtrCookie {
        ptr: weak_ptr,
        cookie: weak_ptr + 99,
    });
    assert!(!svc.drain(&[wrong_done]).contains(&Return::DecRefs(weak_pc)));
    // Matching BC_INCREFS_DONE lets the node release and emit BR_DECREFS.
    let rs = svc.drain(&[Command::IncRefsDone(weak_pc)]);
    assert!(rs.contains(&Return::DecRefs(weak_pc)), "{rs:?}");
    assert!(
        !rs.contains(&Return::Release(weak_pc)),
        "weak-only node must not emit BR_RELEASE: {rs:?}"
    );

    // 2. Strong ref with multiple increments, strong->weak downgrade, and underflow decs.
    let node_pc = PtrCookie {
        ptr: NODE,
        cookie: NODE + 8,
    };
    // Drop sm's strong ref so client is the sole strong holder.
    sm.drain(&[Command::Release(1), Command::DecRefs(1)]);
    assert!(!svc.drain(&[]).contains(&Return::Release(node_pc)));

    // Client takes an extra strong ref and a weak ref.
    client.drain(&[
        Command::Acquire(client_handle),
        Command::IncRefs(client_handle),
    ]);
    // First release still leaves one strong ref.
    client.drain(&[Command::Release(client_handle)]);
    assert!(!svc.drain(&[]).contains(&Return::Release(node_pc)));
    // Second release drops the last strong ref while weak ref remains: BR_RELEASE only.
    client.drain(&[
        Command::Release(client_handle),
        Command::Release(client_handle),
    ]);
    let rs = svc.drain(&[]);
    assert!(rs.contains(&Return::Release(node_pc)), "{rs:?}");
    assert!(
        !rs.contains(&Return::DecRefs(node_pc)),
        "weak ref still held: {rs:?}"
    );
    // Dropping the weak ref emits BR_DECREFS.
    client.drain(&[
        Command::DecRefs(client_handle),
        Command::DecRefs(client_handle),
    ]);
    let rs = svc.drain(&[]);
    assert!(rs.contains(&Return::DecRefs(node_pc)), "{rs:?}");
}

#[test]
fn node_stays_alive_while_pending_transaction_remains() {
    let World {
        mut sm,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    let node_pc = PtrCookie {
        ptr: NODE,
        cookie: NODE + 8,
    };

    // Queue a oneway call to svc before anyone drops references.
    let call = client.call(client_handle, ECHO, TF_ONE_WAY, b"in-flight", &[]);
    assert_eq!(client.drain(&[call]), [Return::TransactionComplete]);

    // Both sm and client drop every reference to NODE while the transaction is still pending.
    sm.drain(&[Command::Release(1), Command::DecRefs(1)]);
    client.drain(&[
        Command::Release(client_handle),
        Command::DecRefs(client_handle),
    ]);

    // svc receives the pending transaction and must NOT see BR_RELEASE / BR_DECREFS yet.
    let rs = svc.drain(&[]);
    let (_, got, _) = only_delivery(&mut svc, &rs);
    assert_eq!(got.data, b"in-flight");
    assert!(
        !rs.contains(&Return::Release(node_pc)) && !rs.contains(&Return::DecRefs(node_pc)),
        "node released while transaction buffer was still live: {rs:?}"
    );

    // Once svc frees the transaction buffer, no refs or pending transactions remain.
    let rs = svc.drain(&[Command::FreeBuffer(got.tr.buffer)]);
    assert!(rs.contains(&Return::Release(node_pc)), "{rs:?}");
    assert!(rs.contains(&Return::DecRefs(node_pc)), "{rs:?}");
}

#[test]
fn handle_zero_context_manager_refs_and_node_info_permissions() {
    let World {
        dev,
        mut sm,
        mut client,
        client_handle,
        ..
    } = world();

    // Context manager can query BINDER_GET_NODE_INFO_FOR_REF on its strong handle 1.
    let req = NodeInfoForRef {
        handle: 1,
        ..Default::default()
    };
    let (res, out) = sm.ioctl(BINDER_GET_NODE_INFO_FOR_REF, &req.to_vec());
    assert_eq!(res, Ok(0));
    let info = NodeInfoForRef::decode(&out);
    assert!(info.strong_count >= 2, "{info:?}");

    // Non-context-manager calling BINDER_GET_NODE_INFO_FOR_REF must get EPERM.
    let req_client = NodeInfoForRef {
        handle: client_handle,
        ..Default::default()
    };
    let (res, _) = client.ioctl(BINDER_GET_NODE_INFO_FOR_REF, &req_client.to_vec());
    assert_eq!(res, Err(Error::Permission));

    // Client acquires handle 0 (context manager) and requests death notification on it.
    client.drain(&[
        Command::IncRefs(0),
        Command::Acquire(0),
        Command::RequestDeathNotification(HandleCookie {
            handle: 0,
            cookie: 0xc001,
        }),
    ]);

    // When the context manager exits, client gets BR_DEAD_BINDER for handle 0,
    // and calling handle 0 returns BR_DEAD_REPLY.
    dev.close(sm.proc);
    let rs = client.drain(&[]);
    assert_eq!(rs, [Return::DeadBinder(0xc001)]);
    let call0 = client.call(0, ECHO, 0, b"", &[]);
    let rs = client.drain(&[Command::DeadBinderDone(0xc001), call0]);
    assert!(rs.contains(&Return::DeadReply), "{rs:?}");

    // Client releases handle 0 cleanly.
    client.drain(&[Command::Release(0), Command::DecRefs(0)]);
}

#[test]
fn released_and_weak_handles_do_not_report_frozen_reply() {
    let World {
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();

    // Give client a second, weak-only handle to a second node on svc.
    let weak_ptr = 0x8200;
    let call = client.call(client_handle, ECHO, 0, b"", &[]);
    assert_eq!(client.talk(&[call], true, true), Err(Error::Again));
    let rs = svc.drain(&[]);
    let (_, got, _) = only_delivery(&mut svc, &rs);
    let reply = svc.reply(b"", &[(0, weak_binder(weak_ptr, 0))]);
    let rs = svc.drain(&[Command::FreeBuffer(got.tr.buffer), reply]);
    svc.drain(&acks(&rs));
    let rs = client.drain(&[]);
    let (_, rep, _) = only_delivery(&mut client, &rs);
    let Object::Handle {
        weak: true,
        handle: weak_h,
        ..
    } = rep.objects[0]
    else {
        panic!("expected weak handle, got {:?}", rep.objects);
    };
    client.drain(&[Command::IncRefs(weak_h), Command::FreeBuffer(rep.tr.buffer)]);

    // Release client_handle completely.
    client.drain(&[
        Command::Release(client_handle),
        Command::DecRefs(client_handle),
    ]);

    // Freeze svc.
    let freeze = FreezeInfo {
        pid: 2,
        enable: 1,
        timeout_ms: 0,
    };
    assert_eq!(client.ioctl(BINDER_FREEZE, &freeze.to_vec()).0, Ok(0));

    // Calling the released handle must fail with BR_FAILED_REPLY, not BR_FROZEN_REPLY.
    let call_released = client.call(client_handle, ECHO, 0, b"", &[]);
    assert_eq!(client.drain(&[call_released]), [Return::FailedReply]);

    // Calling the weak-only handle must also fail with BR_FAILED_REPLY, not BR_FROZEN_REPLY.
    let call_weak = client.call(weak_h, ECHO, 0, b"", &[]);
    assert_eq!(client.drain(&[call_weak]), [Return::FailedReply]);

    // Requesting a freeze notification on the released handle must return BR_ERROR(-EINVAL).
    let watch = Command::RequestFreezeNotification(HandleCookie {
        handle: client_handle,
        cookie: 0x1234,
    });
    assert_eq!(
        client.drain(&[watch]),
        [Return::Error(-(anzu_abi::errno::EINVAL as i32))]
    );
}

#[test]
fn death_notification_after_death_and_multiple_clients_once_each() {
    let World {
        mem,
        dev,
        mut sm,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();

    // Register a second node on svc and pass both nodes to client, and pass NODE to client2.
    let node2 = 0x5100;
    let reg2 = svc.call(0, ADD_SERVICE, TF_ONE_WAY, b"", &[(0, binder(node2, 0))]);
    let rs = svc.drain(&[reg2]);
    svc.drain(&acks(&rs));
    let rs = sm.drain(&[]);
    let (_, got, _) = only_delivery(&mut sm, &rs);
    let Object::Handle { handle: sm_h2, .. } = got.objects[0] else {
        panic!()
    };
    sm.drain(&[Command::Acquire(sm_h2), Command::FreeBuffer(got.tr.buffer)]);

    // Give client handle to node2.
    let lookup2 = client.call(0, GET_SERVICE, 0, b"", &[]);
    assert_eq!(client.talk(&[lookup2], true, true), Err(Error::Again));
    let rs = sm.drain(&[]);
    let (_, got, _) = only_delivery(&mut sm, &rs);
    let rep = sm.reply(b"", &[(0, handle(sm_h2))]);
    sm.drain(&[Command::FreeBuffer(got.tr.buffer), rep]);
    let rs = client.drain(&[]);
    let (_, got, _) = only_delivery(&mut client, &rs);
    let Object::Handle {
        handle: client_h2, ..
    } = got.objects[0]
    else {
        panic!()
    };
    client.drain(&[
        Command::Acquire(client_h2),
        Command::FreeBuffer(got.tr.buffer),
    ]);

    // Create client2 and client3, both holding handles to NODE.
    let mut client2 = P::new(&dev, &mem, 4);
    let mut client3 = P::new(&dev, &mem, 5);
    let mut give_node = |c: &mut P| -> u32 {
        let req = c.call(0, GET_SERVICE, 0, b"", &[]);
        assert_eq!(c.talk(&[req], true, true), Err(Error::Again));
        let rs = sm.drain(&[]);
        let (_, got, _) = only_delivery(&mut sm, &rs);
        let rep = sm.reply(b"", &[(0, handle(1))]);
        sm.drain(&[Command::FreeBuffer(got.tr.buffer), rep]);
        let rs = c.drain(&[]);
        let (_, got, _) = only_delivery(c, &rs);
        let Object::Handle { handle: h, .. } = got.objects[0] else {
            panic!()
        };
        c.drain(&[Command::Acquire(h), Command::FreeBuffer(got.tr.buffer)]);
        h
    };
    let c2_h = give_node(&mut client2);
    let c3_h = give_node(&mut client3);

    // client requests death on both handles (duplicate request on client_handle ignored,
    // invalid handle ignored). client2 requests death on c2_h. client3 waits until AFTER death.
    client.drain(&[
        Command::RequestDeathNotification(HandleCookie {
            handle: client_handle,
            cookie: 0x101,
        }),
        Command::RequestDeathNotification(HandleCookie {
            handle: client_handle,
            cookie: 0x999,
        }),
        Command::RequestDeathNotification(HandleCookie {
            handle: client_h2,
            cookie: 0x102,
        }),
        Command::RequestDeathNotification(HandleCookie {
            handle: 99,
            cookie: 0xbad,
        }),
    ]);
    client2.drain(&[Command::RequestDeathNotification(HandleCookie {
        handle: c2_h,
        cookie: 0x201,
    })]);

    // svc exits: client receives one BR_DEAD_BINDER per read (two total), client2 receives one.
    dev.close(svc.proc);
    let first_read = client.talk(&[], true, true).unwrap();
    let second_read = client.talk(&[], true, true).unwrap();
    let d1: Vec<u64> = first_read
        .iter()
        .filter_map(|r| match *r {
            Return::DeadBinder(c) => Some(c),
            _ => None,
        })
        .collect();
    let d2: Vec<u64> = second_read
        .iter()
        .filter_map(|r| match *r {
            Return::DeadBinder(c) => Some(c),
            _ => None,
        })
        .collect();
    assert_eq!(
        d1.len(),
        1,
        "one death notification per read: {first_read:?}"
    );
    assert_eq!(
        d2.len(),
        1,
        "one death notification per read: {second_read:?}"
    );
    let mut got_cookies = vec![d1[0], d2[0]];
    got_cookies.sort_unstable();
    assert_eq!(got_cookies, [0x101, 0x102]);
    assert_eq!(client.drain(&[]), [], "each death delivered once");
    client.drain(&[
        Command::DeadBinderDone(0x101),
        Command::DeadBinderDone(0x102),
    ]);

    assert_eq!(client2.drain(&[]), [Return::DeadBinder(0x201)]);
    assert_eq!(client2.drain(&[Command::DeadBinderDone(0x201)]), []);

    // client3 requests death notification AFTER svc already died -> receives BR_DEAD_BINDER immediately.
    let req_late = Command::RequestDeathNotification(HandleCookie {
        handle: c3_h,
        cookie: 0x301,
    });
    assert_eq!(client3.drain(&[req_late]), [Return::DeadBinder(0x301)]);
    assert_eq!(client3.drain(&[Command::DeadBinderDone(0x301)]), []);
}

#[test]
fn clear_death_notification_normal_and_racing_death() {
    let World {
        mem,
        dev,
        mut sm,
        svc,
        mut client,
        client_handle,
        ..
    } = world();

    // Second client (looper) and third client (non-looper) to test all clear paths.
    let mut looper = P::new(&dev, &mem, 4);
    looper.drain(&[Command::EnterLooper]);
    let mut after_done = P::new(&dev, &mem, 5);
    let mut give = |c: &mut P| -> u32 {
        let req = c.call(0, GET_SERVICE, 0, b"", &[]);
        assert_eq!(c.talk(&[req], true, true), Err(Error::Again));
        let rs = sm.drain(&[]);
        let (_, got, _) = only_delivery(&mut sm, &rs);
        let rep = sm.reply(b"", &[(0, handle(1))]);
        sm.drain(&[Command::FreeBuffer(got.tr.buffer), rep]);
        let rs = c.drain(&[]);
        let (_, got, _) = only_delivery(c, &rs);
        let Object::Handle { handle: h, .. } = got.objects[0] else {
            panic!()
        };
        c.drain(&[Command::Acquire(h), Command::FreeBuffer(got.tr.buffer)]);
        h
    };
    let lh = give(&mut looper);
    let ah = give(&mut after_done);

    // 1. Normal clear on non-looper (client) and looper: wrong cookie ignored, right cookie confirmed.
    client.drain(&[Command::RequestDeathNotification(HandleCookie {
        handle: client_handle,
        cookie: 0x11,
    })]);
    assert_eq!(
        client.drain(&[Command::ClearDeathNotification(HandleCookie {
            handle: client_handle,
            cookie: 0x99,
        })]),
        []
    );
    assert_eq!(
        client.drain(&[Command::ClearDeathNotification(HandleCookie {
            handle: client_handle,
            cookie: 0x11,
        })]),
        [Return::ClearDeathNotificationDone(0x11)]
    );

    // Re-register with a new cookie after clearing, then clear on looper while alive.
    looper.drain(&[Command::RequestDeathNotification(HandleCookie {
        handle: lh,
        cookie: 0x21,
    })]);
    assert_eq!(
        looper.drain(&[Command::ClearDeathNotification(HandleCookie {
            handle: lh,
            cookie: 0x21,
        })]),
        [Return::ClearDeathNotificationDone(0x21)]
    );

    // Arm three clients for death-race tests:
    // - client: clear while death is QUEUED (unread)
    // - looper: clear while death is DELIVERED (unacked)
    // - after_done: clear AFTER BC_DEAD_BINDER_DONE
    client.drain(&[Command::RequestDeathNotification(HandleCookie {
        handle: client_handle,
        cookie: 0x31,
    })]);
    looper.drain(&[Command::RequestDeathNotification(HandleCookie {
        handle: lh,
        cookie: 0x32,
    })]);
    after_done.drain(&[Command::RequestDeathNotification(HandleCookie {
        handle: ah,
        cookie: 0x33,
    })]);

    dev.close(svc.proc);

    // Clear racing queued death: BR_DEAD_BINDER still arrives first, then
    // BR_CLEAR_DEATH_NOTIFICATION_DONE after BC_DEAD_BINDER_DONE.
    let rs = client.drain(&[Command::ClearDeathNotification(HandleCookie {
        handle: client_handle,
        cookie: 0x31,
    })]);
    assert_eq!(rs, [Return::DeadBinder(0x31)]);
    let rs = client.drain(&[Command::DeadBinderDone(0x31)]);
    assert_eq!(rs, [Return::ClearDeathNotificationDone(0x31)]);

    // Clear racing delivered-but-unacked death: confirmed only after BC_DEAD_BINDER_DONE.
    assert_eq!(looper.drain(&[]), [Return::DeadBinder(0x32)]);
    assert_eq!(
        looper.drain(&[Command::ClearDeathNotification(HandleCookie {
            handle: lh,
            cookie: 0x32,
        })]),
        []
    );
    assert_eq!(
        looper.drain(&[Command::DeadBinderDone(0x32)]),
        [Return::ClearDeathNotificationDone(0x32)]
    );

    // Clear after BC_DEAD_BINDER_DONE: confirmed immediately.
    assert_eq!(after_done.drain(&[]), [Return::DeadBinder(0x33)]);
    assert_eq!(after_done.drain(&[Command::DeadBinderDone(0x33)]), []);
    assert_eq!(
        after_done.drain(&[Command::ClearDeathNotification(HandleCookie {
            handle: ah,
            cookie: 0x33,
        })]),
        [Return::ClearDeathNotificationDone(0x33)]
    );
}

#[test]
fn process_exit_mid_transaction_and_sender_exit_preserves_queued_oneway() {
    // 1. Server exits while a sync call is still queued (unread) -> caller gets BR_DEAD_REPLY.
    let World {
        dev,
        svc,
        mut client,
        client_handle,
        ..
    } = world();
    let call = client.call(client_handle, ECHO, 0, b"queued", &[]);
    assert_eq!(client.talk(&[call], true, true), Err(Error::Again));
    dev.close(svc.proc);
    assert!(client.drain(&[]).contains(&Return::DeadReply));

    // 2. Server thread calls BINDER_THREAD_EXIT while handling a sync call -> caller gets BR_DEAD_REPLY.
    let World {
        dev,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    let call = client.call(client_handle, ECHO, 0, b"mid", &[]);
    assert_eq!(client.talk(&[call], true, true), Err(Error::Again));
    let rs = svc.drain(&[]);
    let (_, got, _) = only_delivery(&mut svc, &rs);
    assert_eq!(got.data, b"mid");
    dev.thread_exit(svc.thread);
    assert!(client.drain(&[]).contains(&Return::DeadReply));

    // 3. Client holding the last remote ref exits without BC_RELEASE -> owner gets BR_RELEASE + BR_DECREFS.
    let World {
        dev,
        mut sm,
        mut svc,
        client,
        ..
    } = world();
    let node_pc = PtrCookie {
        ptr: NODE,
        cookie: NODE + 8,
    };
    sm.drain(&[Command::Release(1), Command::DecRefs(1)]);
    assert!(!svc.drain(&[]).contains(&Return::Release(node_pc)));
    dev.close(client.proc);
    let rs = svc.drain(&[]);
    assert!(rs.contains(&Return::Release(node_pc)), "{rs:?}");
    assert!(rs.contains(&Return::DecRefs(node_pc)), "{rs:?}");

    // 4. Sender queues a oneway SG transaction and exits before target reads it:
    //    the queued oneway transaction must still arrive with its SG payload intact.
    let World {
        dev,
        mut svc,
        mut client,
        client_handle,
        ..
    } = world();
    let payload = b"from-exiting-client";
    let payload_addr = client.put(payload);
    let sg_obj = Object::Buffer {
        flags: 0,
        buffer: payload_addr,
        length: payload.len() as u64,
        parent: 0,
        parent_offset: 0,
    };
    let tr = client.tr(client_handle, ECHO, TF_ONE_WAY, b"", &[(0, sg_obj)]);
    let sg_cmd = Command::TransactionSg(TransactionDataSg {
        transaction_data: tr,
        buffers_size: (payload.len().next_multiple_of(8)) as u64,
    });
    assert_eq!(client.drain(&[sg_cmd]), [Return::TransactionComplete]);
    dev.close(client.proc);
    let rs = svc.drain(&[]);
    let (_, got, _) = only_delivery(&mut svc, &rs);
    let Object::Buffer { buffer, length, .. } = got.objects[0] else {
        panic!("expected SG buffer object, got {:?}", got.objects);
    };
    assert_eq!(length as usize, payload.len());
    assert_eq!(svc.get(buffer, payload.len()), payload);
}

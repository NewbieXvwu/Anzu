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
        let objects = walk(&data, &offsets, 0)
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
    // While handling it, the service calls the callback.
    let nested = svc.call(cb, 9, 0, b"ping", &[]);
    assert_eq!(svc.talk(&[nested], true, true), Err(Error::Again));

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

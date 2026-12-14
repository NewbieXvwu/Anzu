// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux `signalfd` (`signalfd4(2)`).
//!
//! Reads queued signals matching the descriptor's mask from a thread's
//! [`SharedSigQueue`] first and then its process's [`SharedSigQueue`],
//! formatting each into a 128-byte [`signalfd_siginfo`] record, and implements
//! [`Pollable`] for integration with [`crate::epoll::Epoll`].

use core::mem::size_of;
use std::sync::{Arc, Mutex, Weak};

use anzu_abi::errno::{EAGAIN, EBADF, EINTR, EINVAL};
use anzu_abi::uapi::{EPOLLHUP, EPOLLIN, EPOLLRDNORM, SFD_CLOEXEC, SFD_NONBLOCK, signalfd_siginfo};

use crate::signal::{SigInfo, UNBLOCKABLE, sig};
use crate::sigqueue::{QueuedSignal, SharedSigQueue};
use crate::waitq::{
    Pollable, PollableId, WaitCallback, WaitEvent, WaitKey, WaitQueue, WaitResult, Waiter,
};

/// Size of a single `struct signalfd_siginfo` record in bytes (128).
pub const SIGNALFD_SIGINFO_SIZE: usize = size_of::<signalfd_siginfo>();

const _: () = {
    assert!(SIGNALFD_SIGINFO_SIZE == 128);
};

// Linux `si_code` values used to classify which union arm of `siginfo_t` is active.
const SI_USER: i32 = 0;
const SI_KERNEL: i32 = 0x80;
const SI_QUEUE: i32 = -1;
const SI_TIMER: i32 = -2;
const SI_MESGQ: i32 = -3;
const SI_ASYNCIO: i32 = -4;
const SI_TKILL: i32 = -6;
const SIGPOLL: u32 = 29;
const SIGSYS: u32 = 31;

/// Converts a Linux 128-byte `siginfo_t` into a 128-byte [`signalfd_siginfo`].
pub fn siginfo_to_signalfd(sig: &QueuedSignal) -> signalfd_siginfo {
    let b: &SigInfo = &sig.info;
    let u32_at = |off: usize| u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
    let i32_at = |off: usize| i32::from_le_bytes(b[off..off + 4].try_into().unwrap());
    let u64_at = |off: usize| u64::from_le_bytes(b[off..off + 8].try_into().unwrap());
    let u16_at = |off: usize| u16::from_le_bytes(b[off..off + 2].try_into().unwrap());

    let signo = {
        let s = u32_at(0);
        if s != 0 { s } else { sig.signo }
    };
    let errno = i32_at(4);
    let code = i32_at(8);

    let mut out = signalfd_siginfo {
        ssi_signo: signo,
        ssi_errno: errno,
        ssi_code: code,
        ssi_pid: 0,
        ssi_uid: 0,
        ssi_fd: 0,
        ssi_tid: 0,
        ssi_band: 0,
        ssi_overrun: 0,
        ssi_trapno: 0,
        ssi_status: 0,
        ssi_int: 0,
        ssi_ptr: 0,
        ssi_utime: 0,
        ssi_stime: 0,
        ssi_addr: 0,
        ssi_addr_lsb: 0,
        __pad2: 0,
        ssi_syscall: 0,
        ssi_call_addr: 0,
        ssi_arch: 0,
        __pad: [0; 28],
    };

    // Match Linux `signalfd_copyinfo` union decoding on arm64 (`_sifields` starts at offset 16).
    match code {
        SI_USER | SI_TKILL => {
            out.ssi_pid = u32_at(16);
            out.ssi_uid = u32_at(20);
        }
        SI_QUEUE | SI_MESGQ | SI_ASYNCIO => {
            out.ssi_pid = u32_at(16);
            out.ssi_uid = u32_at(20);
            out.ssi_int = i32_at(24);
            out.ssi_ptr = u64_at(24);
        }
        SI_TIMER => {
            out.ssi_tid = u32_at(16);
            out.ssi_overrun = u32_at(20);
            out.ssi_int = i32_at(24);
            out.ssi_ptr = u64_at(24);
        }
        SI_KERNEL => {}
        c if c > 0 => match signo {
            sig::SIGCHLD => {
                out.ssi_pid = u32_at(16);
                out.ssi_uid = u32_at(20);
                out.ssi_status = i32_at(24);
                out.ssi_utime = u64_at(32);
                out.ssi_stime = u64_at(40);
            }
            sig::SIGILL | sig::SIGFPE | sig::SIGSEGV | sig::SIGBUS | sig::SIGTRAP => {
                out.ssi_addr = u64_at(16);
                out.ssi_addr_lsb = u16_at(24);
            }
            SIGPOLL => {
                out.ssi_band = u32_at(16);
                out.ssi_fd = i32_at(24);
            }
            SIGSYS => {
                out.ssi_call_addr = u64_at(16);
                out.ssi_syscall = i32_at(24);
                out.ssi_arch = u32_at(28);
            }
            _ => {
                out.ssi_pid = u32_at(16);
                out.ssi_uid = u32_at(20);
            }
        },
        _ => {
            // Other negative si_code values (e.g. SI_DETHREAD, custom RT codes): copy _rt fields.
            out.ssi_pid = u32_at(16);
            out.ssi_uid = u32_at(20);
            out.ssi_int = i32_at(24);
            out.ssi_ptr = u64_at(24);
        }
    }

    out
}

/// Serializes a [`signalfd_siginfo`] into its 128-byte little-endian representation.
pub fn encode_signalfd_siginfo(info: &signalfd_siginfo, dst: &mut [u8]) {
    debug_assert!(dst.len() >= SIGNALFD_SIGINFO_SIZE);
    dst[..SIGNALFD_SIGINFO_SIZE].fill(0);
    dst[0..4].copy_from_slice(&info.ssi_signo.to_le_bytes());
    dst[4..8].copy_from_slice(&info.ssi_errno.to_le_bytes());
    dst[8..12].copy_from_slice(&info.ssi_code.to_le_bytes());
    dst[12..16].copy_from_slice(&info.ssi_pid.to_le_bytes());
    dst[16..20].copy_from_slice(&info.ssi_uid.to_le_bytes());
    dst[20..24].copy_from_slice(&info.ssi_fd.to_le_bytes());
    dst[24..28].copy_from_slice(&info.ssi_tid.to_le_bytes());
    dst[28..32].copy_from_slice(&info.ssi_band.to_le_bytes());
    dst[32..36].copy_from_slice(&info.ssi_overrun.to_le_bytes());
    dst[36..40].copy_from_slice(&info.ssi_trapno.to_le_bytes());
    dst[40..44].copy_from_slice(&info.ssi_status.to_le_bytes());
    dst[44..48].copy_from_slice(&info.ssi_int.to_le_bytes());
    dst[48..56].copy_from_slice(&info.ssi_ptr.to_le_bytes());
    dst[56..64].copy_from_slice(&info.ssi_utime.to_le_bytes());
    dst[64..72].copy_from_slice(&info.ssi_stime.to_le_bytes());
    dst[72..80].copy_from_slice(&info.ssi_addr.to_le_bytes());
    dst[80..82].copy_from_slice(&info.ssi_addr_lsb.to_le_bytes());
    dst[82..84].copy_from_slice(&info.__pad2.to_le_bytes());
    dst[84..88].copy_from_slice(&info.ssi_syscall.to_le_bytes());
    dst[88..96].copy_from_slice(&info.ssi_call_addr.to_le_bytes());
    dst[96..100].copy_from_slice(&info.ssi_arch.to_le_bytes());
    dst[100..128].copy_from_slice(&info.__pad);
}

struct State {
    mask: u64,
    nonblock: bool,
    closed: bool,
    thread_key: Option<WaitKey>,
    process_key: Option<WaitKey>,
}

struct SignalFdInner {
    id: PollableId,
    cloexec: bool,
    thread_queue: Arc<SharedSigQueue>,
    process_queue: Arc<SharedSigQueue>,
    state: Mutex<State>,
    waitq: WaitQueue,
}

impl SignalFdInner {
    fn has_ready(&self, mask: u64) -> bool {
        let pending = self.thread_queue.pending() | self.process_queue.pending();
        (pending & mask) != 0
    }

    fn on_queue_notify(&self) {
        let ready = {
            let st = self.state.lock().unwrap();
            !st.closed && self.has_ready(st.mask)
        };
        if ready {
            self.waitq.notify(EPOLLIN | EPOLLRDNORM);
        }
    }

    fn close(&self) {
        let (tk, pk) = {
            let mut st = self.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.closed = true;
            (st.thread_key.take(), st.process_key.take())
        };
        if let Some(k) = tk {
            self.thread_queue.unregister_waiter(k);
        }
        if let Some(k) = pk {
            self.process_queue.unregister_waiter(k);
        }
        self.waitq.close();
    }
}

/// Host-neutral `signalfd` file description implementing [`Pollable`].
pub struct SignalFd {
    inner: Arc<SignalFdInner>,
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        self.inner.close();
    }
}

impl SignalFd {
    /// Creates a new `signalfd` monitoring `thread_queue` and `process_queue`
    /// for signals in `mask` (`signalfd4(2)`).
    ///
    /// Only `SFD_NONBLOCK` and `SFD_CLOEXEC` are accepted in `flags` (`EINVAL`
    /// otherwise). `SIGKILL` and `SIGSTOP` are silently stripped from `mask`.
    pub fn new(
        thread_queue: Arc<SharedSigQueue>,
        process_queue: Arc<SharedSigQueue>,
        mask: u64,
        flags: u32,
    ) -> Result<Arc<Self>, i64> {
        if (flags & !(SFD_NONBLOCK | SFD_CLOEXEC)) != 0 {
            return Err(EINVAL);
        }
        let nonblock = (flags & SFD_NONBLOCK) != 0;
        let cloexec = (flags & SFD_CLOEXEC) != 0;
        let sanitized_mask = mask & !UNBLOCKABLE;

        let inner = Arc::new(SignalFdInner {
            id: PollableId::next(),
            cloexec,
            thread_queue: Arc::clone(&thread_queue),
            process_queue: Arc::clone(&process_queue),
            state: Mutex::new(State {
                mask: sanitized_mask,
                nonblock,
                closed: false,
                thread_key: None,
                process_key: None,
            }),
            waitq: WaitQueue::new(),
        });

        let make_cb = |weak: Weak<SignalFdInner>| -> WaitCallback {
            Arc::new(move |ev| {
                if let WaitEvent::Ready(_) = ev
                    && let Some(sfd) = weak.upgrade()
                {
                    sfd.on_queue_notify();
                }
            })
        };

        let tk = thread_queue.register_waiter(make_cb(Arc::downgrade(&inner)));
        let pk = if Arc::ptr_eq(&thread_queue, &process_queue) {
            None
        } else {
            process_queue.register_waiter(make_cb(Arc::downgrade(&inner)))
        };

        {
            let mut st = inner.state.lock().unwrap();
            st.thread_key = tk;
            st.process_key = pk;
        }

        Ok(Arc::new(Self { inner }))
    }

    /// Replaces the accepted signal mask on an existing descriptor (`signalfd4`
    /// with `fd != -1`). `SIGKILL` and `SIGSTOP` are stripped.
    pub fn set_mask(&self, mask: u64) -> Result<(), i64> {
        let sanitized = mask & !UNBLOCKABLE;
        let wake = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return Err(EBADF);
            }
            st.mask = sanitized;
            self.inner.has_ready(sanitized)
        };
        if wake {
            self.inner.waitq.notify(EPOLLIN | EPOLLRDNORM);
        }
        Ok(())
    }

    /// Returns the current accepted signal mask.
    pub fn mask(&self) -> u64 {
        self.inner.state.lock().unwrap().mask
    }

    /// Reports whether `SFD_NONBLOCK` is set.
    pub fn is_nonblock(&self) -> bool {
        self.inner.state.lock().unwrap().nonblock
    }

    /// Updates `SFD_NONBLOCK`.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.inner.state.lock().unwrap().nonblock = nonblock;
    }

    /// Reports whether `SFD_CLOEXEC` was requested at creation.
    pub fn is_cloexec(&self) -> bool {
        self.inner.cloexec
    }

    /// Explicitly closes this `signalfd`, detaching from both signal queues.
    pub fn close(&self) {
        self.inner.close();
    }

    /// Reads as many 128-byte [`signalfd_siginfo`] records as fit in `buf`,
    /// taking from the thread queue before the process queue.
    ///
    /// - Returns `EINVAL` when `buf.len() < 128`.
    /// - Returns `EAGAIN` if non-blocking and no matching signal is pending.
    /// - Blocks with `waiter` otherwise and returns `EINTR` if interrupted.
    pub fn read(&self, buf: &mut [u8], waiter: Option<&Waiter>) -> Result<usize, i64> {
        if buf.len() < SIGNALFD_SIGINFO_SIZE {
            return Err(EINVAL);
        }
        let max_records = buf.len() / SIGNALFD_SIGINFO_SIZE;
        let mut owned_waiter: Option<Waiter> = None;

        loop {
            let (mask, nonblock) = {
                let st = self.inner.state.lock().unwrap();
                if st.closed {
                    return Err(EBADF);
                }
                (st.mask, st.nonblock)
            };

            let written = self.drain_into(buf, max_records, mask);
            if written > 0 {
                return Ok(written);
            }
            if nonblock {
                return Err(EAGAIN);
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

            // Re-check after registering so a concurrent signal push cannot be missed.
            let mask_now = {
                let st = self.inner.state.lock().unwrap();
                if st.closed {
                    self.inner.waitq.unregister(key);
                    return Err(EBADF);
                }
                st.mask
            };
            let written = self.drain_into(buf, max_records, mask_now);
            if written > 0 {
                self.inner.waitq.unregister(key);
                return Ok(written);
            }

            let res = w.wait_timeout(None);
            self.inner.waitq.unregister(key);
            if res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    fn drain_into(&self, buf: &mut [u8], max_records: usize, mask: u64) -> usize {
        let mut count = 0usize;
        while count < max_records {
            let next = self
                .inner
                .thread_queue
                .take_matching(mask)
                .or_else(|| self.inner.process_queue.take_matching(mask));
            let Some(sig) = next else {
                break;
            };
            let ssi = siginfo_to_signalfd(&sig);
            let off = count * SIGNALFD_SIGINFO_SIZE;
            encode_signalfd_siginfo(&ssi, &mut buf[off..off + SIGNALFD_SIGINFO_SIZE]);
            count += 1;
        }
        count * SIGNALFD_SIGINFO_SIZE
    }
}

impl Pollable for SignalFd {
    fn poll_id(&self) -> PollableId {
        self.inner.id
    }

    fn poll_events(&self) -> u32 {
        let st = self.inner.state.lock().unwrap();
        if st.closed {
            return EPOLLHUP;
        }
        if self.inner.has_ready(st.mask) {
            EPOLLIN | EPOLLRDNORM
        } else {
            0
        }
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
    use core::mem::offset_of;
    use std::thread;
    use std::time::Duration;

    use crate::epoll::{Epoll, EpollEvent};
    use crate::signal::{SI_USER, bit, sig, siginfo, siginfo_child, siginfo_sent};

    #[test]
    fn signalfd_siginfo_layout_matches_uapi() {
        assert_eq!(size_of::<signalfd_siginfo>(), 128);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_signo), 0);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_errno), 4);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_code), 8);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_pid), 12);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_uid), 16);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_fd), 20);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_tid), 24);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_band), 28);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_overrun), 32);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_trapno), 36);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_status), 40);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_int), 44);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_ptr), 48);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_utime), 56);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_stime), 64);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_addr), 72);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_addr_lsb), 80);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_syscall), 84);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_call_addr), 88);
        assert_eq!(offset_of!(signalfd_siginfo, ssi_arch), 96);

        // Verify encoded bytes against SIGCHLD and RT SI_QUEUE payloads.
        let chld = QueuedSignal {
            signo: sig::SIGCHLD,
            info: siginfo_child(1 /* CLD_EXITED */, 4321, 1000, 7),
        };
        let ssi = siginfo_to_signalfd(&chld);
        let mut raw = [0u8; 128];
        encode_signalfd_siginfo(&ssi, &mut raw);
        assert_eq!(
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            sig::SIGCHLD
        );
        assert_eq!(i32::from_le_bytes(raw[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(raw[12..16].try_into().unwrap()), 4321);
        assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 1000);
        assert_eq!(i32::from_le_bytes(raw[40..44].try_into().unwrap()), 7);

        let rt = QueuedSignal {
            signo: 34,
            info: siginfo(
                34,
                SI_QUEUE,
                [u64::from(99u32) | (u64::from(500u32) << 32), 0x1234_5678, 0],
            ),
        };
        let ssi_rt = siginfo_to_signalfd(&rt);
        encode_signalfd_siginfo(&ssi_rt, &mut raw);
        assert_eq!(u32::from_le_bytes(raw[0..4].try_into().unwrap()), 34);
        assert_eq!(i32::from_le_bytes(raw[8..12].try_into().unwrap()), SI_QUEUE);
        assert_eq!(u32::from_le_bytes(raw[12..16].try_into().unwrap()), 99);
        assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 500);
        assert_eq!(
            i32::from_le_bytes(raw[44..48].try_into().unwrap()),
            0x1234_5678
        );
        assert_eq!(
            u64::from_le_bytes(raw[48..56].try_into().unwrap()),
            0x1234_5678
        );
    }

    #[test]
    fn flags_short_buffer_nonblock_mask_change_and_multi_record_read() {
        let tq = SharedSigQueue::new_arc(16);
        let pq = SharedSigQueue::new_arc(16);

        // Unknown flags -> EINVAL.
        assert!(SignalFd::new(Arc::clone(&tq), Arc::clone(&pq), bit(15), 0x10).is_err());

        // SIGKILL and SIGSTOP are stripped from mask.
        let sfd = SignalFd::new(
            Arc::clone(&tq),
            Arc::clone(&pq),
            bit(15) | bit(sig::SIGKILL) | bit(sig::SIGSTOP),
            SFD_NONBLOCK | SFD_CLOEXEC,
        )
        .unwrap();
        assert_eq!(sfd.mask(), bit(15));
        assert!(sfd.is_nonblock());
        assert!(sfd.is_cloexec());

        // Buffer under 128 bytes -> EINVAL.
        let mut short = [0u8; 127];
        assert_eq!(sfd.read(&mut short, None), Err(EINVAL));

        // Empty non-blocking -> EAGAIN.
        let mut buf = [0u8; 300];
        assert_eq!(sfd.read(&mut buf, None), Err(EAGAIN));

        // Push SIGUSR1 (10) which is not in mask, then change mask to include it + RT 34.
        pq.push(10, siginfo_sent(10, SI_USER, 11, 22)).unwrap();
        assert_eq!(sfd.read(&mut buf, None), Err(EAGAIN));

        sfd.set_mask(bit(10) | bit(34)).unwrap();
        tq.push(34, siginfo(34, SI_QUEUE, [1, 101, 0])).unwrap();
        tq.push(34, siginfo(34, SI_QUEUE, [2, 202, 0])).unwrap();

        // Buffer of 300 bytes fits 2 records (256 bytes); thread queue drained before process queue.
        let n = sfd.read(&mut buf, None).unwrap();
        assert_eq!(n, 256);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 34);
        assert_eq!(u64::from_le_bytes(buf[48..56].try_into().unwrap()), 101);
        assert_eq!(u32::from_le_bytes(buf[128..132].try_into().unwrap()), 34);
        assert_eq!(u64::from_le_bytes(buf[176..184].try_into().unwrap()), 202);

        // Next read drains process queue's SIGUSR1.
        let n2 = sfd.read(&mut buf, None).unwrap();
        assert_eq!(n2, 128);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(buf[12..16].try_into().unwrap()), 11);
        assert_eq!(u32::from_le_bytes(buf[16..20].try_into().unwrap()), 22);
    }

    #[test]
    fn thread_queue_read_before_process_queue() {
        let tq = SharedSigQueue::new_arc(16);
        let pq = SharedSigQueue::new_arc(16);

        // Even though process queue has a lower signal number (2) than thread queue (15),
        // Linux signalfd_dequeue checks the thread's private pending queue before shared_pending.
        pq.push(2, siginfo_sent(2, SI_USER, 1, 0)).unwrap();
        tq.push(15, siginfo_sent(15, SI_USER, 2, 0)).unwrap();

        let sfd = SignalFd::new(tq, pq, bit(2) | bit(15), SFD_NONBLOCK).unwrap();
        let mut buf = [0u8; 256];
        assert_eq!(sfd.read(&mut buf, None).unwrap(), 256);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 15);
        assert_eq!(u32::from_le_bytes(buf[128..132].try_into().unwrap()), 2);
    }

    #[test]
    fn blocking_read_eintr_and_epoll_readiness() {
        let tq = SharedSigQueue::new_arc(16);
        let pq = SharedSigQueue::new_arc(16);
        let sfd = SignalFd::new(Arc::clone(&tq), Arc::clone(&pq), bit(15), 0).unwrap();

        // Register in epoll: initially not ready.
        let ep = Epoll::create1(0).unwrap();
        ep.ctl_add(
            5,
            &(sfd.clone() as Arc<dyn Pollable>),
            EpollEvent {
                events: EPOLLIN,
                data: 55,
            },
        )
        .unwrap();
        let mut events = [EpollEvent { events: 0, data: 0 }; 4];
        assert_eq!(ep.wait(&mut events, Some(Duration::ZERO), None).unwrap(), 0);

        // Pushing an unmasked signal from another thread wakes epoll.
        let pq_t = Arc::clone(&pq);
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            pq_t.push(15, siginfo_sent(15, SI_USER, 77, 0)).unwrap();
        });
        assert_eq!(
            ep.wait(&mut events, Some(Duration::from_secs(2)), None)
                .unwrap(),
            1
        );
        assert_eq!(events[0].data, 55);
        assert_ne!(events[0].events & EPOLLIN, 0);
        sender.join().unwrap();

        // Reading consumes the signal and clears readiness.
        let mut buf = [0u8; 128];
        assert_eq!(sfd.read(&mut buf, None).unwrap(), 128);
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 15);
        assert_eq!(ep.wait(&mut events, Some(Duration::ZERO), None).unwrap(), 0);

        // Blocking read interrupted via Waiter -> EINTR.
        let w = Arc::new(Waiter::new());
        let intr = w.interrupter();
        let sfd_t = Arc::clone(&sfd);
        let w_t = Arc::clone(&w);
        let reader = thread::spawn(move || {
            let mut b = [0u8; 128];
            sfd_t.read(&mut b, Some(&w_t))
        });
        thread::sleep(Duration::from_millis(15));
        intr.interrupt();
        assert_eq!(reader.join().unwrap(), Err(EINTR));
    }
}

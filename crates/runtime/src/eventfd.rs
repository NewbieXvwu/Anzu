// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux `eventfd(2)` / `eventfd2(2)` implementation.
//!
//! Implements Linux's 64-bit unsigned counter semantics with `EFD_SEMAPHORE`,
//! `EFD_NONBLOCK` and `EFD_CLOEXEC`, the `0xffff_ffff_ffff_fffe` counter
//! limit, blocking and `EAGAIN` behaviour, and [`Pollable`] readiness for
//! `epoll`. As in `eventfd(2)` and Linux `fs/eventfd.c`, a write supplies
//! exactly eight bytes and a read needs room for eight and transfers eight.

use std::sync::Mutex;

use anzu_abi::errno::{EAGAIN, EBADF, EINTR, EINVAL};
use anzu_abi::uapi::{EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE, EPOLLERR, EPOLLIN, EPOLLOUT};

use crate::waitq::{Pollable, PollableId, WaitCallback, WaitKey, WaitQueue, WaitResult, Waiter};

/// Maximum value the `eventfd` counter can hold (`ULLONG_MAX - 1`).
pub const MAX_COUNTER: u64 = u64::MAX - 1;

const VALID_FLAGS: u32 = EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC;
/// Bytes transferred by one `eventfd` read or write (`sizeof(__u64)`).
pub(crate) const COUNTER_BYTES: usize = std::mem::size_of::<u64>();

struct EventFdState {
    counter: u64,
    nonblock: bool,
    closed: bool,
}

/// A Linux `eventfd` object backed by a [`WaitQueue`].
pub struct EventFd {
    state: Mutex<EventFdState>,
    semaphore: bool,
    cloexec: bool,
    waitq: WaitQueue,
}

impl EventFd {
    /// Creates a new `eventfd` as in `eventfd2(initval, flags)`.
    ///
    /// Rejects unknown flag bits with `EINVAL`.
    pub fn new(initval: u32, flags: u32) -> Result<Self, i64> {
        if flags & !VALID_FLAGS != 0 {
            return Err(EINVAL);
        }
        Ok(Self {
            state: Mutex::new(EventFdState {
                counter: u64::from(initval),
                nonblock: flags & EFD_NONBLOCK != 0,
                closed: false,
            }),
            semaphore: flags & EFD_SEMAPHORE != 0,
            cloexec: flags & EFD_CLOEXEC != 0,
            waitq: WaitQueue::new(),
        })
    }

    /// Reports whether `EFD_SEMAPHORE` was set at creation.
    pub fn is_semaphore(&self) -> bool {
        self.semaphore
    }

    /// Reports whether `EFD_CLOEXEC` was set at creation.
    pub fn is_cloexec(&self) -> bool {
        self.cloexec
    }

    /// Reports whether non-blocking mode (`EFD_NONBLOCK` / `O_NONBLOCK`) is set.
    pub fn is_nonblock(&self) -> bool {
        self.state.lock().unwrap().nonblock
    }

    /// Updates non-blocking mode (for `fcntl(F_SETFL, O_NONBLOCK)`).
    pub fn set_nonblock(&self, nonblock: bool) {
        self.state.lock().unwrap().nonblock = nonblock;
    }

    /// Returns the current counter value without modifying it.
    pub fn counter(&self) -> u64 {
        self.state.lock().unwrap().counter
    }

    /// Closes this `eventfd`, removing it from any `epoll` instances watching
    /// it and waking any blocked readers or writers with `EBADF`.
    pub fn close(&self) {
        {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
        }
        self.waitq.close();
    }

    /// Reads 8 bytes (a little-endian `u64`, matching arm64 Linux) from the
    /// counter.
    ///
    /// Follows `eventfd(2)` and Linux `fs/eventfd.c` `eventfd_read`: returns
    /// `EINVAL` if `buf.len() < 8`. On success writes the 8-byte value into
    /// `buf[..8]` and returns `Ok(8)`; a longer buffer is left untouched past
    /// the first 8 bytes. If the counter is zero, returns `EAGAIN` in
    /// non-blocking mode or blocks until a write arrives (or `waiter` is
    /// interrupted, returning `EINTR`).
    pub fn read(&self, buf: &mut [u8], waiter: Option<&Waiter>) -> Result<usize, i64> {
        if buf.len() < COUNTER_BYTES {
            return Err(EINVAL);
        }
        let val = self.read_u64(waiter)?;
        buf[..COUNTER_BYTES].copy_from_slice(&val.to_le_bytes());
        Ok(COUNTER_BYTES)
    }

    /// Reads the `u64` counter value directly.
    pub fn read_u64(&self, waiter: Option<&Waiter>) -> Result<u64, i64> {
        let mut owned_waiter: Option<Waiter> = None;

        loop {
            {
                let mut st = self.state.lock().unwrap();
                if st.closed {
                    return Err(EBADF);
                }
                if let Some(val) = self.take_counter(&mut st) {
                    drop(st);
                    self.waitq.notify(EPOLLOUT);
                    return Ok(val);
                }
                if st.nonblock {
                    return Err(EAGAIN);
                }
            }

            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };

            if w.is_interrupted() {
                return Err(EINTR);
            }
            w.reset_notified();
            let Some(key) = self.waitq.register(EPOLLIN, false, w.callback()) else {
                return Err(EBADF);
            };

            // Re-check after registering so a concurrent write cannot be missed.
            let recheck = {
                let mut st = self.state.lock().unwrap();
                if st.closed {
                    Err(EBADF)
                } else {
                    Ok(self.take_counter(&mut st))
                }
            };
            match recheck {
                Err(e) => {
                    self.waitq.unregister(key);
                    return Err(e);
                }
                Ok(Some(val)) => {
                    self.waitq.unregister(key);
                    self.waitq.notify(EPOLLOUT);
                    return Ok(val);
                }
                Ok(None) => {}
            }

            let res = w.wait_until(None);
            self.waitq.unregister(key);
            if res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    /// Adds an 8-byte little-endian `u64` from `buf` to the counter.
    ///
    /// Follows `eventfd(2)` and Linux `fs/eventfd.c` `eventfd_write`: `buf`
    /// must be exactly 8 bytes. Returns `EINVAL` if `buf.len() != 8` or the
    /// value is `u64::MAX` (`0xffff_ffff_ffff_ffff`). If adding the value
    /// would exceed [`MAX_COUNTER`], returns `EAGAIN` in non-blocking mode or
    /// blocks until a read frees enough headroom (or `waiter` is interrupted,
    /// returning `EINTR`).
    pub fn write(&self, buf: &[u8], waiter: Option<&Waiter>) -> Result<usize, i64> {
        if buf.len() != COUNTER_BYTES {
            return Err(EINVAL);
        }
        let val = u64::from_le_bytes(buf[..COUNTER_BYTES].try_into().unwrap());
        self.write_u64(val, waiter)?;
        Ok(COUNTER_BYTES)
    }

    /// Adds `val` directly to the counter.
    pub fn write_u64(&self, val: u64, waiter: Option<&Waiter>) -> Result<(), i64> {
        if val == u64::MAX {
            return Err(EINVAL);
        }

        let mut owned_waiter: Option<Waiter> = None;

        loop {
            {
                let mut st = self.state.lock().unwrap();
                if st.closed {
                    return Err(EBADF);
                }
                if val == 0 {
                    return Ok(());
                }
                if val <= MAX_COUNTER - st.counter {
                    st.counter += val;
                    drop(st);
                    self.waitq.notify(EPOLLIN);
                    return Ok(());
                }
                if st.nonblock {
                    return Err(EAGAIN);
                }
            }

            let w = match waiter {
                Some(w) => w,
                None => owned_waiter.get_or_insert_with(Waiter::new),
            };

            if w.is_interrupted() {
                return Err(EINTR);
            }
            w.reset_notified();
            let Some(key) = self.waitq.register(EPOLLOUT, false, w.callback()) else {
                return Err(EBADF);
            };

            // Re-check after registering so a concurrent read cannot be missed.
            let recheck = {
                let mut st = self.state.lock().unwrap();
                if st.closed {
                    Err(EBADF)
                } else if val <= MAX_COUNTER - st.counter {
                    st.counter += val;
                    Ok(true)
                } else {
                    Ok(false)
                }
            };
            match recheck {
                Err(e) => {
                    self.waitq.unregister(key);
                    return Err(e);
                }
                Ok(true) => {
                    self.waitq.unregister(key);
                    self.waitq.notify(EPOLLIN);
                    return Ok(());
                }
                Ok(false) => {}
            }

            let res = w.wait_until(None);
            self.waitq.unregister(key);
            if res == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
    }

    fn take_counter(&self, st: &mut EventFdState) -> Option<u64> {
        if st.counter == 0 {
            return None;
        }
        if self.semaphore {
            st.counter -= 1;
            Some(1)
        } else {
            let val = st.counter;
            st.counter = 0;
            Some(val)
        }
    }
}

impl Pollable for EventFd {
    fn poll_id(&self) -> PollableId {
        self.waitq.id()
    }

    fn poll_events(&self) -> u32 {
        let st = self.state.lock().unwrap();
        let mut events = 0;
        if st.counter > 0 {
            events |= EPOLLIN;
        }
        if st.counter < MAX_COUNTER {
            events |= EPOLLOUT;
        }
        if st.counter == u64::MAX {
            events |= EPOLLERR;
        }
        events
    }

    fn register_waiter(
        &self,
        mask: u32,
        exclusive: bool,
        callback: WaitCallback,
    ) -> Option<WaitKey> {
        self.waitq.register(mask, exclusive, callback)
    }

    fn unregister_waiter(&self, key: WaitKey) {
        self.waitq.unregister(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn flags_and_invalid_sizes() {
        assert_eq!(EventFd::new(0, 1 << 30).err(), Some(EINVAL));

        let efd = EventFd::new(5, EFD_NONBLOCK | EFD_CLOEXEC).unwrap();
        assert!(!efd.is_semaphore());
        assert!(efd.is_nonblock());
        assert!(efd.is_cloexec());

        let mut short = [0u8; 7];
        assert_eq!(efd.read(&mut short, None), Err(EINVAL));
        assert_eq!(efd.write(&short, None), Err(EINVAL));
        assert_eq!(efd.read(&mut [], None), Err(EINVAL));
        assert_eq!(efd.write(&[], None), Err(EINVAL));

        // A read buffer of 8 or more bytes transfers 8 bytes (eventfd(2),
        // fs/eventfd.c eventfd_read).
        let mut wide = [0u8; 16];
        assert_eq!(efd.read(&mut wide, None), Ok(8));
        assert_eq!(u64::from_le_bytes(wide[..8].try_into().unwrap()), 5);

        // A write must supply exactly 8 bytes (eventfd(2), fs/eventfd.c
        // eventfd_write); a wider buffer is rejected and leaves the counter.
        let mut wbuf = [0u8; 16];
        wbuf[..8].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(efd.write(&wbuf, None), Err(EINVAL));
        assert_eq!(efd.counter(), 0);
        assert_eq!(efd.write(&wbuf[..8], None), Ok(8));
        assert_eq!(efd.read_u64(None), Ok(3));
    }

    #[test]
    fn read_and_write_lengths_match_linux() {
        // eventfd(2), Linux fs/eventfd.c: eventfd_write() requires exactly 8
        // bytes and eventfd_read() requires room for 8. Other lengths give
        // EINVAL and leave the counter and the buffer alone; reads with more
        // room return and write 8 bytes.
        for len in [7usize, 9, 16] {
            let efd = EventFd::new(5, EFD_NONBLOCK).unwrap();
            let mut buf = [0u8; 16];
            buf[..8].copy_from_slice(&7u64.to_le_bytes());
            assert_eq!(
                efd.write(&buf[..len], None),
                Err(EINVAL),
                "write of {len} bytes"
            );
            assert_eq!(efd.counter(), 5, "write of {len} bytes changed the counter");
        }

        let efd = EventFd::new(0, EFD_NONBLOCK).unwrap();
        let eight = 7u64.to_le_bytes();
        assert_eq!(efd.write(&eight, None), Ok(8));
        assert_eq!(efd.counter(), 7);

        for len in [7usize, 8, 9, 16] {
            let efd = EventFd::new(7, EFD_NONBLOCK).unwrap();
            let mut buf = [0xaau8; 16];
            let r = efd.read(&mut buf[..len], None);
            if len < 8 {
                assert_eq!(r, Err(EINVAL), "read of {len} bytes");
                assert_eq!(efd.counter(), 7, "read of {len} bytes changed the counter");
                assert!(
                    buf.iter().all(|&b| b == 0xaa),
                    "read of {len} bytes wrote to the buffer"
                );
            } else {
                assert_eq!(r, Ok(8), "read of {len} bytes");
                assert_eq!(&buf[..8], &7u64.to_le_bytes());
                assert_eq!(efd.counter(), 0);
                assert!(
                    buf[8..].iter().all(|&b| b == 0xaa),
                    "read of {len} bytes wrote past 8 bytes"
                );
            }
        }
    }

    #[test]
    fn counting_and_semaphore_modes() {
        // Counting mode drains the whole sum at once.
        let counting = EventFd::new(2, EFD_NONBLOCK).unwrap();
        counting.write_u64(5, None).unwrap();
        counting.write_u64(10, None).unwrap();
        assert_eq!(counting.read_u64(None), Ok(17));
        assert_eq!(counting.read_u64(None), Err(EAGAIN));

        // Semaphore mode decrements by 1 per read.
        let sem = EventFd::new(1, EFD_SEMAPHORE | EFD_NONBLOCK).unwrap();
        assert!(sem.is_semaphore());
        sem.write_u64(2, None).unwrap();
        assert_eq!(sem.read_u64(None), Ok(1));
        assert_eq!(sem.read_u64(None), Ok(1));
        assert_eq!(sem.read_u64(None), Ok(1));
        assert_eq!(sem.read_u64(None), Err(EAGAIN));
    }

    #[test]
    fn overflow_and_max_counter_semantics() {
        let efd = EventFd::new(0, EFD_NONBLOCK).unwrap();
        assert_eq!(efd.poll_events(), EPOLLOUT);

        // u64::MAX is always rejected with EINVAL.
        assert_eq!(efd.write_u64(u64::MAX, None), Err(EINVAL));
        assert_eq!(efd.counter(), 0);

        // Fill up to MAX_COUNTER (0xffff_ffff_ffff_fffe).
        efd.write_u64(MAX_COUNTER, None).unwrap();
        assert_eq!(efd.poll_events(), EPOLLIN);

        // Writing 0 never blocks or fails with EAGAIN, even at MAX_COUNTER.
        efd.write_u64(0, None).unwrap();
        // Writing 1 would exceed MAX_COUNTER.
        assert_eq!(efd.write_u64(1, None), Err(EAGAIN));

        assert_eq!(efd.read_u64(None), Ok(MAX_COUNTER));
        assert_eq!(efd.poll_events(), EPOLLOUT);
    }

    #[test]
    fn blocking_read_woken_by_write() {
        let efd = Arc::new(EventFd::new(0, 0).unwrap());
        let reader_efd = Arc::clone(&efd);
        let reader = thread::spawn(move || reader_efd.read_u64(None));

        thread::sleep(Duration::from_millis(20));
        efd.write_u64(42, None).unwrap();

        assert_eq!(reader.join().unwrap(), Ok(42));
    }

    #[test]
    fn blocking_write_woken_by_read_on_overflow() {
        let efd = Arc::new(EventFd::new(0, 0).unwrap());
        efd.write_u64(MAX_COUNTER, None).unwrap();

        let writer_efd = Arc::clone(&efd);
        let writer = thread::spawn(move || writer_efd.write_u64(7, None));

        thread::sleep(Duration::from_millis(20));
        assert_eq!(efd.read_u64(None), Ok(MAX_COUNTER));

        assert_eq!(writer.join().unwrap(), Ok(()));
        assert_eq!(efd.read_u64(None), Ok(7));
    }

    #[test]
    fn blocking_read_and_write_interrupted_return_eintr() {
        let efd = Arc::new(EventFd::new(0, 0).unwrap());
        let waiter = Arc::new(Waiter::new());
        let intr = waiter.interrupter();
        let efd_r = Arc::clone(&efd);
        let w_r = Arc::clone(&waiter);
        let reader = thread::spawn(move || efd_r.read_u64(Some(&w_r)));

        thread::sleep(Duration::from_millis(20));
        intr.interrupt();
        assert_eq!(reader.join().unwrap(), Err(EINTR));

        // Now fill to MAX_COUNTER and interrupt a blocking write.
        efd.write_u64(MAX_COUNTER, None).unwrap();
        let waiter2 = Arc::new(Waiter::new());
        let intr2 = waiter2.interrupter();
        let efd_w = Arc::clone(&efd);
        let w_w = Arc::clone(&waiter2);
        let writer = thread::spawn(move || efd_w.write_u64(1, Some(&w_w)));

        thread::sleep(Duration::from_millis(20));
        intr2.interrupt();
        assert_eq!(writer.join().unwrap(), Err(EINTR));
    }

    #[test]
    fn multi_producer_multi_consumer_semaphore_and_counting() {
        // Semaphore mode: 4 producers x 25 increments = 100 total, 4 consumers x 25 reads.
        let sem = Arc::new(EventFd::new(0, EFD_SEMAPHORE).unwrap());
        let mut producers = Vec::new();
        let mut consumers = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&sem);
            producers.push(thread::spawn(move || {
                for _ in 0..25 {
                    s.write_u64(1, None).unwrap();
                }
            }));
            let c = Arc::clone(&sem);
            consumers.push(thread::spawn(move || {
                let mut sum = 0u64;
                for _ in 0..25 {
                    let v = c.read_u64(None).unwrap();
                    assert_eq!(v, 1);
                    sum += v;
                }
                sum
            }));
        }
        for p in producers {
            p.join().unwrap();
        }
        let total: u64 = consumers.into_iter().map(|c| c.join().unwrap()).sum();
        assert_eq!(total, 100);
        assert_eq!(sem.counter(), 0);

        // Counting mode: 4 producers add 1..=50 each (sum = 5100), 1 consumer drains until sum reached.
        let cnt = Arc::new(EventFd::new(0, 0).unwrap());
        let mut p_handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&cnt);
            p_handles.push(thread::spawn(move || {
                for v in 1..=50u64 {
                    c.write_u64(v, None).unwrap();
                }
            }));
        }
        let mut drained = 0u64;
        while drained < 4 * (50 * 51 / 2) {
            drained += cnt.read_u64(None).unwrap();
        }
        for p in p_handles {
            p.join().unwrap();
        }
        assert_eq!(drained, 5100);
        assert_eq!(cnt.counter(), 0);
    }
}

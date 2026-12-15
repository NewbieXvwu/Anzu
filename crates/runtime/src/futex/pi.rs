// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux futex(2), kernel/futex/{pi,requeue}.c and locking/pi-futex.rst.
//! Darwin exposes no guest priority boosting, so handoff uses FIFO order.
//! The queue lock serializes transfer, cancellation and requeue. Guest
//! fast paths do not take it, hence the CAS even with the lock held.
use super::*;
use anzu_abi::errno::{EDEADLK, EPERM};
use anzu_abi::uapi::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};

struct Entry {
    tid: u32,
    // Condition address until requeued, then only the PI address matters.
    source: Option<usize>,
    target: usize,
}

#[derive(Default)]
pub struct PiTable {
    queue: Mutex<VecDeque<Entry>>,
    changed: Condvar,
}

fn key(w: &AtomicU32) -> usize {
    std::ptr::from_ref(w) as usize
}

// Either take a free word or pin a busy owner in the slow unlock path.
fn acquire(w: &AtomicU32, tid: u32, try_only: bool) -> Result<bool, i64> {
    let mut old = w.load(Ordering::Acquire);
    loop {
        let owner = old & FUTEX_TID_MASK;
        if owner == tid {
            return Err(EDEADLK);
        }
        if owner != 0 && try_only {
            return Err(EAGAIN);
        }
        let new = if owner == 0 {
            tid | (old & FUTEX_OWNER_DIED)
        } else {
            old | FUTEX_WAITERS
        };
        match w.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(owner == 0),
            Err(v) => old = v,
        }
    }
}

impl PiTable {
    pub fn lock(
        &self,
        w: &AtomicU32,
        tid: u32,
        try_only: bool,
        end: Option<Deadline>,
        stop: impl Fn() -> bool,
    ) -> Result<usize, i64> {
        let q = self.queue.lock().unwrap();
        if acquire(w, tid, try_only)? {
            return Ok(0);
        }
        self.park(
            q,
            Entry {
                tid,
                source: None,
                target: key(w),
            },
            end,
            stop,
        )
    }

    fn park(
        &self,
        mut q: MutexGuard<'_, VecDeque<Entry>>,
        entry: Entry,
        end: Option<Deadline>,
        stop: impl Fn() -> bool,
    ) -> Result<usize, i64> {
        let tid = entry.tid;
        q.push_back(entry);
        while let Some(i) = q.iter().position(|e| e.tid == tid) {
            // Recheck the realtime clock and task stop requests even when
            // no owner unlocks. Removal by the unlocker always wins.
            let slice = Duration::from_millis(10);
            let left = end.map_or(slice, |d| d.remaining().unwrap_or_default());
            if left.is_zero() || stop() {
                q.remove(i);
                return Err(if left.is_zero() { ETIMEDOUT } else { EINTR });
            }
            q = self.changed.wait_timeout(q, left.min(slice)).unwrap().0;
        }
        Ok(0)
    }

    pub fn release(&self, w: &AtomicU32, tid: u32, dead: bool) -> Result<usize, i64> {
        let mut q = self.queue.lock().unwrap();
        let next = q
            .iter()
            .position(|e| e.source.is_none() && e.target == key(w));
        let mut old = w.load(Ordering::Acquire);
        loop {
            if old & FUTEX_TID_MASK != tid {
                return Err(EPERM);
            }
            let mut new = next.map_or(0, |i| q[i].tid | FUTEX_WAITERS);
            if dead {
                new |= FUTEX_OWNER_DIED;
            }
            match w.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(v) => old = v,
            }
        }
        if let Some(i) = next {
            q.remove(i);
            self.changed.notify_all();
        }
        Ok(0)
    }

    pub fn wait_requeue(
        &self,
        source: &AtomicU32,
        expected: u32,
        target: &AtomicU32,
        tid: u32,
        end: Option<Deadline>,
        stop: impl Fn() -> bool,
    ) -> Result<usize, i64> {
        if std::ptr::eq(source, target) {
            return Err(EINVAL);
        }
        let q = self.queue.lock().unwrap();
        if source.load(Ordering::Acquire) != expected {
            return Err(EAGAIN);
        }
        self.park(
            q,
            Entry {
                tid,
                source: Some(key(source)),
                target: key(target),
            },
            end,
            stop,
        )
    }

    pub fn requeue(
        &self,
        source: &AtomicU32,
        expected: u32,
        target: &AtomicU32,
        wake: u32,
        count: u32,
    ) -> Result<usize, i64> {
        if wake != 1 || (count as i32) < 0 || std::ptr::eq(source, target) {
            return Err(EINVAL);
        }
        let mut q = self.queue.lock().unwrap();
        if source.load(Ordering::Acquire) != expected {
            return Err(EAGAIN);
        }
        let mut moved = 0;
        while moved <= count as usize {
            let Some(i) = q.iter().position(|e| e.source == Some(key(source))) else {
                break;
            };
            if q[i].target != key(target) {
                return Err(EINVAL);
            }
            let taken = acquire(target, q[i].tid, false)?;
            let mut e = q.remove(i).unwrap();
            if taken {
                self.changed.notify_all()
            } else {
                e.source = None;
                q.push_back(e);
            }
            moved += 1;
        }
        Ok(moved)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use anzu_abi::errno::EDEADLK;
    #[test]
    fn pi_protocol() {
        let p = PiTable::default();
        let w = AtomicU32::new(0);
        assert_eq!(p.lock(&w, 11, false, None, || false), Ok(0));
        assert_eq!(w.load(Ordering::Acquire), 11);
        assert_eq!(p.lock(&w, 11, false, None, || false), Err(EDEADLK));
        assert_eq!(p.release(&w, 12, false), Err(EPERM));
        assert_eq!(p.lock(&w, 12, true, None, || false), Err(EAGAIN));
        assert_eq!(
            p.lock(
                &w,
                12,
                false,
                Some(Deadline::Monotonic(Instant::now())),
                || false
            ),
            Err(ETIMEDOUT)
        );
        p.release(&w, 11, true).unwrap();
        assert_eq!(
            w.load(Ordering::Acquire) & (FUTEX_TID_MASK | FUTEX_OWNER_DIED),
            FUTEX_OWNER_DIED
        );
        p.lock(&w, 13, false, None, || false).unwrap();
        assert_eq!(w.load(Ordering::Acquire), FUTEX_OWNER_DIED | 13);
        w.fetch_and(!FUTEX_OWNER_DIED, Ordering::Release);
        let end = Instant::now() + Duration::from_secs(3);
        std::thread::scope(|s| {
            let t = s.spawn(|| p.lock(&w, 14, false, Some(Deadline::Monotonic(end)), || false));
            while w.load(Ordering::Acquire) & FUTEX_WAITERS == 0 {
                assert!(Instant::now() < end);
                std::thread::yield_now();
            }
            p.release(&w, 13, false).unwrap();
            assert_eq!(w.load(Ordering::Acquire) & FUTEX_TID_MASK, 14);
            assert_eq!(t.join().unwrap(), Ok(0));
        });
        p.release(&w, 14, false).unwrap();
        assert_eq!(w.load(Ordering::Acquire), 0);
    }

    #[test]
    fn requeued_waiters_follow_existing_owner_in_order() {
        let p = PiTable::default();
        let w = AtomicU32::new(10);
        let c = AtomicU32::new(7);
        let limit = Instant::now() + Duration::from_secs(3);
        let end = Some(Deadline::Monotonic(limit));
        assert_eq!(p.wait_requeue(&c, 6, &w, 11, end, || false), Err(EAGAIN));
        assert_eq!(p.wait_requeue(&c, 7, &w, 11, end, || true), Err(EINTR));
        let queued = |n| {
            while p.queue.lock().unwrap().len() != n {
                assert!(Instant::now() < limit);
                std::thread::yield_now();
            }
        };
        std::thread::scope(|s| {
            let first = s.spawn(|| p.wait_requeue(&c, 7, &w, 11, end, || false));
            queued(1);
            let second = s.spawn(|| p.wait_requeue(&c, 7, &w, 12, end, || false));
            queued(2);
            assert_eq!(p.requeue(&c, 6, &w, 1, 1), Err(EAGAIN));
            assert_eq!(p.requeue(&c, 7, &w, 1, 1), Ok(2));
            assert_eq!(w.load(Ordering::Acquire), 10 | FUTEX_WAITERS);
            p.release(&w, 10, true).unwrap();
            assert_eq!(first.join().unwrap(), Ok(0));
            assert_eq!(
                w.load(Ordering::Acquire),
                11 | FUTEX_OWNER_DIED | FUTEX_WAITERS
            );
            w.fetch_and(!FUTEX_OWNER_DIED, Ordering::Release);
            p.release(&w, 11, false).unwrap();
            assert_eq!(second.join().unwrap(), Ok(0));
            assert_eq!(w.load(Ordering::Acquire) & FUTEX_TID_MASK, 12);
        });
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use anzu_abi::errno::EPERM;
use anzu_abi::uapi::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};

#[derive(Default)]
pub struct PiTable(FutexTable);
impl PiTable {
    fn lock(
        &self,
        w: &AtomicU32,
        _tid: u32,
        try_only: bool,
        _end: Option<Deadline>,
        _stop: impl Fn() -> bool,
    ) -> Result<usize, i64> {
        // SAFETY: w is a live atomic.
        unsafe {
            self.0.futex(
                w as *const _ as usize,
                if try_only {
                    FUTEX_TRYLOCK_PI
                } else {
                    FUTEX_LOCK_PI
                },
                0,
                FutexArg4::None,
                0,
                0,
                None,
            )
        }
    }
    fn release(&self, w: &AtomicU32, _tid: u32, _dead: bool) -> Result<usize, i64> {
        // SAFETY: w is a live atomic.
        unsafe {
            self.0.futex(
                w as *const _ as usize,
                FUTEX_UNLOCK_PI,
                0,
                FutexArg4::None,
                0,
                0,
                None,
            )
        }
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
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Pending records for a host signal handler and cross-thread senders.
//! Writers mask local signals before taking the gate. No allocation, system
//! call, callback or guest access occurs while it is held.
use crate::signal::{SigInfo, bit};
use crate::sigqueue::{DEFAULT_SIGPENDING_LIMIT, SIGRTMIN};
use anzu_abi::errno::EAGAIN;
use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

struct Records {
    queue: VecDeque<(u32, SigInfo)>,
    rt: usize,
    bits: u64,
}

pub(crate) struct Pending {
    busy: AtomicBool,
    mask: AtomicU64,
    records: UnsafeCell<Records>,
}

// SAFETY: only edit accesses records, exclusively under the atomic gate.
unsafe impl Sync for Pending {}

impl Default for Pending {
    fn default() -> Self {
        Self {
            busy: AtomicBool::new(false),
            mask: AtomicU64::new(0),
            records: UnsafeCell::new(Records {
                queue: VecDeque::with_capacity(DEFAULT_SIGPENDING_LIMIT + SIGRTMIN as usize - 1),
                rt: 0,
                bits: 0,
            }),
        }
    }
}

impl Pending {
    pub(crate) fn mask(&self) -> u64 {
        self.mask.load(Ordering::SeqCst)
    }

    fn edit<R>(&self, f: impl FnOnce(&mut Records) -> R) -> R {
        #[cfg(target_vendor = "apple")]
        let old = crate::darwin::signal::block_all();
        while self.busy.swap(true, Ordering::Acquire) {
            std::hint::spin_loop();
        }
        // SAFETY: paired Acquire/Release excludes all other record accesses.
        let records = unsafe { &mut *self.records.get() };
        let result = f(records);
        self.mask.store(records.bits, Ordering::SeqCst);
        self.busy.store(false, Ordering::Release);
        #[cfg(target_vendor = "apple")]
        crate::darwin::signal::restore_mask(&old);
        result
    }

    pub(crate) fn push(&self, s: u32, info: SigInfo) -> Result<(), i64> {
        self.edit(|r| {
            if s >= SIGRTMIN {
                if r.rt == DEFAULT_SIGPENDING_LIMIT {
                    return Err(EAGAIN);
                }
                r.rt += 1;
            } else if r.bits & bit(s) != 0 {
                return Ok(());
            }
            r.queue.push_back((s, info));
            r.bits |= bit(s);
            Ok(())
        })
    }

    pub(crate) fn take(&self, wanted: u64) -> Option<(u32, SigInfo)> {
        self.edit(|r| {
            let ready = r.bits & wanted;
            if ready == 0 {
                return None;
            }
            let s = ready.trailing_zeros() + 1;
            let index = r.queue.iter().position(|v| v.0 == s)?;
            let item = r.queue.remove(index)?;
            if s >= SIGRTMIN {
                r.rt -= 1;
            }
            if !r.queue.iter().any(|v| v.0 == s) {
                r.bits &= !bit(s);
            }
            Some(item)
        })
    }

    pub(crate) fn discard(&self, mask: u64) {
        self.edit(|r| {
            r.queue.retain(|(s, _)| mask & bit(*s) == 0);
            r.rt = r.queue.iter().filter(|v| v.0 >= SIGRTMIN).count();
            r.bits &= !mask;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coalescing_priority_limit_and_discard() {
        let p = Pending::default();
        for i in 0..DEFAULT_SIGPENDING_LIMIT {
            p.push(35, [i as u8; 128]).unwrap();
        }
        assert_eq!(p.push(36, [3; 128]), Err(EAGAIN));
        p.push(10, [1; 128]).unwrap();
        p.push(10, [2; 128]).unwrap();
        assert_eq!(p.take(!0), Some((10, [1; 128])));
        assert_eq!(p.take(!0), Some((35, [0; 128])));
        p.push(36, [3; 128]).unwrap();
        assert_eq!(p.take(!0), Some((35, [1; 128])));
        p.discard(bit(35));
        assert_eq!(p.mask(), bit(36));
        assert_eq!(p.take(!0), Some((36, [3; 128])));
        assert_eq!(p.mask(), 0);
    }
    #[test]
    fn concurrent_records_stay_whole_and_ordered() {
        let p = Pending::default();
        std::thread::scope(|scope| {
            for s in [35, 36] {
                let p = &p;
                scope.spawn(move || {
                    for i in 0..=255 {
                        p.push(s, [i; 128]).unwrap();
                    }
                });
            }
            let mut seq = [0usize; 2];
            while seq != [256, 256] {
                if let Some((s, info)) = p.take(!0) {
                    let n = &mut seq[(s - 35) as usize];
                    assert_eq!(info, [*n as u8; 128]);
                    *n += 1;
                } else {
                    std::thread::yield_now();
                }
            }
        });
    }
}

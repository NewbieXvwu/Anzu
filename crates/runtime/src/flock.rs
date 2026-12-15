// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest record locks and whole-file locks (fcntl_locking(2), flock(2)).
//! A host process owns all our guest files, so host fcntl cannot enforce
//! conflicts between guest processes.
use crate::waitq::{WaitCallback, WaitEvent, WaitResult, Waiter};
use anzu_abi::errno::{EAGAIN, EDEADLK, EINTR, EINVAL, EOVERFLOW};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

pub type Inode = (i32, u64);

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum Owner {
    Process(i32),
    Description(i32),
    Flock(i32),
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Range {
    pub first: i64,
    pub last: i64,
}
impl Range {
    pub const ALL: Self = Self {
        first: 0,
        last: i64::MAX,
    };
    pub fn new(base: i64, start: i64, len: i64) -> Result<Self, i64> {
        let pos = base.checked_add(start).ok_or(EOVERFLOW)?;
        if pos < 0 {
            return Err(EINVAL);
        }
        let range = match len.cmp(&0) {
            std::cmp::Ordering::Less => Self {
                first: pos.checked_add(len).ok_or(EOVERFLOW)?,
                last: pos - 1,
            },
            std::cmp::Ordering::Equal => Self {
                first: pos,
                last: i64::MAX,
            },
            std::cmp::Ordering::Greater => Self {
                first: pos,
                last: pos.checked_add(len - 1).ok_or(EOVERFLOW)?,
            },
        };
        if range.first < 0 {
            Err(EINVAL)
        } else {
            Ok(range)
        }
    }
    fn overlaps(self, b: Self) -> bool {
        self.first <= b.last && b.first <= self.last
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Lock {
    pub owner: Owner,
    pub range: Range,
    pub write: bool,
}

impl Lock {
    fn conflicts(self, b: Self) -> bool {
        self.owner != b.owner
            && matches!(self.owner, Owner::Flock(_)) == matches!(b.owner, Owner::Flock(_))
            && (self.write || b.write)
            && self.range.overlaps(b.range)
    }
}

#[derive(Default)]
struct State {
    held: HashMap<Inode, Vec<Lock>>,
    waiting: HashMap<i32, (Inode, Lock, WaitCallback)>,
}

impl State {
    fn blockers(&self, key: Inode, req: Lock) -> impl Iterator<Item = Lock> + '_ {
        self.held
            .get(&key)
            .into_iter()
            .flatten()
            .copied()
            .filter(move |l| l.conflicts(req))
    }

    // The graph is by process, but multiple threads can wait on its behalf.
    // Resolve edges against current locks so a pending wake is not a stale edge.
    fn cycle(&self, key: Inode, req: Lock) -> bool {
        let Owner::Process(pid) = req.owner else {
            return false;
        };
        let mut stack = vec![(key, req)];
        let mut seen = HashSet::new();
        while let Some((key, lock)) = stack.pop() {
            for l in self.blockers(key, lock) {
                if let Owner::Process(id) = l.owner {
                    if id == pid {
                        return true;
                    }
                    if seen.insert(id) {
                        for (k, w, _) in self.waiting.values() {
                            if w.owner == l.owner {
                                stack.push((*k, *w));
                            }
                        }
                    }
                }
            }
        }
        false
    }
    fn notify(&self, key: Inode) {
        for (k, _, wake) in self.waiting.values() {
            if *k == key {
                wake(WaitEvent::Ready(1));
            }
        }
    }
    fn replace(&mut self, key: Inode, mut req: Lock, unlock: bool) {
        let locks = self.held.entry(key).or_default();
        let mut pieces = Vec::new();
        locks.retain(|l| {
            if l.owner != req.owner || !l.range.overlaps(req.range) {
                return true;
            }
            if l.range.first < req.range.first {
                pieces.push(Lock {
                    range: Range {
                        first: l.range.first,
                        last: req.range.first - 1,
                    },
                    ..*l
                });
            }
            if l.range.last > req.range.last {
                pieces.push(Lock {
                    range: Range {
                        first: req.range.last + 1,
                        last: l.range.last,
                    },
                    ..*l
                });
            }
            false
        });
        locks.extend(pieces);
        if !unlock {
            locks.retain(|l| {
                if l.owner == req.owner
                    && l.write == req.write
                    && l.range.first <= req.range.last.saturating_add(1)
                    && req.range.first <= l.range.last.saturating_add(1)
                {
                    req.range.first = req.range.first.min(l.range.first);
                    req.range.last = req.range.last.max(l.range.last);
                    false
                } else {
                    true
                }
            });
            locks.push(req);
        }
        locks.sort_by_key(|l| l.range.first);
        if locks.is_empty() {
            self.held.remove(&key);
        }
        self.notify(key);
    }
}

#[derive(Default)]
pub struct Table(Mutex<State>);
impl Table {
    pub fn conflict(&self, key: Inode, req: Lock) -> Option<Lock> {
        self.0.lock().unwrap().blockers(key, req).next()
    }
    pub fn set(
        &self,
        key: Inode,
        req: Lock,
        unlock: bool,
        wait: Option<(i32, &Waiter)>,
    ) -> Result<(), i64> {
        let mut state = self.0.lock().unwrap();
        // flock conversion drops the previous mode even if LOCK_NB then fails.
        if !unlock
            && matches!(req.owner, Owner::Flock(_))
            && let Some(old) = state
                .held
                .get(&key)
                .and_then(|v| v.iter().find(|l| l.owner == req.owner))
        {
            if old.write == req.write {
                return Ok(());
            }
            state.replace(key, req, true);
        }
        while !unlock && state.blockers(key, req).next().is_some() {
            let Some((tid, w)) = wait else {
                return Err(EAGAIN);
            };
            if state.cycle(key, req) {
                return Err(EDEADLK);
            }
            state.waiting.insert(tid, (key, req, w.callback()));
            drop(state);
            let result = w.wait_until(None);
            state = self.0.lock().unwrap();
            state.waiting.remove(&tid);
            if result == WaitResult::Interrupted {
                return Err(EINTR);
            }
        }
        state.replace(key, req, unlock);
        Ok(())
    }

    pub fn release(&self, key: Option<Inode>, owner: Owner) {
        let mut state = self.0.lock().unwrap();
        let mut changed = Vec::new();
        state.held.retain(|k, locks| {
            if key.is_none_or(|key| key == *k) {
                let len = locks.len();
                locks.retain(|l| l.owner != owner);
                if locks.len() != len {
                    changed.push(*k);
                }
            }
            !locks.is_empty()
        });
        for k in changed {
            state.notify(k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: Inode = (1, 55);
    fn lock(pid: i32, first: i64, last: i64, write: bool) -> Lock {
        Lock {
            owner: Owner::Process(pid),
            range: Range { first, last },
            write,
        }
    }
    #[test]
    fn split_merge_and_conflicts() {
        let t = Table::default();
        let set = |l| t.set(KEY, l, false, None).unwrap();
        set(lock(1, 1, 10, true));
        set(lock(1, 3, 7, false));
        let read = lock(2, 3, 7, false);
        assert_eq!(t.conflict(KEY, read), None);
        assert_eq!(
            t.conflict(KEY, lock(2, 0, 10, true)),
            Some(lock(1, 1, 2, true))
        );
        set(lock(1, 3, 7, true));
        assert_eq!(t.conflict(KEY, read), Some(lock(1, 1, 10, true)));
        t.set(KEY, lock(1, 3, 7, false), true, None).unwrap();
        assert_eq!(t.conflict(KEY, read), None);
        assert_eq!(
            t.conflict(KEY, lock(2, 7, 10, false)),
            Some(lock(1, 8, 10, true))
        );
        assert_eq!(
            Range::new(20, -3, -4),
            Ok(Range {
                first: 13,
                last: 16
            })
        );
        assert_eq!(Range::new(0, 0, -1), Err(EINVAL));
        assert_eq!(Range::new(0, i64::MAX, 2), Err(EOVERFLOW));
        assert_eq!(Range::new(0, 0, 0), Ok(Range::ALL));
    }
    #[test]
    fn two_process_cycle() {
        let t = Table::default();
        let a = lock(1, 0, 1, true);
        let b = lock(2, 2, 3, true);
        t.set(KEY, a, false, None).unwrap();
        t.set(KEY, b, false, None).unwrap();
        let w = Waiter::new();
        std::thread::scope(|s| {
            let h = s.spawn(|| {
                t.set(
                    KEY,
                    Lock {
                        range: b.range,
                        ..a
                    },
                    false,
                    Some((11, &w)),
                )
            });
            let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while t.0.lock().unwrap().waiting.is_empty() {
                if std::time::Instant::now() > end {
                    w.interrupt();
                    panic!("not waiting")
                }
                std::thread::yield_now();
            }
            let second = Waiter::new();
            second.interrupt();
            assert_eq!(
                t.set(
                    KEY,
                    Lock {
                        range: a.range,
                        ..b
                    },
                    false,
                    Some((21, &second))
                ),
                Err(EDEADLK)
            );
            t.release(None, b.owner);
            assert_eq!(h.join().unwrap(), Ok(()));
        });
    }

    #[test]
    fn description_lifetime_and_flock_conversion() {
        let t = Table::default();
        let ofd = Lock {
            owner: Owner::Description(7),
            range: Range::ALL,
            write: true,
        };
        let read = Lock {
            owner: Owner::Flock(7),
            write: false,
            ..ofd
        };
        let other = Lock {
            owner: Owner::Flock(8),
            ..read
        };
        t.set(KEY, ofd, false, None).unwrap();
        t.set(KEY, read, false, None).unwrap();
        t.set(KEY, other, false, None).unwrap();
        assert_eq!(
            t.set(
                KEY,
                Lock {
                    write: true,
                    ..read
                },
                false,
                None
            ),
            Err(EAGAIN)
        );
        // A failed conversion gave up the original shared lock.
        t.set(
            KEY,
            Lock {
                write: true,
                ..other
            },
            false,
            None,
        )
        .unwrap();
        let req = lock(7, 1, 2, true);
        assert_eq!(t.conflict(KEY, req), Some(ofd));
        assert_eq!(t.conflict((2, 55), req), None);
        let w = Waiter::new();
        w.interrupt();
        assert_eq!(t.set(KEY, req, false, Some((71, &w))), Err(EINTR));
        assert!(t.0.lock().unwrap().waiting.is_empty());
        t.release(None, ofd.owner);
        assert_eq!(t.conflict(KEY, req), None);
    }
}

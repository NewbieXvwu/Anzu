// SPDX-License-Identifier: GPL-3.0-or-later
//! Robust futex lists (man 2 set_robust_list). A thread names the head of a
//! list of the locks it holds; when it exits or calls `execve`, each lock
//! word on the list that still names the thread is marked
//! `FUTEX_OWNER_DIED` and one waiter is woken, so the next owner learns the
//! lock's state may be inconsistent. The walk follows `exit_robust_list()`
//! and `handle_futex_death()` in Linux's `kernel/futex/core.c`; the list's
//! layout is `struct robust_list_head` in bionic's `linux/futex.h`.

use anzu_abi::uapi::{FUTEX_OWNER_DIED, FUTEX_TID_MASK, FUTEX_WAITERS};

/// `sizeof(struct robust_list_head)` on 64-bit: the list's `next`, then
/// `futex_offset`, then `list_op_pending`.
pub const HEAD_SIZE: u64 = 24;

/// At most this many entries are walked, so a looped list ends
/// (`ROBUST_LIST_LIMIT` in `linux/futex.h`).
const LIMIT: usize = 2048;

/// The memory of the exiting thread's process, as the walk uses it.
pub trait Memory {
    /// The 64-bit word at `addr`, or `None` if it cannot be read.
    fn read_u64(&mut self, addr: u64) -> Option<u64>;
    /// The 32-bit word at `addr`, or `None` if it cannot be read.
    fn read_u32(&mut self, addr: u64) -> Option<u32>;
    /// Atomically replaces the word at `addr` with `new` if it holds `old`.
    /// Returns the value it held, or `None` if it cannot be written.
    fn compare_exchange(&mut self, addr: u64, old: u32, new: u32) -> Option<u32>;
    /// Wakes one waiter on the futex word at `addr`.
    fn wake(&mut self, addr: u64);
}

/// One list pointer: the entry's address, and whether its lock is a
/// priority-inheritance one (bit 0).
fn entry(mem: &mut impl Memory, at: u64) -> Option<(u64, bool)> {
    let v = mem.read_u64(at)?;
    Some((v & !1, v & 1 != 0))
}

/// Walks the robust list at `head` for the exiting thread `tid`.
pub fn exit(mem: &mut impl Memory, head: u64, tid: u32) {
    let Some((mut at, mut pi)) = entry(mem, head) else {
        return;
    };
    let Some(offset) = mem.read_u64(head.wrapping_add(8)) else {
        return;
    };
    let Some((pending, pending_pi)) = entry(mem, head.wrapping_add(16)) else {
        return;
    };
    let mut left = LIMIT;
    while at != head {
        // The next link is read before the lock is released, since a
        // waiter woken for it may reuse the entry.
        let next = entry(mem, at);
        if at != pending && !owner_died(mem, at.wrapping_add(offset), tid, pi, false) {
            return;
        }
        let Some((n, n_pi)) = next else {
            return;
        };
        (at, pi) = (n, n_pi);
        left -= 1;
        if left == 0 {
            break;
        }
    }
    if pending != 0 {
        owner_died(mem, pending.wrapping_add(offset), tid, pending_pi, true);
    }
}

/// Marks the lock word at `addr` `FUTEX_OWNER_DIED` if `tid` owns it.
/// False when the word cannot be used, which ends the walk.
fn owner_died(mem: &mut impl Memory, addr: u64, tid: u32, pi: bool, pending: bool) -> bool {
    if !addr.is_multiple_of(4) {
        return false;
    }
    loop {
        let Some(old) = mem.read_u32(addr) else {
            return false;
        };
        // A lock being taken, not yet owned: a waiter may be waiting for
        // the store that never came.
        if pending && !pi && old == 0 {
            mem.wake(addr);
            return true;
        }
        if old & FUTEX_TID_MASK != tid {
            return true;
        }
        let new = (old & FUTEX_WAITERS) | FUTEX_OWNER_DIED;
        match mem.compare_exchange(addr, old, new) {
            None => return false,
            Some(seen) if seen != old => continue,
            Some(_) => {}
        }
        if !pi && old & FUTEX_WAITERS != 0 {
            mem.wake(addr);
        }
        return true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        words: HashMap<u64, u64>,
        woken: Vec<u64>,
        /// Values `compare_exchange` finds first, to model a race.
        races: Vec<u32>,
    }

    impl Fake {
        fn set32(&mut self, addr: u64, v: u32) {
            self.words.insert(addr, v as u64);
        }
        fn get32(&self, addr: u64) -> u32 {
            self.words[&addr] as u32
        }
    }

    impl Memory for Fake {
        fn read_u64(&mut self, addr: u64) -> Option<u64> {
            self.words.get(&addr).copied()
        }
        fn read_u32(&mut self, addr: u64) -> Option<u32> {
            self.words.get(&addr).map(|&v| v as u32)
        }
        fn compare_exchange(&mut self, addr: u64, old: u32, new: u32) -> Option<u32> {
            let cur = self.read_u32(addr)?;
            if let Some(r) = self.races.pop() {
                self.set32(addr, r);
                return Some(r);
            }
            if cur == old {
                self.set32(addr, new);
            }
            Some(cur)
        }
        fn wake(&mut self, addr: u64) {
            self.woken.push(addr);
        }
    }

    const HEAD: u64 = 0x1000;
    const TID: u32 = 77;

    /// A list at HEAD through `entries`, each with its lock word 8 bytes on.
    fn list(entries: &[u64], pending: u64) -> Fake {
        let mut m = Fake::default();
        let mut prev = HEAD;
        for &e in entries {
            m.words.insert(prev, e);
            prev = e;
        }
        m.words.insert(prev, HEAD);
        m.words.insert(HEAD + 8, 8);
        m.words.insert(HEAD + 16, pending);
        m
    }

    #[test]
    fn marks_own_locks_and_wakes_waiters() {
        let mut m = list(&[0x2000, 0x3000, 0x4000], 0);
        m.set32(0x2008, TID | FUTEX_WAITERS);
        m.set32(0x3008, TID);
        m.set32(0x4008, 5);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x2008), FUTEX_OWNER_DIED | FUTEX_WAITERS);
        assert_eq!(m.get32(0x3008), FUTEX_OWNER_DIED);
        assert_eq!(m.get32(0x4008), 5);
        assert_eq!(m.woken, [0x2008]);
    }

    #[test]
    fn pending_lock_once_and_unowned_pending_wakes() {
        let mut m = list(&[0x2000], 0x2000);
        m.set32(0x2008, TID);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x2008), FUTEX_OWNER_DIED);
        assert!(m.woken.is_empty());

        let mut m = list(&[], 0x5000);
        m.set32(0x5008, 0);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x5008), 0);
        assert_eq!(m.woken, [0x5008]);
    }

    #[test]
    fn pi_locks_are_marked_without_a_wake() {
        let mut m = list(&[0x2001], 0);
        m.words.insert(0x2000, HEAD);
        m.set32(0x2008, TID | FUTEX_WAITERS);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x2008), FUTEX_OWNER_DIED | FUTEX_WAITERS);
        assert!(m.woken.is_empty());
    }

    #[test]
    fn retries_a_changed_word() {
        let mut m = list(&[0x2000], 0);
        m.set32(0x2008, TID);
        m.races.push(TID | FUTEX_WAITERS);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x2008), FUTEX_OWNER_DIED | FUTEX_WAITERS);
        assert_eq!(m.woken, [0x2008]);
    }

    #[test]
    fn stops_at_a_fault_a_misaligned_word_or_the_limit() {
        // The second entry's link cannot be read: its lock is still marked,
        // but the walk ends there, before the pending lock.
        let mut m = list(&[0x2000, 0x3000], 0x5000);
        m.words.remove(&0x3000);
        m.set32(0x2008, TID);
        m.set32(0x3008, TID);
        m.set32(0x5008, 0);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x2008), FUTEX_OWNER_DIED);
        assert_eq!(m.get32(0x3008), FUTEX_OWNER_DIED);
        assert!(m.woken.is_empty());

        let mut m = list(&[0x2000, 0x3000], 0);
        m.words.insert(HEAD + 8, 9);
        m.set32(0x3009, TID);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x3009), TID);

        // A list that loops back on itself without reaching the head.
        let mut m = list(&[0x2000], 0);
        m.words.insert(0x2000, 0x2000);
        m.set32(0x2008, TID);
        exit(&mut m, HEAD, TID);
        assert_eq!(m.get32(0x2008), FUTEX_OWNER_DIED);
    }

    #[test]
    fn no_list() {
        let mut m = Fake::default();
        exit(&mut m, HEAD, TID);
        assert!(m.woken.is_empty());
    }
}

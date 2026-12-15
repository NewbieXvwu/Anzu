// SPDX-License-Identifier: GPL-3.0-or-later

//! A process's open file descriptor table, indexed by guest descriptor
//! number. The table's numbers are independent of the host's; `dup`
//! shares one `F` across several descriptors, and close-on-exec is
//! stored per descriptor.
//!
//! `FdTable` carries its own limit (`RLIMIT_NOFILE`) and no locking:
//! the runtime owns the lock.

use anzu_abi::errno::{EBADF, EBUSY, EINVAL, EMFILE};

/// The default `RLIMIT_NOFILE` soft limit, as Android sets it.
pub const DEFAULT_LIMIT: usize = 32768;

#[derive(Clone)]
enum Slot<F> {
    Open { file: F, cloexec: bool },
    Reserved,
}

/// A descriptor table holding files of type `F`.
pub struct FdTable<F> {
    slots: Vec<Option<Slot<F>>>,
    limit: usize,
}

impl<F: Clone> Clone for FdTable<F> {
    fn clone(&self) -> Self {
        let mut slots: Vec<Option<Slot<F>>> = self
            .slots
            .iter()
            .map(|entry| match entry {
                Some(Slot::Open { file, cloexec }) => Some(Slot::Open {
                    file: file.clone(),
                    cloexec: *cloexec,
                }),
                // A forked child never inherits another thread's in-flight reservation.
                Some(Slot::Reserved) | None => None,
            })
            .collect();
        while let Some(None) = slots.last() {
            slots.pop();
        }
        Self {
            slots,
            limit: self.limit,
        }
    }
}

impl<F: Clone> Default for FdTable<F> {
    fn default() -> Self {
        Self::new(DEFAULT_LIMIT)
    }
}

impl<F: Clone> FdTable<F> {
    /// An empty table whose descriptors stay below `limit`.
    pub fn new(limit: usize) -> Self {
        Self {
            slots: Vec::new(),
            limit: limit.min(i32::MAX as usize),
        }
    }

    /// The file `fd` names.
    pub fn get(&self, fd: i32) -> Option<&F> {
        let i = usize::try_from(fd).ok()?;
        match self.slots.get(i)?.as_ref()? {
            Slot::Open { file, .. } => Some(file),
            Slot::Reserved => None,
        }
    }

    /// Installs `file` at the lowest free descriptor; `EMFILE` when none is
    /// below the limit.
    pub fn insert(&mut self, file: F, cloexec: bool) -> Result<i32, i64> {
        self.insert_from(0, file, cloexec)
    }

    /// Reserves the lowest free descriptor without publishing a file yet;
    /// `EMFILE` when none is below the limit.
    pub fn reserve(&mut self) -> Result<i32, i64> {
        let free = (0..self.slots.len()).find(|&i| self.slots[i].is_none());
        let i = free.unwrap_or(self.slots.len());
        if i >= self.limit {
            return Err(EMFILE);
        }
        if i >= self.slots.len() {
            self.slots.resize_with(i + 1, || None);
        }
        self.slots[i] = Some(Slot::Reserved);
        Ok(i as i32)
    }

    /// Publishes `file` into a slot previously returned by [`Self::reserve`].
    pub fn commit_reserved(&mut self, fd: i32, file: F, cloexec: bool) -> Result<(), F> {
        let Ok(i) = usize::try_from(fd) else {
            return Err(file);
        };
        if matches!(self.slots.get(i), Some(Some(Slot::Reserved))) {
            self.slots[i] = Some(Slot::Open { file, cloexec });
            Ok(())
        } else {
            Err(file)
        }
    }

    /// Releases a slot previously returned by [`Self::reserve`] without ever
    /// publishing a file.
    pub fn cancel_reserved(&mut self, fd: i32) -> bool {
        let Ok(i) = usize::try_from(fd) else {
            return false;
        };
        if matches!(self.slots.get(i), Some(Some(Slot::Reserved))) {
            self.slots[i] = None;
            while let Some(None) = self.slots.last() {
                self.slots.pop();
            }
            true
        } else {
            false
        }
    }

    /// Installs `file` at the lowest free descriptor not below `min`, as
    /// `F_DUPFD` does: `EINVAL` when `min` is out of range, `EMFILE` when
    /// nothing is free.
    pub fn insert_from(&mut self, min: i32, file: F, cloexec: bool) -> Result<i32, i64> {
        let min = usize::try_from(min).map_err(|_| EINVAL)?;
        if min >= self.limit {
            return Err(EINVAL);
        }
        let free = (min..self.slots.len()).find(|&i| self.slots[i].is_none());
        let i = free.unwrap_or(self.slots.len().max(min));
        if i >= self.limit {
            return Err(EMFILE);
        }
        if i >= self.slots.len() {
            self.slots.resize_with(i + 1, || None);
        }
        self.slots[i] = Some(Slot::Open { file, cloexec });
        Ok(i as i32)
    }

    /// Installs `file` at `fd`, as `dup2` and `dup3` do; returns the file
    /// that was there. `EBADF` when `fd` is out of range, `EBUSY` if `fd`
    /// is reserved for an in-flight receive.
    pub fn replace(&mut self, fd: i32, file: F, cloexec: bool) -> Result<Option<F>, i64> {
        let i = usize::try_from(fd).map_err(|_| EBADF)?;
        if i >= self.limit {
            return Err(EBADF);
        }
        if i < self.slots.len() && matches!(self.slots[i], Some(Slot::Reserved)) {
            return Err(EBUSY);
        }
        if i >= self.slots.len() {
            self.slots.resize_with(i + 1, || None);
        }
        let old = self.slots[i].replace(Slot::Open { file, cloexec });
        Ok(match old {
            Some(Slot::Open { file, .. }) => Some(file),
            Some(Slot::Reserved) | None => None,
        })
    }

    /// Takes `fd` out of the table.
    pub fn remove(&mut self, fd: i32) -> Option<F> {
        let i = usize::try_from(fd).ok()?;
        let slot = self.slots.get_mut(i)?;
        if matches!(slot, Some(Slot::Reserved) | None) {
            return None;
        }
        let old = slot.take().and_then(|s| match s {
            Slot::Open { file, .. } => Some(file),
            Slot::Reserved => None,
        });
        while let Some(None) = self.slots.last() {
            self.slots.pop();
        }
        old
    }

    /// Whether `fd` is close-on-exec; `None` when it is not open.
    pub fn cloexec(&self, fd: i32) -> Option<bool> {
        let i = usize::try_from(fd).ok()?;
        match self.slots.get(i)?.as_ref()? {
            Slot::Open { cloexec, .. } => Some(*cloexec),
            Slot::Reserved => None,
        }
    }

    /// Sets `fd`'s close-on-exec flag; false when `fd` is not open.
    pub fn set_cloexec(&mut self, fd: i32, on: bool) -> bool {
        let Ok(i) = usize::try_from(fd) else {
            return false;
        };
        match self.slots.get_mut(i) {
            Some(Some(Slot::Open { cloexec, .. })) => {
                *cloexec = on;
                true
            }
            _ => false,
        }
    }

    /// Closes every close-on-exec descriptor, as `execve` does, and returns
    /// their files.
    pub fn exec(&mut self) -> Vec<F> {
        let mut gone = Vec::new();
        for slot in &mut self.slots {
            if matches!(slot, Some(Slot::Open { cloexec: true, .. }))
                && let Some(Slot::Open { file, .. }) = slot.take()
            {
                gone.push(file);
            }
        }
        while let Some(None) = self.slots.last() {
            self.slots.pop();
        }
        gone
    }

    /// The open descriptors and their files, lowest first.
    pub fn iter(&self) -> impl Iterator<Item = (i32, &F)> {
        self.slots.iter().enumerate().filter_map(|(i, s)| match s {
            Some(Slot::Open { file, .. }) => Some((i as i32, file)),
            Some(Slot::Reserved) | None => None,
        })
    }

    /// Closes every descriptor and returns their files.
    pub fn clear(&mut self) -> Vec<F> {
        self.slots
            .drain(..)
            .filter_map(|s| match s {
                Some(Slot::Open { file, .. }) => Some(file),
                Some(Slot::Reserved) | None => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowest_free_first() {
        let mut t = FdTable::new(8);
        assert_eq!(t.insert('a', false), Ok(0));
        assert_eq!(t.insert('b', false), Ok(1));
        assert_eq!(t.insert('c', false), Ok(2));
        assert_eq!(t.remove(1), Some('b'));
        assert_eq!(t.insert('d', false), Ok(1));
        assert_eq!(t.get(1), Some(&'d'));
        assert_eq!(t.get(3), None);
        assert_eq!(t.get(-1), None);
    }

    #[test]
    fn dupfd_minimum_and_limits() {
        let mut t = FdTable::new(4);
        assert_eq!(t.insert_from(2, 'a', false), Ok(2));
        assert_eq!(t.insert('b', false), Ok(0));
        assert_eq!(t.insert_from(1, 'c', true), Ok(1));
        assert_eq!(t.insert_from(2, 'd', false), Ok(3));
        assert_eq!(t.insert('e', false), Err(EMFILE));
        assert_eq!(t.insert_from(4, 'e', false), Err(EINVAL));
        assert_eq!(t.insert_from(-1, 'e', false), Err(EINVAL));
        assert_eq!(t.cloexec(1), Some(true));
    }

    #[test]
    fn replace_returns_the_old_file() {
        let mut t = FdTable::new(8);
        t.insert('a', false).unwrap();
        assert_eq!(t.replace(0, 'b', true), Ok(Some('a')));
        assert_eq!(t.replace(5, 'c', false), Ok(None));
        assert_eq!(t.get(5), Some(&'c'));
        assert_eq!(t.cloexec(0), Some(true));
        assert_eq!(t.replace(8, 'd', false), Err(EBADF));
        assert_eq!(t.replace(-1, 'd', false), Err(EBADF));
        // The gap below 5 is still free, lowest first.
        assert_eq!(t.insert('e', false), Ok(1));
    }

    #[test]
    fn exec_closes_only_cloexec() {
        let mut t = FdTable::new(8);
        t.insert('a', false).unwrap();
        t.insert('b', true).unwrap();
        t.insert('c', false).unwrap();
        t.insert('d', true).unwrap();
        assert!(t.set_cloexec(2, true));
        assert!(t.set_cloexec(0, false));
        assert!(!t.set_cloexec(6, true));
        let mut gone = t.exec();
        gone.sort();
        assert_eq!(gone, ['b', 'c', 'd']);
        assert_eq!(t.iter().collect::<Vec<_>>(), [(0, &'a')]);
    }

    #[test]
    fn fork_shares_files_not_slots() {
        let mut parent = FdTable::new(8);
        parent.insert(std::sync::Arc::new(1), false).unwrap();
        let mut child = parent.clone();
        child.remove(0);
        assert!(parent.get(0).is_some());
        assert_eq!(std::sync::Arc::strong_count(parent.get(0).unwrap()), 1);
        let shared = parent.clone();
        assert_eq!(std::sync::Arc::strong_count(shared.get(0).unwrap()), 2);
        assert_eq!(parent.clone().clear().len(), 1);
    }

    #[test]
    fn reserve_commit_cancel_and_fork_isolation() {
        let mut t = FdTable::new(4);
        assert_eq!(t.insert('a', false), Ok(0));
        let r1 = t.reserve().unwrap();
        assert_eq!(r1, 1);
        // Reserved slot is invisible until committed, and skipped by inserts/remove.
        assert_eq!(t.get(r1), None);
        assert_eq!(t.cloexec(r1), None);
        assert_eq!(t.remove(r1), None);
        assert_eq!(t.replace(r1, 'x', false), Err(EBUSY));
        assert_eq!(t.iter().collect::<Vec<_>>(), [(0, &'a')]);

        let r2 = t.reserve().unwrap();
        assert_eq!(r2, 2);
        assert_eq!(t.insert('b', false), Ok(3));
        assert_eq!(t.reserve(), Err(EMFILE));

        // Forked child does not inherit un-committed reservations.
        let mut child = t.clone();
        assert_eq!(child.insert('c', false), Ok(1));

        // Cancelling r1 releases slot 1 without touching r2.
        assert!(t.cancel_reserved(r1));
        assert!(!t.cancel_reserved(r1));
        assert_eq!(t.insert('c', false), Ok(1));

        // Committing r2 publishes it.
        assert_eq!(t.commit_reserved(r2, 'd', true), Ok(()));
        assert_eq!(t.get(r2), Some(&'d'));
        assert_eq!(t.cloexec(r2), Some(true));
    }
}

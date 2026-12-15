// SPDX-License-Identifier: GPL-3.0-or-later

//! A process's file descriptor table: guest descriptor numbers to open
//! files, each with its close-on-exec flag.
//!
//! Numbers are handed out lowest first, as Linux does. A table is cloned
//! for `fork`; the files themselves (typically `Arc`s) are shared, so the
//! child's descriptors name the same open files. Calls that drop files
//! return them, so the caller can release them outside its own lock.

use anzu_abi::errno::{EBADF, EINVAL, EMFILE};

/// The default `RLIMIT_NOFILE` soft limit, as Android sets it.
pub const DEFAULT_LIMIT: usize = 32768;

#[derive(Clone)]
struct Slot<F> {
    file: F,
    cloexec: bool,
}

/// A descriptor table holding files of type `F`.
#[derive(Clone)]
pub struct FdTable<F> {
    slots: Vec<Option<Slot<F>>>,
    limit: usize,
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

    /// Moves the bound to `limit`, as a new `RLIMIT_NOFILE` soft limit
    /// does: descriptors already open at or above it stay open, but no new
    /// one is handed out there.
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit.min(i32::MAX as usize);
    }

    /// The file `fd` names.
    pub fn get(&self, fd: i32) -> Option<&F> {
        let i = usize::try_from(fd).ok()?;
        self.slots.get(i)?.as_ref().map(|s| &s.file)
    }

    /// Installs `file` at the lowest free descriptor; `EMFILE` when none is
    /// below the limit.
    pub fn insert(&mut self, file: F, cloexec: bool) -> Result<i32, i64> {
        let i = (0..self.slots.len())
            .find(|&i| self.slots[i].is_none())
            .unwrap_or(self.slots.len());
        if i >= self.limit {
            return Err(EMFILE);
        }
        if i >= self.slots.len() {
            self.slots.resize_with(i + 1, || None);
        }
        self.slots[i] = Some(Slot { file, cloexec });
        Ok(i as i32)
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
        self.slots[i] = Some(Slot { file, cloexec });
        Ok(i as i32)
    }

    /// Installs `file` at `fd`, as `dup2` and `dup3` do; returns the file
    /// that was there. `EBADF` when `fd` is at or above the limit.
    pub fn replace(&mut self, fd: i32, file: F, cloexec: bool) -> Result<Option<F>, i64> {
        let i = usize::try_from(fd).map_err(|_| EBADF)?;
        if i >= self.limit {
            return Err(EBADF);
        }
        if i >= self.slots.len() {
            self.slots.resize_with(i + 1, || None);
        }
        let old = self.slots[i].replace(Slot { file, cloexec });
        Ok(old.map(|s| s.file))
    }

    /// Takes `fd` out of the table.
    pub fn remove(&mut self, fd: i32) -> Option<F> {
        let i = usize::try_from(fd).ok()?;
        let old = self.slots.get_mut(i)?.take().map(|s| s.file);
        while let Some(None) = self.slots.last() {
            self.slots.pop();
        }
        old
    }

    /// Whether `fd` is close-on-exec; `None` when it is not open.
    pub fn cloexec(&self, fd: i32) -> Option<bool> {
        let i = usize::try_from(fd).ok()?;
        self.slots.get(i)?.as_ref().map(|s| s.cloexec)
    }

    /// Sets `fd`'s close-on-exec flag; false when `fd` is not open.
    pub fn set_cloexec(&mut self, fd: i32, on: bool) -> bool {
        let Ok(i) = usize::try_from(fd) else {
            return false;
        };
        match self.slots.get_mut(i) {
            Some(Some(s)) => {
                s.cloexec = on;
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
            if slot.as_ref().is_some_and(|s| s.cloexec) {
                gone.extend(slot.take().map(|s| s.file));
            }
        }
        while let Some(None) = self.slots.last() {
            self.slots.pop();
        }
        gone
    }

    /// The open descriptors and their files, lowest first.
    pub fn iter(&self) -> impl Iterator<Item = (i32, &F)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().map(|s| (i as i32, &s.file)))
    }

    /// Closes every descriptor and returns their files.
    pub fn clear(&mut self) -> Vec<F> {
        self.slots.drain(..).flatten().map(|s| s.file).collect()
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
    fn a_lower_limit_keeps_open_descriptors() {
        let mut t = FdTable::new(8);
        for c in ['a', 'b', 'c', 'd'] {
            t.insert(c, false).unwrap();
        }
        t.set_limit(2);
        assert_eq!(t.get(3), Some(&'d'));
        assert_eq!(t.remove(1), Some('b'));
        assert_eq!(t.insert('e', false), Ok(1));
        assert_eq!(t.insert('f', false), Err(EMFILE));
        assert_eq!(t.insert_from(2, 'f', false), Err(EINVAL));
        assert_eq!(t.replace(2, 'f', false), Err(EBADF));
        assert_eq!(t.remove(3), Some('d'));
        t.set_limit(usize::MAX);
        assert_eq!(t.insert('g', false), Ok(3));
    }

    #[test]
    fn a_zero_limit_refuses_insert_with_emfile() {
        let mut t = FdTable::new(4);
        t.insert('a', false).unwrap();
        t.set_limit(0);
        // `open` and `dup` ask for the lowest free descriptor: Linux's
        // alloc_fd fails with EMFILE before it looks at the slots.
        assert_eq!(t.insert('b', false), Err(EMFILE));
        // `F_DUPFD` from at or above the limit is EINVAL.
        assert_eq!(t.insert_from(0, 'b', false), Err(EINVAL));
        assert_eq!(t.insert_from(1, 'b', false), Err(EINVAL));
        assert_eq!(t.replace(1, 'b', false), Err(EBADF));
        assert_eq!(t.get(0), Some(&'a'));
        t.set_limit(2);
        assert_eq!(t.insert('b', false), Ok(1));
        assert_eq!(t.insert('c', false), Err(EMFILE));
        assert_eq!(t.insert_from(1, 'c', false), Err(EMFILE));
        assert_eq!(t.insert_from(2, 'c', false), Err(EINVAL));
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
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! A record of a guest process's mappings.
//!
//! The host keeps the pages; this map keeps what Linux would know about
//! them and the host does not: which ranges the guest mapped, with what
//! protection, whether they are shared, and what backs them. Fork
//! emulation reads it to find the private writable pages to save, an
//! in-process `execve` to find what to unmap, and `/proc/self/maps` to
//! list them.
//!
//! Addresses are page-aligned by the caller. The map splits and joins
//! regions as Linux splits and joins its areas.

use std::collections::BTreeMap;
use std::sync::Arc;

/// Linux `PROT_*` bits.
pub const PROT_READ: u32 = 1;
pub const PROT_WRITE: u32 = 2;
pub const PROT_EXEC: u32 = 4;

/// One run of pages with the same attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    /// One past the last byte.
    pub end: u64,
    /// `PROT_*` bits.
    pub prot: u32,
    /// `MAP_SHARED`: writes reach the backing object and other mappings
    /// of it, so fork emulation leaves the pages alone.
    pub shared: bool,
    /// This range was loaded from a signed code segment. Guest PROT_EXEC
    /// alone never authorises native execution.
    pub native: bool,
    /// What backs the pages.
    pub backing: Backing,
}

/// What backs a region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    /// Anonymous memory, with the name `/proc/self/maps` shows, if any
    /// (`[stack]`, `[heap]`, `[anon:…]`).
    Anon(Option<Arc<str>>),
    /// A file, from `offset` at the region's start.
    File {
        path: Arc<str>,
        dev: u64,
        inode: u64,
        offset: u64,
    },
}

/// Darwin must fault on instruction fetch from untranslated guest code.
/// The interpreter needs to read even an execute-only guest page.
pub fn host_prot(prot: u32, native: bool) -> u32 {
    if !native && prot & PROT_EXEC != 0 {
        (prot & !PROT_EXEC) | PROT_READ
    } else {
        prot
    }
}

impl Region {
    pub fn host_prot(&self) -> u32 {
        host_prot(self.prot, self.native)
    }

    fn split_off(&mut self, start: u64, at: u64) -> Region {
        let mut right = self.clone();
        if let Backing::File { offset, .. } = &mut right.backing {
            *offset += at - start;
        }
        self.end = at;
        right
    }

    /// Whether `next`, starting at `self.end`, continues this region.
    fn continues(&self, start: u64, next: &Region) -> bool {
        if self.prot != next.prot || self.shared != next.shared || self.native != next.native {
            return false;
        }
        match (&self.backing, &next.backing) {
            (Backing::Anon(a), Backing::Anon(b)) => a == b,
            (
                Backing::File {
                    path: p,
                    dev: d,
                    inode: i,
                    offset: o,
                },
                Backing::File {
                    path: q,
                    dev: e,
                    inode: j,
                    offset: n,
                },
            ) => p == q && d == e && i == j && *o + (self.end - start) == *n,
            _ => false,
        }
    }
}

/// A process's mappings, keyed by start address.
#[derive(Clone, Debug, Default)]
pub struct Maps {
    regions: BTreeMap<u64, Region>,
}

impl Maps {
    pub const fn new() -> Self {
        Self {
            regions: BTreeMap::new(),
        }
    }

    /// Records `start..start + len`, replacing whatever was there.
    pub fn map(&mut self, start: u64, len: u64, region: Region) {
        let end = start + len;
        self.remove(start, end);
        self.regions.insert(start, Region { end, ..region });
        self.join(start);
    }

    /// Forgets `start..start + len`.
    pub fn unmap(&mut self, start: u64, len: u64) {
        self.remove(start, start + len);
    }

    /// Sets the protection of `start..start + len`. Returns false, and
    /// changes nothing, if part of the range is unmapped (Linux's
    /// `ENOMEM`).
    pub fn protect(&mut self, start: u64, len: u64, prot: u32) -> bool {
        if len == 0 {
            return true;
        }
        self.update(start, start + len, |r| r.prot = prot)
    }

    /// Names the anonymous regions in `start..start + len`, as
    /// `PR_SET_VMA_ANON_NAME` does. Returns false, and changes nothing, if
    /// part of the range is unmapped or backed by a file.
    pub fn name(&mut self, start: u64, len: u64, name: Option<&str>) -> bool {
        if len == 0 {
            return true;
        }
        let end = start + len;
        if !self.covered(start, end)
            || self
                .regions
                .range(..end)
                .any(|(&s, r)| r.end > start && s < end && !matches!(r.backing, Backing::Anon(_)))
        {
            return false;
        }
        let name: Option<Arc<str>> = name.map(Into::into);
        self.update(start, end, |r| r.backing = Backing::Anon(name.clone()))
    }

    /// Moves `old..old + old_len` to `new`, as `mremap` does, and grows or
    /// shrinks it to `new_len`. Growth extends the last region moved.
    /// Returns false, and changes nothing, if part of the old range is
    /// unmapped.
    pub fn remap(&mut self, old: u64, old_len: u64, new: u64, new_len: u64) -> bool {
        let old_end = old + old_len;
        if !self.covered(old, old_end) {
            return false;
        }
        self.split(old);
        self.split(old_end);
        let moved: Vec<(u64, Region)> = self
            .regions
            .range(old..old_end)
            .map(|(&s, r)| (s, r.clone()))
            .collect();
        self.remove(old, old_end);
        self.remove(new, new + new_len);
        let kept = old_len.min(new_len);
        for (s, mut r) in moved {
            let at = s - old;
            if at >= kept {
                break;
            }
            r.end = new + (r.end - old).min(kept);
            self.regions.insert(new + at, r);
        }
        if new_len > old_len
            && let Some((_, last)) = self.regions.range_mut(..new + kept).next_back()
        {
            last.end = new + new_len;
        }
        let starts: Vec<u64> = self
            .regions
            .range(new..new + new_len)
            .map(|(&s, _)| s)
            .collect();
        for s in starts.into_iter().rev() {
            self.join(s);
        }
        true
    }

    /// The region containing `addr`, with its start.
    pub fn find(&self, addr: u64) -> Option<(u64, &Region)> {
        self.regions
            .range(..=addr)
            .next_back()
            .filter(|(_, r)| r.end > addr)
            .map(|(&s, r)| (s, r))
    }

    /// The parts of `start..end` that are mapped, in address order, each
    /// with its region (whose `end` is clipped to `end`), and whether a
    /// part of the range is unmapped.
    pub fn within(&self, start: u64, end: u64) -> (Vec<(u64, Region)>, bool) {
        let mut parts = Vec::new();
        let mut at = start;
        let mut hole = false;
        let first = self.find(start).map(|(s, _)| s).unwrap_or(start);
        for (&s, r) in self.regions.range(first..end) {
            if r.end <= start {
                continue;
            }
            let from = s.max(start);
            hole |= from > at;
            let mut piece = r.clone();
            piece.end = r.end.min(end);
            if let Backing::File { offset, .. } = &mut piece.backing {
                *offset += from - s;
            }
            at = piece.end;
            parts.push((from, piece));
        }
        (parts, hole || at < end)
    }

    /// Every region, in address order, with its start.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Region)> {
        self.regions.iter().map(|(&s, r)| (s, r))
    }

    /// The mappings as `/proc/self/maps` lists them. `dev` is split as
    /// Darwin encodes it: major in the top byte, minor below.
    pub fn proc_maps(&self) -> String {
        use crate::procfs::{Mapping, MappingName, Perms};
        let lines: Vec<Mapping> = self
            .iter()
            .map(|(start, r)| {
                let perms = Perms::new(
                    r.prot & PROT_READ != 0,
                    r.prot & PROT_WRITE != 0,
                    r.prot & PROT_EXEC != 0,
                    r.shared,
                );
                let (offset, dev, inode, name) = match &r.backing {
                    Backing::Anon(None) => (0, 0, 0, MappingName::Anonymous),
                    Backing::Anon(Some(n)) => (0, 0, 0, MappingName::Verbatim(n.to_string())),
                    Backing::File {
                        path,
                        dev,
                        inode,
                        offset,
                    } => (*offset, *dev, *inode, MappingName::Path(path.to_string())),
                };
                Mapping {
                    start,
                    end: r.end,
                    perms,
                    offset,
                    dev_major: (dev >> 24) as u32 & 0xff,
                    dev_minor: dev as u32 & 0xff_ffff,
                    inode,
                    name,
                }
            })
            .collect();
        crate::procfs::maps(&lines)
    }

    /// The private writable ranges: what a fork must save and restore.
    pub fn private_writable(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.iter()
            .filter(|(_, r)| !r.shared && r.prot & PROT_WRITE != 0)
            .map(|(s, r)| (s, r.end))
    }

    pub fn clear(&mut self) {
        self.regions.clear();
    }

    /// Whether `start..start + len` is mapped throughout, as `msync` and
    /// `mincore` require.
    pub fn covers(&self, start: u64, len: u64) -> bool {
        start
            .checked_add(len)
            .is_some_and(|end| self.covered(start, end))
    }

    /// Whether `start..end` is mapped throughout.
    fn covered(&self, start: u64, end: u64) -> bool {
        let mut at = start;
        if let Some((s, r)) = self.find(start) {
            debug_assert!(s <= start);
            at = r.end;
        } else if start < end {
            return false;
        }
        for (&s, r) in self.regions.range(start + 1..end) {
            if s > at {
                return false;
            }
            at = at.max(r.end);
        }
        at >= end
    }

    /// Splits the region containing `at`, so that a region starts there.
    fn split(&mut self, at: u64) {
        if let Some((s, _)) = self.find(at)
            && s != at
        {
            let right = self.regions.get_mut(&s).unwrap().split_off(s, at);
            self.regions.insert(at, right);
        }
    }

    fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.split(start);
        self.split(end);
        let gone: Vec<u64> = self.regions.range(start..end).map(|(&s, _)| s).collect();
        for s in gone {
            self.regions.remove(&s);
        }
    }

    fn update(&mut self, start: u64, end: u64, mut f: impl FnMut(&mut Region)) -> bool {
        if !self.covered(start, end) {
            return false;
        }
        self.split(start);
        self.split(end);
        let starts: Vec<u64> = self.regions.range(start..end).map(|(&s, _)| s).collect();
        for &s in &starts {
            f(self.regions.get_mut(&s).unwrap());
        }
        for s in starts.into_iter().rev() {
            self.join(s);
        }
        true
    }

    /// Joins the region at `start` with its neighbours where they continue
    /// each other.
    fn join(&mut self, start: u64) {
        let mut start = start;
        if let Some((&p, prev)) = self.regions.range(..start).next_back()
            && prev.end == start
            && prev.continues(p, &self.regions[&start])
        {
            let r = self.regions.remove(&start).unwrap();
            self.regions.get_mut(&p).unwrap().end = r.end;
            start = p;
        }
        let end = self.regions[&start].end;
        if let Some(next) = self.regions.get(&end)
            && self.regions[&start].continues(start, next)
        {
            let r = self.regions.remove(&end).unwrap();
            self.regions.get_mut(&start).unwrap().end = r.end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u64 = 0x4000;

    fn anon(prot: u32) -> Region {
        Region {
            end: 0,
            prot,
            shared: false,
            native: false,
            backing: Backing::Anon(None),
        }
    }

    fn file(prot: u32, offset: u64) -> Region {
        Region {
            end: 0,
            prot,
            shared: false,
            native: false,
            backing: Backing::File {
                path: "/system/lib64/libc.so".into(),
                dev: 1,
                inode: 2,
                offset,
            },
        }
    }

    fn layout(m: &Maps) -> Vec<(u64, u64, u32)> {
        m.iter().map(|(s, r)| (s / P, r.end / P, r.prot)).collect()
    }

    const RW: u32 = PROT_READ | PROT_WRITE;

    #[test]
    fn proc_maps_lists_regions() {
        let mut m = Maps::new();
        m.map(10 * P, 2 * P, file(PROT_READ | PROT_EXEC, 0x4000));
        m.map(12 * P, P, anon(RW));
        let mut stack = anon(RW);
        stack.backing = Backing::Anon(Some("[stack]".into()));
        m.map(20 * P, 2 * P, stack);
        let pad = |s: &str| format!("{s:<73}");
        assert_eq!(
            m.proc_maps(),
            [
                pad("00028000-00030000 r-xp 00004000 00:01 2 ") + "/system/lib64/libc.so\n",
                "00030000-00034000 rw-p 00000000 00:00 0 \n".to_string(),
                pad("00050000-00058000 rw-p 00000000 00:00 0 ") + "[stack]\n",
            ]
            .concat()
        );
    }

    #[test]
    fn within_clips_and_reports_holes() {
        let mut m = Maps::new();
        m.map(10 * P, 4 * P, anon(RW));
        m.map(14 * P, 2 * P, file(PROT_READ, 0));
        m.map(18 * P, 2 * P, anon(RW));
        let (parts, hole) = m.within(11 * P, 15 * P);
        let got: Vec<_> = parts
            .iter()
            .map(|(s, r)| (s / P, r.end / P, r.prot))
            .collect();
        assert_eq!(got, [(11, 14, RW), (14, 15, PROT_READ)]);
        assert!(!hole);
        assert_eq!(
            parts[1].1.backing,
            file(PROT_READ, 0).backing,
            "offset of a part that starts at its region"
        );
        let (parts, hole) = m.within(15 * P, 19 * P);
        let got: Vec<_> = parts.iter().map(|(s, r)| (s / P, r.end / P)).collect();
        assert_eq!(got, [(15, 16), (18, 19)]);
        assert!(hole);
        let (parts, hole) = m.within(16 * P, 17 * P);
        assert!(parts.is_empty() && hole);
        let (parts, _) = m.within(15 * P, 16 * P);
        let Backing::File { offset, .. } = &parts[0].1.backing else {
            panic!("file part");
        };
        assert_eq!(*offset, P);
    }

    #[test]
    fn map_replaces_and_joins() {
        let mut m = Maps::new();
        m.map(10 * P, 4 * P, anon(RW));
        m.map(14 * P, 2 * P, anon(RW));
        assert_eq!(layout(&m), [(10, 16, RW)]);
        m.map(12 * P, P, anon(PROT_READ));
        assert_eq!(
            layout(&m),
            [(10, 12, RW), (12, 13, PROT_READ), (13, 16, RW)]
        );
        m.map(12 * P, P, anon(RW));
        assert_eq!(layout(&m), [(10, 16, RW)]);
    }

    #[test]
    fn unmap_splits_and_shifts_file_offsets() {
        let mut m = Maps::new();
        m.map(10 * P, 4 * P, file(PROT_READ, 0x1000));
        m.unmap(11 * P, P);
        let v: Vec<_> = m
            .iter()
            .map(|(s, r)| match &r.backing {
                Backing::File { offset, .. } => (s / P, r.end / P, *offset),
                Backing::Anon(_) => unreachable!(),
            })
            .collect();
        assert_eq!(v, [(10, 11, 0x1000), (12, 14, 0x1000 + 2 * P)]);
        m.unmap(0, 100 * P);
        assert_eq!(m.iter().count(), 0);
    }

    #[test]
    fn file_regions_join_only_when_contiguous_in_the_file() {
        let mut m = Maps::new();
        m.map(10 * P, P, file(PROT_READ, 0));
        m.map(11 * P, P, file(PROT_READ, P));
        assert_eq!(layout(&m), [(10, 12, PROT_READ)]);
        m.map(12 * P, P, file(PROT_READ, 5 * P));
        assert_eq!(layout(&m), [(10, 12, PROT_READ), (12, 13, PROT_READ)]);
    }

    #[test]
    fn empty_changes_leave_a_mapping_intact() {
        let mut m = Maps::new();
        m.map(10 * P, 2 * P, anon(RW));
        assert!(m.protect(11 * P, 0, PROT_READ));
        assert!(m.name(11 * P, 0, Some("empty")));
        assert_eq!(layout(&m), [(10, 12, RW)]);
    }

    #[test]
    fn protect_needs_the_whole_range_mapped() {
        let mut m = Maps::new();
        m.map(10 * P, 2 * P, anon(RW));
        m.map(13 * P, P, anon(RW));
        assert!(!m.protect(10 * P, 4 * P, PROT_READ));
        assert_eq!(layout(&m), [(10, 12, RW), (13, 14, RW)]);
        assert!(m.protect(11 * P, P, PROT_READ));
        assert_eq!(
            layout(&m),
            [(10, 11, RW), (11, 12, PROT_READ), (13, 14, RW)]
        );
        assert!(m.protect(11 * P, P, RW));
        assert_eq!(layout(&m), [(10, 12, RW), (13, 14, RW)]);
    }

    #[test]
    fn covers_needs_every_page() {
        let mut m = Maps::new();
        m.map(0x10000, 0x8000, anon(PROT_READ));
        m.map(0x18000, 0x4000, anon(PROT_READ | PROT_WRITE));
        assert!(m.covers(0x10000, 0xc000));
        assert!(m.covers(0x14000, 0x4000));
        assert!(!m.covers(0xc000, 0x8000));
        assert!(!m.covers(0x18000, 0x8000));
        assert!(!m.covers(0x20000, 0x4000));
        assert!(!m.covers(u64::MAX - 0x3fff, 0x8000));
    }

    #[test]
    fn names_split_anonymous_regions() {
        let mut m = Maps::new();
        m.map(10 * P, 4 * P, anon(RW));
        assert!(m.name(11 * P, 2 * P, Some("dalvik-heap")));
        let names: Vec<_> = m
            .iter()
            .map(|(_, r)| match &r.backing {
                Backing::Anon(n) => n.as_deref().map(String::from),
                Backing::File { .. } => unreachable!(),
            })
            .collect();
        assert_eq!(names, [None, Some("dalvik-heap".into()), None]);
        assert!(m.name(11 * P, 2 * P, None));
        assert_eq!(layout(&m), [(10, 14, RW)]);
        m.map(20 * P, P, file(PROT_READ, 0));
        assert!(!m.name(20 * P, P, Some("x")));
    }

    #[test]
    fn remap_moves_grows_and_shrinks() {
        let mut m = Maps::new();
        m.map(10 * P, P, anon(PROT_READ));
        m.map(11 * P, P, anon(RW));
        assert!(m.remap(10 * P, 2 * P, 40 * P, 4 * P));
        assert_eq!(layout(&m), [(40, 41, PROT_READ), (41, 44, RW)]);
        assert!(m.remap(40 * P, 4 * P, 60 * P, P));
        assert_eq!(layout(&m), [(60, 61, PROT_READ)]);
        assert!(!m.remap(0, P, 80 * P, P));
        assert_eq!(layout(&m), [(60, 61, PROT_READ)]);
    }

    #[test]
    fn remap_replaces_the_destination() {
        let mut m = Maps::new();
        m.map(10 * P, 2 * P, anon(RW));
        m.map(20 * P, 4 * P, anon(PROT_READ));
        assert!(m.remap(10 * P, 2 * P, 21 * P, 2 * P));
        assert_eq!(
            layout(&m),
            [(20, 21, PROT_READ), (21, 23, RW), (23, 24, PROT_READ)]
        );
    }

    #[test]
    fn execute_permission_does_not_grant_native_provenance() {
        let mut m = Maps::new();
        let rx = PROT_READ | PROT_EXEC;
        m.map(
            P,
            P,
            Region {
                native: true,
                ..file(rx, 0)
            },
        );
        m.map(2 * P, P, file(rx, P));
        assert_eq!(m.iter().count(), 2);
        assert!(m.protect(P, 2 * P, RW));
        assert!(m.protect(P, 2 * P, rx));
        assert_eq!(m.find(P).unwrap().1.host_prot(), rx);
        assert_eq!(m.find(2 * P).unwrap().1.host_prot(), PROT_READ);
        assert!(m.remap(2 * P, P, 4 * P, P));
        assert_eq!(m.find(4 * P).unwrap().1.host_prot(), PROT_READ);
        m.map(P, P, anon(PROT_EXEC));
        assert_eq!(m.find(P).unwrap().1.host_prot(), PROT_READ);
    }

    #[test]
    fn private_writable_skips_shared_and_read_only() {
        let mut m = Maps::new();
        m.map(10 * P, P, anon(RW));
        m.map(12 * P, P, anon(PROT_READ));
        m.map(
            14 * P,
            P,
            Region {
                shared: true,
                ..anon(RW)
            },
        );
        m.map(16 * P, P, file(RW, 0));
        let v: Vec<_> = m.private_writable().map(|(s, e)| (s / P, e / P)).collect();
        assert_eq!(v, [(10, 11), (16, 17)]);
        assert_eq!(m.find(14 * P + 5).map(|(s, _)| s), Some(14 * P));
        assert!(m.find(13 * P).is_none());
    }
}

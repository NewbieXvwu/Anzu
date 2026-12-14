// SPDX-License-Identifier: GPL-3.0-or-later
//! One property area: the 128 KiB file bionic maps read-only for every
//! property context, and its single writer.
//!
//! The layout is bionic's `prop_area`, `prop_trie_node` and `prop_info`
//! (`libc/system_properties/include/system_properties/`). Every offset
//! inside the area counts from the end of the 128-byte header. Names are
//! split at `.`; each level is a binary search tree ordered by length,
//! then bytes, and a node's `children` is the root of the next level's
//! tree.

use std::sync::atomic::{AtomicU32, Ordering, fence};

/// Size of every area file.
pub const AREA_SIZE: usize = 128 * 1024;
/// `PROP_VALUE_MAX`: a value this long or longer is a long value.
pub const VALUE_MAX: usize = 92;

pub(crate) const MAGIC: u32 = 0x504f_5250;
pub(crate) const VERSION: u32 = 0xfc6e_d0ab;

/// Header: `bytes_used`, `serial`, `magic`, `version`, `reserved[28]`.
pub(crate) const HEADER: usize = 128;
pub(crate) const H_BYTES_USED: usize = 0;
pub(crate) const H_SERIAL: usize = 4;
pub(crate) const H_MAGIC: usize = 8;
pub(crate) const H_VERSION: usize = 12;

/// `prop_trie_node`: `namelen`, `prop`, `left`, `right`, `children`,
/// then the name and its NUL.
pub(crate) const N_NAMELEN: usize = 0;
pub(crate) const N_PROP: usize = 4;
pub(crate) const N_LEFT: usize = 8;
pub(crate) const N_RIGHT: usize = 12;
pub(crate) const N_CHILDREN: usize = 16;
pub(crate) const N_NAME: usize = 20;

/// `prop_info`: `serial`, a 92-byte value (or, for a long value, a
/// 56-byte message then the long value's offset from this record), then
/// the name and its NUL.
pub(crate) const I_SERIAL: usize = 0;
pub(crate) const I_VALUE: usize = 4;
pub(crate) const I_LONG_OFFSET: usize = I_VALUE + 56;
pub(crate) const I_NAME: usize = 96;

/// Set in a serial for a long value.
pub(crate) const LONG_FLAG: u32 = 1 << 16;
/// What a long value's `value` holds for readers that predate long values.
pub(crate) const LONG_MESSAGE: &str = "Must use __system_property_read_callback() to read";

/// The dirty backup area sits right after the root node.
const BACKUP: usize = N_NAME;

/// Why a property could not be written to an area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AreaError {
    /// The area has no room left.
    Full,
    /// An empty name or name piece (`a..b`, a trailing `.`).
    BadName,
    /// A value of [`VALUE_MAX`] bytes or more can only be written once.
    TooLong,
}

/// A property area, owned and zeroed until written.
pub struct Area {
    words: Box<[AtomicU32]>,
}

impl Default for Area {
    fn default() -> Self {
        Self::new()
    }
}

impl Area {
    /// An empty area: header, root node and dirty backup area.
    pub fn new() -> Self {
        let words = (0..AREA_SIZE / 4).map(|_| AtomicU32::new(0)).collect();
        let area = Area { words };
        area.header(H_MAGIC).store(MAGIC, Ordering::Relaxed);
        area.header(H_VERSION).store(VERSION, Ordering::Relaxed);
        let used = N_NAME + align4(VALUE_MAX);
        area.header(H_BYTES_USED)
            .store(used as u32, Ordering::Relaxed);
        area
    }

    /// The area as bionic maps it.
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: the words are plain memory of AREA_SIZE bytes. Writes
        // take `&mut self`, so none runs while this borrow lives.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast(), AREA_SIZE) }
    }

    /// How many leading bytes hold anything; the rest of the area is
    /// zero.
    pub fn used_len(&self) -> usize {
        HEADER + self.header(H_BYTES_USED).load(Ordering::Relaxed) as usize
    }

    /// The area's own serial, which `properties_serial` bumps on every
    /// change.
    pub fn serial(&self) -> &AtomicU32 {
        self.header(H_SERIAL)
    }

    fn header(&self, off: usize) -> &AtomicU32 {
        &self.words[off / 4]
    }

    /// A word at a data offset.
    fn word(&self, off: usize) -> &AtomicU32 {
        debug_assert!(off.is_multiple_of(4));
        &self.words[(HEADER + off) / 4]
    }

    fn load(&self, off: usize) -> u32 {
        self.word(off).load(Ordering::Acquire)
    }

    fn data_size() -> usize {
        AREA_SIZE - HEADER
    }

    fn data(&self) -> &[u8] {
        &self.bytes()[HEADER..]
    }

    fn put_bytes(&mut self, off: usize, bytes: &[u8]) {
        assert!(off + bytes.len() <= Self::data_size());
        // SAFETY: in bounds (checked above), and `&mut self` means no
        // borrow from `bytes()` is alive.
        unsafe {
            let base = self.words.as_ptr().cast::<u8>().cast_mut();
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(HEADER + off), bytes.len());
        }
    }

    fn allocate(&mut self, size: usize) -> Result<usize, AreaError> {
        let used = self.header(H_BYTES_USED).load(Ordering::Relaxed) as usize;
        let size = align4(size);
        if used + size > Self::data_size() {
            return Err(AreaError::Full);
        }
        self.header(H_BYTES_USED)
            .store((used + size) as u32, Ordering::Relaxed);
        Ok(used)
    }

    fn new_node(&mut self, piece: &[u8]) -> Result<usize, AreaError> {
        let off = self.allocate(N_NAME + piece.len() + 1)?;
        self.word(off + N_NAMELEN)
            .store(piece.len() as u32, Ordering::Relaxed);
        self.put_bytes(off + N_NAME, piece);
        Ok(off)
    }

    fn node_name(&self, node: usize) -> &[u8] {
        let len = self.load(node + N_NAMELEN) as usize;
        &self.data()[node + N_NAME..node + N_NAME + len]
    }

    /// Finds `piece` in the tree under the link at `link`, adding a node
    /// when `add` is set.
    fn level(&mut self, link: usize, piece: &[u8], add: bool) -> Result<Option<usize>, AreaError> {
        let mut link = link;
        loop {
            let node = self.load(link) as usize;
            if node == 0 {
                if !add {
                    return Ok(None);
                }
                let new = self.new_node(piece)?;
                self.word(link).store(new as u32, Ordering::Release);
                return Ok(Some(new));
            }
            let name = self.node_name(node);
            let order = piece.len().cmp(&name.len()).then_with(|| piece.cmp(name));
            link = match order {
                std::cmp::Ordering::Equal => return Ok(Some(node)),
                std::cmp::Ordering::Less => node + N_LEFT,
                std::cmp::Ordering::Greater => node + N_RIGHT,
            };
        }
    }

    /// The node for a whole name, from the root node's children.
    fn node_for(&mut self, name: &str, add: bool) -> Result<Option<usize>, AreaError> {
        let mut node = 0;
        for piece in name.split('.') {
            if piece.is_empty() {
                return Err(AreaError::BadName);
            }
            match self.level(node + N_CHILDREN, piece.as_bytes(), add)? {
                Some(next) => node = next,
                None => return Ok(None),
            }
        }
        Ok(Some(node))
    }

    /// The `prop_info` offset for `name`, if the area has it.
    pub fn find(&self, name: &str) -> Option<usize> {
        let mut node = 0;
        for piece in name.split('.') {
            let mut at = self.load(node + N_CHILDREN) as usize;
            loop {
                if at == 0 || piece.is_empty() {
                    return None;
                }
                let here = self.node_name(at);
                let order = piece
                    .len()
                    .cmp(&here.len())
                    .then_with(|| piece.as_bytes().cmp(here));
                at = match order {
                    std::cmp::Ordering::Equal => break,
                    std::cmp::Ordering::Less => self.load(at + N_LEFT) as usize,
                    std::cmp::Ordering::Greater => self.load(at + N_RIGHT) as usize,
                };
            }
            node = at;
        }
        match self.load(node + N_PROP) as usize {
            0 => None,
            info => Some(info),
        }
    }

    /// Adds a property that the area does not have yet.
    pub fn add(&mut self, name: &str, value: &str) -> Result<usize, AreaError> {
        let node = self.node_for(name, true)?.ok_or(AreaError::BadName)?;
        let existing = self.load(node + N_PROP) as usize;
        if existing != 0 {
            return Ok(existing);
        }
        let info = self.allocate(I_NAME + name.len() + 1)?;
        self.put_bytes(info + I_NAME, name.as_bytes());
        let serial = if value.len() >= VALUE_MAX {
            let long = self.allocate(value.len() + 1)?;
            self.put_bytes(long, value.as_bytes());
            self.put_bytes(info + I_VALUE, LONG_MESSAGE.as_bytes());
            self.word(info + I_LONG_OFFSET)
                .store((long - info) as u32, Ordering::Relaxed);
            ((LONG_MESSAGE.len() as u32) << 24) | LONG_FLAG
        } else {
            self.put_bytes(info + I_VALUE, value.as_bytes());
            (value.len() as u32) << 24
        };
        self.word(info + I_SERIAL).store(serial, Ordering::Relaxed);
        self.word(node + N_PROP)
            .store(info as u32, Ordering::Release);
        Ok(info)
    }

    /// Replaces the value of the `prop_info` at `info` the way bionic's
    /// writer does, so a reader never sees a torn value: the old value
    /// goes to the backup area, the serial's dirty bit is set while the
    /// value changes, then the serial takes the new length and counts
    /// one more change. `wake` is called with the serial word, which
    /// readers wait on with a futex.
    pub fn update(
        &mut self,
        info: usize,
        value: &str,
        wake: &mut dyn FnMut(&AtomicU32),
    ) -> Result<(), AreaError> {
        if value.len() >= VALUE_MAX {
            return Err(AreaError::TooLong);
        }
        let mut serial = self.word(info + I_SERIAL).load(Ordering::Relaxed);
        if serial & LONG_FLAG != 0 {
            return Err(AreaError::TooLong);
        }
        let old_len = (serial >> 24) as usize;
        let old = self.data()[info + I_VALUE..info + I_VALUE + old_len + 1].to_vec();
        self.put_bytes(BACKUP, &old);
        serial |= 1;
        self.word(info + I_SERIAL).store(serial, Ordering::Release);
        fence(Ordering::Release);
        let mut new = value.as_bytes().to_vec();
        new.push(0);
        self.put_bytes(info + I_VALUE, &new);
        let next = ((value.len() as u32) << 24) | (serial.wrapping_add(1) & 0x00ff_ffff);
        self.word(info + I_SERIAL).store(next, Ordering::Release);
        wake(self.word(info + I_SERIAL));
        Ok(())
    }

    /// The `prop_info` at `info`: its name, value and serial.
    pub fn read(&self, info: usize) -> (String, String, u32) {
        read_info(self.data(), info).expect("an offset from this area")
    }
}

/// Reads the `prop_info` at `info` in an area's data, as a reader does.
pub(crate) fn read_info(data: &[u8], info: usize) -> Option<(String, String, u32)> {
    let serial = u32_at(data, info + I_SERIAL)?;
    let name = c_str(data.get(info + I_NAME..)?)?;
    let value = if serial & LONG_FLAG != 0 {
        let long = info.checked_add(u32_at(data, info + I_LONG_OFFSET)? as usize)?;
        c_str(data.get(long..)?)?
    } else {
        let len = (serial >> 24) as usize;
        data.get(info + I_VALUE..info + I_VALUE + len)?
    };
    Some((
        String::from_utf8_lossy(name).into_owned(),
        String::from_utf8_lossy(value).into_owned(),
        serial,
    ))
}

pub(crate) fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

pub(crate) fn c_str(bytes: &[u8]) -> Option<&[u8]> {
    bytes.iter().position(|&b| b == 0).map(|n| &bytes[..n])
}

pub(crate) fn align4(n: usize) -> usize {
    n.next_multiple_of(4)
}

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: GPL-3.0-or-later

//! Narrow ext4 on-disk reader for metadata and extended attributes that
//! `ext4-view` 1.0 does not expose publicly: inode numbers (`st_ino`), link
//! counts (`st_nlink`), `ctime`, device numbers (`st_rdev`), non-symlink-
//! following component lookup, and inline / external-block / `EA_INODE`
//! extended attributes.

use std::collections::BTreeMap;
use std::sync::Arc;

use anzu_abi::errno::{EINVAL, EIO, EISDIR, ENODATA, ENOENT, ENOTDIR};

use crate::{ByteSource, DirEntry, FileType, Node, Result, Stat, Timestamp};

pub(crate) const EXT4_ROOT_INO: u64 = 2;

const EXT4_SUPER_OFFSET: u64 = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xef53;
const EXT4_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xf30a;
const EXT4_XATTR_MAGIC: u32 = 0xea02_0000;

/// Parsed ext4 superblock geometry needed to locate inodes and blocks.
pub(crate) struct Ext4Meta {
    src: Arc<dyn ByteSource>,
    block_size: u64,
    inodes_count: u32,
    inodes_per_group: u32,
    inode_size: usize,
    desc_size: usize,
    bgdt_offset: u64,
}

pub(crate) struct RawInode {
    pub ino: u64,
    pub mode: u32,
    pub file_type: FileType,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub rdev: Option<(u32, u32)>,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    pub flags: u32,
    pub xattr_block: u64,
    pub extra_isize: usize,
    pub i_block: [u8; 60],
    pub raw: Vec<u8>,
}

impl RawInode {
    pub fn to_stat(&self) -> Stat {
        Stat {
            ino: self.ino,
            mode: self.mode,
            file_type: self.file_type,
            nlink: self.nlink,
            uid: self.uid,
            gid: self.gid,
            size: self.size,
            rdev: self.rdev,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
        }
    }
}

impl Ext4Meta {
    pub fn parse(src: Arc<dyn ByteSource>) -> Result<Self> {
        let mut sb = [0u8; 1024];
        src.read_exact_at(EXT4_SUPER_OFFSET, &mut sb)?;

        let magic = read_u16(&sb, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(EINVAL);
        }

        let inodes_count = read_u32(&sb, 0x00);
        let first_data_block = read_u32(&sb, 0x14);
        let log_block_size = read_u32(&sb, 0x18);
        if log_block_size > 16 {
            return Err(EINVAL);
        }
        let block_size = 1024u64 << log_block_size;
        let inodes_per_group = read_u32(&sb, 0x28);
        if inodes_per_group == 0 || inodes_count == 0 {
            return Err(EINVAL);
        }

        let rev_level = read_u32(&sb, 0x4c);
        let inode_size = if rev_level >= 1 {
            usize::from(read_u16(&sb, 0x58))
        } else {
            128
        };
        if inode_size < 128 {
            return Err(EINVAL);
        }

        let feature_incompat = read_u32(&sb, 0x60);
        let desc_size = if (feature_incompat & EXT4_INCOMPAT_64BIT) != 0 {
            let s = usize::from(read_u16(&sb, 0xfe));
            if s >= 64 { s } else { 32 }
        } else {
            32
        };

        let bgdt_block = u64::from(first_data_block) + 1;
        let bgdt_offset = bgdt_block.checked_mul(block_size).ok_or(EIO)?;

        Ok(Self {
            src,
            block_size,
            inodes_count,
            inodes_per_group,
            inode_size,
            desc_size,
            bgdt_offset,
        })
    }

    pub fn read_inode(&self, ino: u64) -> Result<RawInode> {
        if ino == 0 || ino > u64::from(self.inodes_count) {
            return Err(ENOENT);
        }
        let idx_zero = ino - 1;
        let group = idx_zero / u64::from(self.inodes_per_group);
        let index = idx_zero % u64::from(self.inodes_per_group);

        let desc_off = self
            .bgdt_offset
            .checked_add(group.checked_mul(self.desc_size as u64).ok_or(EIO)?)
            .ok_or(EIO)?;
        let mut desc = vec![0u8; self.desc_size];
        self.src.read_exact_at(desc_off, &mut desc)?;

        let table_lo = u64::from(read_u32(&desc, 0x08));
        let table_hi = if self.desc_size >= 64 {
            u64::from(read_u32(&desc, 0x28))
        } else {
            0
        };
        let inode_table_block = table_lo | (table_hi << 32);
        let inode_off = inode_table_block
            .checked_mul(self.block_size)
            .and_then(|b| b.checked_add(index.checked_mul(self.inode_size as u64)?))
            .ok_or(EIO)?;

        let mut raw = vec![0u8; self.inode_size];
        self.src.read_exact_at(inode_off, &mut raw)?;

        let mode_u16 = read_u16(&raw, 0x00);
        let mode = u32::from(mode_u16);
        let file_type = FileType::from_mode(mode).ok_or(EIO)?;

        let uid = u32::from(read_u16(&raw, 0x02)) | (u32::from(read_u16(&raw, 0x78)) << 16);
        let gid = u32::from(read_u16(&raw, 0x18)) | (u32::from(read_u16(&raw, 0x7a)) << 16);
        let nlink = u32::from(read_u16(&raw, 0x1a));
        let flags = read_u32(&raw, 0x20);

        let size_lo = u64::from(read_u32(&raw, 0x04));
        let size_hi = if file_type == FileType::Regular {
            u64::from(read_u32(&raw, 0x6c))
        } else {
            0
        };
        let size = size_lo | (size_hi << 32);

        let mut i_block = [0u8; 60];
        i_block.copy_from_slice(&raw[0x28..0x64]);

        let rdev = match file_type {
            FileType::CharDevice | FileType::BlockDevice => Some(decode_ext4_rdev(&i_block)),
            _ => None,
        };

        let xattr_lo = u64::from(read_u32(&raw, 0x68));
        let xattr_hi = u64::from(read_u16(&raw, 0x76));
        let xattr_block = xattr_lo | (xattr_hi << 32);

        let extra_isize = if self.inode_size > 128 {
            usize::from(read_u16(&raw, 0x80))
        } else {
            0
        };

        let atime_base = read_i32(&raw, 0x08);
        let ctime_base = read_i32(&raw, 0x0c);
        let mtime_base = read_i32(&raw, 0x10);

        let ctime_extra = extra_field_u32(&raw, extra_isize, 0x04);
        let mtime_extra = extra_field_u32(&raw, extra_isize, 0x08);
        let atime_extra = extra_field_u32(&raw, extra_isize, 0x0c);

        Ok(RawInode {
            ino,
            mode,
            file_type,
            nlink,
            uid,
            gid,
            size,
            rdev,
            atime: decode_ext4_time(atime_base, atime_extra),
            mtime: decode_ext4_time(mtime_base, mtime_extra),
            ctime: decode_ext4_time(ctime_base, ctime_extra),
            flags,
            xattr_block,
            extra_isize,
            i_block,
            raw,
        })
    }

    /// Reads all extended attributes on `inode` (inline + external block +
    /// `EA_INODE` values).
    pub fn read_xattrs(&self, inode: &RawInode) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();

        // 1. Inline xattrs after the extended inode fields.
        if self.inode_size > 128 {
            let inline_start = 128usize.saturating_add(inode.extra_isize);
            if inline_start + 4 <= inode.raw.len()
                && read_u32(&inode.raw, inline_start) == EXT4_XATTR_MAGIC
            {
                let base = inline_start + 4;
                self.parse_xattr_entries(&inode.raw[base..], 0, &mut out)?;
            }
        }

        // 2. External xattr block referenced by i_file_acl.
        if inode.xattr_block != 0 {
            let block_off = inode.xattr_block.checked_mul(self.block_size).ok_or(EIO)?;
            let mut block = vec![0u8; usize::try_from(self.block_size).map_err(|_| EIO)?];
            self.src.read_exact_at(block_off, &mut block)?;
            if block.len() >= 32 && read_u32(&block, 0) == EXT4_XATTR_MAGIC {
                self.parse_xattr_entries(&block, 32, &mut out)?;
            }
        }

        Ok(out)
    }

    fn parse_xattr_entries(
        &self,
        region: &[u8],
        entries_start: usize,
        out: &mut BTreeMap<String, Vec<u8>>,
    ) -> Result<()> {
        let mut pos = entries_start;
        while pos + 4 <= region.len() {
            if read_u32(region, pos) == 0 {
                break;
            }
            if pos + 16 > region.len() {
                return Err(EIO);
            }
            let name_len = usize::from(region[pos]);
            let name_index = region[pos + 1];
            let value_offs = usize::from(read_u16(region, pos + 2));
            let value_inum = read_u32(region, pos + 4);
            let value_size = usize::try_from(read_u32(region, pos + 8)).map_err(|_| EIO)?;

            let name_end = pos.checked_add(16 + name_len).ok_or(EIO)?;
            if name_end > region.len() {
                return Err(EIO);
            }
            let suffix = &region[pos + 16..name_end];

            if let Some(prefix) = xattr_prefix(name_index) {
                let mut full_name = String::with_capacity(prefix.len() + suffix.len());
                full_name.push_str(prefix);
                full_name.push_str(&String::from_utf8_lossy(suffix));

                let value = if value_inum != 0 {
                    // EA_INODE: large attribute stored in a dedicated inode's data.
                    let ea_inode = self.read_inode(u64::from(value_inum))?;
                    let mut buf = vec![0u8; value_size];
                    let n = self.read_inode_data(&ea_inode, 0, &mut buf)?;
                    buf.truncate(n);
                    buf
                } else {
                    let val_end = value_offs.checked_add(value_size).ok_or(EIO)?;
                    region.get(value_offs..val_end).ok_or(EIO)?.to_vec()
                };
                out.insert(full_name, value);
            }

            // Advance to next 4-byte-aligned entry.
            pos = (name_end + 3) & !3;
        }
        Ok(())
    }

    /// Reads directory entries of `dir_ino` (linear or HTree leaf blocks).
    pub fn readdir_inode(&self, dir_ino: u64) -> Result<Vec<DirEntry>> {
        let inode = self.read_inode(dir_ino)?;
        if inode.file_type != FileType::Directory {
            return Err(ENOTDIR);
        }

        if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            return self.readdir_inline(&inode);
        }

        let dir_size = usize::try_from(inode.size).map_err(|_| EIO)?;
        let mut data = vec![0u8; dir_size];
        let read = self.read_inode_data(&inode, 0, &mut data)?;
        data.truncate(read);

        let mut entries = Vec::new();
        let bsize = usize::try_from(self.block_size).map_err(|_| EIO)?;
        let mut block_start = 0;
        while block_start < data.len() {
            let block_end = (block_start + bsize).min(data.len());
            self.parse_dir_block(&data[block_start..block_end], &mut entries)?;
            block_start = block_end;
        }
        Ok(entries)
    }

    fn readdir_inline(&self, inode: &RawInode) -> Result<Vec<DirEntry>> {
        let mut entries = Vec::new();
        // First 4 bytes of i_block hold parent_ino; synthetic "." and ".." followed by inline dirents.
        let parent_ino = u64::from(read_u32(&inode.i_block, 0));
        entries.push(DirEntry {
            name: b".".to_vec(),
            ino: inode.ino,
            file_type: FileType::Directory,
        });
        entries.push(DirEntry {
            name: b"..".to_vec(),
            ino: parent_ino,
            file_type: FileType::Directory,
        });
        self.parse_dir_block(&inode.i_block[4..], &mut entries)?;
        if let Ok(extra) = self.getxattr_raw(inode, "system.data") {
            self.parse_dir_block(&extra, &mut entries)?;
        }
        Ok(entries)
    }

    fn parse_dir_block(&self, block: &[u8], out: &mut Vec<DirEntry>) -> Result<()> {
        let mut pos = 0;
        while pos + 8 <= block.len() {
            let ino = u64::from(read_u32(block, pos));
            let rec_len = usize::from(read_u16(block, pos + 4));
            let name_len = usize::from(block[pos + 6]);
            let ftype_byte = block[pos + 7];

            if rec_len < 8 || pos + rec_len > block.len() {
                break;
            }
            if ino != 0 && name_len > 0 && pos + 8 + name_len <= pos + rec_len {
                // Skip ext4 checksum tail entries (ftype == 0xde).
                if ftype_byte != 0xde {
                    let name = block[pos + 8..pos + 8 + name_len].to_vec();
                    let file_type = match dirent_file_type(ftype_byte) {
                        Some(ft) => ft,
                        None => self.read_inode(ino)?.file_type,
                    };
                    out.push(DirEntry {
                        name,
                        ino,
                        file_type,
                    });
                }
            }
            pos += rec_len;
        }
        Ok(())
    }

    pub fn lookup_child(&self, dir_ino: u64, name: &str) -> Result<Node> {
        if name.is_empty() || name.contains('/') || name.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        let entries = self.readdir_inode(dir_ino)?;
        for entry in entries {
            if entry.name == name.as_bytes() {
                return Ok(Node {
                    ino: entry.ino,
                    file_type: entry.file_type,
                });
            }
        }
        Err(ENOENT)
    }

    /// Reads the symbolic link target of `inode`.
    pub fn readlink_inode(&self, inode: &RawInode) -> Result<Vec<u8>> {
        if inode.file_type != FileType::Symlink {
            return Err(EINVAL);
        }
        let len = usize::try_from(inode.size).map_err(|_| EIO)?;
        // Fast symlinks (<= 60 bytes and without blocks/extents) live directly in i_block.
        let blocks = read_u32(&inode.raw, 0x1c);
        if len <= 60 && blocks == 0 && (inode.flags & EXT4_EXTENTS_FL) == 0 {
            return Ok(inode.i_block[..len].to_vec());
        }
        let mut buf = vec![0u8; len];
        let n = self.read_inode_data(inode, 0, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Reads up to `buf.len()` bytes of `inode`'s data starting at `offset`.
    pub fn read_inode_data(&self, inode: &RawInode, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= inode.size {
            return Ok(0);
        }
        let to_read = usize::try_from((inode.size - offset).min(buf.len() as u64)).unwrap();

        if (inode.flags & EXT4_INLINE_DATA_FL) != 0 {
            let mut inline = inode.i_block.to_vec();
            if let Ok(extra) = self.getxattr_raw(inode, "system.data") {
                inline.extend_from_slice(&extra);
            }
            let start = usize::try_from(offset).map_err(|_| EIO)?;
            let avail = inline.len().saturating_sub(start).min(to_read);
            buf[..avail].copy_from_slice(&inline[start..start + avail]);
            if avail < to_read {
                buf[avail..to_read].fill(0);
            }
            return Ok(to_read);
        }

        let mut done = 0usize;
        while done < to_read {
            let pos = offset + done as u64;
            let logical_block = pos / self.block_size;
            let in_block = usize::try_from(pos % self.block_size).unwrap();
            let chunk = (usize::try_from(self.block_size).unwrap() - in_block).min(to_read - done);

            match self.map_logical_block(inode, logical_block)? {
                Some(phys_block) => {
                    let disk_off = phys_block
                        .checked_mul(self.block_size)
                        .and_then(|b| b.checked_add(in_block as u64))
                        .ok_or(EIO)?;
                    self.src
                        .read_exact_at(disk_off, &mut buf[done..done + chunk])?;
                }
                None => {
                    // Sparse hole or uninitialized extent reads as zeroes.
                    buf[done..done + chunk].fill(0);
                }
            }
            done += chunk;
        }
        Ok(done)
    }

    fn map_logical_block(&self, inode: &RawInode, logical: u64) -> Result<Option<u64>> {
        if (inode.flags & EXT4_EXTENTS_FL) != 0 {
            self.lookup_extent(&inode.i_block, logical)
        } else {
            self.lookup_indirect(&inode.i_block, logical)
        }
    }

    fn lookup_extent(&self, node: &[u8], logical: u64) -> Result<Option<u64>> {
        if node.len() < 12 || read_u16(node, 0) != EXT4_EXTENT_MAGIC {
            return Err(EIO);
        }
        let entries = usize::from(read_u16(node, 2));
        let depth = read_u16(node, 6);
        let logical_u32 = u32::try_from(logical).map_err(|_| EIO)?;

        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                if off + 12 > node.len() {
                    return Err(EIO);
                }
                let ee_block = read_u32(node, off);
                let ee_len_raw = read_u16(node, off + 4);
                let uninitialized = ee_len_raw > 32768;
                let ee_len = u32::from(if uninitialized {
                    ee_len_raw - 32768
                } else {
                    ee_len_raw
                });
                if logical_u32 >= ee_block && logical_u32 < ee_block.saturating_add(ee_len) {
                    if uninitialized {
                        return Ok(None);
                    }
                    let ee_start_hi = u64::from(read_u16(node, off + 6));
                    let ee_start_lo = u64::from(read_u32(node, off + 8));
                    let start = ee_start_lo | (ee_start_hi << 32);
                    return Ok(Some(start + u64::from(logical_u32 - ee_block)));
                }
            }
            return Ok(None);
        }

        // Internal index node: find last entry with ei_block <= logical_u32.
        let mut chosen: Option<u64> = None;
        for i in 0..entries {
            let off = 12 + i * 12;
            if off + 12 > node.len() {
                return Err(EIO);
            }
            let ei_block = read_u32(node, off);
            if ei_block <= logical_u32 {
                let leaf_lo = u64::from(read_u32(node, off + 4));
                let leaf_hi = u64::from(read_u16(node, off + 8));
                chosen = Some(leaf_lo | (leaf_hi << 32));
            } else {
                break;
            }
        }
        let Some(child_block) = chosen else {
            return Ok(None);
        };
        let mut buf = vec![0u8; usize::try_from(self.block_size).map_err(|_| EIO)?];
        let disk_off = child_block.checked_mul(self.block_size).ok_or(EIO)?;
        self.src.read_exact_at(disk_off, &mut buf)?;
        self.lookup_extent(&buf, logical)
    }

    fn lookup_indirect(&self, i_block: &[u8; 60], logical: u64) -> Result<Option<u64>> {
        let ptrs_per_block = self.block_size / 4;
        if logical < 12 {
            let b = u64::from(read_u32(i_block, (logical as usize) * 4));
            return Ok((b != 0).then_some(b));
        }
        let mut idx = logical - 12;
        if idx < ptrs_per_block {
            let ind = u64::from(read_u32(i_block, 12 * 4));
            return self.read_indirect_entry(ind, idx);
        }
        idx -= ptrs_per_block;
        let sq = ptrs_per_block * ptrs_per_block;
        if idx < sq {
            let dind = u64::from(read_u32(i_block, 13 * 4));
            let Some(l1) = self.read_indirect_entry(dind, idx / ptrs_per_block)? else {
                return Ok(None);
            };
            return self.read_indirect_entry(l1, idx % ptrs_per_block);
        }
        idx -= sq;
        let tind = u64::from(read_u32(i_block, 14 * 4));
        let Some(l1) = self.read_indirect_entry(tind, idx / sq)? else {
            return Ok(None);
        };
        let rem = idx % sq;
        let Some(l2) = self.read_indirect_entry(l1, rem / ptrs_per_block)? else {
            return Ok(None);
        };
        self.read_indirect_entry(l2, rem % ptrs_per_block)
    }

    fn read_indirect_entry(&self, block: u64, index: u64) -> Result<Option<u64>> {
        if block == 0 {
            return Ok(None);
        }
        let off = block
            .checked_mul(self.block_size)
            .and_then(|b| b.checked_add(index.checked_mul(4)?))
            .ok_or(EIO)?;
        let mut raw = [0u8; 4];
        self.src.read_exact_at(off, &mut raw)?;
        let val = u64::from(u32::from_le_bytes(raw));
        Ok((val != 0).then_some(val))
    }

    pub fn getxattr_raw(&self, inode: &RawInode, name: &str) -> Result<Vec<u8>> {
        let mut attrs = self.read_xattrs(inode)?;
        attrs.remove(name).ok_or(ENODATA)
    }

    pub fn read_regular_at_inode(&self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let inode = self.read_inode(ino)?;
        match inode.file_type {
            FileType::Regular => self.read_inode_data(&inode, offset, buf),
            FileType::Directory => Err(EISDIR),
            _ => Err(EINVAL),
        }
    }
}

fn decode_ext4_rdev(i_block: &[u8; 60]) -> (u32, u32) {
    let w0 = read_u32(i_block, 0);
    if w0 != 0 {
        // Legacy 16-bit device encoding.
        ((w0 >> 8) & 0xff, w0 & 0xff)
    } else {
        // New 32-bit device encoding in i_block[1].
        let w1 = read_u32(i_block, 4);
        let major = (w1 >> 8) & 0xfff;
        let minor = (w1 & 0xff) | ((w1 >> 12) & 0x000f_ff00);
        (major, minor)
    }
}

fn extra_field_u32(raw: &[u8], extra_isize: usize, rel_off: usize) -> Option<u32> {
    if rel_off + 4 <= extra_isize && 128 + rel_off + 4 <= raw.len() {
        Some(read_u32(raw, 128 + rel_off))
    } else {
        None
    }
}

fn decode_ext4_time(base_sec: i32, extra: Option<u32>) -> Timestamp {
    match extra {
        Some(ex) => {
            let mut epoch = i64::from(ex & 0x3);
            // Match ext4's 34-bit signed epoch extension for pre-1970 times.
            if base_sec < 0 && epoch > 0 {
                epoch -= 1;
            }
            let sec = i64::from(base_sec) + (epoch << 32);
            let nsec = ex >> 2;
            Timestamp { sec, nsec }
        }
        None => Timestamp {
            sec: i64::from(base_sec),
            nsec: 0,
        },
    }
}

fn xattr_prefix(index: u8) -> Option<&'static str> {
    match index {
        1 => Some("user."),
        2 => Some("system.posix_acl_access"),
        3 => Some("system.posix_acl_default"),
        4 => Some("trusted."),
        6 => Some("security."),
        7 => Some("system."),
        8 => Some("system.richacl"),
        _ => None,
    }
}

fn dirent_file_type(ft: u8) -> Option<FileType> {
    match ft {
        1 => Some(FileType::Regular),
        2 => Some(FileType::Directory),
        3 => Some(FileType::CharDevice),
        4 => Some(FileType::BlockDevice),
        5 => Some(FileType::Fifo),
        6 => Some(FileType::Socket),
        7 => Some(FileType::Symlink),
        _ => None,
    }
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

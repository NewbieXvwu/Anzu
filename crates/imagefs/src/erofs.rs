// SPDX-License-Identifier: GPL-3.0-or-later

//! EROFS image backend built on [`erofs_rs`].

use std::collections::HashMap;
use std::ops::{Bound, RangeBounds};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anzu_abi::errno::{EINVAL, EIO, EISDIR, ENODATA, ENOENT, ENOTDIR, EOPNOTSUPP};
use erofs_rs::backend::{Image as ErofsBackend, MmapImage};
use erofs_rs::types::Inode;
use erofs_rs::{EroFS, Error as ErofsError};

use crate::{DirEntry, FileType, ImageFs, Node, Result, Stat, Timestamp, map_io_err, split_path};

/// Slice-backed [`erofs_rs::backend::Image`] owning shared bytes.
#[derive(Clone)]
struct OwnedBytesImage(Arc<[u8]>);

impl ErofsBackend for OwnedBytesImage {
    fn get<R: RangeBounds<u64>>(&self, range: R) -> Option<&[u8]> {
        let start = match range.start_bound() {
            Bound::Included(&s) => usize::try_from(s).ok()?,
            Bound::Excluded(&s) => usize::try_from(s).ok()?.checked_add(1)?,
            Bound::Unbounded => 0,
        };
        let end = match range.end_bound() {
            Bound::Included(&e) => usize::try_from(e).ok()?.checked_add(1)?,
            Bound::Excluded(&e) => usize::try_from(e).ok()?,
            Bound::Unbounded => self.0.len(),
        };
        self.0.get(start..end)
    }

    fn len(&self) -> u64 {
        self.0.len() as u64
    }
}

enum ErofsInner {
    Mmap(EroFS<MmapImage>),
    Bytes(EroFS<OwnedBytesImage>),
}

/// Read-only EROFS image backend.
pub struct ErofsImage {
    inner: ErofsInner,
    /// Maps discovered directory inodes (`nid`) back to their canonical image
    /// path so `readdir_inode` and `lookup_child` can delegate to `erofs-rs`.
    dir_paths: Mutex<HashMap<u64, String>>,
}

impl ErofsImage {
    /// Opens an EROFS image backed by a read-only memory-mapped file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        // SAFETY: partition images opened by `imagefs` are immutable read-only
        // files for the lifetime of the mapping.
        let mmap = unsafe { MmapImage::new_from_path(path.as_ref()) }.map_err(map_io_err)?;
        let fs = EroFS::new(mmap).map_err(map_erofs_err)?;
        let root_nid = fs.super_block().root_inode_id();
        Ok(Self::with_inner(ErofsInner::Mmap(fs), root_nid))
    }

    /// Opens an EROFS image from an in-memory byte buffer.
    pub fn from_bytes(bytes: impl Into<Arc<[u8]>>) -> Result<Self> {
        let img = OwnedBytesImage(bytes.into());
        let fs = EroFS::new(img).map_err(map_erofs_err)?;
        let root_nid = fs.super_block().root_inode_id();
        Ok(Self::with_inner(ErofsInner::Bytes(fs), root_nid))
    }

    fn with_inner(inner: ErofsInner, root_nid: u64) -> Self {
        let mut map = HashMap::new();
        map.insert(root_nid, "/".to_string());
        Self {
            inner,
            dir_paths: Mutex::new(map),
        }
    }

    fn root_nid(&self) -> u64 {
        match &self.inner {
            ErofsInner::Mmap(fs) => fs.super_block().root_inode_id(),
            ErofsInner::Bytes(fs) => fs.super_block().root_inode_id(),
        }
    }

    fn get_inode(&self, nid: u64) -> Result<Inode> {
        match &self.inner {
            ErofsInner::Mmap(fs) => fs.get_inode(nid).map_err(map_erofs_err),
            ErofsInner::Bytes(fs) => fs.get_inode(nid).map_err(map_erofs_err),
        }
    }

    // Regular files have no directory-path entry. Check their inode type
    // before consulting the cache so they report ENOTDIR, not ENOENT.
    fn directory_path(&self, ino: u64) -> Result<String> {
        let inode = self.get_inode(ino)?;
        if !inode.is_dir() {
            return Err(ENOTDIR);
        }
        self.dir_paths
            .lock()
            .unwrap()
            .get(&ino)
            .cloned()
            .ok_or(ENOENT)
    }

    fn read_dir_path(&self, path: &str) -> Result<Vec<(DirEntry, Inode)>> {
        match &self.inner {
            ErofsInner::Mmap(fs) => collect_dir(fs, path),
            ErofsInner::Bytes(fs) => collect_dir(fs, path),
        }
    }

    fn record_dir_path(&self, ino: u64, path: String) {
        self.dir_paths.lock().unwrap().insert(ino, path);
    }

    fn resolve_no_follow(&self, path: &str) -> Result<(Node, String)> {
        let (parts, requires_directory) = split_path(path)?;
        let mut cur_ino = self.root_nid();
        let mut cur_inode = self.get_inode(cur_ino)?;
        let mut stack: Vec<String> = Vec::new();

        for part in parts {
            if !cur_inode.is_dir() {
                return Err(ENOTDIR);
            }
            if part == ".." {
                stack.pop();
                let parent_path = join_canonical(&stack);
                // Re-walk cleanly to get parent inode id if not cached.
                if let Some((&ino, _)) = self
                    .dir_paths
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(_, p)| p.as_str() == parent_path)
                {
                    cur_ino = ino;
                    cur_inode = self.get_inode(cur_ino)?;
                } else {
                    let (parent_node, _) = self.resolve_no_follow(&parent_path)?;
                    cur_ino = parent_node.ino;
                    cur_inode = self.get_inode(cur_ino)?;
                }
                continue;
            }

            let cur_path = join_canonical(&stack);
            let entries = self.read_dir_path(&cur_path)?;
            let mut found = None;
            for (entry, inode) in entries {
                if entry.name == part.as_bytes() {
                    found = Some(inode);
                    break;
                }
            }
            let Some(child_inode) = found else {
                return Err(ENOENT);
            };
            stack.push(part.to_string());
            cur_ino = child_inode.id();
            cur_inode = child_inode;
            if cur_inode.is_dir() {
                self.record_dir_path(cur_ino, join_canonical(&stack));
            }
        }

        if requires_directory && !cur_inode.is_dir() {
            return Err(ENOTDIR);
        }

        let file_type = map_erofs_inode_type(&cur_inode)?;
        Ok((
            Node {
                ino: cur_ino,
                file_type,
            },
            join_canonical(&stack),
        ))
    }
}

fn join_canonical(stack: &[String]) -> String {
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn collect_dir<I: ErofsBackend>(fs: &EroFS<I>, path: &str) -> Result<Vec<(DirEntry, Inode)>> {
    let iter = fs.read_dir(path).map_err(map_erofs_err)?;
    let mut entries = Vec::new();
    for item in iter {
        let item = item.map_err(map_erofs_err)?;
        let file_type = map_erofs_inode_type(&item.inode)?;
        let entry = DirEntry {
            name: item.dir_entry.file_name().to_vec(),
            ino: item.inode.id(),
            file_type,
        };
        entries.push((entry, item.inode));
    }
    Ok(entries)
}

impl ImageFs for ErofsImage {
    fn lookup(&self, path: &str) -> Result<Node> {
        Ok(self.resolve_no_follow(path)?.0)
    }

    fn lookup_child(&self, dir_ino: u64, name: &str) -> Result<Node> {
        if name.is_empty() || name.contains('/') || name.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        let dir_path = self.directory_path(dir_ino)?;
        let entries = self.read_dir_path(&dir_path)?;
        for (entry, inode) in entries {
            if entry.name == name.as_bytes() {
                if inode.is_dir() && name != "." && name != ".." {
                    let child_path = if dir_path == "/" {
                        format!("/{name}")
                    } else {
                        format!("{dir_path}/{name}")
                    };
                    self.record_dir_path(inode.id(), child_path);
                }
                return Ok(Node {
                    ino: entry.ino,
                    file_type: entry.file_type,
                });
            }
        }
        Err(ENOENT)
    }

    fn stat_inode(&self, ino: u64) -> Result<Stat> {
        let inode = self.get_inode(ino)?;
        let file_type = map_erofs_inode_type(&inode)?;
        let perm = inode.permissions().mode() & 0o7777;
        let (sec, nsec) = inode.modified_unix();
        let ts = Timestamp { sec, nsec };
        Ok(Stat {
            ino: inode.id(),
            mode: file_type.mode_bits() | perm,
            file_type,
            nlink: inode.nlink(),
            uid: inode.uid(),
            gid: inode.gid(),
            size: inode.data_size(),
            rdev: inode.device(),
            // EROFS stores a single modification timestamp per inode; Linux's
            // EROFS driver reports it for atime, mtime and ctime alike.
            atime: ts,
            mtime: ts,
            ctime: ts,
        })
    }

    fn readlink_inode(&self, ino: u64) -> Result<Vec<u8>> {
        let inode = self.get_inode(ino)?;
        let target = match &self.inner {
            ErofsInner::Mmap(fs) => fs.read_link_inode(inode).map_err(map_erofs_err)?,
            ErofsInner::Bytes(fs) => fs.read_link_inode(inode).map_err(map_erofs_err)?,
        };
        Ok(target.into_vec())
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>> {
        let (node, canonical) = self.resolve_no_follow(path)?;
        if node.file_type != FileType::Directory {
            return Err(ENOTDIR);
        }
        let entries = self.read_dir_path(&canonical)?;
        let mut out = Vec::with_capacity(entries.len());
        for (entry, inode) in entries {
            if inode.is_dir()
                && entry.name != b"."
                && entry.name != b".."
                && let Some(name) = entry.name_str()
            {
                let child_path = if canonical == "/" {
                    format!("/{name}")
                } else {
                    format!("{canonical}/{name}")
                };
                self.record_dir_path(inode.id(), child_path);
            }
            out.push(entry);
        }
        Ok(out)
    }

    fn readdir_inode(&self, ino: u64) -> Result<Vec<DirEntry>> {
        let path = self.directory_path(ino)?;
        self.readdir(&path)
    }

    fn read_at_inode(&self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let inode = self.get_inode(ino)?;
        if inode.is_dir() {
            return Err(EISDIR);
        }
        if !inode.is_file() {
            return Err(EINVAL);
        }
        if buf.is_empty() || offset >= inode.data_size() {
            return Ok(0);
        }
        let mut total = 0;
        while total < buf.len() {
            let pos = offset + total as u64;
            if pos >= inode.data_size() {
                break;
            }
            let n = match &self.inner {
                ErofsInner::Mmap(fs) => {
                    let file = fs.open_inode_file(inode).map_err(map_erofs_err)?;
                    file.read_at(&mut buf[total..], pos).map_err(map_io_err)?
                }
                ErofsInner::Bytes(fs) => {
                    let file = fs.open_inode_file(inode).map_err(map_erofs_err)?;
                    file.read_at(&mut buf[total..], pos).map_err(map_io_err)?
                }
            };
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    fn listxattr_inode(&self, ino: u64) -> Result<Vec<String>> {
        let inode = self.get_inode(ino)?;
        let attrs = match &self.inner {
            ErofsInner::Mmap(fs) => fs.xattrs_inode(inode).map_err(map_erofs_err)?,
            ErofsInner::Bytes(fs) => fs.xattrs_inode(inode).map_err(map_erofs_err)?,
        };
        Ok(attrs
            .into_keys()
            .map(|k| String::from_utf8_lossy(&k).into_owned())
            .collect())
    }

    fn getxattr_inode(&self, ino: u64, name: &str) -> Result<Vec<u8>> {
        let inode = self.get_inode(ino)?;
        let mut attrs = match &self.inner {
            ErofsInner::Mmap(fs) => fs.xattrs_inode(inode).map_err(map_erofs_err)?,
            ErofsInner::Bytes(fs) => fs.xattrs_inode(inode).map_err(map_erofs_err)?,
        };
        attrs.remove(name.as_bytes()).ok_or(ENODATA)
    }
}

fn map_erofs_inode_type(inode: &Inode) -> Result<FileType> {
    let ft = inode.file_type();
    if ft.is_file() {
        Ok(FileType::Regular)
    } else if ft.is_dir() {
        Ok(FileType::Directory)
    } else if ft.is_symlink() {
        Ok(FileType::Symlink)
    } else if ft.is_char_device() {
        Ok(FileType::CharDevice)
    } else if ft.is_block_device() {
        Ok(FileType::BlockDevice)
    } else if ft.is_fifo() {
        Ok(FileType::Fifo)
    } else if ft.is_socket() {
        Ok(FileType::Socket)
    } else {
        Err(EIO)
    }
}

fn map_erofs_err(err: ErofsError) -> i64 {
    match err {
        ErofsError::PathNotFound(_) => ENOENT,
        ErofsError::NotADirectory(_) => ENOTDIR,
        ErofsError::NotASymlink(_) | ErofsError::NotAFile(_) | ErofsError::InvalidSuperblock(_) => {
            EINVAL
        }
        ErofsError::NotSupported(_) => EOPNOTSUPP,
        ErofsError::Io(e) => map_io_err(e),
        _ => EIO,
    }
}

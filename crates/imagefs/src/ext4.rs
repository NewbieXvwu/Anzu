// SPDX-License-Identifier: GPL-3.0-or-later

//! ext4 image backend built on [`ext4_view`] with a narrow raw-inode and xattr
//! companion ([`crate::ext4_meta`]) for fields `ext4-view` 1.0 does not expose.

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::path::Path;
use std::sync::Arc;

use anzu_abi::errno::{
    EINVAL, EIO, EISDIR, ELOOP, ENAMETOOLONG, ENODATA, ENOENT, ENOTDIR, EOPNOTSUPP,
};
use ext4_view::{Ext4, Ext4Error, Ext4Read};

use crate::ext4_meta::{EXT4_ROOT_INO, Ext4Meta};
use crate::{
    ByteSource, BytesSource, DirEntry, FileSource, FileType, ImageFs, Node, Result, Stat,
    Timestamp, split_path,
};

#[derive(Debug)]
struct SourceReadErr(i64);

impl Display for SourceReadErr {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "image read failed with errno {}", self.0)
    }
}

impl Error for SourceReadErr {}

struct SharedExt4Reader(Arc<dyn ByteSource>);

impl Ext4Read for SharedExt4Reader {
    fn read(
        &mut self,
        start_byte: u64,
        dst: &mut [u8],
    ) -> std::result::Result<(), Box<dyn Error + Send + Sync + 'static>> {
        self.0
            .read_exact_at(start_byte, dst)
            .map_err(|e| Box::new(SourceReadErr(e)) as Box<dyn Error + Send + Sync + 'static>)
    }
}

/// Read-only ext4 image backend.
pub struct Ext4Image {
    fs: Ext4,
    meta: Ext4Meta,
}

impl Ext4Image {
    /// Opens an ext4 image backed by a host file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let src: Arc<dyn ByteSource> = Arc::new(FileSource::open(path)?);
        Self::from_source(src)
    }

    /// Opens an ext4 image from an in-memory byte buffer.
    pub fn from_bytes(bytes: impl Into<Arc<[u8]>>) -> Result<Self> {
        let src: Arc<dyn ByteSource> = Arc::new(BytesSource::new(bytes));
        Self::from_source(src)
    }

    /// Opens an ext4 image from any [`ByteSource`].
    pub fn from_source(src: Arc<dyn ByteSource>) -> Result<Self> {
        let fs = Ext4::load(Box::new(SharedExt4Reader(Arc::clone(&src)))).map_err(map_ext4_err)?;
        let meta = Ext4Meta::parse(src)?;
        Ok(Self { fs, meta })
    }

    /// Walks `path` component-by-component without following any symbolic link,
    /// returning both the resolved [`Node`] and a normalized canonical path
    /// safe to pass to [`ext4_view::Ext4`].
    fn resolve_no_follow(&self, path: &str) -> Result<(Node, String)> {
        let (parts, requires_directory) = split_path(path)?;
        let mut stack: Vec<&str> = Vec::new();
        let mut cur = Node {
            ino: EXT4_ROOT_INO,
            file_type: FileType::Directory,
        };

        for part in parts {
            if cur.file_type != FileType::Directory {
                return Err(ENOTDIR);
            }
            if part == ".." {
                let parent = self.meta.lookup_child(cur.ino, "..")?;
                cur = parent;
                stack.pop();
            } else {
                cur = self.meta.lookup_child(cur.ino, part)?;
                stack.push(part);
            }
        }

        if requires_directory && cur.file_type != FileType::Directory {
            return Err(ENOTDIR);
        }

        let canonical = if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        };
        Ok((cur, canonical))
    }
}

impl ImageFs for Ext4Image {
    fn lookup(&self, path: &str) -> Result<Node> {
        Ok(self.resolve_no_follow(path)?.0)
    }

    fn lookup_child(&self, dir_ino: u64, name: &str) -> Result<Node> {
        self.meta.lookup_child(dir_ino, name)
    }

    fn stat(&self, path: &str) -> Result<Stat> {
        let (node, canonical) = self.resolve_no_follow(path)?;
        let view_meta = self
            .fs
            .symlink_metadata(canonical.as_str())
            .map_err(map_ext4_err)?;
        let raw = self.meta.read_inode(node.ino)?;
        let file_type = map_ext4_file_type(view_meta.file_type());
        Ok(Stat {
            ino: node.ino,
            mode: file_type.mode_bits() | u32::from(view_meta.mode()),
            file_type,
            nlink: raw.nlink,
            uid: view_meta.uid(),
            gid: view_meta.gid(),
            size: view_meta.len(),
            rdev: raw.rdev,
            atime: Timestamp {
                sec: view_meta.accessed().seconds(),
                nsec: view_meta.accessed().nanoseconds(),
            },
            mtime: Timestamp {
                sec: view_meta.modified().seconds(),
                nsec: view_meta.modified().nanoseconds(),
            },
            ctime: raw.ctime,
        })
    }

    fn stat_inode(&self, ino: u64) -> Result<Stat> {
        Ok(self.meta.read_inode(ino)?.to_stat())
    }

    fn readlink(&self, path: &str) -> Result<Vec<u8>> {
        let (node, canonical) = self.resolve_no_follow(path)?;
        if node.file_type != FileType::Symlink {
            return Err(EINVAL);
        }
        let target = self
            .fs
            .read_link(canonical.as_str())
            .map_err(map_ext4_err)?;
        Ok(target.as_ref().to_vec())
    }

    fn readlink_inode(&self, ino: u64) -> Result<Vec<u8>> {
        let raw = self.meta.read_inode(ino)?;
        self.meta.readlink_inode(&raw)
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>> {
        let (node, canonical) = self.resolve_no_follow(path)?;
        if node.file_type != FileType::Directory {
            return Err(ENOTDIR);
        }
        // Validate through ext4-view's directory iterator while keeping inode
        // numbers from the raw directory entries.
        let _ = self.fs.read_dir(canonical.as_str()).map_err(map_ext4_err)?;
        self.meta.readdir_inode(node.ino)
    }

    fn readdir_inode(&self, ino: u64) -> Result<Vec<DirEntry>> {
        self.meta.readdir_inode(ino)
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (node, canonical) = self.resolve_no_follow(path)?;
        match node.file_type {
            FileType::Regular => {}
            FileType::Directory => return Err(EISDIR),
            _ => return Err(EINVAL),
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut file = self.fs.open(canonical.as_str()).map_err(map_ext4_err)?;
        if offset >= file.metadata().len() {
            return Ok(0);
        }
        file.seek_to(offset).map_err(map_ext4_err)?;
        let mut total = 0;
        while total < buf.len() {
            let n = file.read_bytes(&mut buf[total..]).map_err(map_ext4_err)?;
            if n == 0 {
                break;
            }
            total += n;
        }
        Ok(total)
    }

    fn read_at_inode(&self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.meta.read_regular_at_inode(ino, offset, buf)
    }

    fn listxattr_inode(&self, ino: u64) -> Result<Vec<String>> {
        let raw = self.meta.read_inode(ino)?;
        let attrs = self.meta.read_xattrs(&raw)?;
        Ok(attrs.into_keys().collect())
    }

    fn getxattr_inode(&self, ino: u64, name: &str) -> Result<Vec<u8>> {
        let raw = self.meta.read_inode(ino)?;
        let mut attrs = self.meta.read_xattrs(&raw)?;
        attrs.remove(name).ok_or(ENODATA)
    }
}

fn map_ext4_file_type(ft: ext4_view::FileType) -> FileType {
    if ft.is_regular_file() {
        FileType::Regular
    } else if ft.is_dir() {
        FileType::Directory
    } else if ft.is_symlink() {
        FileType::Symlink
    } else if ft.is_char_dev() {
        FileType::CharDevice
    } else if ft.is_block_dev() {
        FileType::BlockDevice
    } else if ft.is_fifo() {
        FileType::Fifo
    } else {
        FileType::Socket
    }
}

fn map_ext4_err(err: Ext4Error) -> i64 {
    match err {
        Ext4Error::NotFound => ENOENT,
        Ext4Error::NotADirectory => ENOTDIR,
        Ext4Error::IsADirectory => EISDIR,
        Ext4Error::NotASymlink
        | Ext4Error::IsASpecialFile
        | Ext4Error::NotAbsolute
        | Ext4Error::MalformedPath
        | Ext4Error::NotUtf8 => EINVAL,
        Ext4Error::PathTooLong => ENAMETOOLONG,
        Ext4Error::TooManySymlinks => ELOOP,
        Ext4Error::Incompatible(_) => EOPNOTSUPP,
        _ => EIO,
    }
}

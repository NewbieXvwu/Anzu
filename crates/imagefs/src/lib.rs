// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral, read-only filesystem interface over ext4 and EROFS partition
//! images (`system`, `vendor`, `system_dlkm`, APEX `apex_payload.img`, etc.).
//!
//! Serving files straight from images preserves metadata that unpacking into a
//! host directory loses: SELinux labels (`security.selinux`), file
//! capabilities (`security.capability`), exact numeric owners, mode bits and
//! device nodes.
//!
//! All errors are Linux errno values from [`anzu_abi::errno`].

mod erofs;
mod ext4;
mod ext4_meta;

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

use anzu_abi::errno::{EINVAL, EIO, ENOENT};

pub use erofs::ErofsImage;
pub use ext4::Ext4Image;

/// Result type with Linux errno values from [`anzu_abi::errno`].
pub type Result<T> = std::result::Result<T, i64>;

/// POSIX file type bits (`S_IFMT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileType {
    Regular,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl FileType {
    /// Returns the `S_IFMT` bits (`0o170000` mask) for this file type.
    pub const fn mode_bits(self) -> u32 {
        match self {
            Self::Fifo => 0o010000,
            Self::CharDevice => 0o020000,
            Self::Directory => 0o040000,
            Self::BlockDevice => 0o060000,
            Self::Regular => 0o100000,
            Self::Symlink => 0o120000,
            Self::Socket => 0o140000,
        }
    }

    /// Parses a file type from the `S_IFMT` bits of a POSIX `mode`.
    pub const fn from_mode(mode: u32) -> Option<Self> {
        match mode & 0o170000 {
            0o010000 => Some(Self::Fifo),
            0o020000 => Some(Self::CharDevice),
            0o040000 => Some(Self::Directory),
            0o060000 => Some(Self::BlockDevice),
            0o100000 => Some(Self::Regular),
            0o120000 => Some(Self::Symlink),
            0o140000 => Some(Self::Socket),
            _ => None,
        }
    }
}

/// POSIX timestamp (signed seconds since the Unix epoch plus nanoseconds).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    pub sec: i64,
    pub nsec: u32,
}

/// Result of resolving a path without following symbolic links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node {
    pub ino: u64,
    pub file_type: FileType,
}

/// File metadata corresponding to Linux `stat` / `lstat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub ino: u64,
    /// Full `st_mode` combining `S_IFMT` file-type bits and `0o7777` permission/special bits.
    pub mode: u32,
    pub file_type: FileType,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// `(major, minor)` device numbers for character and block device nodes.
    pub rdev: Option<(u32, u32)>,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
}

impl Stat {
    /// Returns the lower 12 permission and special bits (`0o7777`).
    pub const fn permissions(&self) -> u16 {
        (self.mode & 0o7777) as u16
    }

    /// Encodes `(major, minor)` using Linux's `makedev` layout (`0` if not a device node).
    pub const fn linux_rdev(&self) -> u64 {
        match self.rdev {
            Some((major, minor)) => encode_linux_dev(major, minor),
            None => 0,
        }
    }
}

/// Encodes `(major, minor)` into Linux's 64-bit `dev_t` (`gnu_dev_makedev`).
pub const fn encode_linux_dev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    ((maj & 0x0000_0fff) << 8)
        | ((maj & 0xffff_f000) << 32)
        | (min & 0x0000_00ff)
        | ((min & 0xffff_ff00) << 12)
}

/// A single directory entry returned by [`ImageFs::readdir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub ino: u64,
    pub file_type: FileType,
}

impl DirEntry {
    /// Returns the entry name as UTF-8 if valid.
    pub fn name_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.name).ok()
    }
}

/// Random-access byte source backing an image (in-memory bytes or a file).
pub trait ByteSource: Send + Sync {
    /// Total byte length of the image.
    fn len(&self) -> u64;

    /// Reports whether the image is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fills `buf` with bytes starting at `offset`, returning `Err(EIO)` if
    /// out of bounds or the underlying read fails.
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// In-memory [`ByteSource`] over shared bytes.
pub struct BytesSource(Arc<[u8]>);

impl BytesSource {
    pub fn new(bytes: impl Into<Arc<[u8]>>) -> Self {
        Self(bytes.into())
    }
}

impl ByteSource for BytesSource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset).map_err(|_| EIO)?;
        let end = start.checked_add(buf.len()).ok_or(EIO)?;
        let slice = self.0.get(start..end).ok_or(EIO)?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

/// Host-neutral file-backed [`ByteSource`].
pub struct FileSource {
    file: Mutex<File>,
    len: u64,
}

impl FileSource {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = File::open(path).map_err(map_io_err)?;
        let len = file.metadata().map_err(map_io_err)?.len();
        Ok(Self {
            file: Mutex::new(file),
            len,
        })
    }
}

impl ByteSource for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(buf.len() as u64).ok_or(EIO)?;
        if end > self.len {
            return Err(EIO);
        }
        let mut f = self.file.lock().unwrap();
        f.seek(SeekFrom::Start(offset)).map_err(map_io_err)?;
        f.read_exact(buf).map_err(map_io_err)
    }
}

pub(crate) fn map_io_err(err: std::io::Error) -> i64 {
    match err.kind() {
        std::io::ErrorKind::NotFound => ENOENT,
        std::io::ErrorKind::InvalidInput => EINVAL,
        _ => EIO,
    }
}

/// Splits an image path into non-empty components, rejecting empty paths and
/// embedded NUL bytes. Returns `(components, requires_directory)`.
pub(crate) fn split_path(path: &str) -> Result<(Vec<&str>, bool)> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.as_bytes().contains(&0) {
        return Err(EINVAL);
    }
    // Removing a terminal dot must preserve the directory check that
    // would have been performed before looking up that component.
    let requires_directory = path.ends_with('/') || path.ends_with("/.") || path == ".";
    let mut parts = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        parts.push(comp);
    }
    Ok((parts, requires_directory))
}

/// Read-only filesystem interface shared by the ext4 and EROFS backends.
///
/// Path lookups never follow symbolic links: if the final component is a
/// symbolic link, [`lookup`](Self::lookup) and [`stat`](Self::stat) return the
/// link itself; if an intermediate component is not a directory, they return
/// `Err(ENOTDIR)`.
pub trait ImageFs {
    /// Looks up `path` from the root without following symbolic links.
    fn lookup(&self, path: &str) -> Result<Node>;

    /// Looks up a single child entry `name` inside directory `dir_ino`.
    fn lookup_child(&self, dir_ino: u64, name: &str) -> Result<Node>;

    /// Returns metadata for `path` without following symbolic links.
    fn stat(&self, path: &str) -> Result<Stat> {
        let node = self.lookup(path)?;
        self.stat_inode(node.ino)
    }

    /// Returns metadata for `ino`.
    fn stat_inode(&self, ino: u64) -> Result<Stat>;

    /// Reads the target of the symbolic link at `path`.
    fn readlink(&self, path: &str) -> Result<Vec<u8>> {
        let node = self.lookup(path)?;
        self.readlink_inode(node.ino)
    }

    /// Reads the target of symbolic link inode `ino`.
    fn readlink_inode(&self, ino: u64) -> Result<Vec<u8>>;

    /// Lists entries of the directory at `path`.
    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>> {
        let node = self.lookup(path)?;
        self.readdir_inode(node.ino)
    }

    /// Lists entries of directory inode `ino`.
    fn readdir_inode(&self, ino: u64) -> Result<Vec<DirEntry>>;

    /// Reads bytes from the regular file at `path` starting at `offset`.
    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let node = self.lookup(path)?;
        self.read_at_inode(node.ino, offset, buf)
    }

    /// Reads bytes from regular file inode `ino` starting at `offset`.
    fn read_at_inode(&self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize>;

    /// Lists extended attribute names on `path` (does not follow symlinks).
    fn listxattr(&self, path: &str) -> Result<Vec<String>> {
        let node = self.lookup(path)?;
        self.listxattr_inode(node.ino)
    }

    /// Lists extended attribute names on inode `ino`.
    fn listxattr_inode(&self, ino: u64) -> Result<Vec<String>>;

    /// Reads extended attribute `name` on `path` (`Err(ENODATA)` if absent).
    fn getxattr(&self, path: &str, name: &str) -> Result<Vec<u8>> {
        let node = self.lookup(path)?;
        self.getxattr_inode(node.ino, name)
    }

    /// Reads extended attribute `name` on inode `ino` (`Err(ENODATA)` if absent).
    fn getxattr_inode(&self, ino: u64, name: &str) -> Result<Vec<u8>>;
}

/// Auto-detected ext4 or EROFS image.
pub enum Image {
    Ext4(Ext4Image),
    Erofs(ErofsImage),
}

const EXT4_MAGIC_OFFSET: u64 = 1024 + 0x38;
const EXT4_SUPER_MAGIC: u16 = 0xef53;
const EROFS_MAGIC_OFFSET: u64 = 1024;
const EROFS_SUPER_MAGIC: u32 = 0xe0f5_e1e2;

impl Image {
    /// Opens an ext4 or EROFS image file, detecting its format from the
    /// superblock magic number.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let src = FileSource::open(path)?;
        let mut sb = [0u8; 64];
        src.read_exact_at(1024, &mut sb)?;
        if u32::from_le_bytes(sb[0..4].try_into().unwrap()) == EROFS_SUPER_MAGIC {
            Ok(Self::Erofs(ErofsImage::open(path)?))
        } else if u16::from_le_bytes(sb[0x38..0x3a].try_into().unwrap()) == EXT4_SUPER_MAGIC {
            Ok(Self::Ext4(Ext4Image::open(path)?))
        } else {
            Err(EINVAL)
        }
    }

    /// Opens an ext4 or EROFS image from an in-memory byte buffer, detecting
    /// its format from the superblock magic number.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let erofs_magic = bytes
            .get(EROFS_MAGIC_OFFSET as usize..EROFS_MAGIC_OFFSET as usize + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        if erofs_magic == Some(EROFS_SUPER_MAGIC) {
            return Ok(Self::Erofs(ErofsImage::from_bytes(bytes)?));
        }
        let ext4_magic = bytes
            .get(EXT4_MAGIC_OFFSET as usize..EXT4_MAGIC_OFFSET as usize + 2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()));
        if ext4_magic == Some(EXT4_SUPER_MAGIC) {
            return Ok(Self::Ext4(Ext4Image::from_bytes(bytes)?));
        }
        Err(EINVAL)
    }
}

impl ImageFs for Image {
    fn lookup(&self, path: &str) -> Result<Node> {
        match self {
            Self::Ext4(fs) => fs.lookup(path),
            Self::Erofs(fs) => fs.lookup(path),
        }
    }

    fn lookup_child(&self, dir_ino: u64, name: &str) -> Result<Node> {
        match self {
            Self::Ext4(fs) => fs.lookup_child(dir_ino, name),
            Self::Erofs(fs) => fs.lookup_child(dir_ino, name),
        }
    }

    fn stat(&self, path: &str) -> Result<Stat> {
        match self {
            Self::Ext4(fs) => fs.stat(path),
            Self::Erofs(fs) => fs.stat(path),
        }
    }

    fn stat_inode(&self, ino: u64) -> Result<Stat> {
        match self {
            Self::Ext4(fs) => fs.stat_inode(ino),
            Self::Erofs(fs) => fs.stat_inode(ino),
        }
    }

    fn readlink(&self, path: &str) -> Result<Vec<u8>> {
        match self {
            Self::Ext4(fs) => fs.readlink(path),
            Self::Erofs(fs) => fs.readlink(path),
        }
    }

    fn readlink_inode(&self, ino: u64) -> Result<Vec<u8>> {
        match self {
            Self::Ext4(fs) => fs.readlink_inode(ino),
            Self::Erofs(fs) => fs.readlink_inode(ino),
        }
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>> {
        match self {
            Self::Ext4(fs) => fs.readdir(path),
            Self::Erofs(fs) => fs.readdir(path),
        }
    }

    fn readdir_inode(&self, ino: u64) -> Result<Vec<DirEntry>> {
        match self {
            Self::Ext4(fs) => fs.readdir_inode(ino),
            Self::Erofs(fs) => fs.readdir_inode(ino),
        }
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Ext4(fs) => fs.read_at(path, offset, buf),
            Self::Erofs(fs) => fs.read_at(path, offset, buf),
        }
    }

    fn read_at_inode(&self, ino: u64, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::Ext4(fs) => fs.read_at_inode(ino, offset, buf),
            Self::Erofs(fs) => fs.read_at_inode(ino, offset, buf),
        }
    }

    fn listxattr(&self, path: &str) -> Result<Vec<String>> {
        match self {
            Self::Ext4(fs) => fs.listxattr(path),
            Self::Erofs(fs) => fs.listxattr(path),
        }
    }

    fn listxattr_inode(&self, ino: u64) -> Result<Vec<String>> {
        match self {
            Self::Ext4(fs) => fs.listxattr_inode(ino),
            Self::Erofs(fs) => fs.listxattr_inode(ino),
        }
    }

    fn getxattr(&self, path: &str, name: &str) -> Result<Vec<u8>> {
        match self {
            Self::Ext4(fs) => fs.getxattr(path, name),
            Self::Erofs(fs) => fs.getxattr(path, name),
        }
    }

    fn getxattr_inode(&self, ino: u64, name: &str) -> Result<Vec<u8>> {
        match self {
            Self::Ext4(fs) => fs.getxattr_inode(ino, name),
            Self::Erofs(fs) => fs.getxattr_inode(ino, name),
        }
    }
}

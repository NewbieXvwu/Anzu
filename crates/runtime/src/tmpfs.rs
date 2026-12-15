// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral in-memory Linux `tmpfs`.
//!
//! Stores files, directories, symlinks, device nodes, FIFOs, sockets, and
//! extended attributes (`security.*`, `trusted.*`, `user.*`) entirely in
//! runtime memory so Android's early-boot mounts (`/dev`, `/mnt`, `/apex`,
//! `/linkerconfig`, `/debug_ramdisk`) keep exact Linux owners, modes, device
//! numbers, and SELinux labels without host privileges.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use anzu_abi::errno::{
    E2BIG, EACCES, EBUSY, EEXIST, EINVAL, EISDIR, ELOOP, ENAMETOOLONG, ENODATA, ENOENT, ENOSPC,
    ENOTDIR, ENOTEMPTY, EOPNOTSUPP, EPERM, ERANGE,
};
use anzu_abi::uapi::TMPFS_MAGIC;

use crate::cred::{
    CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH, CAP_FOWNER, CAP_FSETID, CAP_MKNOD, Creds,
};

/// Capability bits used for `trusted.*` / `security.*` xattr checks.
pub const CAP_SYS_ADMIN: u32 = 21;

/// File-type bitmask and values (`include/uapi/linux/stat.h`).
pub const S_IFMT: u32 = 0o170000;
pub const S_IFIFO: u32 = 0o010000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFSOCK: u32 = 0o140000;

/// Special mode bits.
pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;

/// `renameat2(2)` flags.
pub const RENAME_NOREPLACE: u32 = 1 << 0;
pub const RENAME_EXCHANGE: u32 = 1 << 1;

/// `setxattr(2)` flags.
pub const XATTR_CREATE: u32 = 0x1;
pub const XATTR_REPLACE: u32 = 0x2;

/// Linux path/xattr size limits.
pub const NAME_MAX: usize = 255;
pub const XATTR_NAME_MAX: usize = 255;
pub const XATTR_SIZE_MAX: usize = 65_536;
pub const XATTR_LIST_MAX: usize = 65_536;
const MAX_SYMLINKS: usize = 40;

/// `getdents64` `d_type` values.
pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

/// `access(2)` permission bits.
pub const R_OK: u32 = 4;
pub const W_OK: u32 = 2;
pub const X_OK: u32 = 1;

/// Block size reported by `statfs(2)` (matches 4 KiB Linux tmpfs reporting).
pub const BLOCK_SIZE: u64 = 4096;

/// Encodes Linux `(major, minor)` into a 64-bit `dev_t` (`new_encode_dev`).
pub const fn makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    (min & 0xff) | ((maj & 0xfff) << 8) | ((min & !0xff) << 12) | ((maj & !0xfff) << 32)
}

/// Inode number within a [`Tmpfs`] instance. The root directory is always `1`.
pub type Ino = u64;

/// Root directory inode number.
pub const ROOT_INO: Ino = 1;

/// Seconds + nanoseconds timestamp for `atime`/`mtime`/`ctime`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}

/// Clock source supplied by the caller for inode timestamps.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timespec;
}

/// A constant-time clock returning `Timespec::default()`.
#[derive(Default)]
pub struct ZeroClock;

impl Clock for ZeroClock {
    fn now(&self) -> Timespec {
        Timespec::default()
    }
}

/// Mount options for [`Tmpfs`]: `mode=`, `uid=`, `gid=`, `size=`, `nr_inodes=`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountOptions {
    /// Root directory mode (defaults to `0o1777`, matching Linux tmpfs).
    pub mode: u32,
    /// Root directory owner UID.
    pub uid: u32,
    /// Root directory owner GID.
    pub gid: u32,
    /// Maximum stored file data in bytes (`size=`). `None` means unlimited.
    pub size_bytes: Option<u64>,
    /// Maximum number of allocated inodes (`nr_inodes=`). `None` means unlimited.
    pub nr_inodes: Option<u64>,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            mode: 0o1777,
            uid: 0,
            gid: 0,
            size_bytes: None,
            nr_inodes: None,
        }
    }
}

impl MountOptions {
    /// Parses a comma-separated Linux tmpfs mount-option string (e.g.
    /// `"mode=0755,uid=0,gid=0,size=64m,nr_inodes=1024"`).
    pub fn parse(s: &str) -> Result<Self, i64> {
        let mut opts = Self::default();
        for part in s.split(',').filter(|p| !p.is_empty()) {
            if let Some((k, v)) = part.split_once('=') {
                match k {
                    "mode" => {
                        let m = u32::from_str_radix(v, 8).map_err(|_| EINVAL)?;
                        opts.mode = m & 0o7777;
                    }
                    "uid" => {
                        opts.uid = v.parse::<u32>().map_err(|_| EINVAL)?;
                    }
                    "gid" => {
                        opts.gid = v.parse::<u32>().map_err(|_| EINVAL)?;
                    }
                    "size" => {
                        opts.size_bytes = Some(parse_size(v)?);
                    }
                    "nr_inodes" => {
                        let n = parse_size(v)?;
                        opts.nr_inodes = if n == 0 { None } else { Some(n) };
                    }
                    // Benign mount/SELinux flags accepted on Android mounts.
                    "context" | "fscontext" | "defcontext" | "rootcontext" | "nr_blocks" => {}
                    _ => return Err(EINVAL),
                }
            } else {
                match part {
                    "seclabel" | "nosuid" | "nodev" | "noexec" | "relatime" | "noatime"
                    | "strictatime" | "ro" | "rw" => {}
                    _ => return Err(EINVAL),
                }
            }
        }
        Ok(opts)
    }
}

fn parse_size(s: &str) -> Result<u64, i64> {
    if s.is_empty() {
        return Err(EINVAL);
    }
    let last = s.as_bytes()[s.len() - 1];
    let (num_str, mult) = match last {
        b'k' | b'K' => (&s[..s.len() - 1], 1024u64),
        b'm' | b'M' => (&s[..s.len() - 1], 1024u64 * 1024),
        b'g' | b'G' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024),
        _ => (s, 1u64),
    };
    let n = num_str.parse::<u64>().map_err(|_| EINVAL)?;
    n.checked_mul(mult).ok_or(EINVAL)
}

/// Metadata returned by [`Tmpfs::stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub ino: Ino,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
}

/// Filesystem statistics returned by [`Tmpfs::statfs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statfs {
    pub f_type: u32,
    pub f_bsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_namelen: u64,
}

/// One directory entry returned by [`Tmpfs::getdents`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub ino: Ino,
    /// Cookie to pass to the next `getdents` call to resume after this entry.
    pub next_cookie: u64,
    pub d_type: u8,
    pub name: String,
}

const CHUNK_SIZE: usize = 4096;

/// Sparse byte-addressed storage for regular files.
#[derive(Default)]
struct SparseData {
    size: u64,
    /// Sparse 4 KiB blocks keyed by block index (`offset / CHUNK_SIZE`).
    chunks: BTreeMap<u64, Vec<u8>>,
    /// Exact accounted bytes used across stored chunks (non-hole extent).
    accounted_bytes: u64,
}

impl SparseData {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> usize {
        if offset >= self.size || buf.is_empty() {
            return 0;
        }
        let avail = (self.size - offset).min(buf.len() as u64) as usize;
        let mut done = 0;
        while done < avail {
            let pos = offset + done as u64;
            let idx = pos / CHUNK_SIZE as u64;
            let off = (pos % CHUNK_SIZE as u64) as usize;
            let take = (avail - done).min(CHUNK_SIZE - off);
            if let Some(chunk) = self.chunks.get(&idx) {
                let copy_n = take.min(chunk.len().saturating_sub(off));
                buf[done..done + copy_n].copy_from_slice(&chunk[off..off + copy_n]);
                if copy_n < take {
                    buf[done + copy_n..done + take].fill(0);
                }
            } else {
                buf[done..done + take].fill(0);
            }
            done += take;
        }
        avail
    }

    /// Computes how many additional accounted bytes writing `data.len()` at
    /// `offset` would require.
    fn write_delta(&self, offset: u64, len: usize) -> u64 {
        if len == 0 {
            return 0;
        }
        let mut extra = 0u64;
        let mut done = 0usize;
        while done < len {
            let pos = offset + done as u64;
            let idx = pos / CHUNK_SIZE as u64;
            let off = (pos % CHUNK_SIZE as u64) as usize;
            let take = (len - done).min(CHUNK_SIZE - off);
            let need_end = off + take;
            let cur_len = self.chunks.get(&idx).map_or(0, Vec::len);
            if need_end > cur_len {
                extra += (need_end - cur_len) as u64;
            }
            done += take;
        }
        extra
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> u64 {
        let mut added = 0u64;
        let mut done = 0usize;
        while done < data.len() {
            let pos = offset + done as u64;
            let idx = pos / CHUNK_SIZE as u64;
            let off = (pos % CHUNK_SIZE as u64) as usize;
            let take = (data.len() - done).min(CHUNK_SIZE - off);
            let need_end = off + take;
            let chunk = self.chunks.entry(idx).or_default();
            if need_end > chunk.len() {
                added += (need_end - chunk.len()) as u64;
                chunk.resize(need_end, 0);
            }
            chunk[off..off + take].copy_from_slice(&data[done..done + take]);
            done += take;
        }
        let end = offset + data.len() as u64;
        if end > self.size {
            self.size = end;
        }
        self.accounted_bytes += added;
        added
    }

    /// Truncates the file to `new_size`, returning the number of bytes freed.
    fn truncate(&mut self, new_size: u64) -> u64 {
        if new_size >= self.size {
            self.size = new_size;
            return 0;
        }
        let mut freed = 0u64;
        let last_full_idx = new_size / CHUNK_SIZE as u64;
        let tail_len = (new_size % CHUNK_SIZE as u64) as usize;

        let remove_from = if tail_len == 0 {
            last_full_idx
        } else {
            last_full_idx + 1
        };
        let to_remove: Vec<u64> = self.chunks.range(remove_from..).map(|(&k, _)| k).collect();
        for k in to_remove {
            if let Some(v) = self.chunks.remove(&k) {
                freed += v.len() as u64;
            }
        }
        if tail_len > 0
            && let Some(chunk) = self.chunks.get_mut(&last_full_idx)
            && chunk.len() > tail_len
        {
            freed += (chunk.len() - tail_len) as u64;
            chunk.truncate(tail_len);
        }
        self.size = new_size;
        self.accounted_bytes = self.accounted_bytes.saturating_sub(freed);
        freed
    }
}

struct DirData {
    parent: Ino,
    next_cookie: u64,
    by_name: HashMap<String, (Ino, u64)>,
    by_cookie: BTreeMap<u64, (String, Ino)>,
}

impl DirData {
    fn new(parent: Ino) -> Self {
        Self {
            parent,
            next_cookie: 3, // 1 = ".", 2 = ".."
            by_name: HashMap::new(),
            by_cookie: BTreeMap::new(),
        }
    }

    fn insert(&mut self, name: String, ino: Ino) {
        let cookie = self.next_cookie;
        self.next_cookie += 1;
        self.by_name.insert(name.clone(), (ino, cookie));
        self.by_cookie.insert(cookie, (name, ino));
    }

    fn remove(&mut self, name: &str) -> Option<Ino> {
        let (ino, cookie) = self.by_name.remove(name)?;
        self.by_cookie.remove(&cookie);
        Some(ino)
    }

    fn replace_ino(&mut self, name: &str, new_ino: Ino) -> Option<Ino> {
        let (ino, cookie) = self.by_name.get_mut(name)?;
        let old = *ino;
        *ino = new_ino;
        if let Some((_, c_ino)) = self.by_cookie.get_mut(cookie) {
            *c_ino = new_ino;
        }
        Some(old)
    }
}

enum Kind {
    Regular(SparseData),
    Dir(DirData),
    Symlink(String),
    Char(u64),
    Block(u64),
    Fifo,
    Socket,
}

impl Kind {
    fn file_type(&self) -> u32 {
        match self {
            Kind::Regular(_) => S_IFREG,
            Kind::Dir(_) => S_IFDIR,
            Kind::Symlink(_) => S_IFLNK,
            Kind::Char(_) => S_IFCHR,
            Kind::Block(_) => S_IFBLK,
            Kind::Fifo => S_IFIFO,
            Kind::Socket => S_IFSOCK,
        }
    }

    fn d_type(&self) -> u8 {
        match self {
            Kind::Regular(_) => DT_REG,
            Kind::Dir(_) => DT_DIR,
            Kind::Symlink(_) => DT_LNK,
            Kind::Char(_) => DT_CHR,
            Kind::Block(_) => DT_BLK,
            Kind::Fifo => DT_FIFO,
            Kind::Socket => DT_SOCK,
        }
    }

    fn rdev(&self) -> u64 {
        match *self {
            Kind::Char(r) | Kind::Block(r) => r,
            _ => 0,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Kind::Regular(d) => d.size,
            Kind::Dir(d) => (d.by_name.len() as u64 + 2) * 20,
            Kind::Symlink(t) => t.len() as u64,
            Kind::Char(_) | Kind::Block(_) | Kind::Fifo | Kind::Socket => 0,
        }
    }
}

struct Inode {
    ino: Ino,
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    open_handles: usize,
    atime: Timespec,
    mtime: Timespec,
    ctime: Timespec,
    xattrs: BTreeMap<String, Vec<u8>>,
    kind: Kind,
}

impl Inode {
    fn stat(&self) -> Stat {
        Stat {
            ino: self.ino,
            mode: self.kind.file_type() | (self.mode & 0o7777),
            nlink: self.nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: self.kind.rdev(),
            size: self.kind.size(),
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
        }
    }
}

struct TmpfsInner {
    opts: MountOptions,
    clock: Arc<dyn Clock>,
    next_ino: Ino,
    used_bytes: u64,
    inodes: HashMap<Ino, Inode>,
}

impl TmpfsInner {
    fn now(&self) -> Timespec {
        self.clock.now()
    }

    fn check_inode_quota(&self) -> Result<(), i64> {
        if let Some(limit) = self.opts.nr_inodes
            && self.inodes.len() as u64 >= limit
        {
            return Err(ENOSPC);
        }
        Ok(())
    }

    fn check_bytes_quota(&self, delta: u64) -> Result<(), i64> {
        if let Some(limit) = self.opts.size_bytes
            && self.used_bytes.saturating_add(delta) > limit
        {
            return Err(ENOSPC);
        }
        Ok(())
    }

    fn alloc_inode(
        &mut self,
        mode: u32,
        uid: u32,
        gid: u32,
        nlink: u32,
        kind: Kind,
    ) -> Result<Ino, i64> {
        self.check_inode_quota()?;
        let ino = self.next_ino;
        self.next_ino += 1;
        let ts = self.now();
        self.inodes.insert(
            ino,
            Inode {
                ino,
                mode: mode & 0o7777,
                uid,
                gid,
                nlink,
                open_handles: 0,
                atime: ts,
                mtime: ts,
                ctime: ts,
                xattrs: BTreeMap::new(),
                kind,
            },
        );
        Ok(ino)
    }

    fn maybe_reclaim(&mut self, ino: Ino) {
        let should_remove = self
            .inodes
            .get(&ino)
            .is_some_and(|n| n.nlink == 0 && n.open_handles == 0);
        if should_remove
            && let Some(node) = self.inodes.remove(&ino)
            && let Kind::Regular(data) = node.kind
        {
            self.used_bytes = self.used_bytes.saturating_sub(data.accounted_bytes);
        }
    }

    fn check_perm(&self, ino: Ino, mask: u32, creds: &Creds) -> Result<(), i64> {
        let node = self.inodes.get(&ino).ok_or(ENOENT)?;
        if mask == 0 {
            return Ok(());
        }
        let is_dir = matches!(node.kind, Kind::Dir(_));
        let mode = node.mode & 0o777;

        // CAP_DAC_OVERRIDE grants read/write on everything, execute on
        // directories, and execute on files if any execute bit is set.
        if creds.capable(CAP_DAC_OVERRIDE) && ((mask & X_OK) == 0 || is_dir || (mode & 0o111) != 0)
        {
            return Ok(());
        }
        // CAP_DAC_READ_SEARCH grants read on files and read/search on dirs.
        if creds.capable(CAP_DAC_READ_SEARCH) {
            if is_dir && (mask & W_OK) == 0 {
                return Ok(());
            }
            if !is_dir && mask == R_OK {
                return Ok(());
            }
        }

        let shift = if creds.fsuid == node.uid {
            6
        } else if in_group(creds, node.gid) {
            3
        } else {
            0
        };
        let granted = (mode >> shift) & 0o7;
        if (granted & mask) == mask {
            Ok(())
        } else {
            Err(EACCES)
        }
    }

    fn check_sticky(&self, dir_ino: Ino, entry_ino: Ino, creds: &Creds) -> Result<(), i64> {
        let dir = self.inodes.get(&dir_ino).ok_or(ENOENT)?;
        if dir.mode & S_ISVTX == 0 {
            return Ok(());
        }
        if creds.capable(CAP_FOWNER) || creds.fsuid == dir.uid {
            return Ok(());
        }
        let entry = self.inodes.get(&entry_ino).ok_or(ENOENT)?;
        if creds.fsuid == entry.uid {
            return Ok(());
        }
        Err(EPERM)
    }

    fn is_ancestor(&self, ancestor: Ino, mut node: Ino) -> bool {
        loop {
            if node == ancestor {
                return true;
            }
            let Some(n) = self.inodes.get(&node) else {
                return false;
            };
            let Kind::Dir(ref d) = n.kind else {
                return false;
            };
            if d.parent == node {
                return false;
            }
            node = d.parent;
        }
    }

    fn lookup_raw(&self, dir_ino: Ino, name: &str, creds: &Creds) -> Result<Ino, i64> {
        validate_name(name)?;
        let dir = self.inodes.get(&dir_ino).ok_or(ENOENT)?;
        if !matches!(dir.kind, Kind::Dir(_)) {
            return Err(ENOTDIR);
        }
        self.check_perm(dir_ino, X_OK, creds)?;
        if name == "." {
            return Ok(dir_ino);
        }
        let Kind::Dir(ref d) = dir.kind else {
            return Err(ENOTDIR);
        };
        if name == ".." {
            return Ok(d.parent);
        }
        d.by_name.get(name).map(|&(ino, _)| ino).ok_or(ENOENT)
    }

    fn resolve_path_inner(
        &self,
        start: Ino,
        path: &str,
        follow_last: bool,
        creds: &Creds,
        remaining: &mut usize,
    ) -> Result<Ino, i64> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        let trailing_slash = path.ends_with('/');
        let mut cur = if path.starts_with('/') {
            ROOT_INO
        } else {
            start
        };
        let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();

        for (idx, comp) in comps.iter().enumerate() {
            let is_last = idx + 1 == comps.len();
            let next = self.lookup_raw(cur, comp, creds)?;
            let node = self.inodes.get(&next).ok_or(ENOENT)?;
            if let Kind::Symlink(ref target) = node.kind
                && (!is_last || follow_last || trailing_slash)
            {
                // Linux counts followed links over the whole lookup, including
                // completed sibling components as well as nested expansions.
                *remaining = remaining.checked_sub(1).ok_or(ELOOP)?;
                cur = self.resolve_path_inner(cur, target, true, creds, remaining)?;
                continue;
            }
            cur = next;
        }
        if trailing_slash {
            let node = self.inodes.get(&cur).ok_or(ENOENT)?;
            if !matches!(node.kind, Kind::Dir(_)) {
                return Err(ENOTDIR);
            }
        }
        Ok(cur)
    }
}

fn in_group(creds: &Creds, gid: u32) -> bool {
    creds.fsgid == gid || creds.groups.contains(&gid)
}

fn validate_name(name: &str) -> Result<(), i64> {
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return Err(EINVAL);
    }
    if name.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    Ok(())
}

fn validate_entry_name(name: &str) -> Result<(), i64> {
    validate_name(name)?;
    if name == "." || name == ".." {
        return Err(EEXIST);
    }
    Ok(())
}

/// An open handle to a [`Tmpfs`] inode. Keeps an unlinked inode alive until
/// the last [`OpenFile`] referring to it is dropped.
pub struct OpenFile {
    inner: Arc<Mutex<TmpfsInner>>,
    ino: Ino,
}

impl OpenFile {
    /// Inode number of this open file.
    pub fn ino(&self) -> Ino {
        self.ino
    }

    /// Reads up to `buf.len()` bytes starting at `offset`.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, i64> {
        let mut st = self.inner.lock().unwrap();
        let now = st.now();
        let node = st.inodes.get_mut(&self.ino).ok_or(ENOENT)?;
        let n = match &node.kind {
            Kind::Regular(data) => data.read_at(offset, buf),
            Kind::Dir(_) => return Err(EISDIR),
            _ => return Err(EINVAL),
        };
        node.atime = now;
        Ok(n)
    }

    /// Writes `data` at `offset`, enforcing `size=` quota and clearing
    /// `S_ISUID`/`S_ISGID` on non-root writes.
    pub fn write_at(&self, offset: u64, data: &[u8], creds: &Creds) -> Result<usize, i64> {
        let mut st = self.inner.lock().unwrap();
        let delta = {
            let node = st.inodes.get(&self.ino).ok_or(ENOENT)?;
            match &node.kind {
                Kind::Regular(d) => d.write_delta(offset, data.len()),
                Kind::Dir(_) => return Err(EISDIR),
                _ => return Err(EINVAL),
            }
        };
        st.check_bytes_quota(delta)?;
        let now = st.now();
        let added = {
            let node = st.inodes.get_mut(&self.ino).ok_or(ENOENT)?;
            let Kind::Regular(ref mut d) = node.kind else {
                return Err(EINVAL);
            };
            let added = d.write_at(offset, data);
            if !creds.capable(CAP_FSETID) {
                node.mode &= !S_ISUID;
                if node.mode & 0o010 != 0 {
                    node.mode &= !S_ISGID;
                }
            }
            node.mtime = now;
            node.ctime = now;
            added
        };
        st.used_bytes += added;
        Ok(data.len())
    }

    /// Truncates the open file to `len` bytes.
    pub fn truncate(&self, len: u64) -> Result<(), i64> {
        let mut st = self.inner.lock().unwrap();
        let now = st.now();
        let freed = {
            let node = st.inodes.get_mut(&self.ino).ok_or(ENOENT)?;
            match &mut node.kind {
                Kind::Regular(d) => {
                    let f = d.truncate(len);
                    node.mtime = now;
                    node.ctime = now;
                    f
                }
                Kind::Dir(_) => return Err(EISDIR),
                _ => return Err(EINVAL),
            }
        };
        st.used_bytes = st.used_bytes.saturating_sub(freed);
        Ok(())
    }

    /// Returns `stat` metadata for this open inode (works even after unlink).
    pub fn stat(&self) -> Result<Stat, i64> {
        let st = self.inner.lock().unwrap();
        Ok(st.inodes.get(&self.ino).ok_or(ENOENT)?.stat())
    }
}

impl Clone for OpenFile {
    fn clone(&self) -> Self {
        {
            let mut st = self.inner.lock().unwrap();
            if let Some(node) = st.inodes.get_mut(&self.ino) {
                node.open_handles += 1;
            }
        }
        Self {
            inner: Arc::clone(&self.inner),
            ino: self.ino,
        }
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        let mut st = self.inner.lock().unwrap();
        if let Some(node) = st.inodes.get_mut(&self.ino) {
            node.open_handles = node.open_handles.saturating_sub(1);
        }
        st.maybe_reclaim(self.ino);
    }
}

/// Host-neutral in-memory Linux `tmpfs` instance.
#[derive(Clone)]
pub struct Tmpfs {
    inner: Arc<Mutex<TmpfsInner>>,
}

impl Tmpfs {
    /// Creates a new `tmpfs` with `opts` and `clock`.
    pub fn new(opts: MountOptions, clock: Arc<dyn Clock>) -> Self {
        let ts = clock.now();
        let mut inodes = HashMap::new();
        inodes.insert(
            ROOT_INO,
            Inode {
                ino: ROOT_INO,
                mode: opts.mode & 0o7777,
                uid: opts.uid,
                gid: opts.gid,
                nlink: 2,
                open_handles: 0,
                atime: ts,
                mtime: ts,
                ctime: ts,
                xattrs: BTreeMap::new(),
                kind: Kind::Dir(DirData::new(ROOT_INO)),
            },
        );
        Self {
            inner: Arc::new(Mutex::new(TmpfsInner {
                opts,
                clock,
                next_ino: ROOT_INO + 1,
                used_bytes: 0,
                inodes,
            })),
        }
    }

    /// Root directory inode (`1`).
    pub fn root(&self) -> Ino {
        ROOT_INO
    }

    /// Looks up a single path component `name` inside directory `dir_ino`.
    pub fn lookup(&self, dir_ino: Ino, name: &str, creds: &Creds) -> Result<Ino, i64> {
        self.inner.lock().unwrap().lookup_raw(dir_ino, name, creds)
    }

    /// Resolves a path relative to `start` (or `/` if leading slash),
    /// following symlinks along intermediate components and optionally the
    /// final component (`follow_last`).
    pub fn resolve_path(
        &self,
        start: Ino,
        path: &str,
        follow_last: bool,
        creds: &Creds,
    ) -> Result<Ino, i64> {
        let mut remaining = MAX_SYMLINKS;
        self.inner.lock().unwrap().resolve_path_inner(
            start,
            path,
            follow_last,
            creds,
            &mut remaining,
        )
    }

    /// Checks `access(2)` permissions (`R_OK`, `W_OK`, `X_OK`) on `ino`.
    pub fn access(&self, ino: Ino, mask: u32, creds: &Creds) -> Result<(), i64> {
        if mask & !(R_OK | W_OK | X_OK) != 0 {
            return Err(EINVAL);
        }
        self.inner.lock().unwrap().check_perm(ino, mask, creds)
    }

    /// Returns metadata for `ino`.
    pub fn stat(&self, ino: Ino) -> Result<Stat, i64> {
        let st = self.inner.lock().unwrap();
        Ok(st.inodes.get(&ino).ok_or(ENOENT)?.stat())
    }

    /// Returns filesystem statistics (`statfs(2)`) with `f_type == TMPFS_MAGIC`.
    pub fn statfs(&self) -> Statfs {
        let st = self.inner.lock().unwrap();
        let used_blocks = st.used_bytes.div_ceil(BLOCK_SIZE);
        let total_blocks = st.opts.size_bytes.map_or(0, |b| b / BLOCK_SIZE);
        let free_blocks = total_blocks.saturating_sub(used_blocks);
        let total_files = st.opts.nr_inodes.unwrap_or(0);
        let free_files = total_files.saturating_sub(st.inodes.len() as u64);
        Statfs {
            f_type: TMPFS_MAGIC,
            f_bsize: BLOCK_SIZE,
            f_blocks: total_blocks,
            f_bfree: free_blocks,
            f_bavail: free_blocks,
            f_files: total_files,
            f_ffree: free_files,
            f_namelen: NAME_MAX as u64,
        }
    }

    /// Opens an existing inode, returning an [`OpenFile`] handle that keeps it
    /// alive even if unlinked.
    pub fn open(&self, ino: Ino) -> Result<OpenFile, i64> {
        let mut st = self.inner.lock().unwrap();
        let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;
        node.open_handles += 1;
        Ok(OpenFile {
            inner: Arc::clone(&self.inner),
            ino,
        })
    }

    /// Creates a regular file in `dir_ino`. When `excl` is `true`, fails with
    /// `EEXIST` if `name` already exists; otherwise returns the existing inode
    /// (failing with `EISDIR` if it is a directory).
    pub fn create_file(
        &self,
        dir_ino: Ino,
        name: &str,
        mode: u32,
        excl: bool,
        creds: &Creds,
    ) -> Result<Ino, i64> {
        validate_entry_name(name)?;
        let mut st = self.inner.lock().unwrap();
        let (existing, parent_gid, parent_sgid) = {
            let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = dir.kind else {
                return Err(ENOTDIR);
            };
            (
                d.by_name.get(name).map(|&(i, _)| i),
                dir.gid,
                dir.mode & S_ISGID != 0,
            )
        };
        if let Some(ino) = existing {
            if excl {
                return Err(EEXIST);
            }
            let node = st.inodes.get(&ino).ok_or(ENOENT)?;
            if matches!(node.kind, Kind::Dir(_)) {
                return Err(EISDIR);
            }
            return Ok(ino);
        }
        st.check_perm(dir_ino, W_OK | X_OK, creds)?;
        let gid = if parent_sgid { parent_gid } else { creds.fsgid };
        let mut new_mode = mode & 0o7777;
        if new_mode & S_ISGID != 0 && !creds.capable(CAP_FSETID) && !in_group(creds, gid) {
            new_mode &= !S_ISGID;
        }
        let ino = st.alloc_inode(
            new_mode,
            creds.fsuid,
            gid,
            1,
            Kind::Regular(SparseData::default()),
        )?;
        let now = st.now();
        let dir = st.inodes.get_mut(&dir_ino).unwrap();
        if let Kind::Dir(ref mut d) = dir.kind {
            d.insert(name.to_string(), ino);
        }
        dir.mtime = now;
        dir.ctime = now;
        Ok(ino)
    }

    /// Creates a subdirectory inside `dir_ino` (`mkdir(2)`).
    pub fn mkdir(&self, dir_ino: Ino, name: &str, mode: u32, creds: &Creds) -> Result<Ino, i64> {
        validate_entry_name(name)?;
        let mut st = self.inner.lock().unwrap();
        st.check_perm(dir_ino, W_OK | X_OK, creds)?;
        let (parent_gid, parent_sgid) = {
            let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = dir.kind else {
                return Err(ENOTDIR);
            };
            if d.by_name.contains_key(name) {
                return Err(EEXIST);
            }
            (dir.gid, dir.mode & S_ISGID != 0)
        };
        let gid = if parent_sgid { parent_gid } else { creds.fsgid };
        let mut new_mode = mode & 0o7777;
        if parent_sgid {
            new_mode |= S_ISGID;
        }
        let ino = st.alloc_inode(
            new_mode,
            creds.fsuid,
            gid,
            2,
            Kind::Dir(DirData::new(dir_ino)),
        )?;
        let now = st.now();
        let dir = st.inodes.get_mut(&dir_ino).unwrap();
        if let Kind::Dir(ref mut d) = dir.kind {
            d.insert(name.to_string(), ino);
        }
        dir.nlink += 1;
        dir.mtime = now;
        dir.ctime = now;
        Ok(ino)
    }

    /// Creates a special node (char/block device, FIFO, socket, or regular file)
    /// inside `dir_ino` (`mknod(2)`).
    pub fn mknod(
        &self,
        dir_ino: Ino,
        name: &str,
        mode: u32,
        rdev: u64,
        creds: &Creds,
    ) -> Result<Ino, i64> {
        validate_entry_name(name)?;
        let ftype = mode & S_IFMT;
        let kind = match ftype {
            0 | S_IFREG => Kind::Regular(SparseData::default()),
            S_IFIFO => Kind::Fifo,
            S_IFSOCK => Kind::Socket,
            S_IFCHR => {
                if !creds.capable(CAP_MKNOD) {
                    return Err(EPERM);
                }
                Kind::Char(rdev)
            }
            S_IFBLK => {
                if !creds.capable(CAP_MKNOD) {
                    return Err(EPERM);
                }
                Kind::Block(rdev)
            }
            _ => return Err(EINVAL),
        };
        let mut st = self.inner.lock().unwrap();
        st.check_perm(dir_ino, W_OK | X_OK, creds)?;
        let (parent_gid, parent_sgid) = {
            let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = dir.kind else {
                return Err(ENOTDIR);
            };
            if d.by_name.contains_key(name) {
                return Err(EEXIST);
            }
            (dir.gid, dir.mode & S_ISGID != 0)
        };
        let gid = if parent_sgid { parent_gid } else { creds.fsgid };
        let ino = st.alloc_inode(mode & 0o7777, creds.fsuid, gid, 1, kind)?;
        let now = st.now();
        let dir = st.inodes.get_mut(&dir_ino).unwrap();
        if let Kind::Dir(ref mut d) = dir.kind {
            d.insert(name.to_string(), ino);
        }
        dir.mtime = now;
        dir.ctime = now;
        Ok(ino)
    }

    /// Creates a symbolic link in `dir_ino` (`symlink(2)`).
    pub fn symlink(
        &self,
        dir_ino: Ino,
        name: &str,
        target: &str,
        creds: &Creds,
    ) -> Result<Ino, i64> {
        validate_entry_name(name)?;
        if target.is_empty() || target.contains('\0') {
            return Err(ENOENT);
        }
        let mut st = self.inner.lock().unwrap();
        st.check_perm(dir_ino, W_OK | X_OK, creds)?;
        let (parent_gid, parent_sgid) = {
            let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = dir.kind else {
                return Err(ENOTDIR);
            };
            if d.by_name.contains_key(name) {
                return Err(EEXIST);
            }
            (dir.gid, dir.mode & S_ISGID != 0)
        };
        let gid = if parent_sgid { parent_gid } else { creds.fsgid };
        let ino = st.alloc_inode(
            0o777,
            creds.fsuid,
            gid,
            1,
            Kind::Symlink(target.to_string()),
        )?;
        let now = st.now();
        let dir = st.inodes.get_mut(&dir_ino).unwrap();
        if let Kind::Dir(ref mut d) = dir.kind {
            d.insert(name.to_string(), ino);
        }
        dir.mtime = now;
        dir.ctime = now;
        Ok(ino)
    }

    /// Reads the target of a symbolic link (`readlink(2)`).
    pub fn readlink(&self, ino: Ino) -> Result<String, i64> {
        let st = self.inner.lock().unwrap();
        let node = st.inodes.get(&ino).ok_or(ENOENT)?;
        match &node.kind {
            Kind::Symlink(t) => Ok(t.clone()),
            _ => Err(EINVAL),
        }
    }

    /// Creates a hard link `name` in `dir_ino` pointing to `target_ino` (`link(2)`).
    pub fn link(
        &self,
        dir_ino: Ino,
        name: &str,
        target_ino: Ino,
        creds: &Creds,
    ) -> Result<(), i64> {
        validate_entry_name(name)?;
        let mut st = self.inner.lock().unwrap();
        st.check_perm(dir_ino, W_OK | X_OK, creds)?;
        {
            let target = st.inodes.get(&target_ino).ok_or(ENOENT)?;
            if matches!(target.kind, Kind::Dir(_)) {
                return Err(EPERM);
            }
            if target.nlink == 0 {
                return Err(ENOENT);
            }
        }
        {
            let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = dir.kind else {
                return Err(ENOTDIR);
            };
            if d.by_name.contains_key(name) {
                return Err(EEXIST);
            }
        }
        let now = st.now();
        {
            let target = st.inodes.get_mut(&target_ino).unwrap();
            target.nlink += 1;
            target.ctime = now;
        }
        {
            let dir = st.inodes.get_mut(&dir_ino).unwrap();
            if let Kind::Dir(ref mut d) = dir.kind {
                d.insert(name.to_string(), target_ino);
            }
            dir.mtime = now;
            dir.ctime = now;
        }
        Ok(())
    }

    /// Unlinks a non-directory entry from `dir_ino` (`unlink(2)`).
    pub fn unlink(&self, dir_ino: Ino, name: &str, creds: &Creds) -> Result<(), i64> {
        validate_name(name)?;
        if name == "." || name == ".." {
            return Err(EISDIR);
        }
        let mut st = self.inner.lock().unwrap();
        st.check_perm(dir_ino, W_OK | X_OK, creds)?;
        let target_ino = {
            let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = dir.kind else {
                return Err(ENOTDIR);
            };
            d.by_name.get(name).map(|&(i, _)| i).ok_or(ENOENT)?
        };
        st.check_sticky(dir_ino, target_ino, creds)?;
        if matches!(st.inodes.get(&target_ino).ok_or(ENOENT)?.kind, Kind::Dir(_)) {
            return Err(EISDIR);
        }
        let now = st.now();
        {
            let dir = st.inodes.get_mut(&dir_ino).unwrap();
            if let Kind::Dir(ref mut d) = dir.kind {
                d.remove(name);
            }
            dir.mtime = now;
            dir.ctime = now;
        }
        {
            let target = st.inodes.get_mut(&target_ino).unwrap();
            target.nlink = target.nlink.saturating_sub(1);
            target.ctime = now;
        }
        st.maybe_reclaim(target_ino);
        Ok(())
    }

    /// Removes an empty subdirectory from `dir_ino` (`rmdir(2)`).
    pub fn rmdir(&self, dir_ino: Ino, name: &str, creds: &Creds) -> Result<(), i64> {
        validate_name(name)?;
        if name == "." {
            return Err(EINVAL);
        }
        if name == ".." {
            return Err(ENOTEMPTY);
        }
        let mut st = self.inner.lock().unwrap();
        st.check_perm(dir_ino, W_OK | X_OK, creds)?;
        let target_ino = {
            let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = dir.kind else {
                return Err(ENOTDIR);
            };
            d.by_name.get(name).map(|&(i, _)| i).ok_or(ENOENT)?
        };
        if target_ino == ROOT_INO {
            return Err(EBUSY);
        }
        st.check_sticky(dir_ino, target_ino, creds)?;
        {
            let target = st.inodes.get(&target_ino).ok_or(ENOENT)?;
            let Kind::Dir(ref d) = target.kind else {
                return Err(ENOTDIR);
            };
            if !d.by_name.is_empty() {
                return Err(ENOTEMPTY);
            }
        }
        let now = st.now();
        {
            let dir = st.inodes.get_mut(&dir_ino).unwrap();
            if let Kind::Dir(ref mut d) = dir.kind {
                d.remove(name);
            }
            dir.nlink = dir.nlink.saturating_sub(1);
            dir.mtime = now;
            dir.ctime = now;
        }
        {
            let target = st.inodes.get_mut(&target_ino).unwrap();
            target.nlink = 0;
            target.ctime = now;
        }
        st.maybe_reclaim(target_ino);
        Ok(())
    }

    /// Renames or exchanges entries (`renameat2(2)`), supporting
    /// `RENAME_NOREPLACE` and `RENAME_EXCHANGE`.
    pub fn rename(
        &self,
        old_dir: Ino,
        old_name: &str,
        new_dir: Ino,
        new_name: &str,
        flags: u32,
        creds: &Creds,
    ) -> Result<(), i64> {
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 {
            return Err(EINVAL);
        }
        let noreplace = flags & RENAME_NOREPLACE != 0;
        let exchange = flags & RENAME_EXCHANGE != 0;
        if noreplace && exchange {
            return Err(EINVAL);
        }
        validate_name(old_name)?;
        validate_name(new_name)?;
        if old_name == "." || old_name == ".." || new_name == "." || new_name == ".." {
            return Err(EBUSY);
        }

        let mut st = self.inner.lock().unwrap();
        st.check_perm(old_dir, W_OK | X_OK, creds)?;
        st.check_perm(new_dir, W_OK | X_OK, creds)?;

        let old_ino = {
            let d = st.inodes.get(&old_dir).ok_or(ENOENT)?;
            let Kind::Dir(ref dd) = d.kind else {
                return Err(ENOTDIR);
            };
            dd.by_name.get(old_name).map(|&(i, _)| i).ok_or(ENOENT)?
        };
        let new_ino = {
            let d = st.inodes.get(&new_dir).ok_or(ENOENT)?;
            let Kind::Dir(ref dd) = d.kind else {
                return Err(ENOTDIR);
            };
            dd.by_name.get(new_name).map(|&(i, _)| i)
        };

        st.check_sticky(old_dir, old_ino, creds)?;
        if let Some(n_ino) = new_ino {
            st.check_sticky(new_dir, n_ino, creds)?;
        }

        let old_is_dir = matches!(st.inodes.get(&old_ino).ok_or(ENOENT)?.kind, Kind::Dir(_));

        if exchange {
            let Some(new_ino) = new_ino else {
                return Err(ENOENT);
            };
            if old_dir == new_dir && old_name == new_name {
                return Ok(());
            }
            let new_is_dir = matches!(st.inodes.get(&new_ino).ok_or(ENOENT)?.kind, Kind::Dir(_));
            if old_is_dir && old_dir != new_dir && st.is_ancestor(old_ino, new_dir) {
                return Err(EINVAL);
            }
            if new_is_dir && old_dir != new_dir && st.is_ancestor(new_ino, old_dir) {
                return Err(EINVAL);
            }
            let now = st.now();
            if let Kind::Dir(ref mut d) = st.inodes.get_mut(&old_dir).unwrap().kind {
                d.replace_ino(old_name, new_ino);
            }
            if let Kind::Dir(ref mut d) = st.inodes.get_mut(&new_dir).unwrap().kind {
                d.replace_ino(new_name, old_ino);
            }
            if old_dir != new_dir {
                if old_is_dir {
                    if let Kind::Dir(ref mut d) = st.inodes.get_mut(&old_ino).unwrap().kind {
                        d.parent = new_dir;
                    }
                    st.inodes.get_mut(&old_dir).unwrap().nlink -= 1;
                    st.inodes.get_mut(&new_dir).unwrap().nlink += 1;
                }
                if new_is_dir {
                    if let Kind::Dir(ref mut d) = st.inodes.get_mut(&new_ino).unwrap().kind {
                        d.parent = old_dir;
                    }
                    st.inodes.get_mut(&new_dir).unwrap().nlink -= 1;
                    st.inodes.get_mut(&old_dir).unwrap().nlink += 1;
                }
            }
            for ino in [old_dir, new_dir, old_ino, new_ino] {
                if let Some(n) = st.inodes.get_mut(&ino) {
                    n.ctime = now;
                    if ino == old_dir || ino == new_dir {
                        n.mtime = now;
                    }
                }
            }
            return Ok(());
        }

        if noreplace && new_ino.is_some() {
            return Err(EEXIST);
        }

        // Moving a directory into its own subtree is EINVAL.
        if old_is_dir && st.is_ancestor(old_ino, new_dir) {
            return Err(EINVAL);
        }

        if let Some(n_ino) = new_ino {
            if old_ino == n_ino {
                // Linux: renaming a hard link onto itself is a no-op.
                return Ok(());
            }
            let target = st.inodes.get(&n_ino).ok_or(ENOENT)?;
            let new_is_dir = matches!(target.kind, Kind::Dir(_));
            if old_is_dir && !new_is_dir {
                return Err(ENOTDIR);
            }
            if !old_is_dir && new_is_dir {
                return Err(EISDIR);
            }
            if let Kind::Dir(ref d) = target.kind
                && !d.by_name.is_empty()
            {
                return Err(ENOTEMPTY);
            }
        }

        let now = st.now();
        // Remove old entry.
        if let Kind::Dir(ref mut d) = st.inodes.get_mut(&old_dir).unwrap().kind {
            d.remove(old_name);
        }
        // Replace or insert new entry.
        if let Some(n_ino) = new_ino {
            if let Kind::Dir(ref mut d) = st.inodes.get_mut(&new_dir).unwrap().kind {
                d.replace_ino(new_name, old_ino);
            }
            let replaced_is_dir = {
                let replaced = st.inodes.get_mut(&n_ino).unwrap();
                let is_dir = matches!(replaced.kind, Kind::Dir(_));
                if is_dir {
                    replaced.nlink = 0;
                } else {
                    replaced.nlink = replaced.nlink.saturating_sub(1);
                }
                replaced.ctime = now;
                is_dir
            };
            if replaced_is_dir {
                st.inodes.get_mut(&new_dir).unwrap().nlink -= 1;
            }
        } else if let Kind::Dir(ref mut d) = st.inodes.get_mut(&new_dir).unwrap().kind {
            d.insert(new_name.to_string(), old_ino);
        }

        if old_is_dir && old_dir != new_dir {
            if let Kind::Dir(ref mut d) = st.inodes.get_mut(&old_ino).unwrap().kind {
                d.parent = new_dir;
            }
            st.inodes.get_mut(&old_dir).unwrap().nlink -= 1;
            st.inodes.get_mut(&new_dir).unwrap().nlink += 1;
        }

        st.inodes.get_mut(&old_dir).unwrap().mtime = now;
        st.inodes.get_mut(&old_dir).unwrap().ctime = now;
        st.inodes.get_mut(&new_dir).unwrap().mtime = now;
        st.inodes.get_mut(&new_dir).unwrap().ctime = now;
        st.inodes.get_mut(&old_ino).unwrap().ctime = now;

        if let Some(n_ino) = new_ino {
            st.maybe_reclaim(n_ino);
        }
        Ok(())
    }

    /// Reads bytes from a regular file at `offset`.
    pub fn read_at(
        &self,
        ino: Ino,
        offset: u64,
        buf: &mut [u8],
        creds: &Creds,
    ) -> Result<usize, i64> {
        let mut st = self.inner.lock().unwrap();
        st.check_perm(ino, R_OK, creds)?;
        let now = st.now();
        let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;
        let n = match &node.kind {
            Kind::Regular(d) => d.read_at(offset, buf),
            Kind::Dir(_) => return Err(EISDIR),
            _ => return Err(EINVAL),
        };
        node.atime = now;
        Ok(n)
    }

    /// Writes bytes to a regular file at `offset`.
    pub fn write_at(
        &self,
        ino: Ino,
        offset: u64,
        data: &[u8],
        creds: &Creds,
    ) -> Result<usize, i64> {
        let mut st = self.inner.lock().unwrap();
        st.check_perm(ino, W_OK, creds)?;
        let delta = {
            let node = st.inodes.get(&ino).ok_or(ENOENT)?;
            match &node.kind {
                Kind::Regular(d) => d.write_delta(offset, data.len()),
                Kind::Dir(_) => return Err(EISDIR),
                _ => return Err(EINVAL),
            }
        };
        st.check_bytes_quota(delta)?;
        let now = st.now();
        let added = {
            let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;
            let Kind::Regular(ref mut d) = node.kind else {
                return Err(EINVAL);
            };
            let added = d.write_at(offset, data);
            if !creds.capable(CAP_FSETID) {
                node.mode &= !S_ISUID;
                if node.mode & 0o010 != 0 {
                    node.mode &= !S_ISGID;
                }
            }
            node.mtime = now;
            node.ctime = now;
            added
        };
        st.used_bytes += added;
        Ok(data.len())
    }

    /// Truncates a regular file to `len` bytes (`truncate(2)`).
    pub fn truncate(&self, ino: Ino, len: u64, creds: &Creds) -> Result<(), i64> {
        let mut st = self.inner.lock().unwrap();
        st.check_perm(ino, W_OK, creds)?;
        let now = st.now();
        let freed = {
            let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;
            match &mut node.kind {
                Kind::Regular(d) => {
                    let f = d.truncate(len);
                    node.mtime = now;
                    node.ctime = now;
                    f
                }
                Kind::Dir(_) => return Err(EISDIR),
                _ => return Err(EINVAL),
            }
        };
        st.used_bytes = st.used_bytes.saturating_sub(freed);
        Ok(())
    }

    /// Lists directory entries starting at `start_cookie` (pass `0` for the
    /// beginning), returning at most `max_entries` items with stable cookies.
    pub fn getdents(
        &self,
        dir_ino: Ino,
        start_cookie: u64,
        max_entries: usize,
        creds: &Creds,
    ) -> Result<Vec<DirEntry>, i64> {
        let st = self.inner.lock().unwrap();
        st.check_perm(dir_ino, R_OK, creds)?;
        let dir = st.inodes.get(&dir_ino).ok_or(ENOENT)?;
        let Kind::Dir(ref d) = dir.kind else {
            return Err(ENOTDIR);
        };
        let mut out = Vec::new();
        if max_entries == 0 {
            return Ok(out);
        }
        if start_cookie <= 1 {
            out.push(DirEntry {
                ino: dir_ino,
                next_cookie: 2,
                d_type: DT_DIR,
                name: ".".to_string(),
            });
            if out.len() >= max_entries {
                return Ok(out);
            }
        }
        if start_cookie <= 2 {
            out.push(DirEntry {
                ino: d.parent,
                next_cookie: 3,
                d_type: DT_DIR,
                name: "..".to_string(),
            });
            if out.len() >= max_entries {
                return Ok(out);
            }
        }
        let from = start_cookie.max(3);
        for (&cookie, (name, ino)) in d.by_cookie.range(from..) {
            let d_type = st.inodes.get(ino).map_or(DT_UNKNOWN, |n| n.kind.d_type());
            out.push(DirEntry {
                ino: *ino,
                next_cookie: cookie + 1,
                d_type,
                name: name.clone(),
            });
            if out.len() >= max_entries {
                break;
            }
        }
        Ok(out)
    }

    /// Changes mode bits (`chmod(2)`), clearing `S_ISGID` if the caller lacks
    /// `CAP_FSETID` and is not a member of the inode's group.
    pub fn chmod(&self, ino: Ino, mode: u32, creds: &Creds) -> Result<(), i64> {
        let mut st = self.inner.lock().unwrap();
        let now = st.now();
        let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;
        if creds.fsuid != node.uid && !creds.capable(CAP_FOWNER) {
            return Err(EPERM);
        }
        let mut new_mode = mode & 0o7777;
        if new_mode & S_ISGID != 0 && !creds.capable(CAP_FSETID) && !in_group(creds, node.gid) {
            new_mode &= !S_ISGID;
        }
        node.mode = new_mode;
        node.ctime = now;
        Ok(())
    }

    /// Changes owner and/or group (`chown(2)`), clearing `S_ISUID` and
    /// `S_ISGID` on non-directories as Linux does.
    pub fn chown(
        &self,
        ino: Ino,
        uid: Option<u32>,
        gid: Option<u32>,
        creds: &Creds,
    ) -> Result<(), i64> {
        let mut st = self.inner.lock().unwrap();
        let now = st.now();
        let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;

        let uid_changing = uid.is_some_and(|u| u != node.uid);
        let gid_changing = gid.is_some_and(|g| g != node.gid);

        if uid_changing && !creds.capable(CAP_CHOWN) {
            return Err(EPERM);
        }
        if gid_changing
            && !creds.capable(CAP_CHOWN)
            && (creds.fsuid != node.uid || !in_group(creds, gid.unwrap()))
        {
            return Err(EPERM);
        }
        if let Some(u) = uid {
            node.uid = u;
        }
        if let Some(g) = gid {
            node.gid = g;
        }
        if (uid_changing || gid_changing) && !matches!(node.kind, Kind::Dir(_)) {
            node.mode &= !S_ISUID;
            if node.mode & 0o010 != 0 {
                node.mode &= !S_ISGID;
            }
        }
        node.ctime = now;
        Ok(())
    }

    /// Sets an extended attribute (`setxattr(2)`). Supports `security.*`,
    /// `trusted.*`, and `user.*` namespaces, `XATTR_CREATE` / `XATTR_REPLACE`,
    /// and standard Linux name/value size limits.
    pub fn setxattr(
        &self,
        ino: Ino,
        name: &str,
        value: &[u8],
        flags: u32,
        creds: &Creds,
    ) -> Result<(), i64> {
        if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0
            || (flags & XATTR_CREATE != 0 && flags & XATTR_REPLACE != 0)
        {
            return Err(EINVAL);
        }
        validate_xattr_name(name)?;
        if value.len() > XATTR_SIZE_MAX {
            return Err(E2BIG);
        }

        let mut st = self.inner.lock().unwrap();
        check_xattr_write_perm(&st, ino, name, creds)?;
        let now = st.now();
        let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;
        let exists = node.xattrs.contains_key(name);
        if flags & XATTR_CREATE != 0 && exists {
            return Err(EEXIST);
        }
        if flags & XATTR_REPLACE != 0 && !exists {
            return Err(ENODATA);
        }
        // Enforce XATTR_LIST_MAX for total name list size.
        if !exists {
            let list_len: usize = node.xattrs.keys().map(|k| k.len() + 1).sum();
            if list_len + name.len() + 1 > XATTR_LIST_MAX {
                return Err(E2BIG);
            }
        }
        node.xattrs.insert(name.to_string(), value.to_vec());
        node.ctime = now;
        Ok(())
    }

    /// Reads an extended attribute (`getxattr(2)`).
    pub fn getxattr(&self, ino: Ino, name: &str, creds: &Creds) -> Result<Vec<u8>, i64> {
        validate_xattr_name(name)?;
        let st = self.inner.lock().unwrap();
        check_xattr_read_perm(&st, ino, name, creds)?;
        let node = st.inodes.get(&ino).ok_or(ENOENT)?;
        node.xattrs.get(name).cloned().ok_or(ENODATA)
    }

    /// Removes an extended attribute (`removexattr(2)`).
    pub fn removexattr(&self, ino: Ino, name: &str, creds: &Creds) -> Result<(), i64> {
        validate_xattr_name(name)?;
        let mut st = self.inner.lock().unwrap();
        check_xattr_write_perm(&st, ino, name, creds)?;
        let now = st.now();
        let node = st.inodes.get_mut(&ino).ok_or(ENOENT)?;
        if node.xattrs.remove(name).is_none() {
            return Err(ENODATA);
        }
        node.ctime = now;
        Ok(())
    }

    /// Lists extended attribute names as NUL-terminated strings (`listxattr(2)`),
    /// omitting `trusted.*` unless the caller holds `CAP_SYS_ADMIN`.
    pub fn listxattr(&self, ino: Ino, creds: &Creds) -> Result<Vec<u8>, i64> {
        let st = self.inner.lock().unwrap();
        let node = st.inodes.get(&ino).ok_or(ENOENT)?;
        let can_trusted = creds.capable(CAP_SYS_ADMIN);
        let mut out = Vec::new();
        for name in node.xattrs.keys() {
            if name.starts_with("trusted.") && !can_trusted {
                continue;
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
        }
        Ok(out)
    }
}

fn validate_xattr_name(name: &str) -> Result<&str, i64> {
    if name.is_empty() || name.contains('\0') {
        return Err(ERANGE);
    }
    if name.len() > XATTR_NAME_MAX {
        return Err(ERANGE);
    }
    let Some((ns, suffix)) = name.split_once('.') else {
        return Err(EOPNOTSUPP);
    };
    if suffix.is_empty() {
        return Err(EINVAL);
    }
    match ns {
        "security" | "trusted" | "user" => Ok(ns),
        _ => Err(EOPNOTSUPP),
    }
}

fn check_xattr_read_perm(st: &TmpfsInner, ino: Ino, name: &str, creds: &Creds) -> Result<(), i64> {
    let node = st.inodes.get(&ino).ok_or(ENOENT)?;
    if name.starts_with("trusted.") {
        if !creds.capable(CAP_SYS_ADMIN) {
            return Err(ENODATA);
        }
        return Ok(());
    }
    if name.starts_with("security.") {
        return Ok(());
    }
    // user.* only allowed on regular files and directories.
    if !matches!(node.kind, Kind::Regular(_) | Kind::Dir(_)) {
        return Err(ENODATA);
    }
    st.check_perm(ino, R_OK, creds)
}

fn check_xattr_write_perm(st: &TmpfsInner, ino: Ino, name: &str, creds: &Creds) -> Result<(), i64> {
    let node = st.inodes.get(&ino).ok_or(ENOENT)?;
    if name.starts_with("trusted.") || name.starts_with("security.") {
        if !creds.capable(CAP_SYS_ADMIN) {
            return Err(EPERM);
        }
        return Ok(());
    }
    // user.* only allowed on regular files and directories.
    if !matches!(node.kind, Kind::Regular(_) | Kind::Dir(_)) {
        return Err(EPERM);
    }
    if node.mode & S_ISVTX != 0
        && matches!(node.kind, Kind::Dir(_))
        && creds.fsuid != node.uid
        && !creds.capable(CAP_FOWNER)
    {
        return Err(EPERM);
    }
    st.check_perm(ino, W_OK, creds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct SteppingClock(AtomicI64);
    impl SteppingClock {
        fn new(start: i64) -> Arc<Self> {
            Arc::new(Self(AtomicI64::new(start)))
        }
    }
    impl Clock for SteppingClock {
        fn now(&self) -> Timespec {
            Timespec {
                sec: self.0.fetch_add(1, Ordering::Relaxed),
                nsec: 0,
            }
        }
    }

    #[test]
    fn files_sparse_io_truncate_hard_links_and_unlinked_open() {
        let root_c = Creds::new(0, 0);
        let fs = Tmpfs::new(MountOptions::default(), SteppingClock::new(100));

        // Create file with O_EXCL; duplicate fails EEXIST.
        let f = fs
            .create_file(fs.root(), "a", 0o644, true, &root_c)
            .unwrap();
        assert_eq!(
            fs.create_file(fs.root(), "a", 0o644, true, &root_c),
            Err(EEXIST)
        );
        assert_eq!(fs.stat(f).unwrap().nlink, 1);

        // Hard link increments nlink; directory hard link is EPERM.
        fs.link(fs.root(), "b", f, &root_c).unwrap();
        assert_eq!(fs.stat(f).unwrap().nlink, 2);
        let d = fs.mkdir(fs.root(), "dir", 0o755, &root_c).unwrap();
        assert_eq!(fs.link(fs.root(), "dirlink", d, &root_c), Err(EPERM));

        // Sparse write at offset 8192 leaves a zero hole before it.
        assert_eq!(fs.write_at(f, 8192, b"hello", &root_c).unwrap(), 5);
        assert_eq!(fs.stat(f).unwrap().size, 8197);
        let mut buf = [0xffu8; 10];
        assert_eq!(fs.read_at(f, 0, &mut buf, &root_c).unwrap(), 10);
        assert_eq!(buf, [0u8; 10]);
        let mut tail = [0u8; 5];
        assert_eq!(fs.read_at(f, 8192, &mut tail, &root_c).unwrap(), 5);
        assert_eq!(&tail, b"hello");

        // Open handle keeps unlinked inode alive until dropped.
        let handle = fs.open(f).unwrap();
        fs.unlink(fs.root(), "a", &root_c).unwrap();
        assert_eq!(fs.stat(f).unwrap().nlink, 1);
        fs.unlink(fs.root(), "b", &root_c).unwrap();
        assert_eq!(handle.stat().unwrap().nlink, 0);
        assert_eq!(fs.lookup(fs.root(), "a", &root_c), Err(ENOENT));

        handle.write_at(0, b"still-open", &root_c).unwrap();
        let mut out = [0u8; 10];
        assert_eq!(handle.read_at(0, &mut out).unwrap(), 10);
        assert_eq!(&out, b"still-open");
        handle.truncate(5).unwrap();
        assert_eq!(handle.stat().unwrap().size, 5);

        drop(handle);
        assert_eq!(fs.stat(f), Err(ENOENT));
    }

    #[test]
    fn rename_noreplace_exchange_subtree_and_rmdir_errors() {
        let root_c = Creds::new(0, 0);
        let fs = Tmpfs::new(MountOptions::default(), Arc::new(ZeroClock));

        let d1 = fs.mkdir(fs.root(), "d1", 0o755, &root_c).unwrap();
        let d2 = fs.mkdir(d1, "d2", 0o755, &root_c).unwrap();
        let f1 = fs
            .create_file(fs.root(), "f1", 0o644, true, &root_c)
            .unwrap();
        let f2 = fs
            .create_file(fs.root(), "f2", 0o644, true, &root_c)
            .unwrap();
        fs.write_at(f1, 0, b"one", &root_c).unwrap();
        fs.write_at(f2, 0, b"two", &root_c).unwrap();

        // Moving directory into its own subtree -> EINVAL.
        assert_eq!(
            fs.rename(fs.root(), "d1", d2, "inside", 0, &root_c),
            Err(EINVAL)
        );
        // Non-empty rmdir -> ENOTEMPTY; unlink dir -> EISDIR.
        assert_eq!(fs.rmdir(fs.root(), "d1", &root_c), Err(ENOTEMPTY));
        assert_eq!(fs.unlink(fs.root(), "d1", &root_c), Err(EISDIR));

        // RENAME_NOREPLACE fails if target exists.
        assert_eq!(
            fs.rename(fs.root(), "f1", fs.root(), "f2", RENAME_NOREPLACE, &root_c),
            Err(EEXIST)
        );
        // RENAME_NOREPLACE | RENAME_EXCHANGE -> EINVAL.
        assert_eq!(
            fs.rename(
                fs.root(),
                "f1",
                fs.root(),
                "f2",
                RENAME_NOREPLACE | RENAME_EXCHANGE,
                &root_c
            ),
            Err(EINVAL)
        );
        // RENAME_EXCHANGE swaps f1 and f2 atomically; missing target -> ENOENT.
        assert_eq!(
            fs.rename(
                fs.root(),
                "f1",
                fs.root(),
                "missing",
                RENAME_EXCHANGE,
                &root_c
            ),
            Err(ENOENT)
        );
        fs.rename(fs.root(), "f1", fs.root(), "f2", RENAME_EXCHANGE, &root_c)
            .unwrap();
        assert_eq!(fs.lookup(fs.root(), "f1", &root_c).unwrap(), f2);
        assert_eq!(fs.lookup(fs.root(), "f2", &root_c).unwrap(), f1);

        // Remove d2, then d1 succeeds.
        fs.rmdir(d1, "d2", &root_c).unwrap();
        fs.rmdir(fs.root(), "d1", &root_c).unwrap();
    }

    #[test]
    fn sticky_dir_setgid_inheritance_chmod_chown_and_getdents_cookies() {
        let root_c = Creds::new(0, 0);
        let alice = Creds::new(1000, 1000);
        let bob = Creds::new(2000, 2000);

        let fs = Tmpfs::new(MountOptions::default(), Arc::new(ZeroClock));
        // Sticky + setgid directory owned by root:5000, mode 0o3777.
        let tmp = fs.mkdir(fs.root(), "tmp", 0o1777, &root_c).unwrap();
        fs.chown(tmp, None, Some(5000), &root_c).unwrap();
        fs.chmod(tmp, 0o3777, &root_c).unwrap();

        // Alice creates a file inside setgid dir -> inherits gid 5000.
        let af = fs
            .create_file(tmp, "alice.txt", 0o644, true, &alice)
            .unwrap();
        assert_eq!(fs.stat(af).unwrap().uid, 1000);
        assert_eq!(fs.stat(af).unwrap().gid, 5000);

        // Alice's chmod setting S_ISGID on gid=5000 (not in alice's groups) clears S_ISGID.
        fs.chmod(af, 0o2644, &alice).unwrap();
        assert_eq!(fs.stat(af).unwrap().mode & S_ISGID, 0);

        // Sticky bit prevents Bob from unlinking Alice's file, while Alice (and root) can.
        assert_eq!(fs.unlink(tmp, "alice.txt", &bob), Err(EPERM));
        let bf = fs.create_file(tmp, "bob.txt", 0o644, true, &bob).unwrap();
        let cf = fs
            .create_file(tmp, "carol.txt", 0o644, true, &root_c)
            .unwrap();

        // Stable getdents pagination with cookies across unlinks.
        let page1 = fs.getdents(tmp, 0, 3, &root_c).unwrap();
        assert_eq!(page1.len(), 3);
        assert_eq!(page1[0].name, ".");
        assert_eq!(page1[1].name, "..");
        assert_eq!(page1[2].name, "alice.txt");
        let resume = page1[2].next_cookie;

        // Unlink alice.txt between calls; next page still returns bob.txt & carol.txt cleanly.
        fs.unlink(tmp, "alice.txt", &alice).unwrap();
        let page2 = fs.getdents(tmp, resume, 10, &root_c).unwrap();
        let names: Vec<&str> = page2.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["bob.txt", "carol.txt"]);
        assert_eq!(page2[0].ino, bf);
        assert_eq!(page2[1].ino, cf);
    }

    #[test]
    fn quotas_statfs_and_xattr_limits() {
        let root_c = Creds::new(0, 0);
        let user_c = Creds::new(1000, 1000);
        let opts = MountOptions::parse("mode=0755,uid=0,gid=0,size=16,nr_inodes=3").unwrap();
        let fs = Tmpfs::new(opts, Arc::new(ZeroClock));

        assert_eq!(fs.statfs().f_type, TMPFS_MAGIC);

        let f1 = fs
            .create_file(fs.root(), "f1", 0o666, true, &root_c)
            .unwrap();
        let _f2 = fs
            .create_file(fs.root(), "f2", 0o666, true, &root_c)
            .unwrap();
        // 3 inodes (root + f1 + f2) reached -> ENOSPC.
        assert_eq!(
            fs.create_file(fs.root(), "f3", 0o666, true, &root_c),
            Err(ENOSPC)
        );

        // Size limit 16 bytes -> writing 10 fits, writing 10 more -> ENOSPC.
        fs.write_at(f1, 0, &[1u8; 10], &root_c).unwrap();
        assert_eq!(fs.write_at(f1, 10, &[2u8; 10], &root_c), Err(ENOSPC));
        // Truncating back to 0 frees space so writing 16 bytes now succeeds.
        fs.truncate(f1, 0, &root_c).unwrap();
        fs.write_at(f1, 0, &[3u8; 16], &root_c).unwrap();

        // Extended attributes: XATTR_CREATE / XATTR_REPLACE / size & name limits / permissions.
        assert_eq!(
            fs.setxattr(
                f1,
                "security.selinux",
                b"u:object_r:tmpfs:s0",
                XATTR_REPLACE,
                &root_c
            ),
            Err(ENODATA)
        );
        fs.setxattr(
            f1,
            "security.selinux",
            b"u:object_r:tmpfs:s0",
            XATTR_CREATE,
            &root_c,
        )
        .unwrap();
        assert_eq!(
            fs.setxattr(f1, "security.selinux", b"other", XATTR_CREATE, &root_c),
            Err(EEXIST)
        );
        // Non-root cannot write security.* or see trusted.*.
        assert_eq!(
            fs.setxattr(f1, "security.selinux", b"x", 0, &user_c),
            Err(EPERM)
        );
        fs.setxattr(f1, "trusted.secret", b"42", 0, &root_c)
            .unwrap();
        fs.setxattr(f1, "user.tag", b"hello", 0, &user_c).unwrap();
        assert_eq!(fs.getxattr(f1, "user.tag", &user_c).unwrap(), b"hello");
        assert_eq!(fs.getxattr(f1, "trusted.secret", &user_c), Err(ENODATA));

        let user_list = fs.listxattr(f1, &user_c).unwrap();
        assert_eq!(user_list, b"security.selinux\0user.tag\0");
        let root_list = fs.listxattr(f1, &root_c).unwrap();
        assert_eq!(root_list, b"security.selinux\0trusted.secret\0user.tag\0");

        // Limits: name > 255 -> ERANGE, value > 65536 -> E2BIG, bad namespace -> EOPNOTSUPP.
        let long_name = format!("user.{}", "a".repeat(260));
        assert_eq!(fs.setxattr(f1, &long_name, b"x", 0, &root_c), Err(ERANGE));
        assert_eq!(
            fs.setxattr(f1, "user.big", &vec![0u8; XATTR_SIZE_MAX + 1], 0, &root_c),
            Err(E2BIG)
        );
        assert_eq!(
            fs.setxattr(f1, "system.foo", b"x", 0, &root_c),
            Err(EOPNOTSUPP)
        );
    }

    #[test]
    fn init_first_stage_dev_tree_replay() {
        let root_c = Creds::new(0, 0);
        let opts = MountOptions::parse("mode=0755,uid=0,gid=0,seclabel").unwrap();
        let dev = Tmpfs::new(opts, Arc::new(ZeroClock));

        // Build /dev as Android's first_stage_init does.
        let pts = dev.mkdir(dev.root(), "pts", 0o755, &root_c).unwrap();
        let socket_dir = dev.mkdir(dev.root(), "socket", 0o755, &root_c).unwrap();

        let null_ino = dev
            .mknod(dev.root(), "null", S_IFCHR | 0o666, makedev(1, 3), &root_c)
            .unwrap();
        let zero_ino = dev
            .mknod(dev.root(), "zero", S_IFCHR | 0o666, makedev(1, 5), &root_c)
            .unwrap();
        let kmsg_ino = dev
            .mknod(dev.root(), "kmsg", S_IFCHR | 0o622, makedev(1, 11), &root_c)
            .unwrap();
        let binder_ino = dev
            .mknod(
                dev.root(),
                "binder",
                S_IFCHR | 0o666,
                makedev(10, 63),
                &root_c,
            )
            .unwrap();

        let fd_link = dev
            .symlink(dev.root(), "fd", "/proc/self/fd", &root_c)
            .unwrap();
        let stdin_link = dev
            .symlink(dev.root(), "stdin", "/proc/self/fd/0", &root_c)
            .unwrap();

        for (ino, label) in [
            (dev.root(), "u:object_r:device:s0"),
            (pts, "u:object_r:devpts:s0"),
            (socket_dir, "u:object_r:socket_device:s0"),
            (null_ino, "u:object_r:null_device:s0"),
            (zero_ino, "u:object_r:zero_device:s0"),
            (kmsg_ino, "u:object_r:kmsg_device:s0"),
            (binder_ino, "u:object_r:binder_device:s0"),
            (fd_link, "u:object_r:device:s0"),
            (stdin_link, "u:object_r:device:s0"),
        ] {
            dev.setxattr(ino, "security.selinux", label.as_bytes(), 0, &root_c)
                .unwrap();
        }

        // Verify device numbers, modes, symlink targets, and SELinux labels.
        let st_null = dev
            .stat(
                dev.resolve_path(dev.root(), "/null", true, &root_c)
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(st_null.mode, S_IFCHR | 0o666);
        assert_eq!(st_null.rdev, makedev(1, 3));
        assert_eq!(
            dev.getxattr(null_ino, "security.selinux", &root_c).unwrap(),
            b"u:object_r:null_device:s0"
        );

        let st_binder = dev.stat(binder_ino).unwrap();
        assert_eq!(st_binder.mode, S_IFCHR | 0o666);
        assert_eq!(st_binder.rdev, makedev(10, 63));
        assert_eq!(
            dev.getxattr(binder_ino, "security.selinux", &root_c)
                .unwrap(),
            b"u:object_r:binder_device:s0"
        );

        assert_eq!(dev.readlink(fd_link).unwrap(), "/proc/self/fd");
        assert_eq!(dev.readlink(stdin_link).unwrap(), "/proc/self/fd/0");
        assert_eq!(dev.stat(kmsg_ino).unwrap().rdev, makedev(1, 11));
        assert_eq!(dev.stat(zero_ino).unwrap().rdev, makedev(1, 5));
        assert_eq!(dev.stat(pts).unwrap().mode, S_IFDIR | 0o755);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! File system calls. Paths resolve through [`crate::vfs::Root`]; guest
//! file descriptors are still host ones, and the runtime remembers the guest
//! path of each one it opened, for `*at` calls, `fchdir` and
//! `/proc/self/fd`.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirEntryExt, FileTypeExt};
use std::path::Path;
use std::sync::Mutex;

use anzu_abi::errno::*;

use super::syscall::{errno, linux_stat, ret};
use crate::vfs::{Resolved, Root};

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_EMPTY_PATH: u64 = 0x1000;

struct Dir {
    entries: Vec<(u64, u8, Vec<u8>)>,
    pos: usize,
}

struct Fs {
    root: Root,
    cwd: String,
    exe: String,
    paths: HashMap<i32, String>,
    dirs: HashMap<i32, Dir>,
}

static FS: Mutex<Option<Fs>> = Mutex::new(None);

/// Makes `root` the guest's file system; `exe` is the program's guest path
/// and `cwd` its working directory.
pub fn init(root: Root, exe: String, cwd: String) {
    *FS.lock().unwrap() = Some(Fs {
        root,
        cwd,
        exe,
        paths: HashMap::new(),
        dirs: HashMap::new(),
    });
}

/// The guest path `fd` was opened at, if the runtime opened it.
pub fn guest_path(fd: i32) -> Option<String> {
    with(|fs| fs.paths.get(&fd).cloned())
}

/// Resolves an absolute guest path, following every link.
pub fn resolve(path: &str) -> Result<crate::vfs::Resolved, i64> {
    with(|fs| fs.root.resolve("/", path, true))
}

/// Resolves a guest path relative to the working directory, following
/// every link.
pub fn resolve_cwd(path: &str) -> Result<crate::vfs::Resolved, i64> {
    with(|fs| match fs.target(AT_FDCWD, path, true)? {
        Target::File(r) => Ok(r),
        _ => Err(EACCES),
    })
}

/// The guest's working directory.
pub fn cwd() -> String {
    with(|fs| fs.cwd.clone())
}

fn with<R>(f: impl FnOnce(&mut Fs) -> R) -> R {
    let mut g = FS.lock().unwrap();
    let fs = g.get_or_insert_with(|| Fs {
        root: Root::new("/", None),
        cwd: "/".to_owned(),
        exe: String::new(),
        paths: HashMap::new(),
        dirs: HashMap::new(),
    });
    f(fs)
}

fn guest_str(p: u64) -> Result<String, i64> {
    if p == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the guest passed a NUL-terminated string.
    let s = unsafe { CStr::from_ptr(p as *const libc::c_char) };
    Ok(String::from_utf8_lossy(s.to_bytes()).into_owned())
}

fn cstr(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap_or_default()
}

/// What a guest path names once `/proc/self` is taken into account.
enum Target {
    File(Resolved),
    /// A synthetic symbolic link and what it points to.
    Link(String),
    /// A synthetic directory.
    Dir,
}

impl Fs {
    fn base(&self, dirfd: i32, path: &str) -> Result<String, i64> {
        if path.starts_with('/') || dirfd == AT_FDCWD {
            return Ok(self.cwd.clone());
        }
        self.paths.get(&dirfd).cloned().ok_or(EBADF)
    }

    fn target(&self, dirfd: i32, path: &str, follow: bool) -> Result<Target, i64> {
        let base = self.base(dirfd, path)?;
        // /proc/self is synthetic: its paths are matched lexically.
        let g = crate::vfs::normalize(&base, path);
        let pid = std::process::id().to_string();
        let rest = g
            .strip_prefix("/proc/self")
            .or_else(|| g.strip_prefix(&format!("/proc/{pid}")));
        match rest {
            Some("") | Some("/fd") => return Ok(Target::Dir),
            Some("/exe") => {
                return if follow {
                    self.root.resolve("/", &self.exe, true).map(Target::File)
                } else {
                    Ok(Target::Link(self.exe.clone()))
                };
            }
            Some(fd) if fd.starts_with("/fd/") => {
                let n: i32 = fd[4..].parse().map_err(|_| ENOENT)?;
                let p = self.paths.get(&n).cloned().ok_or(ENOENT)?;
                return if follow {
                    self.root.resolve("/", &p, true).map(Target::File)
                } else {
                    Ok(Target::Link(p))
                };
            }
            Some(_) => return Err(ENOENT),
            None => {}
        }
        self.root.resolve(&base, path, follow).map(Target::File)
    }
}

/// Linux arm64 open flags to Darwin ones; `None` for flags Darwin cannot do.
fn open_flags(f: u64) -> Option<i32> {
    // asm-generic/fcntl.h and asm-arm64/asm/fcntl.h
    const O_CREAT: u64 = 0o100;
    const O_EXCL: u64 = 0o200;
    const O_NOCTTY: u64 = 0o400;
    const O_TRUNC: u64 = 0o1000;
    const O_APPEND: u64 = 0o2000;
    const O_NONBLOCK: u64 = 0o4000;
    const O_DSYNC: u64 = 0o10000;
    const O_DIRECTORY: u64 = 0o40000;
    const O_NOFOLLOW: u64 = 0o100000;
    const O_CLOEXEC: u64 = 0o2000000;
    const O_PATH: u64 = 0o10000000;
    const O_TMPFILE: u64 = 0o20000000;
    // Accepted and ignored: FASYNC, O_DIRECT, O_LARGEFILE, O_NOATIME, O_SYNC.
    const IGNORED: u64 = 0o20000 | 0o200000 | 0o400000 | 0o1000000 | 0o4000000;
    if f & O_TMPFILE != 0 {
        return None;
    }
    let mut d = if f & O_PATH != 0 {
        // Darwin has no O_PATH; O_EVTONLY opens without read access.
        libc::O_EVTONLY
    } else {
        (f & 3) as i32
    };
    for (l, m) in [
        (O_CREAT, libc::O_CREAT),
        (O_EXCL, libc::O_EXCL),
        (O_NOCTTY, libc::O_NOCTTY),
        (O_TRUNC, libc::O_TRUNC),
        (O_APPEND, libc::O_APPEND),
        (O_NONBLOCK, libc::O_NONBLOCK),
        (O_DSYNC, libc::O_DSYNC),
        (O_DIRECTORY, libc::O_DIRECTORY),
        (O_NOFOLLOW, libc::O_NOFOLLOW),
        (O_CLOEXEC, libc::O_CLOEXEC),
    ] {
        if f & l != 0 {
            d |= m;
        }
    }
    let known = 3
        | O_CREAT
        | O_EXCL
        | O_NOCTTY
        | O_TRUNC
        | O_APPEND
        | O_NONBLOCK
        | O_DSYNC
        | O_DIRECTORY
        | O_NOFOLLOW
        | O_CLOEXEC
        | O_PATH
        | IGNORED;
    (f & !known == 0).then_some(d)
}

pub fn openat(dirfd: i32, path: u64, flags: u64, mode: u64) -> i64 {
    let path = match guest_str(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    let Some(f) = open_flags(flags) else {
        return -EOPNOTSUPP;
    };
    if path.starts_with('/') && super::binder::is_device(&path) {
        return super::binder::open(&path, f);
    }
    with(|fs| {
        let follow = f & libc::O_NOFOLLOW == 0;
        let r = match fs.target(dirfd, &path, follow) {
            Ok(Target::File(r)) => r,
            Ok(Target::Link(_)) => return -ELOOP,
            Ok(Target::Dir) => return -EACCES,
            Err(e) => return -e,
        };
        // SAFETY: a plain open of a host path.
        let fd = unsafe { libc::open(cstr(&r.host).as_ptr(), f, mode as libc::c_uint) };
        if fd < 0 {
            return errno();
        }
        fs.paths.insert(fd, r.guest);
        fd.into()
    })
}

pub fn close(fd: i32) -> i64 {
    super::binder::closing(fd);
    with(|fs| {
        fs.paths.remove(&fd);
        fs.dirs.remove(&fd);
    });
    // SAFETY: closing a descriptor the guest names.
    ret(unsafe { libc::close(fd) }.into())
}

/// Records that `new` refers to what `old` does (dup, F_DUPFD, dup3).
pub fn duplicated(old: i32, new: i64) -> i64 {
    if new >= 0 {
        super::binder::duplicated(old, new as i32);
        with(|fs| {
            if let Some(p) = fs.paths.get(&old).cloned() {
                fs.paths.insert(new as i32, p);
            }
        });
    }
    new
}

pub fn dup3(old: i32, new: i32, flags: u64) -> i64 {
    const O_CLOEXEC: u64 = 0o2000000;
    if old == new || flags & !O_CLOEXEC != 0 {
        return -EINVAL;
    }
    super::binder::closing(new);
    with(|fs| {
        fs.paths.remove(&new);
        fs.dirs.remove(&new);
    });
    // SAFETY: plain descriptor calls.
    let r = unsafe { libc::dup2(old, new) };
    if r < 0 {
        return errno();
    }
    if flags & O_CLOEXEC != 0 {
        // SAFETY: as above.
        unsafe { libc::fcntl(new, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    duplicated(old, r.into())
}

pub fn pipe2(fds: u64, flags: u64) -> i64 {
    const O_NONBLOCK: u64 = 0o4000;
    const O_CLOEXEC: u64 = 0o2000000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let mut p = [0i32; 2];
    // SAFETY: p has room for two descriptors.
    if unsafe { libc::pipe(p.as_mut_ptr()) } < 0 {
        return errno();
    }
    for fd in p {
        // SAFETY: fresh descriptors.
        unsafe {
            if flags & O_CLOEXEC != 0 {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            if flags & O_NONBLOCK != 0 {
                libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
            }
        }
    }
    // SAFETY: the guest passed room for two ints.
    unsafe { std::ptr::copy_nonoverlapping(p.as_ptr(), fds as *mut i32, 2) };
    0
}

pub fn newfstatat(dirfd: i32, path: u64, buf: u64, flags: u64) -> i64 {
    let path = match guest_str(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        // SAFETY: s is a valid out-buffer.
        let r = ret(unsafe { libc::fstat(dirfd, &mut s) }.into());
        if r == 0 {
            linux_stat(&s, buf as *mut u8);
        }
        return r;
    }
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    let r = with(|fs| match fs.target(dirfd, &path, follow) {
        Ok(Target::File(r)) => {
            // SAFETY: s is a valid out-buffer.
            ret(unsafe {
                if follow {
                    libc::stat(cstr(&r.host).as_ptr(), &mut s)
                } else {
                    libc::lstat(cstr(&r.host).as_ptr(), &mut s)
                }
            }
            .into())
        }
        Ok(Target::Link(_)) => {
            s.st_mode = libc::S_IFLNK | 0o777;
            0
        }
        Ok(Target::Dir) => {
            s.st_mode = libc::S_IFDIR | 0o555;
            s.st_nlink = 2;
            0
        }
        Err(e) => -e,
    });
    if r == 0 {
        linux_stat(&s, buf as *mut u8);
    }
    r
}

pub fn faccessat(dirfd: i32, path: u64, mode: u64, flags: u64) -> i64 {
    let path = match guest_str(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    let follow = flags & AT_SYMLINK_NOFOLLOW == 0;
    with(|fs| match fs.target(dirfd, &path, follow) {
        // SAFETY: a plain access check of a host path.
        Ok(Target::File(r)) => {
            ret(unsafe { libc::access(cstr(&r.host).as_ptr(), mode as i32) }.into())
        }
        Ok(_) => 0,
        Err(e) => -e,
    })
}

pub fn readlinkat(dirfd: i32, path: u64, buf: u64, size: u64) -> i64 {
    let path = match guest_str(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    if size == 0 || size > i32::MAX as u64 {
        return -EINVAL;
    }
    let target = with(|fs| match fs.target(dirfd, &path, false) {
        Ok(Target::Link(t)) => Ok(t.into_bytes()),
        Ok(Target::Dir) => Err(EINVAL),
        Ok(Target::File(r)) => std::fs::read_link(&r.host)
            .map(|t| t.as_os_str().as_bytes().to_vec())
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    ENOENT
                } else {
                    EINVAL
                }
            }),
        Err(e) => Err(e),
    });
    match target {
        Ok(t) => {
            let n = t.len().min(size as usize);
            // SAFETY: the guest passed a buffer of `size` bytes.
            unsafe { std::ptr::copy_nonoverlapping(t.as_ptr(), buf as *mut u8, n) };
            n as i64
        }
        Err(e) => -e,
    }
}

fn dtype(t: std::fs::FileType) -> u8 {
    if t.is_dir() {
        4
    } else if t.is_file() {
        8
    } else if t.is_symlink() {
        10
    } else if t.is_char_device() {
        2
    } else if t.is_block_device() {
        6
    } else if t.is_fifo() {
        1
    } else if t.is_socket() {
        12
    } else {
        0
    }
}

pub fn getdents64(fd: i32, buf: u64, count: u64) -> i64 {
    with(|fs| {
        if !fs.dirs.contains_key(&fd) {
            let Some(guest) = fs.paths.get(&fd) else {
                return -EBADF;
            };
            let host = fs.root.host_path(guest);
            let rd = match std::fs::read_dir(&host) {
                Ok(rd) => rd,
                Err(_) => return -ENOTDIR,
            };
            let mut entries = vec![(0, 4, b".".to_vec()), (0, 4, b"..".to_vec())];
            for e in rd.flatten() {
                let t = e.file_type().map(dtype).unwrap_or(0);
                entries.push((e.ino(), t, e.file_name().as_bytes().to_vec()));
            }
            fs.dirs.insert(fd, Dir { entries, pos: 0 });
        }
        let dir = fs.dirs.get_mut(&fd).unwrap();
        let mut out = Vec::new();
        while let Some((ino, t, name)) = dir.entries.get(dir.pos) {
            // struct linux_dirent64: ino, off, reclen, type, name, padding
            let reclen = (19 + name.len() + 1).next_multiple_of(8);
            if out.len() + reclen > count as usize {
                break;
            }
            let start = out.len();
            out.extend_from_slice(&ino.to_le_bytes());
            out.extend_from_slice(&((dir.pos + 1) as i64).to_le_bytes());
            out.extend_from_slice(&(reclen as u16).to_le_bytes());
            out.push(*t);
            out.extend_from_slice(name);
            out.resize(start + reclen, 0);
            dir.pos += 1;
        }
        if out.is_empty() && dir.pos < dir.entries.len() {
            return -EINVAL;
        }
        // SAFETY: the guest passed a buffer of `count` bytes.
        unsafe { std::ptr::copy_nonoverlapping(out.as_ptr(), buf as *mut u8, out.len()) };
        out.len() as i64
    })
}

pub fn lseek(fd: i32, off: u64, whence: u64) -> i64 {
    let w = match whence {
        0 => libc::SEEK_SET,
        1 => libc::SEEK_CUR,
        2 => libc::SEEK_END,
        3 => libc::SEEK_DATA,
        4 => libc::SEEK_HOLE,
        _ => return -EINVAL,
    };
    let rewound = with(|fs| match fs.dirs.get_mut(&fd) {
        Some(d) if w == libc::SEEK_SET => {
            d.pos = off as usize;
            true
        }
        _ => false,
    });
    if rewound {
        return off as i64;
    }
    // SAFETY: a plain lseek.
    ret(unsafe { libc::lseek(fd, off as libc::off_t, w) })
}

fn linux_statfs(s: &libc::statfs, out: u64) {
    // asm-generic struct statfs with 64-bit words: 120 bytes.
    let mut b = [0u8; 120];
    let words: [u64; 7] = [
        0xef53, // EXT4_SUPER_MAGIC
        u64::from(s.f_bsize),
        s.f_blocks,
        s.f_bfree,
        s.f_bavail,
        s.f_files,
        s.f_ffree,
    ];
    for (i, w) in words.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    b[64..72].copy_from_slice(&255u64.to_le_bytes()); // f_namelen
    b[72..80].copy_from_slice(&u64::from(s.f_bsize).to_le_bytes()); // f_frsize
    // SAFETY: the guest passed a buffer for a struct statfs.
    unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), out as *mut u8, b.len()) };
}

pub fn fstatfs(fd: i32, buf: u64) -> i64 {
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: s is a valid out-buffer.
    let r = ret(unsafe { libc::fstatfs(fd, &mut s) }.into());
    if r == 0 {
        linux_statfs(&s, buf);
    }
    r
}

pub fn statfs(path: u64, buf: u64) -> i64 {
    let path = match guest_str(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    let host = match with(|fs| fs.target(AT_FDCWD, &path, true)) {
        Ok(Target::File(r)) => r.host,
        Ok(_) => with(|fs| fs.root.host_root().to_owned()),
        Err(e) => return -e,
    };
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: s is a valid out-buffer.
    let r = ret(unsafe { libc::statfs(cstr(&host).as_ptr(), &mut s) }.into());
    if r == 0 {
        linux_statfs(&s, buf);
    }
    r
}

pub fn getcwd(buf: u64, size: u64) -> i64 {
    let cwd = with(|fs| fs.cwd.clone());
    let n = cwd.len() + 1;
    if (size as usize) < n {
        return -ERANGE;
    }
    // SAFETY: the guest passed a buffer of `size` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(cwd.as_ptr(), buf as *mut u8, cwd.len());
        *((buf as *mut u8).add(cwd.len())) = 0;
    }
    n as i64
}

fn set_cwd(fs: &mut Fs, r: Resolved) -> i64 {
    if !r.host.is_dir() {
        return if r.host.exists() { -ENOTDIR } else { -ENOENT };
    }
    fs.cwd = r.guest;
    0
}

pub fn chdir(path: u64) -> i64 {
    let path = match guest_str(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    with(|fs| match fs.target(AT_FDCWD, &path, true) {
        Ok(Target::File(r)) => set_cwd(fs, r),
        Ok(_) => -ENOENT,
        Err(e) => -e,
    })
}

pub fn fchdir(fd: i32) -> i64 {
    with(|fs| {
        let Some(g) = fs.paths.get(&fd).cloned() else {
            return -EBADF;
        };
        match fs.root.resolve("/", &g, true) {
            Ok(r) => set_cwd(fs, r),
            Err(e) => -e,
        }
    })
}

/// Resolves a path whose last component is created or removed.
fn host_of(dirfd: i32, path: u64) -> Result<std::path::PathBuf, i64> {
    let path = guest_str(path)?;
    with(|fs| match fs.target(dirfd, &path, false)? {
        Target::File(r) => Ok(r.host),
        _ => Err(EPERM),
    })
}

pub fn mkdirat(dirfd: i32, path: u64, mode: u64) -> i64 {
    match host_of(dirfd, path) {
        // SAFETY: a plain mkdir of a host path.
        Ok(h) => ret(unsafe { libc::mkdir(cstr(&h).as_ptr(), mode as libc::mode_t) }.into()),
        Err(e) => -e,
    }
}

pub fn unlinkat(dirfd: i32, path: u64, flags: u64) -> i64 {
    match host_of(dirfd, path) {
        // SAFETY: a plain unlink or rmdir of a host path.
        Ok(h) => ret(unsafe {
            if flags & AT_REMOVEDIR != 0 {
                libc::rmdir(cstr(&h).as_ptr())
            } else {
                libc::unlink(cstr(&h).as_ptr())
            }
        }
        .into()),
        Err(e) => -e,
    }
}

pub fn renameat2(olddir: i32, old: u64, newdir: i32, new: u64, flags: u64) -> i64 {
    if flags != 0 {
        return -EINVAL;
    }
    match (host_of(olddir, old), host_of(newdir, new)) {
        // SAFETY: a plain rename of host paths.
        (Ok(a), Ok(b)) => ret(unsafe { libc::rename(cstr(&a).as_ptr(), cstr(&b).as_ptr()) }.into()),
        (Err(e), _) | (_, Err(e)) => -e,
    }
}

pub fn symlinkat(target: u64, dirfd: i32, path: u64) -> i64 {
    let target = match guest_str(target) {
        Ok(t) => t,
        Err(e) => return -e,
    };
    match host_of(dirfd, path) {
        // SAFETY: the link text is the guest's own, resolved later in the root.
        Ok(h) => ret(unsafe {
            libc::symlink(
                CString::new(target).unwrap_or_default().as_ptr(),
                cstr(&h).as_ptr(),
            )
        }
        .into()),
        Err(e) => -e,
    }
}

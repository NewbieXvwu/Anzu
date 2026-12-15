// SPDX-License-Identifier: GPL-3.0-or-later
//! File system calls. Paths resolve through [`crate::vfs::Root`]; each
//! open file remembers its guest path ([`super::files`]), for `*at` calls,
//! `fchdir` and `/proc/self/fd`. `/proc/self` and `/proc/thread-self` are
//! synthetic: `exe`, `fd` and `attr/current`, the SELinux context.
//! `/dev/kmsg` opened for writing is the runtime's standard error,
//! `/proc/sys/kernel/random/boot_id` a UUID made for the run,
//! `/sys/fs/selinux` a permissive selinuxfs and `/dev/__properties__` the
//! system properties ([`super::props`]).

use std::ffi::CString;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirEntryExt, FileTypeExt};
use std::path::Path;

use anzu_abi::errno::*;

use anzu_binder::device::DEFAULT_SECURITY_CONTEXT;

use super::files::{self, guest};
use super::syscall::{errno, linux_stat, ret};
use crate::vfs::{Resolved, Root};

const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_REMOVEDIR: u64 = 0x200;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_STAT_FLAGS: u64 = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT;

/// A directory's entries, read once, and the position in them.
pub(super) struct Dir {
    entries: Vec<(u64, u8, Vec<u8>)>,
    pos: usize,
}

/// A process's view of the file system: its root, working directory and
/// program.
#[derive(Clone)]
pub(super) struct Fs {
    root: Root,
    cwd: String,
    exe: String,
}

/// Makes `root` the guest's file system; `exe` is the program's guest path
/// and `cwd` its working directory.
pub fn init(root: Root, exe: String, cwd: String) {
    *super::task::process().fs.lock().unwrap() = Some(Fs { root, cwd, exe });
}

/// Makes `exe` the program `/proc/self/exe` names, after `execve`.
pub fn set_exe(exe: String) {
    with(|fs| fs.exe = exe);
}

/// The guest path `fd` was opened at, if it has one.
pub fn guest_path(fd: i32) -> Option<String> {
    files::get(fd).ok()?.path.clone()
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

fn with<R>(f: impl FnOnce(&mut Fs) -> R) -> R {
    let mut g = super::task::process().fs.lock().unwrap();
    let fs = g.get_or_insert_with(|| Fs {
        root: Root::new("/", None),
        cwd: "/".to_owned(),
        exe: String::new(),
    });
    f(fs)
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
    /// A synthetic read-only file and what it holds.
    Text(Vec<u8>),
    /// A binder device file.
    Device,
    /// A DRM character device node (`/dev/dri/card0`, `/dev/dri/renderD128`),
    /// identified by its minor number.
    Drm(u32),
    /// A synthetic directory with its resolved canonical guest path and child
    /// entries (`/dev/dri`, `/sys/...`).
    SysDir {
        path: String,
        entries: Vec<(&'static str, u8)>,
    },
    /// A file of `/dev/__properties__` ([`super::props`]), by name.
    Prop(&'static str),
}

/// Where libselinux looks for selinuxfs.
const SELINUXFS: &str = "/sys/fs/selinux";
/// `SELINUX_MAGIC`, selinuxfs's `f_type`.
const SELINUX_MAGIC: u64 = 0xf97c_ff8c;

/// A permissive selinuxfs, enough for libselinux to see SELinux on and
/// allow everything: `status` (`struct selinux_kernel_status`: version 1,
/// not enforcing), `enforce` and `deny_unknown`, so that every class is
/// unknown and allowed.
fn selinuxfs(rest: &str) -> Result<Target, i64> {
    match rest {
        "" => Ok(Target::Dir),
        "/status" => Ok(Target::Text(
            [1u32, 0, 0, 0, 0]
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect(),
        )),
        "/enforce" | "/deny_unknown" => Ok(Target::Text(b"0".to_vec())),
        _ => Err(ENOENT),
    }
}

/// This run's `/proc/sys/kernel/random/boot_id`, a random UUID.
fn boot_id() -> Vec<u8> {
    static ID: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        let mut b = [0u8; 16];
        // SAFETY: b has room for 16 bytes.
        unsafe { libc::arc4random_buf(b.as_mut_ptr().cast(), b.len()) };
        b[6] = b[6] & 0x0f | 0x40;
        b[8] = b[8] & 0x3f | 0x80;
        let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}\n",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
        .into_bytes()
    })
    .clone()
}

impl Fs {
    fn base(&self, dirfd: i32, path: &str) -> Result<String, i64> {
        if path.starts_with('/') || dirfd == AT_FDCWD {
            return Ok(self.cwd.clone());
        }
        files::get(dirfd)?.path.clone().ok_or(ENOTDIR)
    }

    fn target(&self, dirfd: i32, path: &str, follow: bool) -> Result<Target, i64> {
        let base = self.base(dirfd, path)?;
        // /proc/self is synthetic: its paths are matched lexically.
        let g = crate::vfs::normalize(&base, path);
        if super::binder::is_device(&g) {
            return Ok(Target::Device);
        }
        if let Some(minor) = super::drm::minor_of(&g) {
            return Ok(Target::Drm(minor));
        }
        // Synthetic sysfs and `/dev/dri` resolve intermediate symlinks before
        // collapsing `..` (matching Linux `path_lookupat`), keeping
        // `/sys/fs/selinux` handled below.
        if !g.starts_with(SELINUXFS) {
            let raw = if path.starts_with('/') {
                path.to_owned()
            } else if base == "/" {
                format!("/{path}")
            } else {
                format!("{base}/{path}")
            };
            if let Some((resolved, entry)) = crate::sysfs::lookup_resolved(&raw, follow) {
                return Ok(match entry {
                    crate::sysfs::Entry::Dir(entries) => Target::SysDir {
                        path: resolved,
                        entries,
                    },
                    crate::sysfs::Entry::Link(target) => Target::Link(target),
                    crate::sysfs::Entry::Text(bytes) => Target::Text(bytes),
                });
            }
        }
        match super::props::lookup(&g) {
            Some(Some(name)) => return Ok(Target::Prop(name)),
            Some(None) => return Ok(Target::Dir),
            None => {}
        }
        if g == "/proc/cpuinfo" {
            return Ok(Target::Text(super::cpu().cpuinfo().as_bytes().to_vec()));
        }
        if g == "/proc/sys/kernel/random/boot_id" {
            return Ok(Target::Text(boot_id()));
        }
        if let Some(rest) = g.strip_prefix(SELINUXFS) {
            return selinuxfs(rest);
        }
        let pid = super::task::process().pid();
        let mut stat_id = pid;
        let proc_name = g
            .strip_prefix("/proc/")
            .map(|part| part.split_at(part.find('/').unwrap_or(part.len())));
        // A slash after the alias requires its directory even for lstat.
        let nofollow = !follow && !path.ends_with('/') && !path.ends_with("/.");
        let pid_name = pid.to_string();
        let rest = match proc_name {
            Some(("thread-self", suffix)) => {
                stat_id = super::task::current().map_or(pid, |task| task.tid());
                if suffix.is_empty() && nofollow {
                    return Ok(Target::Link(format!("{pid}/task/{stat_id}")));
                }
                Some(suffix)
            }
            Some((name, suffix)) if name == "self" || name == pid_name => {
                if name == "self" && suffix.is_empty() && nofollow {
                    return Ok(Target::Link(pid_name));
                }
                if suffix == "/task" {
                    return Ok(Target::Dir);
                }
                if let Some(entry) = suffix.strip_prefix("/task/") {
                    let (id, tail) = entry.split_at(entry.find('/').unwrap_or(entry.len()));
                    let tid = id.parse::<i32>().map_err(|_| ENOENT)?;
                    // Keep the task table locked only for the membership check.
                    if tid <= 0
                        || id.starts_with(['+', '0'])
                        || super::task::with_task(Some(pid), tid, |_| ()).is_none()
                    {
                        return Err(ENOENT);
                    }
                    stat_id = tid;
                    Some(tail)
                } else {
                    Some(suffix)
                }
            }
            _ => None,
        };
        match rest {
            Some("") | Some("/fd") | Some("/attr") => return Ok(Target::Dir),
            Some("/attr/current") => {
                // No SELinux: every process has the context binder reports.
                let mut c = DEFAULT_SECURITY_CONTEXT.as_bytes().to_vec();
                c.push(0);
                return Ok(Target::Text(c));
            }
            Some("/maps") => {
                let maps = super::task::process().maps.lock().unwrap().proc_maps();
                return Ok(Target::Text(maps.into_bytes()));
            }
            Some("/cmdline") => {
                let exec = super::task::process().exec.lock().unwrap();
                return Ok(Target::Text(exec.cmdline.clone()));
            }
            Some("/comm") => return Ok(Target::Text(format!("{}\n", self.comm()).into_bytes())),
            Some("/stat") => return Ok(Target::Text(self.stat(stat_id).into_bytes())),
            Some("/exe") => {
                return if follow {
                    self.root.resolve("/", &self.exe, true).map(Target::File)
                } else {
                    Ok(Target::Link(self.exe.clone()))
                };
            }
            Some(fd) if fd.starts_with("/fd/") => {
                let n: i32 = fd[4..].parse().map_err(|_| ENOENT)?;
                let p = files::get(n)
                    .ok()
                    .and_then(|f| f.path.clone())
                    .ok_or(ENOENT)?;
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

impl Fs {
    /// The program's name as Linux keeps it: the last part of its path,
    /// at most 15 bytes.
    fn comm(&self) -> String {
        let name = self.exe.rsplit('/').next().unwrap_or_default();
        let mut end = name.len().min(15);
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        name[..end].to_string()
    }

    /// The process or selected task's stat record.
    fn stat(&self, stat_id: i32) -> String {
        let p = super::task::process();
        let maps = p.maps.lock().unwrap();
        crate::procfs::stat(&crate::procfs::Stat {
            pid: stat_id,
            comm: self.comm(),
            ppid: p.ppid.load(std::sync::atomic::Ordering::Relaxed),
            pgrp: p.pid(),
            session: p.pid(),
            num_threads: p.thread_count() as i64,
            vsize: maps.iter().map(|(s, r)| r.end - s).sum(),
            startstack: p.exec.lock().unwrap().start_stack,
            ..Default::default()
        })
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
    let path = match guest::path(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    let Some(f) = open_flags(flags) else {
        return -EOPNOTSUPP;
    };
    if path.starts_with('/') && super::binder::is_device(&path) {
        return super::binder::open(&path, f);
    }
    if path == "/dev/kmsg" {
        // The kernel log, written to, is the runtime's standard error.
        if f & libc::O_ACCMODE != libc::O_WRONLY {
            return -EACCES;
        }
        // SAFETY: a duplicate of the runtime's own standard error.
        let fd = unsafe { libc::fcntl(2, libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return errno();
        }
        return files::install_host(fd, Some(path), f & libc::O_CLOEXEC != 0);
    }
    with(|fs| {
        let follow = f & libc::O_NOFOLLOW == 0;
        let r = match fs.target(dirfd, &path, follow) {
            Ok(Target::File(r)) => r,
            Ok(Target::Link(_)) => return -ELOOP,
            Ok(Target::Dir) => return -EACCES,
            Ok(Target::SysDir {
                path: resolved,
                entries,
            }) => {
                return open_synthetic_dir(&resolved, &entries, f);
            }
            Ok(Target::Text(t)) => return open_text(&t, f),
            Ok(Target::Device) => return super::binder::open(&path, f),
            Ok(Target::Drm(_)) => {
                let g = fs
                    .base(dirfd, &path)
                    .map(|b| crate::vfs::normalize(&b, &path))
                    .unwrap_or_else(|_| path.clone());
                return super::drm::open(&g, f);
            }
            Ok(Target::Prop(name)) => {
                return super::props::open(name, f);
            }
            Err(e) => return -e,
        };
        let host = f & !libc::O_CLOEXEC | libc::O_CLOEXEC;
        // SAFETY: a plain open of a host path.
        let fd = unsafe { libc::open(cstr(&r.host).as_ptr(), host, mode as libc::c_uint) };
        if fd < 0 {
            return errno();
        }
        files::install_host(fd, Some(r.guest), f & libc::O_CLOEXEC != 0)
    })
}

/// A synthetic file as an unlinked copy of its text, which can be read,
/// seeked and mapped.
fn open_text(text: &[u8], f: i32) -> i64 {
    if f & libc::O_ACCMODE != libc::O_RDONLY {
        return -EACCES;
    }
    let mut name = std::env::temp_dir()
        .join("anzu-proc-XXXXXX")
        .into_os_string()
        .into_vec();
    name.push(0);
    // SAFETY: name is a writable NUL-terminated template.
    let fd = unsafe { libc::mkstemp(name.as_mut_ptr().cast()) };
    if fd < 0 {
        return errno();
    }
    // SAFETY: the file just made, and a write of text into it.
    let ok = unsafe {
        libc::unlink(name.as_ptr().cast());
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::write(fd, text.as_ptr().cast(), text.len()) == text.len() as isize
            && libc::lseek(fd, 0, libc::SEEK_SET) == 0
    };
    if !ok {
        // SAFETY: the descriptor nobody else has.
        unsafe { libc::close(fd) };
        return -EIO;
    }
    files::install_host(fd, None, f & libc::O_CLOEXEC != 0)
}

/// Opens a synthetic directory (`/dev/dri`, `/sys/...`) so `opendir`/`readdir`
/// and `fstat` work on it.
fn open_synthetic_dir(guest: &str, children: &[(&'static str, u8)], f: i32) -> i64 {
    if f & libc::O_ACCMODE != libc::O_RDONLY {
        return -EISDIR;
    }
    // SAFETY: a plain open of `/dev/null` as the placeholder host handle.
    let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return errno();
    }
    let mut entries = vec![(1, 4, b".".to_vec()), (1, 4, b"..".to_vec())];
    for (idx, (name, dt)) in children.iter().enumerate() {
        entries.push(((idx + 2) as u64, *dt, name.as_bytes().to_vec()));
    }
    // SAFETY: `fd` is the descriptor just opened above.
    let mut file = files::File::new(
        unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
        Some(guest.to_owned()),
    );
    file.synthetic_dir = true;
    *file.dir.lock().unwrap() = Some(Dir { entries, pos: 0 });
    files::install(file, f & libc::O_CLOEXEC != 0)
}

pub fn dup3(old: i32, new: i32, flags: u64) -> i64 {
    const O_CLOEXEC: u64 = 0o2000000;
    if old == new || flags & !O_CLOEXEC != 0 {
        return -EINVAL;
    }
    files::dup3(old, new, flags & O_CLOEXEC != 0)
}

pub fn pipe2(fds: u64, flags: u64) -> i64 {
    const O_NONBLOCK: u64 = 0o4000;
    const O_CLOEXEC: u64 = 0o2000000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return -EINVAL;
    }
    let mut h = [0i32; 2];
    // SAFETY: h has room for two descriptors.
    if unsafe { libc::pipe(h.as_mut_ptr()) } < 0 {
        return errno();
    }
    if flags & O_NONBLOCK != 0 {
        for fd in h {
            // SAFETY: a fresh descriptor.
            unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
        }
    }
    let cloexec = flags & O_CLOEXEC != 0;
    let r = files::install_host(h[0], None, cloexec);
    if r < 0 {
        // SAFETY: the write end nobody else has.
        unsafe { libc::close(h[1]) };
        return r;
    }
    let w = files::install_host(h[1], None, cloexec);
    if w < 0 {
        files::close(r as i32);
        return w;
    }
    let mut pair = [0; 8];
    pair[..4].copy_from_slice(&(r as i32).to_le_bytes());
    pair[4..].copy_from_slice(&(w as i32).to_le_bytes());
    if guest::write(fds, &pair) != pair.len() {
        files::close(r as i32);
        files::close(w as i32);
        return -EFAULT;
    }
    0
}

pub fn newfstatat(dirfd: i32, path: u64, buf: u64, flags: u64) -> i64 {
    if flags & !AT_STAT_FLAGS != 0 {
        return -EINVAL;
    }
    stat_at(dirfd, path, buf, flags, linux_stat)
}

pub fn statx(dirfd: i32, path: u64, flags: u64, mask: u64, buf: u64) -> i64 {
    const AT_STATX_SYNC_TYPE: u64 = 0x6000;
    if flags & !(AT_STAT_FLAGS | AT_STATX_SYNC_TYPE) != 0
        || flags & AT_STATX_SYNC_TYPE == AT_STATX_SYNC_TYPE
        || mask & 0x80000000 != 0
    {
        return -EINVAL;
    }
    stat_at(dirfd, path, buf, flags, linux_statx)
}

// bionic libc/kernel/uapi/linux/stat.h: struct statx, STATX_BASIC_STATS.
fn linux_statx(s: &libc::stat, buf: u64) -> i64 {
    let mut b = [0u8; 256];
    let mut put = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    put(0, &0x7ffu32.to_le_bytes());
    put(4, &s.st_blksize.to_le_bytes());
    put(16, &u32::from(s.st_nlink).to_le_bytes());
    if !super::props::owns(s) {
        put(20, &s.st_uid.to_le_bytes());
        put(24, &s.st_gid.to_le_bytes());
    }
    put(28, &s.st_mode.to_le_bytes());
    put(32, &s.st_ino.to_le_bytes());
    put(40, &s.st_size.to_le_bytes());
    put(48, &s.st_blocks.to_le_bytes());
    for (at, sec, ns) in [
        (64, s.st_atime, s.st_atime_nsec),
        (96, s.st_ctime, s.st_ctime_nsec),
        (112, s.st_mtime, s.st_mtime_nsec),
    ] {
        put(at, &sec.to_le_bytes());
        put(at + 8, &(ns as u32).to_le_bytes());
    }
    for (at, dev) in [(128, s.st_rdev), (136, s.st_dev)] {
        put(at, &((dev as u32) >> 24).to_le_bytes());
        put(at + 4, &(dev & 0xffffff).to_le_bytes());
    }
    guest::output(buf, &b, 0)
}

/// Fills `s` for an open guest [`files::File`], handling synthetic DRM devices
/// and directories in addition to host-backed descriptors.
pub(super) fn fstat_file(file: &files::File, s: &mut libc::stat) -> i64 {
    if let Some(drm) = &file.drm {
        super::drm::stat(drm, s);
        return 0;
    }
    if file.synthetic_dir {
        s.st_mode = libc::S_IFDIR | 0o555;
        s.st_nlink = 2;
        return 0;
    }
    // SAFETY: `s` is a valid out-buffer.
    ret(unsafe { libc::fstat(file.fd(), s) }.into())
}

fn stat_at(dirfd: i32, path: u64, buf: u64, flags: u64, emit: fn(&libc::stat, u64) -> i64) -> i64 {
    let path = match guest::path(path) {
        Ok(p) if p.is_empty() && flags & AT_EMPTY_PATH == 0 => return -ENOENT,
        // AT_FDCWD names the guest working directory, not a table entry.
        Ok(p) if p.is_empty() && dirfd == AT_FDCWD => ".".to_owned(),
        Ok(p) => p,
        Err(e) => return -e,
    };
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    if path.is_empty() {
        let file = match files::get(dirfd) {
            Ok(f) => f,
            Err(e) => return -e,
        };
        let r = fstat_file(&file, &mut s);
        return if r == 0 { emit(&s, buf) } else { r };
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
        Ok(Target::Dir) | Ok(Target::SysDir { .. }) => {
            s.st_mode = libc::S_IFDIR | 0o555;
            s.st_nlink = 2;
            0
        }
        Ok(Target::Text(_)) => {
            // As on Linux, a /proc file has size 0.
            s.st_mode = libc::S_IFREG | 0o444;
            s.st_nlink = 1;
            0
        }
        Ok(Target::Device) => {
            s.st_mode = libc::S_IFCHR | 0o666;
            s.st_nlink = 1;
            0
        }
        Ok(Target::Drm(minor)) => {
            super::drm::stat_minor(minor, &mut s);
            0
        }
        Ok(Target::Prop(name)) => super::props::stat(name, &mut s),
        Err(e) => -e,
    });
    if r == 0 { emit(&s, buf) } else { r }
}

pub fn faccessat(dirfd: i32, path: u64, mode: u64, flags: u64) -> i64 {
    let path = match guest::path(path) {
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
    let path = match guest::path(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    if size == 0 || size > i32::MAX as u64 {
        return -EINVAL;
    }
    let target = with(|fs| match fs.target(dirfd, &path, false) {
        Ok(Target::Link(t)) => Ok(t.into_bytes()),
        Ok(Target::Dir)
        | Ok(Target::SysDir { .. })
        | Ok(Target::Text(_))
        | Ok(Target::Device)
        | Ok(Target::Drm(_))
        | Ok(Target::Prop(_)) => Err(EINVAL),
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
            guest::output(buf, &t[..n], n as i64)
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
    let file = match files::get(fd) {
        Ok(f) => f,
        Err(e) => return -e,
    };
    let mut dir = file.dir.lock().unwrap();
    if dir.is_none() {
        let Some(guest) = &file.path else {
            return -ENOTDIR;
        };
        let host = with(|fs| fs.root.host_path(guest));
        let rd = match std::fs::read_dir(&host) {
            Ok(rd) => rd,
            Err(_) => return -ENOTDIR,
        };
        let mut entries = vec![(0, 4, b".".to_vec()), (0, 4, b"..".to_vec())];
        for e in rd.flatten() {
            let t = e.file_type().map(dtype).unwrap_or(0);
            entries.push((e.ino(), t, e.file_name().as_bytes().to_vec()));
        }
        *dir = Some(Dir { entries, pos: 0 });
    }
    let dir = dir.as_mut().unwrap();
    let mut out = Vec::new();
    let mut done = 0;
    while let Some((ino, t, name)) = dir.entries.get(dir.pos) {
        // struct linux_dirent64: ino, off, reclen, type, name, padding
        let reclen = (19 + name.len() + 1).next_multiple_of(8);
        if done + reclen > count as usize {
            break;
        }
        out.clear();
        out.extend_from_slice(&ino.to_le_bytes());
        out.extend_from_slice(&((dir.pos + 1) as i64).to_le_bytes());
        out.extend_from_slice(&(reclen as u16).to_le_bytes());
        out.push(*t);
        out.extend_from_slice(name);
        out.resize(reclen, 0);
        if guest::write(buf.saturating_add(done as u64), &out) != reclen {
            return if done == 0 { -EFAULT } else { done as i64 };
        }
        done += reclen;
        dir.pos += 1;
    }
    if done == 0 && dir.pos < dir.entries.len() {
        return -EINVAL;
    }
    done as i64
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
    let file = match files::get(fd) {
        Ok(f) => f,
        Err(e) => return -e,
    };
    if let Some(d) = file.dir.lock().unwrap().as_mut()
        && w == libc::SEEK_SET
    {
        d.pos = off as usize;
        return off as i64;
    }
    // SAFETY: a plain lseek.
    ret(unsafe { libc::lseek(file.fd(), off as libc::off_t, w) })
}

fn linux_statfs(s: &libc::statfs, out: u64, magic: u64) -> i64 {
    // asm-generic struct statfs with 64-bit words: 120 bytes.
    let mut b = [0u8; 120];
    let words: [u64; 7] = [
        magic,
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
    guest::output(out, &b, 0)
}

const EXT4_SUPER_MAGIC: u64 = 0xef53;

pub fn fstatfs(fd: i32, buf: u64) -> i64 {
    let file = match files::get(fd) {
        Ok(f) => f,
        Err(e) => return -e,
    };
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: s is a valid out-buffer.
    let r = ret(unsafe { libc::fstatfs(file.fd(), &mut s) }.into());
    if r == 0 {
        linux_statfs(&s, buf, EXT4_SUPER_MAGIC)
    } else {
        r
    }
}

pub fn statfs(path: u64, buf: u64) -> i64 {
    let path = match guest::path(path) {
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
    if r != 0 {
        return r;
    }
    let g = with(|fs| crate::vfs::normalize(&fs.cwd, &path));
    let magic = if g == SELINUXFS || g.starts_with("/sys/fs/selinux/") {
        SELINUX_MAGIC
    } else {
        EXT4_SUPER_MAGIC
    };
    linux_statfs(&s, buf, magic)
}

pub fn getcwd(buf: u64, size: u64) -> i64 {
    let cwd = with(|fs| fs.cwd.clone());
    let n = cwd.len() + 1;
    if (size as usize) < n {
        return -ERANGE;
    }
    let mut bytes = cwd.into_bytes();
    bytes.push(0);
    guest::output(buf, &bytes, n as i64)
}

fn set_cwd(fs: &mut Fs, r: Resolved) -> i64 {
    if !r.host.is_dir() {
        return if r.host.exists() { -ENOTDIR } else { -ENOENT };
    }
    fs.cwd = r.guest;
    0
}

pub fn chdir(path: u64) -> i64 {
    let path = match guest::path(path) {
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
    let g = match files::get(fd) {
        Ok(f) => match &f.path {
            Some(p) => p.clone(),
            None => return -ENOTDIR,
        },
        Err(e) => return -e,
    };
    with(|fs| match fs.root.resolve("/", &g, true) {
        Ok(r) => set_cwd(fs, r),
        Err(e) => -e,
    })
}

/// Resolves a path whose last component is created or removed.
fn host_of(dirfd: i32, path: u64) -> Result<std::path::PathBuf, i64> {
    let path = guest::path(path)?;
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
    let target = match guest::path(target) {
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

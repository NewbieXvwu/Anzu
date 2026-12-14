// SPDX-License-Identifier: GPL-3.0-or-later
//! The guest's `/dev/__properties__`, which bionic maps to read system
//! properties. The runtime builds it at start from the guest root's
//! `property_contexts` and `build.prop` files ([`anzu_props`]), as `init`
//! would, and owns it for the run.
//!
//! Each file is an unlinked host file. The runtime keeps a read-write
//! shared mapping of every area, through which values change; each guest
//! `open` duplicates one read-only descriptor of the file, so every guest
//! mapping sees the same pages. The files stat as root's, mode 0444, which
//! bionic checks before it trusts them. All opens of one file share its
//! offset, which only matters to a guest that `read`s it; bionic maps it.
//!
//! A guest sets a property through `init`'s socket,
//! `/dev/socket/property_service` ([`super::propsock`]), and the runtime
//! answers as `init` does ([`anzu_props::service`]). Readers wait on a
//! serial word with a shared futex; such a futex in one of these files is
//! keyed by the word in the runtime's own mapping ([`futex_addr`]), which
//! the runtime wakes after a change.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU32;

use anzu_abi::errno::*;
use anzu_props::service::{
    Caller, ERROR_HANDLE_CONTROL_MESSAGE, ERROR_SET_FAILED, Handler, Persist, Step, reply,
    serve as serve_with,
};
use anzu_props::{INFO_FILE, Properties, area::AREA_SIZE};

use crate::mm::Backing;

use super::files;
use super::syscall::errno;

/// Where bionic looks for the files.
pub const DIR: &str = "/dev/__properties__";

struct Store {
    props: Properties,
    /// A read-only descriptor of each file, by name.
    files: BTreeMap<String, OwnedFd>,
    /// Each file's host device and inode, to know it in a `stat`.
    ids: Vec<(u64, u64)>,
    /// Where the runtime maps each area, by host device and inode.
    bases: BTreeMap<(u64, u64), u64>,
}

static STORE: OnceLock<Store> = OnceLock::new();

/// Builds the files for the guest root `root`. A root without
/// `system/etc/selinux/plat_property_contexts` gets none.
pub fn init(root: &Path) -> Result<(), String> {
    if anzu_props::root::read(root, anzu_props::contexts::FILES[0]).is_err() {
        return Ok(());
    }
    let fail = |e: std::io::Error| format!("{DIR}: {e}");
    let (mut props, _skipped) = Properties::from_root(root).map_err(fail)?;
    // bionic then uses the current request form.
    anzu_props::service::announce(&props).map_err(|e| format!("{DIR}: {e}"))?;
    let mut files = BTreeMap::new();
    let mut bases = BTreeMap::new();
    props
        .share(|name, bytes| {
            let (fd, words) = make(bytes, true)?;
            let words = words.expect("a mapped area");
            bases.insert(id(&fd), words.as_ptr() as u64);
            files.insert(name.to_owned(), fd);
            Ok(words)
        })
        .map_err(fail)?;
    let (fd, _) = make(props.info(), false).map_err(fail)?;
    files.insert(INFO_FILE.to_owned(), fd);
    let ids = files.values().map(id).collect();
    STORE
        .set(Store {
            props,
            files,
            ids,
            bases,
        })
        .map_err(|_| format!("{DIR}: built twice"))
}

/// A file's host device and inode.
fn id(fd: &OwnedFd) -> (u64, u64) {
    // SAFETY: an fstat of a descriptor this module owns.
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    unsafe { libc::fstat(fd.as_raw_fd(), &mut s) };
    (s.st_dev as u64, s.st_ino)
}

/// An unlinked host file holding `bytes`, then zeros up to an area's size
/// when `area` is set, and read-only to everyone; its read-only descriptor,
/// and for an area a read-write shared mapping of it.
fn make(bytes: &[u8], area: bool) -> std::io::Result<(OwnedFd, Option<&'static [AtomicU32]>)> {
    let mut name = std::env::temp_dir()
        .join("anzu-prop-XXXXXX")
        .into_os_string()
        .into_vec();
    name.push(0);
    // SAFETY: name is a writable NUL-terminated template.
    let rw = unsafe { libc::mkstemp(name.as_mut_ptr().cast()) };
    if rw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the descriptor mkstemp just gave, owned from here.
    let rw = unsafe { std::fs::File::from_raw_fd(rw) };
    // SAFETY: a plain open and unlink of the file just made.
    let ro = unsafe {
        let ro = libc::open(name.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC);
        libc::unlink(name.as_ptr().cast());
        ro
    };
    if ro < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the descriptor open just gave.
    let ro = unsafe { OwnedFd::from_raw_fd(ro) };
    // Areas are mostly zero: only the used part is written, and the rest
    // stays a hole.
    let used = bytes.len() - bytes.iter().rev().take_while(|&&b| b == 0).count();
    (&rw).write_all(&bytes[..used])?;
    let size = if area { AREA_SIZE } else { bytes.len() };
    rw.set_len(size as u64)?;
    // SAFETY: fchmod of the file this function owns.
    if unsafe { libc::fchmod(rw.as_raw_fd(), 0o444) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if !area {
        return Ok((ro, None));
    }
    // SAFETY: a new shared mapping of the whole file, which lives for the
    // rest of the run.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            AREA_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            rw.as_raw_fd(),
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: AREA_SIZE mapped, aligned bytes no one else writes; the
    // mapping is never unmapped.
    let words = unsafe { std::slice::from_raw_parts(p as *const AtomicU32, AREA_SIZE / 4) };
    Ok((ro, Some(words)))
}

/// Whether the guest path `path` is the directory itself, or one of its
/// files (`Some(Some(name))`).
pub(super) fn lookup(path: &str) -> Option<Option<&'static str>> {
    let store = STORE.get()?;
    let rest = path.strip_prefix(DIR)?;
    if rest.is_empty() || rest == "/" {
        return Some(None);
    }
    let name = rest.strip_prefix('/')?;
    let (name, _) = store.files.get_key_value(name)?;
    Some(Some(name.as_str()))
}

/// A new descriptor of the file `name` (from [`lookup`]) for the guest.
pub(super) fn open(name: &str, flags: i32) -> i64 {
    if flags & libc::O_ACCMODE != libc::O_RDONLY {
        return -EACCES;
    }
    let Some(fd) = STORE.get().and_then(|s| s.files.get(name)) else {
        return -ENOENT;
    };
    // SAFETY: a duplicate of a descriptor this module owns.
    let fd = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return errno();
    }
    files::install_host(
        fd,
        Some(format!("{DIR}/{name}")),
        flags & libc::O_CLOEXEC != 0,
    )
}

/// The host `stat` of the file `name`, for a `stat` by path.
pub(super) fn stat(name: &str, s: &mut libc::stat) -> i64 {
    let Some(fd) = STORE.get().and_then(|s| s.files.get(name)) else {
        return -ENOENT;
    };
    // SAFETY: s is a valid out-buffer.
    super::syscall::ret(unsafe { libc::fstat(fd.as_raw_fd(), s) }.into())
}

/// Whether a host `stat` is of one of these files, which the guest sees
/// as root's.
pub(super) fn owns(s: &libc::stat) -> bool {
    STORE
        .get()
        .is_some_and(|store| store.ids.contains(&(s.st_dev as u64, s.st_ino)))
}

/// Whether there is a property service to connect to.
pub(super) fn serving() -> bool {
    STORE.get().is_some()
}

/// Answers the bytes a guest wrote to the property service so far, as
/// [`anzu_props::service::serve`] does, for the calling process.
pub(super) fn serve(bytes: &[u8], eof: bool) -> Step {
    let Some(store) = STORE.get() else {
        return Step::Answer(Some(reply(ERROR_SET_FAILED)));
    };
    let caller = super::ids::with(|c| Caller {
        pid: super::task::process().pid(),
        uid: c.euid,
        gid: c.egid,
        context: None,
    });
    serve_with(
        &store.props,
        &mut Init,
        &mut NoPersist,
        &caller,
        bytes,
        eof,
        &mut |word| super::futex::wake_all(word),
    )
}

/// What `init` itself would do with a request: SELinux allows everything,
/// as the runtime's selinuxfs says, and there are no services to control.
struct Init;

impl Handler for Init {
    fn allow(&mut self, _: &Caller, _: &str, _: Option<&str>) -> bool {
        true
    }

    fn control(&mut self, _: &Caller, _: &str, _: &str) -> u32 {
        ERROR_HANDLE_CONTROL_MESSAGE
    }
}

/// `persist.` values last only for the run, until the runtime has a
/// place to keep them.
struct NoPersist;

impl Persist for NoPersist {
    fn write(&mut self, _: &str, _: &str) {}
}

/// The address a shared futex at guest address `addr` is keyed by: the
/// same word in the runtime's own mapping when `addr` lies in a guest
/// mapping of a property area, so that every mapping's waiters and the
/// runtime's wake meet; `addr` otherwise.
pub(super) fn futex_addr(addr: u64) -> u64 {
    let Some(store) = STORE.get() else {
        return addr;
    };
    let maps = super::vm::maps();
    let Some((start, region)) = maps.find(addr) else {
        return addr;
    };
    match &region.backing {
        Backing::File {
            dev, inode, offset, ..
        } if region.shared => {
            let at = offset + (addr - start);
            match store.bases.get(&(*dev, *inode)) {
                Some(base) if at < AREA_SIZE as u64 => base + at,
                _ => addr,
            }
        }
        _ => addr,
    }
}

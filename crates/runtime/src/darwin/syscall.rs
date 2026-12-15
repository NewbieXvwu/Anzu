// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux system calls answered with Darwin ones. Guest pointers are host
//! pointers and, until the runtime has its own file table, guest file
//! descriptors are host ones. Signal calls and `clone`, which need the
//! guest's registers, are answered in `signal.rs` before these.

use std::sync::atomic::{AtomicBool, Ordering};

use anzu_abi::errno::*;
use anzu_abi::nr;

use super::files::guest;
use super::{files, fs, vm};
use crate::errno::from_darwin;

static STRACE: AtomicBool = AtomicBool::new(false);

/// Logs every system call to stderr when set (`ANZU_STRACE=1`).
pub fn set_strace(on: bool) {
    STRACE.store(on, Ordering::Relaxed);
}

pub(super) fn strace() -> bool {
    STRACE.load(Ordering::Relaxed)
}

pub(super) fn errno() -> i64 {
    -from_darwin(std::io::Error::last_os_error().raw_os_error().unwrap_or(5))
}

/// A Darwin call's result as a Linux one: `-1` becomes `-errno`.
pub(super) fn ret(r: i64) -> i64 {
    if r == -1 { errno() } else { r }
}

// Linux mmap flags (asm-generic/mman-common.h, linux/mman.h).
const LINUX_MAP_SHARED: u64 = 0x01;
const LINUX_MAP_PRIVATE: u64 = 0x02;
const LINUX_MAP_FIXED: u64 = 0x10;
const LINUX_MAP_ANONYMOUS: u64 = 0x20;
const LINUX_MAP_NORESERVE: u64 = 0x4000;
const LINUX_MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
// Accepted and ignored: GROWSDOWN, DENYWRITE, EXECUTABLE, LOCKED,
// POPULATE, NONBLOCK, STACK.
const LINUX_MAP_IGNORED: u64 = 0x100 | 0x800 | 0x1000 | 0x2000 | 0x8000 | 0x1_0000 | 0x2_0000;

// PROT_BTI and PROT_MTE (asm-arm64/asm/mman.h): Darwin has neither, and
// Apple CPUs do not enforce BTI for user code.
const PROT_ARM64_ONLY: u64 = 0x10 | 0x20;

fn mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, off: u64) -> i64 {
    let mut maps = vm::maps();
    let r = place(addr, len, prot, flags, fd, off);
    if r >= 0 {
        let shared = flags & LINUX_MAP_SHARED != 0;
        let file = (flags & LINUX_MAP_ANONYMOUS == 0)
            .then(|| files::get(fd as i32).ok())
            .flatten();
        let region = match file {
            // The binder receive area is not copied on fork either.
            Some(f) => vm::file(
                prot,
                shared || f.binder.is_some(),
                f.path.as_deref().unwrap_or(""),
                f.fd(),
                off,
            ),
            None => vm::anon(prot, shared, None),
        };
        maps.map(r as u64, vm::pages(len), region);
        forget_uffd(r as u64, vm::pages(len));
    }
    r
}

/// A mapping call replaced `start..start + len`: userfaultfd registrations
/// there end, as the old mapping does, and views of it go.
fn forget_uffd(start: u64, len: u64) {
    let mm = &super::task::process().uffd;
    mm.registry.unmap(start, len);
    mm.forget(start, len);
}

/// `mmap` on the host, for each kind of file.
fn place(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, off: u64) -> i64 {
    let known = LINUX_MAP_SHARED
        | LINUX_MAP_PRIVATE
        | LINUX_MAP_FIXED
        | LINUX_MAP_ANONYMOUS
        | LINUX_MAP_NORESERVE
        | LINUX_MAP_FIXED_NOREPLACE
        | LINUX_MAP_IGNORED;
    if flags & !known != 0 {
        return -EINVAL;
    }
    let mut f = 0;
    if flags & LINUX_MAP_SHARED != 0 {
        f |= libc::MAP_SHARED;
    }
    if flags & LINUX_MAP_PRIVATE != 0 {
        f |= libc::MAP_PRIVATE;
    }
    if flags & LINUX_MAP_FIXED != 0 {
        f |= libc::MAP_FIXED;
    }
    if flags & LINUX_MAP_NORESERVE != 0 {
        f |= libc::MAP_NORESERVE;
    }
    let file = if flags & LINUX_MAP_ANONYMOUS != 0 {
        f |= libc::MAP_ANON;
        None
    } else {
        match files::get(fd as i32) {
            Ok(file) => Some(file),
            Err(e) => return -e,
        }
    };
    let fd = file.as_ref().map_or(-1, |f| f.fd());
    let noreplace = flags & LINUX_MAP_FIXED_NOREPLACE != 0 && flags & LINUX_MAP_FIXED == 0;
    if let Some(file) = &file
        && !noreplace
        && let Some(r) = super::binder::mmap(file, addr, len, prot, flags & LINUX_MAP_FIXED != 0)
    {
        return r;
    }
    let host_prot = (prot & !PROT_ARM64_ONLY) as i32;
    if let Some(file) = &file
        && !noreplace
        && let Some(r) = super::translated::mmap(file, addr, len, host_prot, f, off)
    {
        return r;
    }
    // SAFETY: the guest owns its address space; a MAP_FIXED request
    // replaces whatever it names, as on Linux.
    let p = unsafe {
        libc::mmap(
            addr as *mut libc::c_void,
            len as usize,
            host_prot,
            f,
            fd,
            off as libc::off_t,
        )
    };
    if p == libc::MAP_FAILED {
        return errno();
    }
    if noreplace && p as u64 != addr {
        // SAFETY: p is the mapping just made.
        unsafe { libc::munmap(p, len as usize) };
        return -EEXIST;
    }
    p as i64
}

/// Linux clock ids to Darwin ones.
// Linux open flags that differ from Darwin's (asm-generic/fcntl.h).
const LINUX_O_APPEND: u64 = 0o2000;
const LINUX_O_NONBLOCK: u64 = 0o4000;
const LINUX_F_DUPFD_CLOEXEC: u64 = 1030;

fn fcntl(fd: i32, cmd: u64, arg: u64) -> i64 {
    let min = i32::try_from(arg).unwrap_or(-1);
    match cmd {
        0 => return files::dup(fd, min, false),
        LINUX_F_DUPFD_CLOEXEC => return files::dup(fd, min, true),
        1 => return files::cloexec(fd),
        2 => return files::set_cloexec(fd, arg & 1 != 0),
        _ => {}
    }
    let file = match files::get(fd) {
        Ok(f) => f,
        Err(e) => return -e,
    };
    let fd = file.fd();
    // SAFETY: none of these commands take a pointer.
    unsafe {
        match cmd {
            3 => {
                let r = libc::fcntl(fd, libc::F_GETFL);
                if r == -1 {
                    return errno();
                }
                let mut f = (r & libc::O_ACCMODE) as u64;
                if r & libc::O_APPEND != 0 {
                    f |= LINUX_O_APPEND;
                }
                if r & libc::O_NONBLOCK != 0 {
                    f |= LINUX_O_NONBLOCK;
                }
                f as i64
            }
            4 => {
                let mut f = 0;
                if arg & LINUX_O_APPEND != 0 {
                    f |= libc::O_APPEND;
                }
                if arg & LINUX_O_NONBLOCK != 0 {
                    f |= libc::O_NONBLOCK;
                }
                super::events::set_nonblock(&file, arg & LINUX_O_NONBLOCK != 0);
                ret(libc::fcntl(fd, libc::F_SETFL, f).into())
            }
            _ => -EINVAL,
        }
    }
}

/// `msync`: `ENOMEM` when part of the range is not the guest's, which
/// ART's low-memory allocator relies on to find free pages; the host
/// writes shared file pages back.
fn msync(addr: u64, len: u64, flags: u64) -> i64 {
    const ASYNC: u64 = 1;
    const INVALIDATE: u64 = 2;
    const SYNC: u64 = 4;
    if flags & !(ASYNC | INVALIDATE | SYNC) != 0
        || flags & ASYNC != 0 && flags & SYNC != 0
        || !addr.is_multiple_of(0x4000)
    {
        return -EINVAL;
    }
    let len = vm::pages(len);
    if len == 0 {
        return 0;
    }
    let maps = vm::maps();
    if !maps.covers(addr, len) {
        return -ENOMEM;
    }
    let mut host = if flags & SYNC != 0 {
        libc::MS_SYNC
    } else {
        libc::MS_ASYNC
    };
    if flags & INVALIDATE != 0 {
        host |= libc::MS_INVALIDATE;
    }
    // SAFETY: the range is the guest's own mapping.
    ret(unsafe { libc::msync(addr as *mut _, len as usize, host) }.into())
}

fn mremap(old: u64, old_len: u64, new_len: u64, flags: u64, new_addr: u64) -> i64 {
    const MAYMOVE: u64 = 1;
    const FIXED: u64 = 2;
    const DONTUNMAP: u64 = 4;
    let page = 0x4000;
    if !old.is_multiple_of(page) || flags & !(MAYMOVE | FIXED | DONTUNMAP) != 0 || new_len == 0 {
        return -EINVAL;
    }
    if flags & (FIXED | DONTUNMAP) != 0 && flags & MAYMOVE == 0 {
        return -EINVAL;
    }
    let old_len = old_len.next_multiple_of(page);
    let new_len = new_len.next_multiple_of(page);
    if flags & DONTUNMAP != 0 {
        if old_len != new_len {
            return -EINVAL;
        }
        return mremap_dontunmap(old, old_len, (flags & FIXED != 0).then_some(new_addr));
    }
    let mut maps = vm::maps();
    if flags & FIXED == 0 && new_len <= old_len {
        if new_len < old_len {
            // SAFETY: the tail of the guest's own mapping.
            unsafe { libc::munmap((old + new_len) as *mut _, (old_len - new_len) as usize) };
            maps.unmap(old + new_len, old_len - new_len);
            forget_uffd(old + new_len, old_len - new_len);
        }
        return old as i64;
    }
    if flags & MAYMOVE == 0 {
        return -ENOMEM;
    }
    let r = vm::move_pages(
        old,
        old_len,
        new_len,
        (flags & FIXED != 0).then_some(new_addr),
        false,
    );
    if r >= 0 {
        maps.remap(old, old_len, r as u64, new_len);
        drop(maps);
        uffd_moved(old, old_len, r as u64, new_len, false);
    }
    r
}

/// After `mremap` moved `old..old + old_len` to `new`: the new range is
/// not registered, so pages that were hidden there become ordinary memory;
/// the old range is unmapped, or with `MREMAP_DONTUNMAP` stays registered
/// with every page missing.
fn uffd_moved(old: u64, old_len: u64, new: u64, new_len: u64, dontunmap: bool) {
    let p = super::task::process();
    let mm = &p.uffd;
    mm.forget(old, old_len);
    mm.forget(new, new_len);
    mm.registry.moved(old, new, old_len.min(new_len), dontunmap);
    if !dontunmap {
        mm.registry.unmap(old, old_len);
    }
    super::uffd::Host(p).restore(new, new_len);
    mm.rehide(new, new_len);
    if dontunmap {
        mm.rehide(old, old_len);
    }
}

/// `mremap` with `MREMAP_DONTUNMAP`: the pages move, and the old range
/// stays mapped with its protection. Private anonymous memory is left
/// empty there; shared memory stays visible through both ranges, as the
/// old range faults it back in on Linux. Private file mappings, which
/// Linux would refault from the file, are not supported.
fn mremap_dontunmap(old: u64, len: u64, to: Option<u64>) -> i64 {
    let mut maps = vm::maps();
    let (parts, hole) = maps.within(old, old + len);
    if hole {
        return -EFAULT;
    }
    if parts
        .iter()
        .any(|(_, r)| !r.shared && matches!(r.backing, crate::mm::Backing::File { .. }))
    {
        return -EINVAL;
    }
    let r = vm::move_pages(old, len, len, to, true);
    if r < 0 {
        return r;
    }
    maps.remap(old, len, r as u64, len);
    for (start, region) in parts {
        let part = region.end - start;
        if !region.shared {
            let z = vm::zero(start, part, region.prot);
            if z < 0 {
                return z;
            }
        }
        maps.map(start, part, region);
    }
    drop(maps);
    uffd_moved(old, len, r as u64, len, true);
    r
}

/// `madvise`. `MADV_DONTNEED` empties private anonymous memory, which
/// then reads as zero, as on Linux; shared and file mappings, and every
/// other advice, are left as they are.
fn madvise(addr: u64, len: u64, advice: u64) -> i64 {
    const DONTNEED: u64 = 4;
    let Some(end) = addr.checked_add(vm::pages(len)) else {
        return -EINVAL;
    };
    if !addr.is_multiple_of(vm::PAGE) {
        return -EINVAL;
    }
    if advice != DONTNEED || end == addr {
        return 0;
    }
    let maps = vm::maps();
    let (parts, hole) = maps.within(addr, end);
    let mm = &super::task::process().uffd;
    for (start, region) in parts {
        if !region.shared && matches!(region.backing, crate::mm::Backing::Anon(_)) {
            let len = region.end - start;
            let z = vm::zero(start, len, region.prot);
            if z < 0 {
                return z;
            }
            // Registered pages are missing again and fault, as on Linux.
            mm.forget(start, len);
            mm.registry.mark_missing(start, len);
            mm.rehide(start, len);
        }
    }
    if hole { -ENOMEM } else { 0 }
}

fn prctl(a: [u64; 6]) -> i64 {
    // linux/prctl.h
    const PR_SET_TAGGED_ADDR_CTRL: u64 = 55;
    const PR_GET_TAGGED_ADDR_CTRL: u64 = 56;
    const PR_SET_VMA: u64 = 0x5356_4d41;
    const PR_SET_VMA_ANON_NAME: u64 = 0;
    if let Some(r) = super::ids::prctl(a) {
        return r;
    }
    match a[0] {
        PR_SET_VMA if a[1] == PR_SET_VMA_ANON_NAME => {
            // SAFETY: a guest string, or none to clear the name.
            let name = (a[4] != 0)
                .then(|| unsafe { std::ffi::CStr::from_ptr(a[4] as *const libc::c_char) })
                .map(|n| n.to_string_lossy());
            let mut maps = vm::maps();
            if maps.name(a[2], vm::pages(a[3]), name.as_deref()) {
                0
            } else {
                -EINVAL
            }
        }
        // Darwin's system calls reject tagged pointers with EFAULT, so the
        // guest gets no tagged-address ABI and bionic leaves pointers plain.
        PR_SET_TAGGED_ADDR_CTRL | PR_GET_TAGGED_ADDR_CTRL => -EINVAL,
        // Naming mappings and the like: accepted and ignored for now.
        _ => 0,
    }
}

/// All three arm64 resource-limit calls use the same pair of u64s.
/// The guest process owns the limits, independently of the host process.
fn prlimit(pid: i32, resource: u64, new: u64, old: u64) -> i64 {
    use anzu_abi::uapi::rlimit64;
    use mach2::traps::mach_task_self;
    use mach2::vm::{mach_vm_read_overwrite, mach_vm_write};

    let process = super::task::process();
    if pid != 0 && pid != process.pid() {
        return -ESRCH;
    }
    let size = size_of::<rlimit64>();
    let requested = if new == 0 {
        None
    } else {
        let mut pair = rlimit64 {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let mut copied = 0;
        // SAFETY: Mach checks the guest source. The local UAPI pair has no
        // padding or invalid bit patterns, and is live for the whole call.
        let kr = unsafe {
            mach_vm_read_overwrite(
                mach_task_self(),
                new,
                size as u64,
                std::ptr::addr_of_mut!(pair) as u64,
                &mut copied,
            )
        };
        if kr != 0 || copied != size as u64 {
            return -EFAULT;
        }
        Some(pair)
    };
    let privileged = requested.is_some()
        && process
            .creds
            .lock()
            .unwrap()
            .capable(crate::attrs::CAP_SYS_RESOURCE);
    let previous = match process.attrs.lock().unwrap().rlimits.prlimit64(
        resource as u32,
        requested,
        privileged,
    ) {
        Ok(pair) => pair,
        Err(e) => return -e,
    };
    if old != 0 {
        // SAFETY: Mach checks the guest destination. The previous pair
        // remains live until the copy finishes, outside the process lock.
        let kr = unsafe {
            mach_vm_write(
                mach_task_self(),
                old,
                std::ptr::addr_of!(previous) as usize,
                size as u32,
            )
        };
        if kr != 0 {
            return -EFAULT;
        }
    }
    0
}

fn sched_getaffinity(len: u64, mask: u64) -> i64 {
    // Linux returns the kernel's cpumask size; one u64 covers any Apple chip.
    if len < 8 {
        return -EINVAL;
    }
    let n = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(64);
    let bits = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    // SAFETY: the guest passed a buffer of at least len bytes.
    unsafe { *(mask as *mut u64) = bits };
    8
}

fn clock(id: u64) -> Option<libc::clockid_t> {
    Some(match id {
        0 | 8 => libc::CLOCK_REALTIME,       // REALTIME, REALTIME_ALARM
        1 | 5 | 6 => libc::CLOCK_MONOTONIC,  // MONOTONIC, *_COARSE
        4 => libc::CLOCK_MONOTONIC_RAW,      // MONOTONIC_RAW
        7 | 9 => libc::CLOCK_MONOTONIC,      // BOOTTIME, BOOTTIME_ALARM
        2 => libc::CLOCK_PROCESS_CPUTIME_ID, // PROCESS_CPUTIME_ID
        3 => libc::CLOCK_THREAD_CPUTIME_ID,  // THREAD_CPUTIME_ID
        _ => return None,
    })
}

/// Both Linux sleeps use one deadline. A masked signal or a fork wake
/// must neither expose EINTR nor start the original interval over.
fn sleep(id: u64, flags: u64, req: u64, rem: u64) -> i64 {
    use std::time::Duration;

    // Kernel order (kernel/time/posix-timers.c, clock_nanosleep): an unknown
    // clock id is EINVAL, a clock with no sleep callback is EOPNOTSUPP, and
    // both checks happen before req is read.  The alarm clocks sleep on the
    // host's realtime clock; CPU-time clocks and CLOCK_TAI have no host sleep
    // here and stay unsupported.
    let clock = match id {
        0 | 1 | 7 | 8 | 9 => clock(id).unwrap(),
        3..=6 => return -EOPNOTSUPP,
        _ => return -EINVAL,
    };
    let mut raw = [0u8; 16];
    if req == 0 || guest::read(req, &mut raw) != raw.len() {
        return -EFAULT;
    }
    let ts = crate::futex::Timespec {
        tv_sec: i64::from_le_bytes(raw[0..8].try_into().unwrap()),
        tv_nsec: i64::from_le_bytes(raw[8..16].try_into().unwrap()),
    };
    let mut delay = match ts.to_duration() {
        Ok(d) => d,
        Err(e) => return -e,
    };
    let absolute = flags & 1 != 0;
    if absolute {
        let mut now = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock is supported and now is writable.
        unsafe { libc::clock_gettime(clock, &mut now) };
        delay = delay.saturating_sub(Duration::new(now.tv_sec as u64, now.tv_nsec as u32));
    }
    let Some(left) = super::signal::wait_for_signal(Some(delay)) else {
        return 0;
    };
    if !absolute && rem != 0 {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&(left.as_secs() as i64).to_le_bytes());
        out[8..16].copy_from_slice(&i64::from(left.subsec_nanos()).to_le_bytes());
        if guest::write(rem, &out) != out.len() {
            return -EFAULT;
        }
    }
    -EINTR
}

/// Writes a Linux arm64 `struct stat` (128 bytes) for a Darwin one.
pub(super) fn linux_stat(s: &libc::stat, out: u64) -> i64 {
    let mut b = [0u8; 128];
    let mut put = |at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    put(0, &(s.st_dev as u64).to_le_bytes());
    put(8, &s.st_ino.to_le_bytes());
    put(16, &u32::from(s.st_mode).to_le_bytes());
    put(20, &u32::from(s.st_nlink).to_le_bytes());
    let (uid, gid) = if super::props::owns(s) {
        (0, 0)
    } else {
        (s.st_uid, s.st_gid)
    };
    put(24, &uid.to_le_bytes());
    put(28, &gid.to_le_bytes());
    put(32, &(s.st_rdev as u64).to_le_bytes());
    put(48, &s.st_size.to_le_bytes());
    put(56, &s.st_blksize.to_le_bytes());
    put(64, &s.st_blocks.to_le_bytes());
    put(72, &s.st_atime.to_le_bytes());
    put(80, &(s.st_atime_nsec as u64).to_le_bytes());
    put(88, &s.st_mtime.to_le_bytes());
    put(96, &(s.st_mtime_nsec as u64).to_le_bytes());
    put(104, &s.st_ctime.to_le_bytes());
    put(112, &(s.st_ctime_nsec as u64).to_le_bytes());
    guest::output(out, &b, 0)
}

/// Runs `f` on the host descriptor of guest descriptor `fd`, holding its
/// file open meanwhile; `-EBADF` if `fd` is not open.
fn on_file(fd: u64, f: impl FnOnce(&files::File) -> i64) -> i64 {
    match i32::try_from(fd).map_err(|_| EBADF).and_then(files::get) {
        Ok(file) => f(&file),
        Err(e) => -e,
    }
}

fn on_fd(fd: u64, f: impl FnOnce(i32) -> i64) -> i64 {
    match i32::try_from(fd).map_err(|_| EBADF).and_then(files::get) {
        Ok(file) => f(file.fd()),
        Err(e) => -e,
    }
}

pub(super) fn gettid() -> i32 {
    super::task::this().tid()
}

/// `clone` with flags the runtime cannot honour yet.
pub(super) fn not_implemented_clone(flags: u64) -> i64 {
    if STRACE.load(Ordering::Relaxed) {
        eprintln!("anzu: clone flags {flags:#x} are not supported");
    }
    not_implemented(nr::CLONE)
}

/// `kill(pid, sig)`, `tkill(tid, sig)`, and `tgkill` and
/// `rt_tgsigqueueinfo(tgid, tid, sig, ..)`. A guest process or thread of
/// this runtime gets the signal queued, and takes it when it next runs
/// guest code or returns from the runtime; the first process sending
/// itself a signal, a process group and any other process go through the
/// host. Stop signals queued this way do nothing: there is no job control.
fn send(nr: u32, a: [u64; 6]) -> i64 {
    let (tgid, tid, sig) = match nr {
        nr::KILL => (Some(a[0] as i32), None, a[1] as u32),
        nr::TKILL => (None, Some(a[0] as i32), a[1] as u32),
        _ => (Some(a[0] as i32), Some(a[1] as i32), a[2] as u32),
    };
    if sig > crate::signal::NSIG {
        return -EINVAL;
    }
    let me = super::task::process();
    // SAFETY: a plain process query.
    let uid = unsafe { libc::getuid() };
    let code = if nr == nr::KILL {
        crate::signal::SI_USER
    } else {
        crate::signal::SI_TKILL
    };
    let info = crate::signal::siginfo_sent(sig, code, me.pid() as u32, uid);
    const STOPS: [u32; 4] = [19, 20, 21, 22];
    let queue = |t: &super::task::Task| {
        if sig == 0 || STOPS.contains(&sig) {
            return;
        }
        if t.tid() == gettid() {
            super::signal::queue(sig, info);
        } else {
            super::signal::queue_to(t, sig, info);
        }
    };
    if let Some(tid) = tid {
        if tgid.is_some_and(|g| g <= 0) || tid <= 0 {
            return -EINVAL;
        }
        return super::task::with_task(tgid, tid, queue).map_or(-ESRCH, |()| 0);
    }
    let pid = tgid.unwrap_or(0);
    if pid > 0
        && let Some(p) = super::task::find_process(pid)
        && !(p.is_first() && me.is_first())
    {
        if strace() {
            eprintln!("anzu: {}signal {sig} for process {pid}", who());
        }
        return p.with_thread(queue).map_or(-ESRCH, |()| 0);
    }
    // SAFETY: plain signal calls.
    unsafe {
        match crate::signal::to_darwin(sig) {
            Some(d) => ret(libc::kill(pid, d as i32).into()),
            None if sig == 0 => ret(libc::kill(pid, 0).into()),
            // A signal Darwin lacks can still go to this process.
            None if pid == me.pid() => {
                super::signal::queue(sig, info);
                0
            }
            None => -EINVAL,
        }
    }
}

pub(super) fn not_implemented(nr: u32) -> i64 {
    static WARNED: [AtomicBool; 512] = [const { AtomicBool::new(false) }; 512];
    if WARNED
        .get(nr as usize)
        .is_none_or(|w| !w.swap(true, Ordering::Relaxed))
    {
        eprintln!(
            "anzu: system call {nr} ({}) is not implemented",
            anzu_abi::syscall_name(nr).unwrap_or("unknown")
        );
    }
    -ENOSYS
}

/// Answers system call `nr` with arguments `a`; returns the value for `x0`.
pub fn dispatch(nr: u32, a: [u64; 6]) -> i64 {
    if STRACE.load(Ordering::Relaxed)
        && matches!(
            nr,
            nr::IOCTL
                | nr::EPOLL_PWAIT
                | nr::PPOLL
                | nr::FUTEX
                | nr::WAITID
                | nr::WAIT4
                | nr::READ
                | nr::NANOSLEEP
                | nr::CLOCK_NANOSLEEP
                | nr::RT_SIGSUSPEND
        )
    {
        // A call that may block, so that a hang shows where it is.
        eprintln!(
            "anzu: {}{}({:#x}, {:#x}, {:#x}, {:#x}) ...",
            who(),
            anzu_abi::syscall_name(nr).unwrap_or("?"),
            a[0],
            a[1],
            a[2],
            a[3]
        );
    }
    let r = handle(nr, a);
    trace(nr, a, r);
    r
}

/// The calling process and thread, as a trace line names them.
fn who() -> String {
    super::task::current()
        .map(|t| format!("{}/{} ", super::task::process().pid(), t.tid()))
        .unwrap_or_default()
}

/// Prints one traced system call when tracing is on.
pub(super) fn trace(nr: u32, a: [u64; 6], r: i64) {
    if STRACE.load(Ordering::Relaxed) {
        // The path of a call that takes one, after the arguments.
        let path = match nr {
            nr::OPENAT
            | nr::NEWFSTATAT
            | nr::FACCESSAT
            | nr::FACCESSAT2
            | nr::READLINKAT
            | nr::EXECVEAT
            | nr::UNLINKAT
            | nr::MKDIRAT
            | nr::STATX => a[1],
            nr::EXECVE | nr::STATFS | nr::CHDIR => a[0],
            _ => 0,
        };
        let path = if path != 0 && r != -EFAULT {
            guest::path(path)
                .map(|s| format!(" {s:?}"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        eprintln!(
            "anzu: {}{}({:#x}, {:#x}, {:#x}, {:#x}) = {r}{path}",
            who(),
            anzu_abi::syscall_name(nr).unwrap_or("?"),
            a[0],
            a[1],
            a[2],
            a[3]
        );
    }
}

fn handle(nr: u32, a: [u64; 6]) -> i64 {
    if let Some(r) = super::ids::syscall(nr, a) {
        return r;
    }
    // SAFETY (whole function): arguments are guest pointers into the shared
    // address space, used as the corresponding Linux call would use them.
    unsafe {
        match nr {
            nr::READ | nr::WRITE => on_file(a[0], |f| {
                files::transfer(f, a[1], a[2], None, nr == nr::READ)
            }),
            nr::WRITEV => on_file(a[0], |f| {
                if let Some(files::Object::PropSock(p)) = &f.object {
                    return super::propsock::writev(p, a[1], a[2]);
                }
                if f.object.is_some() {
                    return -EINVAL;
                }
                ret(libc::writev(f.fd(), a[1] as *const _, a[2] as i32) as i64)
            }),
            nr::READV => on_file(a[0], |f| {
                if f.object.is_some() {
                    return -EINVAL;
                }
                ret(libc::readv(f.fd(), a[1] as *const _, a[2] as i32) as i64)
            }),
            nr::EVENTFD2 => super::events::eventfd2(a[0], a[1]),
            nr::USERFAULTFD => super::uffd::userfaultfd(a[0]),
            nr::TIMERFD_CREATE => super::events::timerfd_create(a[0], a[1]),
            nr::TIMERFD_SETTIME => super::events::timerfd_settime(a[0], a[1], a[2], a[3]),
            nr::TIMERFD_GETTIME => super::events::timerfd_gettime(a[0], a[1]),
            nr::EPOLL_CREATE1 => super::events::epoll_create1(a[0]),
            nr::EPOLL_CTL => super::events::epoll_ctl(a[0], a[1], a[2], a[3]),
            nr::EPOLL_PWAIT => super::events::epoll_pwait(a),
            nr::PPOLL => super::events::ppoll(a),
            nr::CLOSE => files::close(a[0] as i32),
            nr::FSTAT => on_fd(a[0], |fd| {
                let mut s: libc::stat = std::mem::zeroed();
                let r = ret(libc::fstat(fd, &mut s).into());
                if r == 0 { linux_stat(&s, a[1]) } else { r }
            }),
            nr::EXIT => super::signal::exit_thread((a[0] as i32 & 0xff) << 8),
            nr::EXIT_GROUP if super::task::process().is_first() => libc::_exit(a[0] as i32 & 0xff),
            nr::EXIT_GROUP => super::signal::end_group((a[0] as i32 & 0xff) << 8),
            nr::GETPID => super::task::process().pid().into(),
            nr::SET_TID_ADDRESS => {
                let t = super::task::this();
                t.clear_tid.store(a[0], Ordering::Relaxed);
                t.tid().into()
            }
            nr::GETTID => gettid().into(),
            nr::GETPPID => super::task::process().ppid.load(Ordering::Relaxed).into(),
            nr::GETPGID => ret(libc::getpgid(a[0] as i32).into()),
            nr::SETPGID => ret(libc::setpgid(a[0] as i32, a[1] as i32).into()),
            nr::GETSID => ret(libc::getsid(a[0] as i32).into()),
            nr::SETSID => ret(libc::setsid().into()),
            nr::UMASK => libc::umask(a[0] as libc::mode_t).into(),
            // struct rusage has the same layout; RUSAGE_THREAD is Linux's.
            nr::GETRUSAGE if a[0] as i32 == 0 || a[0] as i32 == -1 => {
                ret(libc::getrusage(a[0] as i32, a[1] as *mut _).into())
            }
            nr::GETRUSAGE => -EINVAL,
            nr::KILL | nr::TKILL | nr::TGKILL | nr::RT_TGSIGQUEUEINFO => send(nr, a),
            nr::EXECVE => super::process::execve(a[0], a[1], a[2]),
            nr::EXECVEAT => super::process::execveat(a[0] as i32, a[1], a[2], a[3], a[4]),
            nr::WAITID => super::process::waitid(a),
            nr::WAIT4 => super::process::wait4(a[0], a[1], a[2], a[3]),
            nr::UNAME => {
                let u = crate::uname::utsname("localhost");
                std::ptr::copy_nonoverlapping(u.as_ptr(), a[0] as *mut u8, u.len());
                0
            }
            nr::CLOCK_GETTIME | nr::CLOCK_GETRES => match clock(a[0]) {
                Some(id) => {
                    if nr == nr::CLOCK_GETRES && a[1] == 0 {
                        0
                    } else if a[1] == 0 {
                        -EFAULT
                    } else {
                        let mut ts = libc::timespec {
                            tv_sec: 0,
                            tv_nsec: 0,
                        };
                        let r = if nr == nr::CLOCK_GETTIME {
                            ret(libc::clock_gettime(id, &mut ts).into())
                        } else {
                            ret(libc::clock_getres(id, &mut ts).into())
                        };
                        if r == 0 {
                            let mut bytes = [0u8; 16];
                            bytes[0..8].copy_from_slice(&ts.tv_sec.to_ne_bytes());
                            bytes[8..16].copy_from_slice(&ts.tv_nsec.to_ne_bytes());
                            guest::output(a[1], &bytes, 0)
                        } else {
                            r
                        }
                    }
                }
                None => -EINVAL,
            },
            nr::GETTIMEOFDAY => {
                if a[0] != 0 {
                    let mut tv = libc::timeval {
                        tv_sec: 0,
                        tv_usec: 0,
                    };
                    let r = ret(libc::gettimeofday(&mut tv, std::ptr::null_mut()).into());
                    if r != 0 {
                        return r;
                    }
                    let mut bytes = [0u8; 16];
                    bytes[0..8].copy_from_slice(&tv.tv_sec.to_ne_bytes());
                    bytes[8..16].copy_from_slice(&(tv.tv_usec as i64).to_ne_bytes());
                    if guest::write(a[0], &bytes) != bytes.len() {
                        return -EFAULT;
                    }
                }
                if a[1] != 0 {
                    let tz = [0u8; 8];
                    if guest::write(a[1], &tz) != tz.len() {
                        return -EFAULT;
                    }
                }
                0
            }
            nr::NANOSLEEP => sleep(1, 0, a[0], a[1]),
            nr::CLOCK_NANOSLEEP => sleep(a[0], a[1], a[2], a[3]),
            nr::SCHED_YIELD => {
                libc::sched_yield();
                0
            }
            nr::GETRANDOM => {
                libc::arc4random_buf(a[0] as *mut _, a[1] as usize);
                a[1] as i64
            }
            nr::MMAP => mmap(a[0], a[1], a[2], a[3], a[4], a[5]),
            nr::MREMAP => mremap(a[0], a[1], a[2], a[3], a[4]),
            nr::MUNMAP => {
                if let Some(r) = super::fork::munmap(a[0], a[1]) {
                    return r;
                }
                let mut maps = vm::maps();
                let r = ret(libc::munmap(a[0] as *mut _, a[1] as usize).into());
                if r == 0 {
                    maps.unmap(a[0], vm::pages(a[1]));
                    forget_uffd(a[0], vm::pages(a[1]));
                }
                r
            }
            nr::MPROTECT => {
                let mut maps = vm::maps();
                let r = ret(libc::mprotect(
                    a[0] as *mut _,
                    a[1] as usize,
                    (a[2] & !PROT_ARM64_ONLY) as i32,
                )
                .into());
                if r == 0 {
                    maps.protect(a[0], vm::pages(a[1]), vm::anon(a[2], false, None).prot);
                    // Missing registered pages stay inaccessible.
                    super::task::process().uffd.rehide(a[0], vm::pages(a[1]));
                }
                r
            }
            nr::MSYNC => msync(a[0], a[1], a[2]),
            nr::MADVISE => madvise(a[0], a[1], a[2]),
            nr::BRK => 0,
            nr::FCNTL => fcntl(a[0] as i32, a[1], a[2]),
            nr::FUTEX => super::futex::syscall(a),
            nr::SCHED_GETSCHEDULER => super::sched::sched_getscheduler(a[0]),
            nr::SCHED_GETPARAM => super::sched::sched_getparam(a[0], a[1]),
            nr::GETPRIORITY => super::sched::getpriority(a[0], a[1]),
            nr::SCHED_GETAFFINITY => sched_getaffinity(a[1], a[2]),
            nr::GETRLIMIT => prlimit(0, a[0], 0, a[1]),
            nr::SETRLIMIT => prlimit(0, a[0], a[1], 0),
            nr::PRLIMIT64 => prlimit(a[0] as i32, a[1], a[2], a[3]),
            nr::PRCTL => prctl(a),
            nr::IOCTL => match files::get(a[0] as i32) {
                Ok(f) => super::uffd::ioctl(&f, a[1], a[2])
                    .or_else(|| super::binder::ioctl(&f, a[1], a[2]))
                    .unwrap_or(-ENOTTY),
                Err(e) => -e,
            },
            nr::OPENAT => fs::openat(a[0] as i32, a[1], a[2], a[3]),
            nr::STATX => fs::statx(a[0] as i32, a[1], a[2], a[3], a[4]),
            nr::NEWFSTATAT => fs::newfstatat(a[0] as i32, a[1], a[2], a[3]),
            nr::FACCESSAT => fs::faccessat(a[0] as i32, a[1], a[2], 0),
            nr::FACCESSAT2 => fs::faccessat(a[0] as i32, a[1], a[2], a[3]),
            nr::READLINKAT => fs::readlinkat(a[0] as i32, a[1], a[2], a[3]),
            nr::GETDENTS64 => fs::getdents64(a[0] as i32, a[1], a[2]),
            nr::LSEEK => fs::lseek(a[0] as i32, a[1], a[2]),
            nr::PREAD64 | nr::PWRITE64 => on_file(a[0], |f| {
                files::transfer(f, a[1], a[2], Some(a[3] as i64), nr == nr::PREAD64)
            }),
            nr::FSTATFS => fs::fstatfs(a[0] as i32, a[1]),
            nr::STATFS => fs::statfs(a[0], a[1]),
            nr::GETCWD => fs::getcwd(a[0], a[1]),
            nr::CHDIR => fs::chdir(a[0]),
            nr::FCHDIR => fs::fchdir(a[0] as i32),
            nr::MKDIRAT => fs::mkdirat(a[0] as i32, a[1], a[2]),
            nr::UNLINKAT => fs::unlinkat(a[0] as i32, a[1], a[2]),
            nr::RENAMEAT => fs::renameat2(a[0] as i32, a[1], a[2] as i32, a[3], 0),
            nr::RENAMEAT2 => fs::renameat2(a[0] as i32, a[1], a[2] as i32, a[3], a[4]),
            nr::SYMLINKAT => fs::symlinkat(a[0], a[1] as i32, a[2]),
            nr::DUP => files::dup(a[0] as i32, 0, false),
            nr::DUP3 => fs::dup3(a[0] as i32, a[1] as i32, a[2]),
            nr::PIPE2 => fs::pipe2(a[0], a[1]),
            nr::SOCKET => super::propsock::socket(a),
            nr::CONNECT => super::propsock::connect(a),
            nr::SENDTO => super::propsock::sendto(a),
            nr::RECVFROM => super::propsock::recvfrom(a),
            _ => not_implemented(nr),
        }
    }
}

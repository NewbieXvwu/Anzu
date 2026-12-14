// SPDX-License-Identifier: GPL-3.0-or-later
//! Processes on macOS: `clone` without shared memory is Darwin's `fork`,
//! `execve` runs `anzu` again on the new program, and `wait4` reports
//! children the way Linux would, and a guest thread is a host thread.
//! iOS has no `fork`; its process model comes later.

use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::OnceLock;

use anzu_abi::errno::*;

use super::entry::Frame;
use super::syscall::ret;
use super::{fs, signal, task, translated};

/// What `execve` needs to start `anzu` again.
pub(super) struct Exec {
    pub exe: PathBuf,
    pub root: PathBuf,
    pub translated: Option<PathBuf>,
    pub strace: bool,
}

static EXEC: OnceLock<Exec> = OnceLock::new();

pub(super) fn set_exec(e: Exec) {
    let _ = EXEC.set(e);
}

// linux/sched.h
const CLONE_VM: u64 = 0x100;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;

/// `clone(flags, stack, parent_tid, tls, child_tid)`.
pub(super) fn clone(frame: &Frame, a: [u64; 6]) -> i64 {
    let flags = a[0];
    if flags & CLONE_THREAD != 0 {
        return thread(frame, flags, a);
    }
    // Other children sharing memory need more than fork. A vfork child
    // (CLONE_VM | CLONE_VFORK) only runs until it calls execve or _exit,
    // so a copy of the parent's memory serves it.
    if flags & (CLONE_VM | CLONE_VFORK) == CLONE_VM || flags & CLONE_SETTLS != 0 {
        return super::syscall::not_implemented_clone(flags);
    }
    match signal::fork() {
        Err(e) => -e,
        Ok(0) => {
            // SAFETY: guest pointers the caller passed for these flags.
            let me = unsafe { libc::getpid() };
            unsafe {
                if flags & CLONE_PARENT_SETTID != 0 {
                    *(a[2] as *mut i32) = me;
                }
                if flags & CLONE_CHILD_SETTID != 0 {
                    *(a[4] as *mut i32) = me;
                }
            }
            if a[1] != 0 {
                // The child starts on the stack it was given.
                let mut ctx = signal::current_context(frame, 0);
                ctx.sp = a[1];
                signal::resume(ctx, frame.tpidr2);
            }
            0
        }
        Ok(pid) => {
            if flags & CLONE_PARENT_SETTID != 0 {
                // SAFETY: as above.
                unsafe { *(a[2] as *mut i32) = pid };
            }
            pid.into()
        }
    }
}

/// `clone(CLONE_THREAD | ...)`: a guest thread on a new host thread. The
/// file table, working directory and signal actions are the process's
/// already, so `CLONE_FILES`, `CLONE_FS` and `CLONE_SIGHAND` need nothing.
fn thread(frame: &Frame, flags: u64, a: [u64; 6]) -> i64 {
    // Linux requires CLONE_SIGHAND with CLONE_THREAD, and CLONE_VM with
    // CLONE_SIGHAND.
    if flags & (CLONE_VM | CLONE_SIGHAND) != CLONE_VM | CLONE_SIGHAND || a[1] == 0 {
        return -EINVAL;
    }
    let tid = task::next_tid();
    let tp = if flags & CLONE_SETTLS != 0 {
        a[3]
    } else {
        signal::guest_tp(frame)
    };
    // SAFETY: guest pointers the caller passed for these flags; the new
    // thread shares this memory.
    unsafe {
        if flags & CLONE_PARENT_SETTID != 0 {
            *(a[2] as *mut i32) = tid;
        }
        if flags & CLONE_CHILD_SETTID != 0 {
            *(a[4] as *mut i32) = tid;
        }
    }
    let clear = if flags & CLONE_CHILD_CLEARTID != 0 {
        a[4]
    } else {
        0
    };
    let mut ctx = signal::current_context(frame, 0);
    ctx.sp = a[1];
    match signal::spawn_thread(ctx, tp, tid, clear) {
        Ok(()) => tid.into(),
        Err(e) => -e,
    }
}

fn guest_str(p: u64) -> Result<CString, i64> {
    if p == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the guest passed a NUL-terminated string.
    Ok(unsafe { CStr::from_ptr(p as *const libc::c_char) }.to_owned())
}

fn guest_strings(mut p: u64) -> Result<Vec<CString>, i64> {
    let mut v = Vec::new();
    if p == 0 {
        return Ok(v);
    }
    loop {
        // SAFETY: the guest passed a NULL-terminated array of pointers.
        let s = unsafe { *(p as *const u64) };
        if s == 0 {
            return Ok(v);
        }
        v.push(guest_str(s)?);
        p += 8;
    }
}

/// Works out what `execve(path, argv)` runs: the program's guest path and
/// the argument vector, after `#!` lines.
fn program(path: &str, mut argv: Vec<CString>) -> Result<(String, Vec<CString>), i64> {
    let mut path = path.to_owned();
    for _ in 0..4 {
        let r = fs::resolve_cwd(&path)?;
        if r.host.is_dir() {
            return Err(EACCES);
        }
        let host = CString::new(r.host.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
        // SAFETY: a valid C string.
        if unsafe { libc::access(host.as_ptr(), libc::X_OK) } != 0 {
            return Err(EACCES);
        }
        let mut head = [0u8; 256];
        let n = std::fs::File::open(&r.host)
            .and_then(|mut f| std::io::Read::read(&mut f, &mut head))
            .map_err(|_| EACCES)?;
        let head = &head[..n];
        if head.starts_with(b"\x7fELF") {
            if translated::image_path(&r.guest).is_none() {
                return Err(ENOEXEC);
            }
            return Ok((r.guest, argv));
        }
        let Some(line) = head.strip_prefix(b"#!") else {
            return Err(ENOEXEC);
        };
        let line = line.split(|&c| c == b'\n').next().unwrap_or_default();
        let line = String::from_utf8_lossy(line);
        let line = line.trim();
        let (interp, arg) = match line.split_once([' ', '\t']) {
            Some((i, a)) => (i, Some(a.trim())),
            None => (line, None),
        };
        if interp.is_empty() {
            return Err(ENOEXEC);
        }
        // The kernel's argument vector: the interpreter, its argument, the
        // script as execve named it, then the rest after argv[0].
        let mut v = vec![CString::new(interp).map_err(|_| EINVAL)?];
        if let Some(a) = arg.filter(|a| !a.is_empty()) {
            v.push(CString::new(a).map_err(|_| EINVAL)?);
        }
        v.push(CString::new(path.as_str()).map_err(|_| EINVAL)?);
        v.extend(argv.into_iter().skip(1));
        argv = v;
        path = interp.to_owned();
    }
    Err(ELOOP)
}

/// `execveat(dirfd, path, argv, envp, flags)`: a path relative to `dirfd`,
/// or with `AT_EMPTY_PATH` the file `dirfd` names.
pub(super) fn execveat(dirfd: i32, path: u64, argv: u64, envp: u64, flags: u64) -> i64 {
    const AT_FDCWD: i32 = -100;
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        return -EINVAL;
    }
    let p = match guest_str(path) {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(e) => return -e,
    };
    let full = if p.is_empty() && flags & AT_EMPTY_PATH != 0 {
        match fs::guest_path(dirfd) {
            Some(g) => g,
            None => return -EBADF,
        }
    } else if p.starts_with('/') || dirfd == AT_FDCWD {
        p
    } else {
        match fs::guest_path(dirfd) {
            Some(d) => format!("{}/{p}", d.trim_end_matches('/')),
            None => return -EBADF,
        }
    };
    exec_path(full, argv, envp)
}

/// `execve(path, argv, envp)`: on success, never returns.
pub(super) fn execve(path: u64, argv: u64, envp: u64) -> i64 {
    match guest_str(path) {
        Ok(p) => exec_path(p.to_string_lossy().into_owned(), argv, envp),
        Err(e) => -e,
    }
}

fn exec_path(path: String, argv: u64, envp: u64) -> i64 {
    let Some(exec) = EXEC.get() else {
        return -ENOSYS;
    };
    let (argv, envp) = match (guest_strings(argv), guest_strings(envp)) {
        (Ok(a), Ok(e)) => (a, e),
        _ => return -EFAULT,
    };
    if exec.translated.is_none() {
        // Without a translated root there is nothing to run.
        return -ENOEXEC;
    }
    let (program, argv) = match program(&path, argv) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    let (mask, ignored) = signal::for_exec();
    let mut args: Vec<CString> = Vec::new();
    let mut push = |s: &[u8]| args.push(CString::new(s).unwrap_or_default());
    push(exec.exe.as_os_str().as_bytes());
    push(b"run");
    push(b"--root");
    push(exec.root.as_os_str().as_bytes());
    if let Some(t) = &exec.translated {
        push(b"--translated");
        push(t.as_os_str().as_bytes());
    }
    push(b"--cwd");
    push(fs::cwd().as_bytes());
    push(b"--sigmask");
    push(format!("{mask:x}").as_bytes());
    push(b"--sigign");
    push(format!("{ignored:x}").as_bytes());
    push(b"--inherit-env");
    let (fds, kept) = super::files::for_exec();
    push(b"--fds");
    push(fds.as_bytes());
    push(b"--cred");
    push(super::ids::for_exec().as_bytes());
    if exec.strace {
        push(b"--strace");
    }
    if let Some(a0) = argv.first() {
        push(b"--argv0");
        push(a0.as_bytes());
    }
    push(program.as_bytes());
    for a in argv.iter().skip(1) {
        args.push(a.clone());
    }
    let mut av: Vec<*const libc::c_char> = args.iter().map(|a| a.as_ptr()).collect();
    av.push(std::ptr::null());
    let mut ev: Vec<*const libc::c_char> = envp.iter().map(|e| e.as_ptr()).collect();
    ev.push(std::ptr::null());
    // SAFETY: NULL-terminated arrays of valid C strings.
    let r = ret(unsafe { libc::execve(av[0], av.as_ptr(), ev.as_ptr()) }.into());
    super::files::exec_failed(&kept);
    r
}

/// `wait4(pid, status, options, rusage)`.
pub(super) fn wait4(pid: u64, status: u64, options: u64, rusage: u64) -> i64 {
    let Some(opts) = crate::signal::wait_options_to_darwin(options) else {
        return -EINVAL;
    };
    let mut st = 0;
    // struct rusage has the same layout on both.
    // SAFETY: rusage is a guest pointer or null.
    let r =
        ret(unsafe { libc::wait4(pid as i32, &mut st, opts, rusage as *mut libc::rusage) }.into());
    if r > 0 && status != 0 {
        // SAFETY: a guest pointer to an int.
        unsafe { *(status as *mut i32) = crate::signal::wait_status_to_linux(st) };
    }
    r
}

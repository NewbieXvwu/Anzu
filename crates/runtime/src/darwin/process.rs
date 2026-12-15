// SPDX-License-Identifier: GPL-3.0-or-later
//! Processes on macOS: a new process runs inside the same host process
//! ([`super::fork`]), `execve` replaces the program in place, `wait4`
//! reports children the way Linux would, and a guest thread is a host
//! thread.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::sync::MutexGuard;

use anzu_abi::errno::*;
use anzu_abi::uapi::{P_ALL, P_PID, WCONTINUED, WEXITED, WNOHANG, WNOWAIT, WSTOPPED};

use super::entry::Frame;
use super::files::guest;
use super::{files, fs, signal, task, translated};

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
    super::fork::fork(frame, flags, a)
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
    if super::fork::borrowed() {
        // A fork child on its parent's thread cannot run threads beside it.
        return -EAGAIN;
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

/// The pointers in a NULL-terminated guest array, as Linux's `count()` in
/// `fs/exec.c` reads `argv` and `envp`: `EFAULT` for a pointer it cannot
/// read. A null array is empty.
fn guest_pointers(mut p: u64) -> Result<Vec<u64>, i64> {
    let mut v = Vec::new();
    if p == 0 {
        return Ok(v);
    }
    loop {
        let mut w = [0; 8];
        if guest::read(p, &mut w) != w.len() {
            return Err(EFAULT);
        }
        match u64::from_le_bytes(w) {
            0 => return Ok(v),
            s => v.push(s),
        }
        p = p.checked_add(8).ok_or(EFAULT)?;
    }
}

/// The strings the pointers name, as Linux's `copy_strings()` copies them:
/// `EFAULT` for a fault before a string's NUL, `E2BIG` for a string longer
/// than `MAX_ARG_STRLEN`, 32 pages.
fn guest_strings(pointers: &[u64]) -> Result<Vec<CString>, i64> {
    const MAX_ARG_STRLEN: usize = 32 * super::vm::PAGE as usize;
    pointers
        .iter()
        .map(|&s| {
            let bytes = guest::c_string(s, MAX_ARG_STRLEN, E2BIG)?;
            CString::new(bytes).map_err(|_| EFAULT)
        })
        .collect()
}

/// execve(2): lookup and execute permission precede format detection,
/// including a script's interpreter and an ELF PT_INTERP. The VFS allows
/// a missing final component for creation, so resolution alone is insufficient.
pub(super) fn executable(path: &str) -> Result<crate::vfs::Resolved, i64> {
    let r = fs::resolve_cwd(path)?;
    if !r.host.metadata().map_err(io_errno)?.is_file() {
        return Err(EACCES);
    }
    let host = CString::new(r.host.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
    // SAFETY: a valid C string.
    if unsafe { libc::access(host.as_ptr(), libc::X_OK) } != 0 {
        return Err(-super::syscall::errno());
    }
    Ok(r)
}

fn io_errno(e: std::io::Error) -> i64 {
    crate::errno::from_darwin(e.raw_os_error().unwrap_or(libc::EIO))
}

/// Works out what `execve(path, argv)` runs: the program's guest path and
/// the argument vector, after `#!` lines.
fn program(path: &str, mut argv: Vec<CString>) -> Result<(String, Vec<CString>), i64> {
    let mut path = path.to_owned();
    for _ in 0..4 {
        let r = executable(&path)?;
        let mut head = [0u8; 256];
        let n = std::fs::File::open(&r.host)
            .and_then(|mut f| std::io::Read::read(&mut f, &mut head))
            .map_err(io_errno)?;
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
    let p = match guest::path(path) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    if p.is_empty() && flags & AT_EMPTY_PATH == 0 {
        return -ENOENT;
    }
    let full = if p.is_empty() {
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
    match guest::path(path) {
        Ok(p) => exec_path(p, argv, envp),
        Err(e) => -e,
    }
}

/// The argument and environment strings of `execve`, read in Linux's
/// order (`do_execveat_common()` in `fs/exec.c`): both arrays, then the
/// environment's strings, then the arguments'. Any failure leaves the
/// process as it was.
fn exec_strings(argv: u64, envp: u64) -> Result<(Vec<CString>, Vec<CString>), i64> {
    let argv = guest_pointers(argv)?;
    let envp = guest_pointers(envp)?;
    let envp = guest_strings(&envp)?;
    Ok((guest_strings(&argv)?, envp))
}

fn exec_path(path: String, argv: u64, envp: u64) -> i64 {
    let (argv, envp) = match exec_strings(argv, envp) {
        Ok(v) => v,
        Err(e) => return -e,
    };
    let (program, argv) = match program(&path, argv) {
        Ok(p) => p,
        Err(e) => return -e,
    };
    if let Err((errno, e)) = super::can_start(&program) {
        if super::syscall::strace() {
            eprintln!("anzu: execve {program}: {e}");
        }
        return -errno;
    }
    // The point of no return: from here a failure ends the process.
    if !task::zap_others(signal::wake, || {
        signal::park();
    }) {
        signal::exit_thread(0);
    }
    signal::exec(Box::new(move |mask| {
        if super::fork::borrowed() {
            super::fork::child_execs(program, argv, envp);
        }
        super::vm::unmap_all();
        files::exec();
        super::ids::with(|c| c.exec());
        fs::set_exe(program.clone());
        signal::restore_mask(&mask);
        let argv: Vec<&[u8]> = argv.iter().map(|a| a.as_bytes()).collect();
        let envp: Vec<&[u8]> = envp.iter().map(|e| e.as_bytes()).collect();
        let Err(e) = super::start(&program, &argv, &envp);
        eprintln!("anzu: execve {program}: {e}");
        // SAFETY: plain process calls; Linux kills a process whose execve
        // fails past this point.
        unsafe {
            libc::kill(libc::getpid(), libc::SIGKILL);
            libc::_exit(127)
        }
    }))
}

/// `wait4(pid, status, options, rusage)`, from the runtime's record of
/// the children. A process group selects every child.
pub(super) fn wait4(pid: u64, status: u64, options: u64, rusage: u64) -> i64 {
    if crate::signal::wait_options_to_darwin(options).is_none() {
        return -EINVAL;
    }
    let c = match wait(pid as i32, options as u32 & WNOHANG) {
        Ok(Some(c)) => c,
        Ok(None) => return 0,
        Err(e) => return -e,
    };
    // SAFETY: guest pointers to an int and a struct rusage, or null.
    unsafe {
        if status != 0 {
            *(status as *mut i32) = c.status.unwrap().0;
        }
        if rusage != 0 {
            std::ptr::write_bytes(rusage as *mut libc::rusage, 0, 1);
        }
    }
    c.pid.into()
}

/// Wait for an exit using the same interruptible child queue as wait4.
/// Anzu records exits, not stop or continue events.
pub(super) fn waitid(a: [u64; 6]) -> i64 {
    let options = a[3] as u32;
    if options & WEXITED == 0
        || options & !(WEXITED | WNOHANG | WNOWAIT | WSTOPPED | WCONTINUED) != 0
    {
        return -EINVAL;
    }
    let pid = match a[0] as u32 {
        P_ALL => 0,
        P_PID if a[1] as i32 > 0 => a[1] as i32,
        _ => return -EINVAL,
    };
    let info = match wait(pid, options) {
        Ok(Some(c)) => {
            let (status, uid) = c.status.unwrap();
            if a[4] != 0 {
                // SAFETY: guest rusage buffer, as for wait4.
                unsafe { std::ptr::write_bytes(a[4] as *mut libc::rusage, 0, 1) };
            }
            signal::child_info(c.pid, status, uid)
        }
        Ok(None) => [0; 128],
        Err(e) => return -e,
    };
    if a[2] != 0 {
        // SAFETY: guest siginfo_t output buffer.
        unsafe { (a[2] as *mut crate::signal::SigInfo).write(info) };
    }
    0
}

fn wait(pid: i32, options: u32) -> Result<Option<task::Child>, i64> {
    let p = task::process();
    let children = p.children.lock().unwrap();
    wait_child(children, pid, options, |children| {
        if signal::deliverable_pending() || task::interrupted() {
            return Err(EINTR);
        }
        Ok(p.child_ended
            .wait_timeout(children, std::time::Duration::from_millis(10))
            .unwrap()
            .0)
    })
}

type Children<'a> = MutexGuard<'a, Vec<task::Child>>;

fn wait_child<'a>(
    mut children: Children<'a>,
    pid: i32,
    options: u32,
    mut sleep: impl FnMut(Children<'a>) -> Result<Children<'a>, i64>,
) -> Result<Option<task::Child>, i64> {
    let selects = |c: &task::Child| pid <= 0 || c.pid == pid;
    loop {
        // Another waiter may have reaped the last match while we slept.
        if !children.iter().any(selects) {
            return Err(ECHILD);
        }
        if let Some(i) = children
            .iter()
            .position(|c| selects(c) && c.status.is_some())
        {
            let child = if options & WNOWAIT != 0 {
                task::Child {
                    pid: children[i].pid,
                    status: children[i].status,
                }
            } else {
                children.remove(i)
            };
            return Ok(Some(child));
        }
        if options & WNOHANG != 0 {
            return Ok(None);
        }
        children = sleep(children)?;
    }
}

#[test]
fn another_waiter_reaped_the_child() {
    let list = std::sync::Mutex::new(vec![task::Child {
        pid: 42,
        status: None,
    }]);
    let result = wait_child(list.lock().unwrap(), 42, 0, |mut children| {
        // The other waiter consumes the status while our lock is released.
        assert_eq!(children.len(), 1, "slept again after the last child left");
        children.clear();
        Ok(children)
    });
    assert!(matches!(result, Err(ECHILD)));
}

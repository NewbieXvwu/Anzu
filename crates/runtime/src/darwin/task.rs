// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-thread and per-process runtime state: one [`Task`] for each guest
//! thread, one [`Process`] for each guest process.
//!
//! Each guest thread runs on a host thread of its own, and finds its task
//! through a host thread-specific data key. Rust code reads the key with
//! `pthread_getspecific`; the system-call entry, which must not call
//! anything before it has saved the guest's registers, reads the same slot
//! straight from the thread's TSD block (`TPIDRRO_EL0`), the way Darwin's
//! own `pthread_getspecific` does. [`init`] checks that both agree before
//! the guest starts.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use super::signal::TaskSignals;
use crate::cred::Creds;
use crate::fdtable::FdTable;
use crate::mm::Maps;

/// The runtime's state for one guest process: what Linux keeps per thread
/// group.
pub(super) struct Process {
    /// The process id: the first thread's id.
    pid: AtomicI32,
    /// Live guest threads, by thread id.
    threads: Mutex<HashMap<i32, usize>>,
    /// The exit code of the first thread, if it left while others ran on.
    first_exit: AtomicI32,
    /// Host threads created for guest threads that have no task yet.
    starting: AtomicUsize,
    /// Set while one thread's `execve` ends the others.
    execing: AtomicBool,
    pub files: Mutex<FdTable<Arc<super::files::File>>>,
    pub creds: Mutex<Creds>,
    pub fs: Mutex<Option<super::fs::Fs>>,
    pub maps: Mutex<Maps>,
    pub signals: super::signal::ProcessSignals,
}

impl Process {
    fn new(pid: i32) -> Process {
        Process {
            pid: AtomicI32::new(pid),
            threads: Mutex::new(HashMap::new()),
            first_exit: AtomicI32::new(-1),
            starting: AtomicUsize::new(0),
            execing: AtomicBool::new(false),
            files: Mutex::new(FdTable::default()),
            creds: Mutex::new(Creds::new(0, 0)),
            fs: Mutex::new(None),
            maps: Mutex::new(Maps::new()),
            signals: Default::default(),
        }
    }

    pub fn pid(&self) -> i32 {
        self.pid.load(Ordering::Relaxed)
    }
}

/// The first process, which the runtime starts.
static FIRST: OnceLock<Arc<Process>> = OnceLock::new();

/// The process of the calling guest thread; before the first thread has
/// its task, and on host threads that run no guest thread, the first one.
pub(super) fn process() -> &'static Process {
    match current() {
        Some(t) => &t.process,
        // SAFETY: a plain process query.
        None => FIRST.get_or_init(|| Arc::new(Process::new(unsafe { libc::getpid() }))),
    }
}

/// The runtime's state for one guest thread.
#[repr(C)]
pub(super) struct Task {
    /// Set while runtime code runs on this thread: from system-call entry
    /// until the guest's thread pointer is back, and before the program
    /// starts. The signal handler reads it to tell guest code from host
    /// code. The entry assembly reaches it at offset 0.
    pub in_host: AtomicU32,
    /// The guest thread id: the process id for the first thread.
    pub tid: AtomicI32,
    /// Where `CLONE_CHILD_CLEARTID` or `set_tid_address` asked for a zero
    /// when the thread exits.
    pub clear_tid: AtomicU64,
    /// The host thread it runs on.
    pub host: usize,
    /// Free host stack the thread ends on, so that it no longer uses the
    /// guest stack once it has cleared `clear_tid`: below the frames that
    /// started the guest, which never return.
    pub exit_stack: u64,
    pub signals: TaskSignals,
    pub futex: super::futex::Waiting,
    /// The process the thread belongs to.
    pub process: Arc<Process>,
    /// Set when another thread's `execve` ends this one: it exits at its
    /// next system-call return, or at once if it runs guest code.
    pub zap: AtomicBool,
}

impl Task {
    fn new(tid: i32, process: Arc<Process>) -> Task {
        Task {
            in_host: AtomicU32::new(1),
            tid: AtomicI32::new(tid),
            clear_tid: AtomicU64::new(0),
            // SAFETY: a plain thread query.
            host: unsafe { libc::pthread_self() } as usize,
            exit_stack: stack_pointer() & !15,
            signals: TaskSignals::default(),
            futex: Default::default(),
            process,
            zap: AtomicBool::new(false),
        }
    }

    pub fn tid(&self) -> i32 {
        self.tid.load(Ordering::Relaxed)
    }
}

#[inline(never)]
fn stack_pointer() -> u64 {
    let sp: u64;
    // SAFETY: reads the stack pointer.
    unsafe { std::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack)) };
    sp
}

/// The next thread id to try. Ids of later threads start above every
/// Darwin process id, so they never name another process.
static NEXT_TID: AtomicI32 = AtomicI32::new(FIRST_TID);
const FIRST_TID: i32 = 100_000;
/// Linux's highest possible thread id (`PID_MAX_LIMIT`).
const LAST_TID: i32 = 1 << 22;

const _: () = assert!(std::mem::offset_of!(Task, in_host) == 0);

/// The TSD key that holds each guest thread's [`Task`]; the entry assembly
/// loads it, so it is read as a plain word there.
#[unsafe(no_mangle)]
pub static ANZU_TASK_KEY: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Creates the key and the task of the calling thread, the guest's first.
pub(super) fn init() -> Result<(), String> {
    let mut key: libc::pthread_key_t = 0;
    // SAFETY: creates a key with no destructor.
    if unsafe { libc::pthread_key_create(&mut key, None) } != 0 {
        return Err("creating the task key failed".into());
    }
    let key = key as usize;
    ANZU_TASK_KEY.store(key, Ordering::SeqCst);
    process();
    let first = FIRST.get().expect("created above").clone();
    let task = install(Task::new(first.pid(), first))?;
    if direct(key) != task.cast() {
        return Err("this host's thread-specific data layout is not the expected one".into());
    }
    Ok(())
}

/// Makes `task` the calling host thread's and records it as live.
fn install(task: Task) -> Result<*mut Task, String> {
    let tid = task.tid();
    let task = Box::into_raw(Box::new(task));
    let key = ANZU_TASK_KEY.load(Ordering::Relaxed);
    // SAFETY: the task lives until its thread exits.
    if unsafe { libc::pthread_setspecific(key as libc::pthread_key_t, task.cast()) } != 0 {
        // SAFETY: not shared with anything yet.
        drop(unsafe { Box::from_raw(task) });
        return Err("setting the task key failed".into());
    }
    // SAFETY: just made, and freed only by its own thread.
    let p = unsafe { &(*task).process };
    p.threads.lock().unwrap().insert(tid, task as usize);
    Ok(task)
}

/// A thread id for a new guest thread, unused in this process.
pub(super) fn next_tid() -> i32 {
    let threads = process().threads.lock().unwrap();
    loop {
        let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);
        if tid >= LAST_TID {
            NEXT_TID.store(FIRST_TID, Ordering::Relaxed);
            continue;
        }
        if !threads.contains_key(&tid) {
            return tid;
        }
    }
}

/// Counts a host thread about to start a guest thread, until [`start`].
pub(super) fn starting() {
    process().starting.fetch_add(1, Ordering::SeqCst);
}

/// Undoes [`starting`] for a thread that was not created.
pub(super) fn not_started() {
    process().starting.fetch_sub(1, Ordering::SeqCst);
}

/// Gives the calling host thread, a new guest thread, its task.
pub(super) fn start(tid: i32, clear_tid: u64, process: Arc<Process>) -> Result<(), String> {
    let p = process.clone();
    let task = Task::new(tid, process);
    task.clear_tid.store(clear_tid, Ordering::Relaxed);
    let r = install(task);
    // A thread that starts while an execve ends the others goes too.
    if p.execing.load(Ordering::SeqCst)
        && let Ok(t) = r
    {
        // SAFETY: just installed, and only this thread frees it.
        unsafe { (*t).zap.store(true, Ordering::SeqCst) };
    }
    p.starting.fetch_sub(1, Ordering::SeqCst);
    r.map(drop)
}

/// For `execve`: ends every other guest thread of this process and waits
/// until they are gone, then makes the caller the first thread, its id the
/// process id. Returns false if another thread's `execve` got there first;
/// then the caller is being ended too.
pub(super) fn zap_others(wake: impl Fn(&Task)) -> bool {
    let p = process();
    if p.execing.swap(true, Ordering::SeqCst) {
        return false;
    }
    let me = this() as *const Task as usize;
    loop {
        let others: Vec<usize> = {
            let threads = p.threads.lock().unwrap();
            threads
                .iter()
                .filter(|&(_, &t)| t != me)
                .map(|(_, &t)| t)
                .collect()
        };
        if others.is_empty() && p.starting.load(Ordering::SeqCst) == 0 {
            break;
        }
        for t in others {
            // Asking again is harmless; a thread may have been between
            // checks the first time. The lock keeps the task alive.
            let threads = p.threads.lock().unwrap();
            if threads.values().any(|&x| x == t) {
                // SAFETY: still in the table, so not freed.
                let task = unsafe { &*(t as *const Task) };
                task.zap.store(true, Ordering::SeqCst);
                wake(task);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    let t = this();
    let pid = p.pid();
    let old = t.tid();
    t.tid.store(pid, Ordering::Relaxed);
    t.clear_tid.store(0, Ordering::Relaxed);
    let mut threads = p.threads.lock().unwrap();
    threads.remove(&old);
    threads.insert(pid, me);
    p.first_exit.store(-1, Ordering::Relaxed);
    p.execing.store(false, Ordering::SeqCst);
    true
}

/// Runs `f` on the live guest thread `tid` of this process, which stays
/// live until `f` returns.
pub(super) fn with_live<R>(tid: i32, f: impl FnOnce(&Task) -> R) -> Option<R> {
    let threads = process().threads.lock().unwrap();
    let task = *threads.get(&tid)?;
    // SAFETY: a task leaves the table before it is freed, and the lock
    // keeps it in the table.
    Some(f(unsafe { &*(task as *const Task) }))
}

/// Whether `tid` names a live guest thread of this process.
pub(super) fn is_live(tid: i32) -> bool {
    process().threads.lock().unwrap().contains_key(&tid)
}

/// After `fork`, in the child: the calling thread is the only one, and
/// its id is the new process id.
pub(super) fn forked() {
    let t = this();
    let p = &t.process;
    // SAFETY: a plain process query.
    let pid = unsafe { libc::getpid() };
    p.pid.store(pid, Ordering::Relaxed);
    t.tid.store(pid, Ordering::Relaxed);
    t.clear_tid.store(0, Ordering::Relaxed);
    let mut threads = p.threads.lock().unwrap();
    threads.clear();
    threads.insert(pid, t as *const Task as usize);
    p.first_exit.store(-1, Ordering::Relaxed);
    p.starting.store(0, Ordering::SeqCst);
    p.execing.store(false, Ordering::SeqCst);
}

/// Ends the calling guest thread: clears its `clear_tid` word and wakes a
/// waiter on it, then exits
/// the process if it was the last thread, with the first thread's code if
/// that one left earlier. Otherwise returns, and the caller ends the host
/// thread.
pub(super) fn exit(code: i32) {
    let t = this();
    let clear = t.clear_tid.load(Ordering::Relaxed);
    if clear != 0 {
        // SAFETY: the guest gave this address for the thread id.
        unsafe { std::ptr::write_volatile(clear as *mut i32, 0) };
        super::futex::wake_one(clear);
    }
    let tid = t.tid();
    let p = &t.process;
    let mut threads = p.threads.lock().unwrap();
    threads.remove(&tid);
    if tid == p.pid() {
        p.first_exit.store(code, Ordering::Relaxed);
    }
    if threads.is_empty() {
        let first = p.first_exit.load(Ordering::Relaxed);
        // SAFETY: plain exit.
        unsafe { libc::_exit(if first >= 0 { first } else { code }) };
    }
}

/// Frees the calling thread's task once nothing on the thread uses it any
/// more: host signals are blocked and the guest will not run here again.
pub(super) fn release() {
    let key = ANZU_TASK_KEY.load(Ordering::Relaxed);
    // SAFETY: the slot holds this thread's task, from install.
    unsafe {
        let task = libc::pthread_getspecific(key as libc::pthread_key_t) as *mut Task;
        libc::pthread_setspecific(key as libc::pthread_key_t, std::ptr::null());
        if !task.is_null() {
            drop(Box::from_raw(task));
        }
    }
}

/// The slot for `key` read the way the system-call entry reads it.
fn direct(key: usize) -> *mut libc::c_void {
    let base: u64;
    // SAFETY: TPIDRRO_EL0 holds the address of this thread's TSD block,
    // with the CPU number in its low bits on some releases.
    unsafe {
        std::arch::asm!("mrs {}, tpidrro_el0", out(reg) base, options(nomem, nostack));
        *((base & !7) as *const *mut libc::c_void).add(key)
    }
}

/// The calling thread's task, if it runs a guest thread.
pub(super) fn current() -> Option<&'static Task> {
    let key = ANZU_TASK_KEY.load(Ordering::Relaxed);
    if key == usize::MAX {
        return None;
    }
    // SAFETY: the slot holds null or a task that outlives its thread's use.
    unsafe { (libc::pthread_getspecific(key as libc::pthread_key_t) as *const Task).as_ref() }
}

/// The calling thread's task, for code that only runs on guest threads.
pub(super) fn this() -> &'static Task {
    current().expect("a guest thread has a task")
}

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
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, Weak};

use super::signal::TaskSignals;
use crate::attrs::ProcessAttrs;
use crate::cpu::CpuModel;
use crate::cred::Creds;
use crate::fdtable::FdTable;
use crate::mm::Maps;

/// The runtime's state for one guest process: what Linux keeps per thread
/// group.
pub(super) struct Process {
    /// The process id: the first thread's id.
    pid: AtomicI32,
    /// The parent's process id.
    pub ppid: AtomicI32,
    /// The parent, if it is a guest process of this runtime.
    parent: Mutex<Weak<Process>>,
    /// Children started by fork emulation, until `wait4` reaps them.
    pub children: Mutex<Vec<Child>>,
    /// Signalled when a child ends.
    pub child_ended: Condvar,
    /// Set while this process is a fork child running on its parent's
    /// thread, with what puts the parent back.
    pub borrow: Mutex<Option<Box<super::fork::Borrow>>>,
    /// Live guest threads, by thread id.
    threads: Mutex<HashMap<i32, usize>>,
    /// The Linux wait status of the first thread, if it left while others
    /// ran on.
    first_exit: AtomicI32,
    /// Host threads created for guest threads that have no task yet.
    starting: AtomicUsize,
    /// Set while one thread's `execve` ends the others.
    execing: AtomicBool,
    /// The task of the thread that has the others stopped for an emulated
    /// `fork`, or zero.
    stopper: AtomicUsize,
    /// Counts stops, so that a thread tells this stop from the last.
    stop_gen: AtomicU64,
    pub files: Mutex<FdTable<Arc<super::files::File>>>,
    pub creds: Mutex<Creds>,
    pub attrs: Mutex<ProcessAttrs>,
    pub fs: Mutex<Option<super::fs::Fs>>,
    pub maps: Mutex<Maps>,
    /// userfaultfd registrations of this process's memory. A fork child
    /// starts without any, as on Linux.
    pub uffd: super::uffd::Mm,
    pub signals: super::signal::ProcessSignals,
    pub cpu: Mutex<Option<Arc<CpuModel>>>,
    /// What the running program was started with.
    pub exec: Mutex<Exec>,
}

/// What `/proc/self` reports about the running program.
#[derive(Clone, Default)]
pub(super) struct Exec {
    /// The arguments, each ended by a NUL, as `/proc/self/cmdline` shows.
    pub cmdline: Vec<u8>,
    /// The initial stack pointer, `/proc/self/stat`'s `startstack`.
    pub start_stack: u64,
}

impl Process {
    fn new(pid: i32) -> Process {
        Process {
            pid: AtomicI32::new(pid),
            // SAFETY: a plain process query.
            ppid: AtomicI32::new(unsafe { libc::getppid() }),
            parent: Mutex::new(Weak::new()),
            children: Mutex::new(Vec::new()),
            child_ended: Condvar::new(),
            borrow: Mutex::new(None),
            threads: Mutex::new(HashMap::new()),
            first_exit: AtomicI32::new(-1),
            starting: AtomicUsize::new(0),
            execing: AtomicBool::new(false),
            stopper: AtomicUsize::new(0),
            stop_gen: AtomicU64::new(0),
            files: Mutex::new(FdTable::default()),
            creds: Mutex::new(Creds::new(0, 0)),
            attrs: Mutex::new(ProcessAttrs::new()),
            fs: Mutex::new(None),
            maps: Mutex::new(Maps::new()),
            uffd: Default::default(),
            signals: Default::default(),
            exec: Mutex::new(Exec::default()),
            cpu: Mutex::new(None),
        }
    }

    pub fn pid(&self) -> i32 {
        self.pid.load(Ordering::Relaxed)
    }

    /// A child of `parent` with process id `pid` and copies of its state,
    /// as `fork` leaves them.
    pub fn forked(parent: &Arc<Process>, pid: i32) -> Arc<Process> {
        let p = Process::new(pid);
        p.ppid.store(parent.pid(), Ordering::Relaxed);
        *p.parent.lock().unwrap() = Arc::downgrade(parent);
        *p.files.lock().unwrap() = parent.files.lock().unwrap().clone();
        *p.creds.lock().unwrap() = parent.creds.lock().unwrap().clone();
        *p.attrs.lock().unwrap() = parent.attrs.lock().unwrap().fork_clone();
        *p.fs.lock().unwrap() = parent.fs.lock().unwrap().clone();
        *p.maps.lock().unwrap() = parent.maps.lock().unwrap().clone();
        p.signals.copy_from(&parent.signals);
        *p.exec.lock().unwrap() = parent.exec.lock().unwrap().clone();
        *p.cpu.lock().unwrap() = parent.cpu.lock().unwrap().clone();
        let p = Arc::new(p);
        PROCESSES.lock().unwrap().insert(pid, Arc::downgrade(&p));
        parent
            .children
            .lock()
            .unwrap()
            .push(Child { pid, status: None });
        p
    }

    /// Whether this is the process the runtime started, whose end ends
    /// the host process.
    pub fn is_first(&self) -> bool {
        FIRST
            .get()
            .is_some_and(|f| std::ptr::eq(Arc::as_ptr(f), self))
    }

    /// Whether the process has one thread and starts no other.
    pub fn is_single_threaded(&self) -> bool {
        self.threads.lock().unwrap().len() == 1 && self.starting.load(Ordering::SeqCst) == 0
    }

    /// Forgets thread `tid`, which leaves without [`exit`].
    pub fn remove_thread(&self, tid: i32) {
        self.threads.lock().unwrap().remove(&tid);
    }

    /// Counts a host thread about to start a guest thread here, until
    /// [`start`].
    pub fn add_starting(&self) {
        self.starting.fetch_add(1, Ordering::SeqCst);
    }

    /// Undoes [`Process::add_starting`] for a thread that was not created.
    pub fn remove_starting(&self) {
        self.starting.fetch_sub(1, Ordering::SeqCst);
    }

    /// The number of live guest threads.
    pub fn thread_count(&self) -> usize {
        self.threads.lock().unwrap().len()
    }

    /// Calls `f` with one live thread of this process, its first if it
    /// still runs.
    pub fn with_thread<R>(&self, f: impl FnOnce(&Task) -> R) -> Option<R> {
        let threads = self.threads.lock().unwrap();
        let t = threads
            .get(&self.pid())
            .or_else(|| threads.values().next())?;
        // SAFETY: a task leaves the table before it is freed, and the lock
        // keeps it there.
        Some(f(unsafe { &*(*t as *const Task) }))
    }

    /// Ends the process after its last thread left, with Linux wait status
    /// `status`: unmaps its memory, closes its descriptors, and tells the
    /// parent.
    pub fn ended(&self, status: i32) {
        let regions: Vec<(u64, u64)> = {
            let mut m = self.maps.lock().unwrap_or_else(|e| e.into_inner());
            let r = m.iter().map(|(s, r)| (s, r.end - s)).collect();
            m.clear();
            r
        };
        for (start, len) in regions {
            // SAFETY: this process's own mappings; none of its code runs.
            unsafe { libc::munmap(start as *mut _, len as usize) };
        }
        self.release_files();
        self.report(status);
    }

    /// Closes every descriptor, as an ending process does before its
    /// parent hears of it.
    pub fn release_files(&self) {
        let old = std::mem::take(&mut *self.files.lock().unwrap());
        drop(old);
    }

    /// Records `status` with the parent, wakes its `wait4` and sends it
    /// `SIGCHLD`, then forgets the process.
    pub fn report(&self, status: i32) {
        let pid = self.pid();
        PROCESSES.lock().unwrap().remove(&pid);
        let Some(parent) = self.parent.lock().unwrap().upgrade() else {
            return;
        };
        {
            let mut c = parent.children.lock().unwrap();
            if let Some(child) = c.iter_mut().find(|c| c.pid == pid) {
                child.status = Some((status, super::ids::with(|c| c.uid)));
            }
        }
        parent.child_ended.notify_all();
        super::signal::child_ended(&parent, pid, status);
    }
}

/// A child of a process, live or ended.
pub(super) struct Child {
    pub pid: i32,
    /// The Linux wait status and real uid at exit, for wait4 and waitid.
    pub status: Option<(i32, u32)>,
}

/// The live guest processes, by process id.
static PROCESSES: LazyLock<Mutex<HashMap<i32, Weak<Process>>>> = LazyLock::new(Default::default);

/// The live guest process `pid`.
pub(super) fn find_process(pid: i32) -> Option<Arc<Process>> {
    let first = FIRST.get()?;
    if first.pid() == pid {
        return Some(first.clone());
    }
    PROCESSES.lock().unwrap().get(&pid)?.upgrade()
}

/// Every live guest process.
pub(super) fn all_processes() -> Vec<Arc<Process>> {
    let mut all: Vec<Arc<Process>> = PROCESSES
        .lock()
        .unwrap()
        .values()
        .filter_map(Weak::upgrade)
        .collect();
    all.extend(FIRST.get().cloned());
    all
}

/// Runs `f` on the live guest thread `tid`, of process `tgid` if given,
/// which stays live until `f` returns.
pub(super) fn with_task<R>(tgid: Option<i32>, tid: i32, f: impl FnOnce(&Task) -> R) -> Option<R> {
    let procs = match tgid {
        Some(g) => find_process(g).into_iter().collect(),
        None => all_processes(),
    };
    for p in procs {
        let threads = p.threads.lock().unwrap();
        if let Some(&t) = threads.get(&tid) {
            // SAFETY: a task leaves the table before it is freed, and the
            // lock keeps it there.
            return Some(f(unsafe { &*(t as *const Task) }));
        }
    }
    None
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
    pub binder: super::binder::Waiting,
    /// The process the thread belongs to.
    pub process: Arc<Process>,
    /// Set when another thread's `execve` ends this one: it exits at its
    /// next system-call return, or at once if it runs guest code.
    pub zap: AtomicBool,
    /// The stop of its process this thread waits out, or zero.
    parked: AtomicU64,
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
            binder: Default::default(),
            process,
            zap: AtomicBool::new(false),
            parked: AtomicU64::new(0),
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

/// Enables runtime assertions of the `in_host` and `TPIDR2_EL0` invariants at
/// every guest/host transition (`ANZU_CHECK_INVARIANTS=1`); off by default.
#[unsafe(no_mangle)]
pub static ANZU_CHECK_INVARIANTS: AtomicU32 = AtomicU32::new(0);

/// Turns invariant checking on or off (`ANZU_CHECK_INVARIANTS=1`).
pub fn set_check_invariants(on: bool) {
    ANZU_CHECK_INVARIANTS.store(u32::from(on), Ordering::SeqCst);
}

#[inline(always)]
pub(super) fn check_invariants() -> bool {
    ANZU_CHECK_INVARIANTS.load(Ordering::Relaxed) != 0
}

#[inline(always)]
pub(super) fn read_tpidr2() -> u64 {
    let v: u64;
    // SAFETY: only called when `super::signal::sme()` is true, after `sme_usable()`.
    unsafe { std::arch::asm!("mrs {}, S3_3_C13_C0_5", out(reg) v, options(nomem, nostack)) };
    v
}

#[inline(always)]
pub(super) fn write_tpidr2(v: u64) {
    // SAFETY: only called when `super::signal::sme()` is true, after `sme_usable()`.
    unsafe { std::arch::asm!("msr S3_3_C13_C0_5, {}", in(reg) v, options(nomem, nostack)) };
}

#[inline(always)]
pub(super) fn swap_tpidr2(v: u64) -> u64 {
    let old = read_tpidr2();
    write_tpidr2(v);
    old
}

#[cold]
pub(super) fn invariant_fail(where_: &str, msg: &str) -> ! {
    let mut buf = [0u8; 256];
    let total = buf.len();
    let len = {
        let mut cur = &mut buf[..];
        let _ = writeln!(cur, "anzu: invariant violation at {where_}: {msg}");
        total - cur.len()
    };
    // SAFETY: async-signal-safe write to stderr and immediate termination.
    unsafe {
        libc::write(libc::STDERR_FILENO, buf.as_ptr().cast(), len);
        libc::_exit(126)
    }
}

#[cold]
fn invariant_fail_vals(where_: &str, detail: &str, in_host: u32, tpidr2: u64, expected: u64) -> ! {
    let mut buf = [0u8; 256];
    let total = buf.len();
    let len = {
        let mut cur = &mut buf[..];
        let _ = writeln!(
            cur,
            "anzu: invariant violation at {where_}: {detail} (in_host={in_host}, tpidr2={tpidr2:#x}, expected={expected:#x})"
        );
        total - cur.len()
    };
    // SAFETY: async-signal-safe write to stderr and immediate termination.
    unsafe {
        libc::write(libc::STDERR_FILENO, buf.as_ptr().cast(), len);
        libc::_exit(126)
    }
}

/// Asserts that runtime code on a guest thread runs with `in_host != 0` and
/// `TPIDR2_EL0 == 0` (in SME mode).
#[inline(always)]
pub(super) fn assert_in_host(where_: &str) {
    if !check_invariants() {
        return;
    }
    let Some(t) = current() else {
        invariant_fail(where_, "expected a guest thread task");
    };
    let in_host = t.in_host.load(Ordering::SeqCst);
    let tp = if super::signal::sme() {
        read_tpidr2()
    } else {
        0
    };
    if in_host == 0 || tp != 0 {
        invariant_fail_vals(where_, "host invariant broken", in_host, tp, 0);
    }
}

/// Asserts that a non-guest runtime thread (or pre-init/post-release thread)
/// has no task and `TPIDR2_EL0 == 0` (in SME mode).
#[inline(always)]
pub(super) fn assert_non_guest_host(where_: &str) {
    if !check_invariants() {
        return;
    }
    if current().is_some() {
        invariant_fail(where_, "expected no guest task on non-guest thread");
    }
    if super::signal::sme() {
        let tp = read_tpidr2();
        if tp != 0 {
            invariant_fail_vals(where_, "non-guest TPIDR2_EL0 non-zero", 0, tp, 0);
        }
    }
}

/// Asserts host invariants regardless of whether the caller is a guest thread
/// or a runtime helper thread (e.g. binder waker).
#[inline(always)]
pub(super) fn assert_any_host(where_: &str) {
    if !check_invariants() {
        return;
    }
    let in_host = current().map_or(1, |t| t.in_host.load(Ordering::SeqCst));
    let tp = if super::signal::sme() {
        read_tpidr2()
    } else {
        0
    };
    if in_host == 0 || tp != 0 {
        invariant_fail_vals(where_, "any-host invariant broken", in_host, tp, 0);
    }
}

/// Asserts that guest code is entered/resumed with `in_host == 0` and
/// `TPIDR2_EL0 == expected_tp` (in SME mode).
#[inline(always)]
pub(super) fn assert_in_guest(where_: &str, expected_tp: u64) {
    if !check_invariants() {
        return;
    }
    let Some(t) = current() else {
        invariant_fail(where_, "expected a guest thread task");
    };
    let in_host = t.in_host.load(Ordering::SeqCst);
    let tp = if super::signal::sme() {
        read_tpidr2()
    } else {
        expected_tp
    };
    if in_host != 0 || tp != expected_tp {
        invariant_fail_vals(where_, "guest invariant broken", in_host, tp, expected_tp);
    }
}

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

/// An id for a new guest thread or process, unused by every guest process
/// and every child not yet reaped.
pub(super) fn next_tid() -> i32 {
    let all = all_processes();
    let in_use = |id: i32| {
        all.iter().any(|p| {
            p.pid() == id
                || p.threads.lock().unwrap().contains_key(&id)
                || p.children.lock().unwrap().iter().any(|c| c.pid == id)
        })
    };
    loop {
        let tid = NEXT_TID.fetch_add(1, Ordering::Relaxed);
        if tid >= LAST_TID {
            NEXT_TID.store(FIRST_TID, Ordering::Relaxed);
            continue;
        }
        if !in_use(tid) {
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
    let t = r?;
    // SAFETY: just installed, and only this thread frees it.
    wait_while_stopped(unsafe { &*t });
    Ok(())
}

/// Gives the calling host thread a task for the child of an emulated
/// `fork`, in place of the parent's, which stays allocated: the child ends
/// on the parent's host stack.
pub(super) fn install_forked(
    tid: i32,
    process: Arc<Process>,
    exit_stack: u64,
    clear_tid: u64,
) -> Result<*mut Task, String> {
    let mut task = Task::new(tid, process);
    task.exit_stack = exit_stack;
    task.clear_tid.store(clear_tid, Ordering::Relaxed);
    install(task)
}

/// Makes `parent` the calling host thread's task again and frees the
/// task it replaces, which no thread table lists any more.
///
/// # Safety
/// `parent` is the task [`install_forked`] replaced, and nothing uses the
/// current task after this.
pub(super) unsafe fn reinstate(parent: *mut Task) {
    let key = ANZU_TASK_KEY.load(Ordering::Relaxed) as libc::pthread_key_t;
    // SAFETY: the slot holds the child's task, from install.
    unsafe {
        let child = libc::pthread_getspecific(key) as *mut Task;
        libc::pthread_setspecific(key, parent.cast());
        if !child.is_null() && child != parent {
            drop(Box::from_raw(child));
        }
    }
}

/// For `execve`: ends every other guest thread of this process and waits
/// until they are gone, then makes the caller the first thread, its id the
/// process id. Returns false if another thread's `execve` got there first;
/// then the caller is being ended too.
///
/// `park` waits out another thread's stop of the process, which may come
/// while the others end.
pub(super) fn zap_others(wake: impl Fn(&Task), park: impl Fn()) -> bool {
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
        if stop_requested(this()) {
            park();
            continue;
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

/// For an emulated `fork` in a process with other threads: stops each of
/// them where it holds no runtime lock and touches no guest memory, and
/// waits until all have stopped and none is starting. They stay stopped
/// until [`resume_others`]. Returns false when another thread's `execve`
/// or `exit_group` ends the caller instead.
pub(super) fn stop_others(wake: impl Fn(&Task), park: impl Fn()) -> bool {
    let t = this();
    let p = &t.process;
    let me = t as *const Task as usize;
    loop {
        if p.execing.load(Ordering::SeqCst) {
            // The caller is about to be zapped.
            while !t.zap.load(Ordering::SeqCst) {
                if stop_requested(t) {
                    park();
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            return false;
        }
        if p.stopper
            .compare_exchange(0, me, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            break;
        }
        // Another thread forks first.
        park();
    }
    let gen_ = p.stop_gen.fetch_add(1, Ordering::SeqCst) + 1;
    loop {
        let others: Vec<usize> = {
            let threads = p.threads.lock().unwrap();
            threads
                .values()
                .copied()
                .filter(|&x| {
                    // SAFETY: in the table, so not freed.
                    x != me
                        && unsafe { &*(x as *const Task) }
                            .parked
                            .load(Ordering::SeqCst)
                            != gen_
                })
                .collect()
        };
        if others.is_empty() && p.starting.load(Ordering::SeqCst) == 0 {
            return true;
        }
        for x in others {
            let threads = p.threads.lock().unwrap();
            if threads.values().any(|&y| y == x) {
                // SAFETY: still in the table, so not freed.
                wake(unsafe { &*(x as *const Task) });
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Lets the threads [`stop_others`] stopped in `p` run again.
pub(super) fn resume_others(p: &Process) {
    p.stopper.store(0, Ordering::SeqCst);
}

/// Whether another thread of `t`'s process wants it stopped.
pub(super) fn stop_requested(t: &Task) -> bool {
    let s = t.process.stopper.load(Ordering::SeqCst);
    s != 0 && s != t as *const Task as usize
}

/// Waits while another thread of `t`'s process has it stopped; whether it
/// waited. Safe in a signal handler: it takes no lock and allocates
/// nothing.
pub(super) fn wait_while_stopped(t: &Task) -> bool {
    let p = &t.process;
    let mut waited = false;
    while stop_requested(t) {
        let g = p.stop_gen.load(Ordering::SeqCst);
        t.parked.store(g, Ordering::SeqCst);
        waited = true;
        while stop_requested(t) && p.stop_gen.load(Ordering::SeqCst) == g {
            let ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000,
            };
            // SAFETY: a plain sleep.
            unsafe { libc::nanosleep(&ts, std::ptr::null_mut()) };
        }
    }
    t.parked.store(0, Ordering::SeqCst);
    waited
}

/// Whether the calling thread's blocking call has to end early: another
/// thread's `execve` ends it, or another thread stops it.
pub(super) fn interrupted() -> bool {
    let t = this();
    t.zap.load(Ordering::SeqCst) || stop_requested(t)
}

/// Ends the calling guest thread with Linux wait status `status`: clears
/// its `clear_tid` word and wakes a waiter on it. When it was the last
/// thread, the process ends with the first thread's status if that one
/// left earlier: the first process ends the host process, any other is
/// [`Process::ended`]. Otherwise, and after a later process ended, it
/// returns, and the caller ends the host thread.
pub(super) fn exit(status: i32) {
    let t = this();
    // Its clear_tid word is guest memory, which a stop keeps unchanged.
    wait_while_stopped(t);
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
        p.first_exit.store(status, Ordering::Relaxed);
    }
    if threads.is_empty() {
        let first = p.first_exit.load(Ordering::Relaxed);
        let status = if first >= 0 { first } else { status };
        drop(threads);
        if p.is_first() {
            exit_host(status);
        }
        p.ended(status);
    }
}

/// Ends the host process the way Linux wait status `status` says: with
/// its exit code, or killed by its signal.
pub(super) fn exit_host(status: i32) -> ! {
    let s = (status & 0x7f) as u32;
    if s != 0 {
        if let Some(d) = crate::signal::to_darwin(s) {
            // SAFETY: plain signal calls.
            unsafe {
                libc::signal(d as i32, libc::SIG_DFL);
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, d as i32);
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                libc::raise(d as i32);
            }
        }
        // SAFETY: plain exit.
        unsafe { libc::_exit(128 + s as i32) }
    }
    // SAFETY: plain exit.
    unsafe { libc::_exit((status >> 8) & 0xff) }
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

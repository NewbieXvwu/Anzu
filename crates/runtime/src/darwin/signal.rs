// SPDX-License-Identifier: GPL-3.0-or-later
//! Signals on Darwin, and the system-call path that delivers them.
//!
//! The runtime keeps the guest's actions, mask and alternate stack
//! ([`crate::signal::State`]) and installs a host handler for the Darwin
//! signal behind each Linux signal the guest catches. A signal that
//! arrives while guest code runs is delivered at once: the host handler
//! writes the Linux frame on the guest stack and points the interrupted
//! context at the guest's handler. One that arrives while runtime code runs
//! (the task's `in_host` is set from system-call entry to exit) becomes
//! pending,
//! interrupts a blocking host call with `EINTR`, and is delivered when the
//! system call returns.
//!
//! Switching to a whole guest context from runtime code (a handler, or the
//! context `rt_sigreturn` restores) goes through a `brk` whose `SIGTRAP`
//! handler, on the host's alternate stack, writes the frame if there is one
//! and loads the target registers into the context Darwin resumes.
//!
//! The actions and process-directed pending signals (`kill`, `SIGCHLD`)
//! belong to the process; the mask, alternate stack, thread-directed
//! pending signals and switch target belong to each guest thread's
//! [`Task`]. A process-directed signal stays pending for the process until
//! a thread that does not block it takes it; the first such thread, the
//! leader first, is woken. Host code and the host handler never touch that
//! state at the same time: the handler runs on the thread it interrupts,
//! reads the state only while guest code runs, and records a signal
//! arriving in host code in atomics.
//!
//! [`Task`]: super::task::Task

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anzu_abi::errno::*;
use anzu_abi::nr;

use super::entry::{self, Frame};
use super::fault::Fault;
use super::task;
use crate::signal::*;

/// Data shared between host code and the host handler, kept apart by the
/// rules in the module documentation.
struct Shared<T>(UnsafeCell<T>);

// SAFETY: see the module documentation.
unsafe impl<T> Sync for Shared<T> {}

impl<T: Default> Default for Shared<T> {
    fn default() -> Self {
        Shared::new(T::default())
    }
}

impl<T> Shared<T> {
    const fn new(v: T) -> Self {
        Shared(UnsafeCell::new(v))
    }

    #[allow(clippy::mut_from_ref)]
    // SAFETY: callers follow the module's access rules.
    unsafe fn get(&self) -> &mut T {
        unsafe { &mut *self.0.get() }
    }
}

/// A process's signal actions and process-directed pending signals.
pub(super) struct ProcessSignals {
    actions: Shared<Actions>,
    /// Signals sent to the process as a whole or raised for it (`kill`,
    /// `SIGCHLD`) that wait for a thread that does not block them, Linux's
    /// shared pending set.
    pending: AtomicU64,
    /// The `siginfo` for each process-directed pending signal.
    info: Shared<[SigInfo; NSIG as usize]>,
}

impl Default for ProcessSignals {
    fn default() -> Self {
        ProcessSignals {
            actions: Shared::default(),
            pending: AtomicU64::new(0),
            info: Shared::new([[0; 128]; NSIG as usize]),
        }
    }
}

impl ProcessSignals {
    /// Copies `from`'s actions, as `fork` does.
    pub fn copy_from(&self, from: &ProcessSignals) {
        // SAFETY: called for a new process, before any of its threads runs,
        // by the one thread of the process `from` belongs to.
        unsafe { *self.actions.get() = from.actions.get().clone() };
    }
}

static SME: AtomicBool = AtomicBool::new(false);
/// Set once a second guest process exists: every host signal then reaches
/// the runtime, which applies the action of the process it arrives in.
static ROUTE_ALL: AtomicBool = AtomicBool::new(false);

/// A guest thread's signal state, kept in its task.
pub(super) struct TaskSignals {
    thread: Shared<Thread>,
    pending: AtomicU64,
    /// The thread's mask, mirrored for other threads that pick a receiver
    /// for a process-directed signal.
    mask: AtomicU64,
    /// Signals accepted synchronously even while blocked by the guest.
    wanted: AtomicU64,
    info: Shared<[SigInfo; NSIG as usize]>,
    /// The mask a delivered frame restores while `rt_sigsuspend` has
    /// another.
    saved_mask: Shared<Option<u64>>,
    switch: Shared<Switch>,
}

impl Default for TaskSignals {
    fn default() -> Self {
        TaskSignals {
            thread: Shared::new(Thread::default()),
            pending: AtomicU64::new(0),
            mask: AtomicU64::new(0),
            wanted: AtomicU64::new(0),
            info: Shared::new([[0; 128]; NSIG as usize]),
            saved_mask: Shared::new(None),
            switch: Shared::new(Switch {
                ctx: Context::default(),
                tp: 0,
                frame: None,
            }),
        }
    }
}

/// What the `SIGTRAP` handler switches to.
struct Switch {
    ctx: Context,
    tp: u64,
    frame: Option<(u64, [u8; FRAME_SIZE])>,
}

fn actions() -> &'static mut Actions {
    // SAFETY: see the module documentation.
    unsafe { task::process().signals.actions.get() }
}

/// The calling guest thread's signal state.
fn sigs() -> &'static TaskSignals {
    &task::this().signals
}

fn thread() -> &'static mut Thread {
    // SAFETY: see the module documentation.
    unsafe { sigs().thread.get() }
}

fn pending() -> &'static AtomicU64 {
    &sigs().pending
}

const SYNCHRONOUS: u64 =
    bit(sig::SIGSEGV) | bit(sig::SIGBUS) | bit(sig::SIGILL) | bit(sig::SIGFPE) | bit(sig::SIGTRAP);

/// Default action is to do nothing (asm-generic: CHLD, CONT, URG, WINCH).
const DEFAULT_IGNORED: u64 = bit(17) | bit(18) | bit(23) | bit(28);

/// Sets up signal handling before the program starts: signals the host
/// ignores stay ignored, except `SIGPIPE`, which Rust's runtime ignores on
/// its own account.
pub(super) fn init(sme: bool) -> Result<(), String> {
    SME.store(sme, Ordering::Relaxed);
    host_altstack()?;
    // SAFETY: installs the wake-up handler.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as libc::sighandler_t;
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        libc::sigfillset(&mut sa.sa_mask);
        libc::sigaction(WAKE, &sa, std::ptr::null_mut());
    }
    for s in 1..=NSIG {
        let Some(d) = to_darwin(s) else { continue };
        if UNBLOCKABLE & bit(s) != 0 {
            continue;
        }
        if s != 13 && host_ignores(d) {
            actions().0[s as usize - 1].handler = SIG_IGN;
        }
        install(s);
    }
    Ok(())
}

/// Gives the calling host thread its own stack for the host handler:
/// guest frames go just below the guest's stack pointer, where Darwin
/// would otherwise put its own.
pub(super) fn host_altstack() -> Result<(), String> {
    const ALT: usize = 256 << 10;
    // SAFETY: a fresh mapping that lives as long as the thread.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            ALT,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return Err("allocating the signal stack failed".into());
        }
        let ss = libc::stack_t {
            ss_sp: p,
            ss_size: ALT,
            ss_flags: 0,
        };
        if libc::sigaltstack(&ss, std::ptr::null_mut()) != 0 {
            return Err("sigaltstack failed".into());
        }
    }
    Ok(())
}

fn host_ignores(d: u32) -> bool {
    // SAFETY: queries the current action only.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(d as i32, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// Makes the host action for Linux signal `s` match the guest's.
fn install(s: u32) {
    let Some(d) = to_darwin(s) else { return };
    if UNBLOCKABLE & bit(s) != 0 {
        return;
    }
    let a = *actions().get(s);
    // SIGTRAP always reaches the runtime, which uses it to switch contexts;
    // memory faults too, since which of SIGSEGV and SIGBUS the guest gets
    // is the runtime's decision (fault.rs).
    let handler = if a.catches()
        || matches!(s, sig::SIGTRAP | sig::SIGSEGV | sig::SIGBUS)
        || ROUTE_ALL.load(Ordering::Relaxed)
    {
        on_signal as *const () as libc::sighandler_t
    } else if a.handler == SIG_IGN && SYNCHRONOUS & bit(s) == 0 {
        libc::SIG_IGN
    } else {
        libc::SIG_DFL
    };
    // SAFETY: installs a handler for a valid signal.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handler;
        // No SA_RESTART: a blocking host call returns EINTR, and the
        // runtime decides whether the guest's call restarts.
        sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        libc::sigfillset(&mut sa.sa_mask);
        libc::sigaction(d as i32, &sa, std::ptr::null_mut());
    }
}

/// Routes every host signal through the runtime, for a second process;
/// see [`ROUTE_ALL`].
pub(super) fn route_all() {
    if !ROUTE_ALL.swap(true, Ordering::SeqCst) {
        reinstall_all();
    }
}

/// Makes every host action match the calling thread's process.
pub(super) fn reinstall_all() {
    for s in 1..=NSIG {
        install(s);
    }
}

/// Whether the calling thread's process ignores `s`.
fn ignored(s: u32) -> bool {
    let a = actions().get(s);
    a.handler == SIG_IGN || (a.handler == SIG_DFL && DEFAULT_IGNORED & bit(s) != 0)
}

/// Drops pending signals in `set` that the calling thread does not block
/// and its process ignores, which Linux discards when dequeuing.
fn drop_ignored(set: &AtomicU64, mask: u64) {
    let p = set.load(Ordering::SeqCst);
    let mut drop = 0;
    for s in 1..=NSIG {
        if p & bit(s) != 0 && mask & bit(s) == 0 && ignored(s) {
            drop |= bit(s);
        }
    }
    if drop != 0 {
        set.fetch_and(!drop, Ordering::SeqCst);
    }
}

/// The next pending signal the calling thread would take now, after
/// dropping pending signals it ignores and does not block, which Linux
/// discards. A thread-directed signal comes before a process-directed one,
/// as Linux's `dequeue_signal` takes `current->pending` first.
fn next_deliverable() -> Option<u32> {
    let mask = thread().mask;
    drop_ignored(pending(), mask);
    if let Some(s) = thread().next(pending().load(Ordering::SeqCst)) {
        return Some(s);
    }
    let shared = &task::process().signals.pending;
    drop_ignored(shared, mask);
    thread().next(shared.load(Ordering::SeqCst))
}

pub(super) fn block_all() -> libc::sigset_t {
    // SAFETY: plain mask calls.
    unsafe {
        let mut all: libc::sigset_t = std::mem::zeroed();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_BLOCK, &all, &mut old);
        old
    }
}

pub(super) fn restore_mask(old: &libc::sigset_t) {
    // SAFETY: as above.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, old, std::ptr::null_mut()) };
}

/// A Darwin `siginfo_t` as Linux's, for Linux signal `s`.
fn linux_info(s: u32, info: &libc::siginfo_t) -> SigInfo {
    const DARWIN_SI_USER: i32 = 0x10001;
    let code = info.si_code;
    if s == sig::SIGCHLD && (1..=6).contains(&code) {
        // CLD_KILLED and CLD_DUMPED report a signal.
        let status = if code == 2 || code == 3 {
            to_linux(info.si_status as u32).map_or(info.si_status, |l| l as i32)
        } else {
            info.si_status
        };
        return siginfo_child(code, info.si_pid as u32, info.si_uid, status);
    }
    if SYNCHRONOUS & bit(s) != 0 && code > 0 && code < 0x10000 {
        return siginfo(s, code, [info.si_addr as u64, 0, 0]);
    }
    let code = if code == DARWIN_SI_USER {
        SI_USER
    } else {
        code
    };
    siginfo_sent(s, code, info.si_pid as u32, info.si_uid)
}

fn from_mcontext(mc: &libc::__darwin_mcontext64) -> Context {
    let mut c = Context::default();
    c.x[..29].copy_from_slice(&mc.__ss.__x);
    c.x[29] = mc.__ss.__fp;
    c.x[30] = mc.__ss.__lr;
    c.sp = mc.__ss.__sp;
    c.pc = mc.__ss.__pc;
    c.pstate = u64::from(mc.__ss.__cpsr & 0xf000_0000);
    c.fpsr = mc.__ns.__fpsr;
    c.fpcr = mc.__ns.__fpcr;
    c.v = mc.__ns.__v;
    c
}

fn to_mcontext(c: &Context, mc: &mut libc::__darwin_mcontext64) {
    mc.__ss.__x.copy_from_slice(&c.x[..29]);
    mc.__ss.__fp = c.x[29];
    mc.__ss.__lr = c.x[30];
    mc.__ss.__sp = c.sp;
    mc.__ss.__pc = c.pc;
    mc.__ss.__cpsr = (mc.__ss.__cpsr & 0x0fff_ffff) | (c.pstate as u32 & 0xf000_0000);
    mc.__ns.__fpsr = c.fpsr;
    mc.__ns.__fpcr = c.fpcr;
    mc.__ns.__v = c.v;
}

/// Builds the frame for `s` interrupting `ctx`; returns where it goes, its
/// bytes and the handler's registers.
fn prepare(
    ctx: &Context,
    s: u32,
    info: &SigInfo,
    saved_mask: u64,
) -> (u64, [u8; FRAME_SIZE], Context) {
    // The handler inherits the active mask. Only sigreturn restores the
    // pre-suspend mask written into the frame below.
    let active = thread().mask;
    let (addrs, stack, handler) = thread().deliver(actions(), ctx, s, active);
    let masked = thread().mask;
    sigs().mask.store(masked, Ordering::SeqCst);
    let fault = if SYNCHRONOUS & bit(s) != 0 {
        u64::from_le_bytes(info[16..24].try_into().unwrap())
    } else {
        0
    };
    let mut b = [0; FRAME_SIZE];
    write_frame(&mut b, ctx, info, saved_mask, stack, fault);
    (addrs.frame, b, handler)
}

/// Takes the next pending signal the mask lets through, with its siginfo:
/// a thread-directed one first, then a process-directed one.
fn take_pending() -> Option<(u32, SigInfo)> {
    let mask = thread().mask;
    drop_ignored(pending(), mask);
    if let Some(s) = thread().next(pending().load(Ordering::SeqCst)) {
        pending().fetch_and(!bit(s), Ordering::SeqCst);
        // SAFETY: host signals are blocked by the caller.
        return Some((s, unsafe { sigs().info.get()[s as usize - 1] }));
    }
    // SAFETY: the current thread is in this process.
    let p = task::process();
    drop_ignored(&p.signals.pending, mask);
    let s = thread().next(p.signals.pending.load(Ordering::SeqCst))?;
    p.signals.pending.fetch_and(!bit(s), Ordering::SeqCst);
    // SAFETY: host signals are blocked by the caller.
    Some((s, unsafe { p.signals.info.get()[s as usize - 1] }))
}

/// Ends the process the way the default action of `s` would, from host
/// code: the host process for the first guest process, only the guest
/// process for any other.
fn default_action(s: u32) -> ! {
    if task::process().is_first() {
        task::exit_host(s as i32);
    }
    end_group(s as i32)
}

/// [`default_action`] from the host handler, with guest code interrupted
/// at `uc`: the handler returns into the end of the process, on the
/// thread's host stack with every host signal blocked, so that Darwin
/// knows the alternate stack is free again.
fn default_action_in_handler(s: u32, uc: *mut libc::ucontext_t) {
    if task::process().is_first() {
        task::exit_host(s as i32);
    }
    // SAFETY: Darwin passed a valid ucontext.
    unsafe {
        let uc = &mut *uc;
        uc.uc_sigmask = !0;
        let mc = &mut *uc.uc_mcontext;
        mc.__ss.__pc = killed as *const () as u64;
        mc.__ss.__x[0] = s as u64;
        mc.__ss.__sp = task::this().exit_stack;
        mc.__ss.__lr = 0;
    }
}

/// Queues `s` for the calling thread from runtime code (a signal the host
/// does not have, sent to itself).
pub(super) fn queue(s: u32, info: SigInfo) {
    let old = block_all();
    // SAFETY: host signals are blocked.
    unsafe { sigs().info.get()[s as usize - 1] = info };
    pending().fetch_or(bit(s), Ordering::SeqCst);
    restore_mask(&old);
}

extern "C" fn on_signal(d: libc::c_int, info: *mut libc::siginfo_t, uc: *mut libc::c_void) {
    // SAFETY: Darwin passes a valid siginfo and ucontext.
    let (info, mc) = unsafe {
        let uc = &mut *(uc as *mut libc::ucontext_t);
        (&*info, &mut *uc.uc_mcontext)
    };
    // Only guest threads have a task, and only they get signals. A fault in
    // another thread runs again under the default action.
    let Some(task) = task::current() else {
        if matches!(
            d,
            libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE
        ) {
            // SAFETY: resets one signal's action.
            unsafe { libc::signal(d, libc::SIG_DFL) };
        }
        return;
    };
    if d == libc::SIGTRAP && mc.__ss.__pc == entry::anzu_switch_trap as *const () as u64 {
        // SAFETY: host code filled the switch target before trapping.
        let sw = unsafe { task.signals.switch.get() };
        if let Some((at, bytes)) = sw.frame.take() {
            // SAFETY: the frame goes below the guest stack pointer, in
            // guest stack memory nothing uses any more.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, FRAME_SIZE) };
        }
        to_mcontext(&sw.ctx, mc);
        if SME.load(Ordering::Relaxed) {
            // SAFETY: the SME path only runs where TPIDR2_EL0 is usable.
            unsafe { std::arch::asm!("msr S3_3_C13_C0_5, {}", in(reg) sw.tp) };
        }
        task.in_host.store(0, Ordering::SeqCst);
        return;
    }
    let in_guest = task.in_host.load(Ordering::SeqCst) == 0;
    if d == WAKE && task.zap.load(Ordering::SeqCst) {
        // Another thread's execve ends this one. Guest code is left at
        // once, for the thread's host stack with every signal blocked;
        // host code ends it at the system call's return, sooner for a
        // futex wait.
        if in_guest {
            // SAFETY: Darwin passed a valid ucontext.
            unsafe { (*(uc as *mut libc::ucontext_t)).uc_sigmask = !0 };
            mc.__ss.__pc = zapped as *const () as u64;
            mc.__ss.__sp = task.exit_stack;
            mc.__ss.__lr = 0;
        } else {
            super::futex::signalled(task);
        }
        return;
    }
    if d == WAKE && task::stop_requested(task) {
        // Another thread forks. Guest code waits here, on the alternate
        // stack, with its registers in the signal frame and every host
        // signal blocked; host code waits at the system call's return,
        // sooner for a futex wait.
        if in_guest {
            let old = block_all();
            task::wait_while_stopped(task);
            restore_mask(&old);
        } else {
            super::futex::signalled(task);
            return;
        }
    }
    if d == WAKE {
        // Another thread queued a signal for this one: deliver it now in
        // guest code; in host code, the EINTR this caused is enough.
        if in_guest {
            deliver_pending(mc, uc.cast());
        } else if deliverable_pending() {
            super::futex::signalled(task);
        }
        return;
    }
    let Some(s) = to_linux(d as u32) else { return };
    let synchronous = SYNCHRONOUS & bit(s) != 0 && info.si_code > 0 && info.si_code < 0x10000;
    let fault = if synchronous && in_guest && matches!(s, sig::SIGSEGV | sig::SIGBUS) {
        super::fault::guest_fault(info.si_addr as u64, mc.__es.__esr)
    } else {
        Fault::Host
    };
    let (s, linfo) = match fault {
        Fault::Signal(i) => (u32::from_le_bytes(i[0..4].try_into().unwrap()), i),
        Fault::Retry => return,
        Fault::Host => (s, linux_info(s, info)),
    };
    if synchronous {
        let deliverable = in_guest && actions().get(s).catches() && thread().mask & bit(s) == 0;
        if !deliverable && in_guest && !task.process.is_first() {
            // A later process ends alone.
            default_action_in_handler(s, uc.cast());
            return;
        }
        if !deliverable {
            // A fault in the runtime, or one the guest does not handle: let
            // the faulting instruction run again under the default action.
            // SAFETY: resets one signal's action.
            unsafe { libc::signal(d, libc::SIG_DFL) };
            if let Some(l) = to_darwin(s).filter(|&l| l as i32 != d) {
                // The process dies of the signal Linux would report; the
                // host delivers it as this handler returns.
                // SAFETY: resets and raises one signal.
                unsafe {
                    libc::signal(l as i32, libc::SIG_DFL);
                    libc::raise(l as i32);
                }
            }
            return;
        }
        let ctx = from_mcontext(mc);
        let mask = thread().mask;
        let (at, bytes, handler) = prepare(&ctx, s, &linfo, mask);
        // SAFETY: below the guest stack pointer; this handler runs on the
        // host's alternate stack.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, FRAME_SIZE) };
        to_mcontext(&handler, mc);
        return;
    }
    if thread().mask & bit(s) == 0 && ignored(s) {
        // Linux discards an ignored signal the thread does not block.
        return;
    }
    // SAFETY: every host signal is blocked while this handler runs, and
    // host code reads the slot only with them blocked.
    unsafe { task.signals.info.get()[s as usize - 1] = linfo };
    task.signals.pending.fetch_or(bit(s), Ordering::SeqCst);
    if in_guest {
        deliver_pending(mc, uc.cast());
    } else if thread().mask & bit(s) == 0 || sigs().wanted.load(Ordering::SeqCst) & bit(s) != 0 {
        super::futex::signalled(task);
    }
}

/// In the host handler, with guest code interrupted at `mc` (of `uc`):
/// delivers the next pending signal the mask lets through, if any.
fn deliver_pending(mc: &mut libc::__darwin_mcontext64, uc: *mut libc::ucontext_t) {
    let Some((s, linfo)) = take_pending() else {
        return;
    };
    let a = *actions().get(s);
    if !a.catches() {
        if a.handler == SIG_IGN || DEFAULT_IGNORED & bit(s) != 0 {
            return;
        }
        default_action_in_handler(s, uc);
        return;
    }
    let ctx = from_mcontext(mc);
    let mask = thread().mask;
    let (at, bytes, handler) = prepare(&ctx, s, &linfo, mask);
    // SAFETY: below the guest stack pointer; this handler runs on the
    // host's alternate stack.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, FRAME_SIZE) };
    to_mcontext(&handler, mc);
}

/// The host signal that tells a thread another one queued a signal for
/// it. Linux has no counterpart of Darwin's `SIGINFO`, so the guest never
/// uses it.
const WAKE: i32 = libc::SIGINFO;

/// Queues `s` for the guest thread `task` from another thread and wakes
/// it. The caller keeps `task` alive while this runs.
/// A task on the calling host thread, a fork parent waiting for its child,
/// is not woken: it takes the signal when it runs again.
pub(super) fn queue_to(task: &task::Task, s: u32, info: SigInfo) {
    // A signal the target's own handler records at the same moment may
    // overwrite this siginfo; Linux keeps only one of them as well.
    // SAFETY: the slot is plain data; see above.
    unsafe { task.signals.info.get()[s as usize - 1] = info };
    task.signals.pending.fetch_or(bit(s), Ordering::SeqCst);
    // SAFETY: a plain thread query.
    if task.host != unsafe { libc::pthread_self() } as usize {
        // SAFETY: the thread is live while the caller keeps its task.
        unsafe { libc::pthread_kill(task.host as libc::pthread_t, WAKE) };
    }
}

/// Queues `s` for process `p` from runtime code (`kill`, `SIGCHLD`), as
/// Linux's process-wide pending set: the signal waits until a thread that
/// does not block it takes it, including after a later mask change. A
/// thread that can take it now is woken; the leader gets the first choice,
/// as Linux's `complete_signal` does.
pub(super) fn queue_process(p: &task::Process, s: u32, info: SigInfo) {
    // A signal the target's own handler records at the same moment may
    // overwrite this siginfo; Linux keeps only one of them as well.
    // SAFETY: the slot is plain data; see queue_to.
    unsafe { p.signals.info.get()[s as usize - 1] = info };
    p.signals.pending.fetch_or(bit(s), Ordering::SeqCst);
    // SAFETY: a plain thread query.
    let host = unsafe { libc::pthread_self() } as usize;
    let wake = p.find_thread(|t| {
        let unblocked = mask_of(t) & bit(s) == 0;
        let awaited = t.signals.wanted.load(Ordering::SeqCst) & bit(s) != 0;
        (unblocked || awaited).then_some(t.host)
    });
    // A task on the calling host thread, such as a fork parent waiting for
    // its child, is not woken: it takes the signal when it runs again.
    if let Some(h) = wake
        && h != host
    {
        // SAFETY: the thread is live while the caller keeps its process.
        unsafe { libc::pthread_kill(h as libc::pthread_t, WAKE) };
    }
}

/// Sends `parent` the `SIGCHLD` for child `pid`, which ended with Linux
/// wait status `status`.
pub(super) fn child_ended(parent: &task::Process, pid: i32, status: i32) {
    // The exiting child is still installed, including on a borrowed thread.
    let uid = super::ids::with(|c| c.uid);
    let info = child_info(pid, status, uid);
    // As on Linux, SIGCHLD is process-directed: it goes to a thread that
    // does not block it, which need not be the leader.
    queue_process(parent, sig::SIGCHLD, info);
}

pub(super) fn child_info(pid: i32, status: i32, uid: u32) -> SigInfo {
    const CLD_EXITED: i32 = 1;
    const CLD_KILLED: i32 = 2;
    let (code, st) = if status & 0x7f == 0 {
        (CLD_EXITED, (status >> 8) & 0xff)
    } else {
        (CLD_KILLED, status & 0x7f)
    };
    siginfo_child(code, pid as u32, uid, st)
}

/// The signal mask of `t`.
pub(super) fn mask_of(t: &task::Task) -> u64 {
    t.signals.mask.load(Ordering::SeqCst)
}

/// Copies the mask and alternate stack of `from` to `to`, a fork child's
/// first thread.
pub(super) fn inherit_thread(from: &task::Task, to: &task::Task) {
    // SAFETY: `from` is suspended in its fork, and `to` has not run.
    unsafe { *to.signals.thread.get() = from.signals.thread.get().clone() };
    to.signals.mask.store(mask_of(from), Ordering::SeqCst);
}

/// Switches to `ctx`, writing `frame` first. Host code on the current stack
/// is abandoned, so nothing that needs dropping may be live in callers.
fn switch_to(ctx: Context, tp: u64, frame: Option<(u64, [u8; FRAME_SIZE])>) -> ! {
    // SAFETY: only this thread's trap handler reads the switch target,
    // after the trap.
    unsafe {
        let sw = sigs().switch.get();
        sw.ctx = ctx;
        sw.tp = tp;
        sw.frame = frame;
        entry::anzu_switch_trap()
    }
}

/// The guest's registers at a system call that returns to `pc`.
fn frame_context(frame: &Frame, pc: u64) -> Context {
    let f = frame as *const Frame as u64;
    let mut c = Context {
        x: frame.x,
        sp: f + 816,
        pc,
        pstate: frame.nzcv & 0xf000_0000,
        fpsr: frame.fpsr as u32,
        fpcr: frame.fpcr as u32,
        v: frame.q,
    };
    // SAFETY: the stub saved x16 and x30 just above the frame.
    unsafe {
        c.x[16] = *((f + 800) as *const u64);
        c.x[30] = *((f + 808) as *const u64);
    }
    c
}

/// The address a system call made through a stub returns to: the stub
/// pops x16 and x30, then branches to it.
fn return_pc(frame: &Frame) -> u64 {
    let b_at = frame.x[30] + 4;
    // SAFETY: the stub's code is mapped and readable.
    let insn = unsafe { *(b_at as *const u32) };
    debug_assert_eq!(insn >> 26, 0b000101, "a stub ends with b");
    let imm = ((insn & 0x03ff_ffff) << 6) as i32 >> 6;
    b_at.wrapping_add_signed(i64::from(imm) * 4)
}

/// Calls interrupted by a handler that never restart, whatever its flags.
fn restartable(nr: u32) -> bool {
    !matches!(
        nr,
        nr::RT_SIGSUSPEND
            | nr::PPOLL
            | nr::PSELECT6
            | nr::EPOLL_PWAIT
            | nr::NANOSLEEP
            | nr::CLOCK_NANOSLEEP
            | nr::RT_SIGTIMEDWAIT
    )
}

/// Whether a signal the calling thread would take now is pending.
pub(super) fn deliverable_pending() -> bool {
    let wanted = sigs().wanted.load(Ordering::SeqCst);
    let shared = &task::process().signals.pending;
    pending().load(Ordering::SeqCst) & wanted != 0
        || shared.load(Ordering::SeqCst) & wanted != 0
        || next_deliverable().is_some()
}

/// Wait until a deliverable signal arrives, returning the time left,
/// or None on expiry. Register before testing pending signals (in
/// interruptible), so a wake just before parking is remembered.
pub(super) fn wait_for_signal(timeout: Option<Duration>) -> Option<Duration> {
    let start = Instant::now();
    loop {
        let left = timeout.map(|d| d.saturating_sub(start.elapsed()));
        if left == Some(Duration::ZERO) {
            return None;
        }
        if deliverable_pending() || task::this().zap.load(Ordering::SeqCst) {
            return Some(left.unwrap_or_default());
        }
        if park() {
            continue;
        }
        super::futex::interruptible(|w| {
            w.wait_until(timeout.and_then(|d| start.checked_add(d)));
        });
    }
}

/// Answers the system call `frame` holds, then delivers what is pending.
pub(super) fn syscall(frame: &mut Frame) {
    let nr = frame.x[8] as u32;
    let args = [
        frame.x[0], frame.x[1], frame.x[2], frame.x[3], frame.x[4], frame.x[5],
    ];
    let a = args;
    let r = loop {
        let r = match nr {
            nr::RT_SIGRETURN => sigreturn(frame),
            nr::RT_SIGACTION => sigaction(a[0], a[1], a[2], a[3]),
            nr::RT_SIGPROCMASK => sigprocmask(a[0], a[1], a[2], a[3]),
            nr::RT_SIGPENDING => sigpending(a[0], a[1]),
            nr::RT_SIGTIMEDWAIT => sigtimedwait(a[0], a[1], a[2], a[3]),
            nr::RT_SIGSUSPEND => sigsuspend(a[0], a[1]),
            nr::SIGALTSTACK => sigaltstack(a[0], a[1], frame as *const Frame as u64 + 816),
            nr::CLONE => super::process::clone(frame, a),
            _ => super::syscall::dispatch(nr, a),
        };
        if task::this().zap.load(Ordering::SeqCst) {
            exit_thread(0);
        }
        // A call another thread's fork interrupted goes on as if nothing
        // happened, unless a signal is due meanwhile.
        if park() && r == -EINTR && next_deliverable().is_none() {
            continue;
        }
        if matches!(
            nr,
            nr::RT_SIGACTION
                | nr::RT_SIGPROCMASK
                | nr::RT_SIGTIMEDWAIT
                | nr::RT_SIGPENDING
                | nr::RT_SIGSUSPEND
                | nr::SIGALTSTACK
                | nr::CLONE
        ) {
            super::syscall::trace(nr, a, r);
        }
        // An EINTR for a signal the guest is not about to handle would
        // never have happened on Linux.
        if r == -EINTR && restartable(nr) && next_deliverable().is_none() {
            continue;
        }
        break r;
    };
    frame.x[0] = r as u64;
    // SAFETY: host code alone reads the saved mask.
    let saved = unsafe { sigs().saved_mask.get() };
    if pending().load(Ordering::SeqCst) == 0
        && task::process().signals.pending.load(Ordering::SeqCst) == 0
        && saved.is_none()
    {
        return;
    }
    let old = block_all();
    let Some((s, info)) = take_pending() else {
        if let Some(m) = saved.take() {
            thread().mask = m;
            sigs().mask.store(m, Ordering::SeqCst);
        }
        restore_mask(&old);
        return;
    };
    let a = *actions().get(s);
    if !a.catches() {
        restore_mask(&old);
        if a.handler == SIG_IGN || DEFAULT_IGNORED & bit(s) != 0 {
            return;
        }
        default_action(s);
    }
    let pc = return_pc(frame);
    let mut ctx = frame_context(frame, pc);
    // Timed futex waits use Linux restart-block semantics: a caught
    // signal exposes EINTR even under SA_RESTART. An internal wake with
    // no handler still retries above.
    let timed_futex = nr == nr::FUTEX && args[3] != 0;
    if r == -EINTR && restartable(nr) && !timed_futex && a.flags & SA_RESTART != 0 {
        // Back to the svc, with x0 as the call had it.
        ctx.pc = pc - 4;
        ctx.x[0] = args[0];
    }
    let mask = saved.take().unwrap_or(thread().mask);
    let (at, bytes, handler) = prepare(&ctx, s, &info, mask);
    let tp = frame.tpidr2;
    restore_mask(&old);
    switch_to(handler, tp, Some((at, bytes)))
}

fn sigaction(s: u64, act: u64, oact: u64, size: u64) -> i64 {
    let s = s as u32;
    if size != 8 || !(1..=NSIG).contains(&s) {
        return -EINVAL;
    }
    if act != 0 && UNBLOCKABLE & bit(s) != 0 {
        return -EINVAL;
    }
    let acts = actions();
    // SAFETY: guest pointers to struct sigaction.
    unsafe {
        if oact != 0 {
            let b = acts.get(s).to_bytes();
            std::ptr::copy_nonoverlapping(b.as_ptr(), oact as *mut u8, b.len());
        }
        if act != 0 {
            let mut a = Action::from_bytes(&*(act as *const [u8; Action::SIZE]));
            a.mask &= !UNBLOCKABLE;
            if a.catches() && a.flags & SA_RESTORER == 0 {
                a.restorer = if SME.load(Ordering::Relaxed) {
                    entry::anzu_restore_rt_sme as *const () as u64
                } else {
                    entry::anzu_restore_rt as *const () as u64
                };
            }
            acts.set(s, a);
            if a.handler == SIG_IGN || (a.handler == SIG_DFL && DEFAULT_IGNORED & bit(s) != 0) {
                pending().fetch_and(!bit(s), Ordering::SeqCst);
            }
            install(s);
        }
    }
    0
}

fn sigprocmask(how: u64, set: u64, oset: u64, size: u64) -> i64 {
    if size != 8 {
        return -EINVAL;
    }
    let st = thread();
    let old = st.mask;
    if set != 0 {
        // SAFETY: a guest pointer to a sigset_t.
        let v = unsafe { *(set as *const u64) };
        st.mask = match how {
            0 => old | v,
            1 => old & !v,
            2 => v,
            _ => return -EINVAL,
        } & !UNBLOCKABLE;
        sigs().mask.store(st.mask, Ordering::SeqCst);
    }
    if oset != 0 {
        // SAFETY: as above.
        unsafe { *(oset as *mut u64) = old };
    }
    0
}

fn sigpending(set: u64, size: u64) -> i64 {
    if size != 8 {
        return -EINVAL;
    }
    // A process-directed signal is pending for every thread that blocks it.
    let shared = task::process().signals.pending.load(Ordering::SeqCst);
    let all = pending().load(Ordering::SeqCst) | shared;
    // SAFETY: a guest pointer to a sigset_t.
    unsafe { *(set as *mut u64) = all & thread().mask };
    0
}

/// Runs `f`, a wait, with the thread's mask set to `set`, as `ppoll` and
/// `epoll_pwait` do. When the wait ends with `EINTR` the old mask comes
/// back only after the signal is delivered; otherwise at once.
pub(super) fn with_wait_mask<T>(set: u64, f: impl FnOnce() -> Result<T, i64>) -> Result<T, i64> {
    let old = block_all();
    let st = thread();
    // SAFETY: host code alone touches the saved mask.
    let saved = unsafe { sigs().saved_mask.get() };
    // A call restarted after a fork keeps the mask it saved first.
    let before = *saved.get_or_insert(st.mask);
    st.mask = set & !UNBLOCKABLE;
    sigs().mask.store(st.mask, Ordering::SeqCst);
    restore_mask(&old);
    let r = f();
    if !matches!(r, Err(EINTR)) {
        let old = block_all();
        st.mask = before;
        sigs().mask.store(before, Ordering::SeqCst);
        *saved = None;
        restore_mask(&old);
    }
    r
}

fn sigtimedwait(set: u64, info: u64, timeout: u64, size: u64) -> i64 {
    if size != 8 {
        return -EINVAL;
    }
    if set == 0 {
        return -EFAULT;
    }
    let delay = if timeout == 0 {
        None
    } else {
        match super::futex::timespec(timeout).and_then(|t| t.to_duration()) {
            Ok(d) => Some(d),
            Err(e) => return -e,
        }
    };
    // SAFETY: the guest supplied an arm64 signal set.
    let wanted = unsafe { (set as *const u64).read_unaligned() } & !UNBLOCKABLE;
    sigs().wanted.store(wanted, Ordering::SeqCst);
    let interrupted = wait_for_signal(delay).is_some();
    let old = block_all();
    sigs().wanted.store(0, Ordering::SeqCst);
    // Check even for a zero timeout. Leave unrelated signals pending for
    // normal delivery on the way back to the guest. As in `take_pending`,
    // a thread-directed signal comes before a process-directed one.
    // SAFETY: the current thread is in this process.
    let p = task::process();
    let ready_t = pending().load(Ordering::SeqCst) & wanted;
    let ready_p = p.signals.pending.load(Ordering::SeqCst) & wanted;
    let result = if ready_t != 0 {
        let index = ready_t.trailing_zeros();
        pending().fetch_and(!(1u64 << index), Ordering::SeqCst);
        if info != 0 {
            // SAFETY: host signals are blocked and info names a guest siginfo_t.
            unsafe { (info as *mut SigInfo).write(sigs().info.get()[index as usize]) };
        }
        i64::from(index + 1)
    } else if ready_p != 0 {
        let index = ready_p.trailing_zeros();
        p.signals
            .pending
            .fetch_and(!(1u64 << index), Ordering::SeqCst);
        if info != 0 {
            // SAFETY: host signals are blocked and info names a guest siginfo_t.
            unsafe { (info as *mut SigInfo).write(p.signals.info.get()[index as usize]) };
        }
        i64::from(index + 1)
    } else if interrupted {
        -EINTR
    } else {
        -EAGAIN
    };
    restore_mask(&old);
    result
}

fn sigsuspend(set: u64, size: u64) -> i64 {
    if size != 8 {
        return -EINVAL;
    }
    // SAFETY: a guest pointer to a sigset_t.
    let new = unsafe { *(set as *const u64) } & !UNBLOCKABLE;
    let old = block_all();
    let st = thread();
    // SAFETY: host code alone touches the saved mask.
    unsafe { *sigs().saved_mask.get() = Some(st.mask) };
    st.mask = new;
    sigs().mask.store(new, Ordering::SeqCst);
    while next_deliverable().is_none() {
        // A fork wake carries no guest signal. Park with the temporary
        // mask intact, then check pending signals again before sleeping.
        if task::this().zap.load(Ordering::SeqCst) {
            break;
        }
        if park() {
            continue;
        }
        // SAFETY: waits with the mask from before this call, atomically.
        unsafe { libc::sigsuspend(&old) };
    }
    restore_mask(&old);
    -EINTR
}

fn sigaltstack(ss: u64, oss: u64, sp: u64) -> i64 {
    let st = thread();
    let on = st.altstack.contains(sp);
    // SAFETY: guest pointers to stack_t.
    unsafe {
        if oss != 0 {
            let b = st.altstack.report(sp).to_bytes();
            std::ptr::copy_nonoverlapping(b.as_ptr(), oss as *mut u8, b.len());
        }
        if ss != 0 {
            if on {
                return -EPERM;
            }
            let mut n = AltStack::from_bytes(&*(ss as *const [u8; AltStack::SIZE]));
            // SS_AUTODISARM is accepted and ignored.
            let flags = n.flags & !(1 << 31);
            if flags != 0 && flags != SS_DISABLE {
                return -EINVAL;
            }
            if flags == SS_DISABLE {
                n = AltStack::disabled();
            } else if n.size < 2048 {
                return -ENOMEM;
            }
            st.altstack = n;
        }
    }
    0
}

/// Restores the context the frame at the guest's stack pointer holds.
fn sigreturn(frame: &mut Frame) -> i64 {
    let f = frame as *const Frame as u64;
    let uc = f + 816 + 128;
    let mut b = vec![0u8; UCONTEXT_BYTES];
    // SAFETY: the guest's frame lies at its stack pointer.
    unsafe { std::ptr::copy_nonoverlapping(uc as *const u8, b.as_mut_ptr(), b.len()) };
    let fallback = frame_context(frame, 0);
    let (ctx, mask) = read_ucontext(&b, &fallback);
    drop(b);
    thread().mask = mask;
    sigs().mask.store(mask, Ordering::SeqCst);
    let tp = frame.tpidr2;
    let old = block_all();
    let next = take_pending();
    let target = match next {
        Some((s, info)) if actions().get(s).catches() => {
            let mask = thread().mask;
            let (at, bytes, handler) = prepare(&ctx, s, &info, mask);
            restore_mask(&old);
            switch_to(handler, tp, Some((at, bytes)))
        }
        Some((s, _)) => {
            let a = *actions().get(s);
            if a.handler != SIG_IGN && DEFAULT_IGNORED & bit(s) == 0 {
                restore_mask(&old);
                default_action(s);
            }
            ctx
        }
        None => ctx,
    };
    restore_mask(&old);
    switch_to(target, tp, None)
}

/// Resumes the guest at `ctx` (a forked child on its new stack).
pub(super) fn resume(ctx: Context, tp: u64) -> ! {
    switch_to(ctx, tp, None)
}

/// The interrupted context of the current system call, returning `x0`.
pub(super) fn current_context(frame: &Frame, x0: u64) -> Context {
    let mut c = frame_context(frame, return_pc(frame));
    c.x[0] = x0;
    c
}

/// The guest thread pointer of the calling thread, at a system call.
pub(super) fn guest_tp(frame: &Frame) -> u64 {
    if SME.load(Ordering::Relaxed) {
        frame.tpidr2
    } else {
        // SAFETY: reads this thread's slot of the thread-pointer key.
        unsafe { libc::pthread_getspecific(super::translated::tp_key()) as u64 }
    }
}

/// What a new guest thread starts with.
struct Start {
    ctx: Context,
    tp: u64,
    tid: i32,
    clear_tid: u64,
    mask: u64,
    process: std::sync::Arc<task::Process>,
}

/// Starts a guest thread at `ctx` with thread pointer `tp` on a new host
/// thread. It inherits the caller's signal mask and has no alternate
/// stack, as after a Linux `clone(CLONE_THREAD)`.
pub(super) fn spawn_thread(ctx: Context, tp: u64, tid: i32, clear_tid: u64) -> Result<(), i64> {
    let start = Box::into_raw(Box::new(Start {
        ctx,
        tp,
        tid,
        clear_tid,
        mask: thread().mask,
        process: task::this().process.clone(),
    }));
    // The new host thread starts with every host signal blocked, and
    // unblocks the synchronous ones once it has a task.
    let old = block_all();
    task::starting();
    // SAFETY: plain pthread calls; thread_start takes over `start`.
    let r = unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        // Runtime code runs on the guest stack; this one only starts the
        // thread.
        libc::pthread_attr_setstacksize(&mut attr, 256 << 10);
        let mut t: libc::pthread_t = std::mem::zeroed();
        let r = libc::pthread_create(&mut t, &attr, thread_start, start.cast());
        libc::pthread_attr_destroy(&mut attr);
        r
    };
    restore_mask(&old);
    if r != 0 {
        task::not_started();
        // SAFETY: the thread was not created, so `start` is still ours.
        drop(unsafe { Box::from_raw(start) });
        return Err(EAGAIN);
    }
    Ok(())
}

extern "C" fn thread_start(p: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: spawn_thread passed a boxed Start.
    let s = unsafe { Box::from_raw(p.cast::<Start>()) };
    if let Err(e) =
        task::start(s.tid, s.clear_tid, s.process.clone()).and_then(|()| host_altstack())
    {
        eprintln!("anzu: starting guest thread {}: {e}", s.tid);
        // SAFETY: plain exit.
        unsafe { libc::_exit(127) };
    }
    thread().mask = s.mask;
    sigs().mask.store(s.mask, Ordering::SeqCst);
    unblock_for_thread();
    set_tp_slot(s.tp);
    let Start { ctx, tp, .. } = *s;
    switch_to(ctx, tp, None)
}

/// Unblocks the host signals a later host thread takes. Asynchronous ones
/// stay blocked, so Darwin delivers a process's signals to the first host
/// thread; faults and the context switch's trap reach this one.
fn unblock_for_thread() {
    // SAFETY: plain mask calls.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for d in [
            libc::SIGSEGV,
            libc::SIGBUS,
            libc::SIGILL,
            libc::SIGFPE,
            libc::SIGTRAP,
            WAKE,
        ] {
            libc::sigaddset(&mut set, d);
        }
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
}

/// The guest thread pointer slot of the stub path, on the calling host
/// thread; zero on the SME path.
pub(super) fn tp_slot() -> u64 {
    if SME.load(Ordering::Relaxed) {
        return 0;
    }
    // SAFETY: reads this thread's slot of the thread-pointer key.
    unsafe { libc::pthread_getspecific(super::translated::tp_key()) as u64 }
}

/// Sets the slot [`tp_slot`] reads; nothing on the SME path.
pub(super) fn set_tp_slot(tp: u64) {
    if !SME.load(Ordering::Relaxed) {
        // SAFETY: a plain TSD store.
        unsafe {
            libc::pthread_setspecific(super::translated::tp_key(), tp as *const libc::c_void)
        };
    }
}

/// What the host thread of a fork child's new program starts with.
struct ProgramStart {
    process: std::sync::Arc<task::Process>,
    pid: i32,
    program: String,
    argv: Vec<std::ffi::CString>,
    envp: Vec<std::ffi::CString>,
    mask: u64,
}

/// Starts `program` for `process`, a fork child that called `execve`, on a
/// new host thread, its first thread with id `pid` and signal mask `mask`.
pub(super) fn spawn_program(
    process: std::sync::Arc<task::Process>,
    pid: i32,
    program: String,
    argv: Vec<std::ffi::CString>,
    envp: Vec<std::ffi::CString>,
    mask: u64,
) -> Result<(), i64> {
    process.add_starting();
    let p = process.clone();
    let start = Box::into_raw(Box::new(ProgramStart {
        process,
        pid,
        program,
        argv,
        envp,
        mask,
    }));
    // SAFETY: as in spawn_thread; program_start takes over `start`. The
    // caller has every host signal blocked, which the thread inherits.
    let r = unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        libc::pthread_attr_setstacksize(&mut attr, 512 << 10);
        let mut t: libc::pthread_t = std::mem::zeroed();
        let r = libc::pthread_create(&mut t, &attr, program_start, start.cast());
        libc::pthread_attr_destroy(&mut attr);
        r
    };
    if r != 0 {
        p.remove_starting();
        // SAFETY: the thread was not created, so `start` is still ours.
        drop(unsafe { Box::from_raw(start) });
        return Err(EAGAIN);
    }
    Ok(())
}

extern "C" fn program_start(p: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: spawn_program passed a boxed ProgramStart.
    let s = unsafe { Box::from_raw(p.cast::<ProgramStart>()) };
    if let Err(e) = task::start(s.pid, 0, s.process.clone()).and_then(|()| host_altstack()) {
        eprintln!("anzu: starting process {}: {e}", s.pid);
        // SAFETY: plain exit.
        unsafe { libc::_exit(127) };
    }
    thread().mask = s.mask;
    sigs().mask.store(s.mask, Ordering::SeqCst);
    unblock_for_thread();
    let argv: Vec<&[u8]> = s.argv.iter().map(|a| a.as_bytes()).collect();
    let envp: Vec<&[u8]> = s.envp.iter().map(|e| e.as_bytes()).collect();
    let Err(e) = super::start(&s.program, &argv, &envp);
    eprintln!("anzu: execve {}: {e}", s.program);
    drop(argv);
    drop(envp);
    drop(s);
    // Linux kills a process whose execve fails this late.
    end_group(sig::SIGKILL as i32)
}

/// Ends the calling guest thread for its `exit` system call, with Linux
/// wait status `status`, or the whole process when it is the last one.
pub(super) fn exit_thread(status: i32) -> ! {
    on_host_stack(end_thread, status)
}

/// Ends the calling thread's process with Linux wait status `status`, for
/// `exit_group` or a signal's default action in a later process.
pub(super) fn end_group(status: i32) -> ! {
    on_host_stack(group_end, status)
}

/// Blocks every host signal and calls `f(arg)` on the thread's host stack;
/// nothing on the guest stack is used again.
fn on_host_stack(f: extern "C" fn(i32) -> !, arg: i32) -> ! {
    block_all();
    let stack = task::this().exit_stack;
    // SAFETY: the exit stack is free host stack of this thread.
    unsafe {
        std::arch::asm!(
            "mov sp, {stack}",
            "blr {f}",
            stack = in(reg) stack,
            f = in(reg) f,
            in("x0") arg,
            options(noreturn),
        )
    }
}

/// Where the host handler sends a thread whose process a signal's default
/// action ends, with the Linux signal in `s`.
extern "C" fn killed(s: i32) -> ! {
    if SME.load(Ordering::Relaxed) {
        // SAFETY: host code runs with TPIDR2_EL0 zero, as after the entry.
        unsafe { std::arch::asm!("msr S3_3_C13_C0_5, xzr") };
    }
    group_end(s)
}

/// The rest of [`end_group`], on the thread's host stack.
extern "C" fn group_end(status: i32) -> ! {
    if super::fork::borrowed() {
        super::fork::child_ends(status);
    }
    if task::process().is_first() {
        task::exit_host(status);
    }
    if !task::zap_others(wake, park_here) {
        // Another thread's execve or exit_group ends this one.
        end_thread(0);
    }
    end_thread(status)
}

/// Whether the guest thread pointer lives in `TPIDR2_EL0`.
pub(super) fn sme() -> bool {
    SME.load(Ordering::Relaxed)
}

/// Where a thread in guest code goes when another thread's `execve` ends
/// it: on its host stack, with every host signal blocked.
extern "C" fn zapped() -> ! {
    if SME.load(Ordering::Relaxed) {
        // SAFETY: host code runs with TPIDR2_EL0 zero, as after the entry.
        unsafe { std::arch::asm!("msr S3_3_C13_C0_5, xzr") };
    }
    end_thread(0)
}

/// The rest of [`exit_thread`], on the thread's host stack: the guest
/// may reuse its stack as soon as `clear_tid` reads zero. A fork child
/// on its parent's thread gives the thread back.
extern "C" fn end_thread(status: i32) -> ! {
    if super::fork::borrowed() {
        super::fork::child_ends(status);
    }
    task::exit(status);
    task::release();
    // SAFETY: queries and removes this thread's alternate stack, which the
    // runtime mapped and nothing uses once signals are blocked.
    unsafe {
        let mut ss: libc::stack_t = std::mem::zeroed();
        let off = libc::stack_t {
            ss_sp: std::ptr::null_mut(),
            ss_size: 0,
            ss_flags: libc::SS_DISABLE,
        };
        if libc::sigaltstack(&off, &mut ss) == 0 && ss.ss_flags & libc::SS_DISABLE == 0 {
            libc::munmap(ss.ss_sp, ss.ss_size);
        }
        libc::pthread_exit(std::ptr::null_mut())
    }
}

/// Waits on the thread's host stack while another thread of its process
/// has it stopped, so that its guest stack stays untouched; whether it
/// waited. For runtime code on the guest stack that holds no lock.
pub(super) fn park() -> bool {
    let t = task::this();
    if !task::stop_requested(t) {
        return false;
    }
    let mut waited: u64 = t as *const task::Task as u64;
    // SAFETY: the exit stack is free host stack of this thread, below the
    // frames that started the guest; x20 and x21 are callee-saved, so they
    // keep the stack pointer to return to across the call.
    unsafe {
        std::arch::asm!(
            "mov x21, sp",
            "mov sp, x20",
            "blr {f}",
            "mov sp, x21",
            f = in(reg) park_on_host_stack as extern "C" fn(u64) -> u64,
            inout("x20") t.exit_stack => _,
            out("x21") _,
            inout("x0") waited,
            clobber_abi("C"),
        )
    }
    waited != 0
}

extern "C" fn park_on_host_stack(task: u64) -> u64 {
    // SAFETY: park passes the calling thread's task.
    u64::from(task::wait_while_stopped(unsafe {
        &*(task as *const task::Task)
    }))
}

/// [`park`] for code already on the host stack.
pub(super) fn park_here() {
    task::wait_while_stopped(task::this());
}

/// Wakes `task` so that it notices it was zapped.
pub(super) fn wake(task: &task::Task) {
    // SAFETY: the task's host thread is alive until it leaves the task
    // list, which happens only after it handled the zap.
    unsafe { libc::pthread_kill(task.host as libc::pthread_t, WAKE) };
}

/// The signal side of `execve` on the one thread left: caught signals go
/// back to their default action, the alternate stack goes, and `then`
/// runs on the thread's host stack with every host signal blocked, given
/// the mask to restore once the guest's old mappings are gone.
pub(super) fn exec(then: Box<dyn FnOnce(libc::sigset_t) -> !>) -> ! {
    let old = block_all();
    actions().exec();
    thread().exec();
    for s in 1..=NSIG {
        install(s);
    }
    let stack = task::this().exit_stack;
    let arg = Box::into_raw(Box::new((then, old)));
    // SAFETY: as in `exit_thread`; nothing on the guest stack is used
    // again, and `exec_on_host_stack` takes the box back.
    unsafe {
        std::arch::asm!(
            "mov sp, {stack}",
            "bl {f}",
            stack = in(reg) stack,
            f = sym exec_on_host_stack,
            in("x0") arg,
            options(noreturn),
        )
    }
}

type ExecThen = (Box<dyn FnOnce(libc::sigset_t) -> !>, libc::sigset_t);

extern "C" fn exec_on_host_stack(arg: *mut ExecThen) -> ! {
    // SAFETY: `exec` leaked this box for us.
    let (then, old) = *unsafe { Box::from_raw(arg) };
    then(old)
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! `fork` inside the one host process (docs/processes.md).
//!
//! The parent's other threads stop first, where they hold no runtime lock
//! and leave guest memory alone, and the forking thread stops in its
//! `clone`. The child
//! runs on the parent's host thread, in the same memory, with a process
//! and a task of its own. The parent's private memory is first copied by
//! the kernel, copy-on-write: each private region that does not hold code
//! is remapped with `copy` set. When the child ends or calls `execve`, the
//! child's own mappings go, the copies are moved back over the parent's
//! regions, the parent's task takes the thread again, and its `clone`
//! returns the child's id. Shared regions are shared, as on Linux. After an
//! `execve` the child's new program runs on a host thread of its own, next
//! to the parent.
//!
//! A vfork child (`CLONE_VM | CLONE_VFORK`) shares the parent's memory, so
//! nothing is copied for it; only the runtime's own frames on the stack are
//! kept, since the child reuses that stack.
//!
//! The parent resumes like `longjmp`: `anzu_fork_save` keeps its
//! callee-saved registers and stack pointer, then calls the child's side,
//! which never returns; `anzu_fork_resume` loads them back and returns from
//! `anzu_fork_save` with the child's id. The copy is taken after the save,
//! so the parent's frames are as they were then.

use std::arch::global_asm;
use std::ffi::CString;
use std::sync::Arc;

use anzu_abi::errno::{EAGAIN, EINVAL};
use mach2::traps::mach_task_self;
use mach2::vm_statistics::{VM_FLAGS_ANYWHERE, VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE};

use super::entry::Frame;
use super::task::{self, Process, Task};
use super::{files, signal, vm};
use crate::mm::{Maps, PROT_EXEC};
use crate::signal::Context;

// linux/sched.h
const CLONE_VM: u64 = 0x100;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;

/// What `anzu_fork_save` keeps: `x19`–`x30`, `sp`, `d8`–`d15`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JmpBuf([u64; 21]);

const SP: usize = 12;

global_asm!(
    r#"
    .p2align 2
    .globl _anzu_fork_save
_anzu_fork_save:
    // x0 = jump buffer, x1 = the child's side, x2 = its argument
    stp x19, x20, [x0, #0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x9, sp
    str x9, [x0, #96]
    stp d8, d9, [x0, #104]
    stp d10, d11, [x0, #120]
    stp d12, d13, [x0, #136]
    stp d14, d15, [x0, #152]
    mov x0, x2
    br x1

    .p2align 2
    .globl _anzu_fork_resume
_anzu_fork_resume:
    // x0 = jump buffer, x1 = what anzu_fork_save returns
    ldp x19, x20, [x0, #0]
    ldp x21, x22, [x0, #16]
    ldp x23, x24, [x0, #32]
    ldp x25, x26, [x0, #48]
    ldp x27, x28, [x0, #64]
    ldp x29, x30, [x0, #80]
    ldp d8, d9, [x0, #104]
    ldp d10, d11, [x0, #120]
    ldp d12, d13, [x0, #136]
    ldp d14, d15, [x0, #152]
    ldr x9, [x0, #96]
    mov sp, x9
    mov x0, x1
    ret
"#
);

unsafe extern "C" {
    fn anzu_fork_save(
        buf: *mut JmpBuf,
        child: extern "C" fn(*mut libc::c_void) -> !,
        arg: *mut libc::c_void,
    ) -> i64;
    fn anzu_fork_resume(buf: *const JmpBuf, value: i64) -> !;
}

/// Address ranges, as start and end.
type Ranges = Vec<(u64, u64)>;
/// A saved mapping (private copy or shared alias): its start, its length and where the copy is.
type Saved = (u64, u64, u64);

/// A fork child's hold on its parent's thread: what puts the parent back.
pub(super) struct Borrow {
    buf: JmpBuf,
    pid: i32,
    parent: Arc<Process>,
    /// The parent's task, which the thread runs again afterwards.
    parent_task: usize,
    /// The parent's mappings when it forked.
    inherited: Maps,
    /// Private copies and shared aliases of the parent's mappings.
    copies: Vec<Saved>,
    /// Inaccessible private regions the kernel would not copy; they come
    /// back as fresh inaccessible memory.
    fresh: Ranges,
    /// The runtime's frames on the parent's stack: from the saved stack
    /// pointer to the guest's.
    frames_top: u64,
    frames: Vec<u8>,
    shares_memory: bool,
    /// Whether the parent's other threads were stopped.
    stopped: bool,
    /// The parent's guest thread pointer slot.
    tp_slot: u64,
    /// The parent's host signal mask.
    mask: libc::sigset_t,
    /// Where the child starts.
    ctx: Context,
    tp: u64,
    flags: u64,
    child_tid: u64,
    exit_stack: u64,
}

// SAFETY: a borrow moves with its child process, whose one thread is the
// only one that touches it.
unsafe impl Send for Borrow {}

/// `clone` for a new process (`fork`, or `vfork` when `CLONE_VM` is set)
/// run in this host process; the child's id, once the child has ended or
/// called `execve`. The parent's other threads wait meanwhile.
pub(super) fn fork(frame: &Frame, flags: u64, a: [u64; 6]) -> i64 {
    let me = task::this();
    let parent = me.process.clone();
    let stopped = !parent.is_single_threaded();
    if stopped
        && !task::stop_others(signal::wake, || {
            signal::park();
        })
    {
        // Another thread's execve or exit_group ends this one.
        return -EAGAIN;
    }
    signal::route_all();
    let pid = task::next_tid();
    let mut ctx = signal::current_context(frame, 0);
    if a[1] != 0 {
        // The child starts on the stack it was given.
        ctx.sp = a[1];
    }
    let inherited = parent
        .maps
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mask = signal::block_all();
    let b = Box::into_raw(Box::new(Borrow {
        buf: JmpBuf::default(),
        pid,
        parent,
        parent_task: me as *const Task as usize,
        inherited,
        copies: Vec::new(),
        fresh: Vec::new(),
        frames_top: frame as *const Frame as u64 + 816,
        frames: Vec::new(),
        shares_memory: flags & CLONE_VM != 0,
        stopped,
        tp_slot: signal::tp_slot(),
        mask,
        ctx,
        tp: signal::guest_tp(frame),
        flags,
        child_tid: a[4],
        exit_stack: me.exit_stack,
    }));
    // SAFETY: child_starts takes the borrow and never returns; the parent
    // comes back here through anzu_fork_resume with its stack as it was.
    let r = unsafe { anzu_fork_save(&raw mut (*b).buf, child_starts, b.cast()) };
    signal::restore_mask(&mask);
    if r > 0 && flags & CLONE_PARENT_SETTID != 0 {
        // SAFETY: a guest pointer the caller passed for this flag.
        unsafe { *(a[2] as *mut i32) = r as i32 };
    }
    r
}

/// The child's side of [`fork`], below the parent's saved frames, with
/// every host signal blocked.
extern "C" fn child_starts(b: *mut libc::c_void) -> ! {
    // SAFETY: fork leaked the borrow for us.
    let mut b = unsafe { Box::from_raw(b.cast::<Borrow>()) };
    let sp = b.buf.0[SP];
    // SAFETY: the parent's stack from the saved stack pointer up to the
    // guest's, which the child's own calls will overwrite.
    b.frames = unsafe { std::slice::from_raw_parts(sp as *const u8, (b.frames_top - sp) as usize) }
        .to_vec();
    if !b.shares_memory {
        let Some(saved) = save_mappings(&b.inherited) else {
            // No task or mapping has been replaced yet.
            if b.stopped {
                task::resume_others(&b.parent);
            }
            let buf = b.buf;
            drop(b);
            // SAFETY: the original frames and task are still in place.
            unsafe { anzu_fork_resume(&buf, -EAGAIN) }
        };
        (b.copies, b.fresh) = saved;
        // Registrations do not follow a fork: the parent's missing pages
        // are ordinary memory to the child.
        let host = super::uffd::Host(&b.parent);
        for (s, l) in b.parent.uffd.registry.absent(0, u64::MAX) {
            host.restore(s, l);
        }
    }
    let child = Process::forked(&b.parent, b.pid);
    let clear = if b.flags & CLONE_CHILD_CLEARTID != 0 {
        b.child_tid
    } else {
        0
    };
    let t = match task::install_forked(b.pid, child.clone(), b.exit_stack, clear) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("anzu: fork: {e}");
            // SAFETY: plain exit; the parent's state is gone.
            unsafe { libc::_exit(127) }
        }
    };
    // SAFETY: the parent's task is suspended in fork; the child's is new.
    let (parent_task, t) = unsafe { (&*(b.parent_task as *const Task), &*t) };
    signal::inherit_thread(parent_task, t);
    if b.flags & CLONE_CHILD_SETTID != 0 {
        // SAFETY: a guest pointer the caller passed for this flag.
        unsafe { *(b.child_tid as *mut i32) = b.pid };
    }
    let (ctx, tp, mask) = (b.ctx, b.tp, b.mask);
    *child.borrow.lock().unwrap() = Some(b);
    drop(child);
    signal::restore_mask(&mask);
    signal::resume(ctx, tp)
}

/// fork(2), mmap(2): preserve both the contents and the backing object.
/// A child may MAP_FIXED over a shared mapping. Keep an alias so earlier
/// writes survive even if the child no longer maps the original object.
fn save_mappings(m: &Maps) -> Option<(Vec<Saved>, Ranges)> {
    let mut copies = Vec::new();
    let mut fresh = Vec::new();
    for (start, r) in m.iter() {
        if !r.shared && r.prot & PROT_EXEC != 0 {
            continue;
        }
        let len = r.end - start;
        let mut at = 0;
        let (mut cur, mut max) = (0, 0);
        // SAFETY: remaps a guest range to a new place the kernel picks.
        let kr = unsafe {
            mach2::vm::mach_vm_remap(
                mach_task_self(),
                &mut at,
                len,
                0,
                VM_FLAGS_ANYWHERE,
                mach_task_self(),
                start,
                (!r.shared).into(),
                &mut cur,
                &mut max,
                mach2::vm_inherit::VM_INHERIT_NONE,
            )
        };
        if kr == 0 {
            copies.push((start, len, at));
        } else if !r.shared && r.prot == 0 {
            fresh.push((start, len));
        } else {
            for (_, size, saved) in copies {
                // SAFETY: only the temporary mappings made above.
                unsafe { mach2::vm::mach_vm_deallocate(mach_task_self(), saved, size) };
            }
            return None;
        }
    }
    Some((copies, fresh))
}

/// The parts of `start..end` inside regions of `m`, and the parts outside.
fn split(start: u64, end: u64, m: &Maps) -> (Ranges, Ranges) {
    let (mut inside, mut outside) = (Vec::new(), Vec::new());
    let mut at = start;
    for (s, r) in m.iter() {
        if r.end <= at {
            continue;
        }
        if s >= end {
            break;
        }
        if s > at {
            outside.push((at, s));
        }
        let e = r.end.min(end);
        inside.push((at.max(s), e));
        at = e;
        if at >= end {
            break;
        }
    }
    if at < end {
        outside.push((at, end));
    }
    (inside, outside)
}

/// Whether the calling thread is a fork child on its parent's thread.
pub(super) fn borrowed() -> bool {
    task::current().is_some_and(|t| t.process.borrow.lock().unwrap().is_some())
}

/// `munmap` in a fork child on its parent's thread: what the parent had
/// mapped turns inaccessible instead, so that it can come back; `None`
/// when the caller is no such child.
pub(super) fn munmap(addr: u64, len: u64) -> Option<i64> {
    let p = task::process();
    let b = p.borrow.lock().unwrap();
    let b = b.as_ref()?;
    if !addr.is_multiple_of(vm::PAGE) || len == 0 {
        return Some(-EINVAL);
    }
    let len = vm::pages(len);
    let mut maps = vm::maps();
    let (inside, outside) = split(addr, addr + len, &b.inherited);
    // SAFETY: guest ranges the caller names; the parent's become
    // inaccessible until it runs again.
    unsafe {
        for (s, e) in inside {
            libc::mprotect(s as *mut _, (e - s) as usize, libc::PROT_NONE);
        }
        for (s, e) in outside {
            libc::munmap(s as *mut _, (e - s) as usize);
        }
    }
    maps.unmap(addr, len);
    Some(0)
}

/// Unmaps what the child mapped beyond the parent's regions and empties
/// its record.
fn unmap_own(child: &Process, inherited: &Maps) {
    let own: Vec<(u64, u64)> = {
        let mut m = child.maps.lock().unwrap_or_else(|e| e.into_inner());
        let r = m.iter().map(|(s, r)| (s, r.end)).collect();
        m.clear();
        r
    };
    for (s, e) in own {
        for (a, b) in split(s, e, inherited).1 {
            // SAFETY: the child's own mapping; it runs no more here.
            unsafe { libc::munmap(a as *mut _, (b - a) as usize) };
        }
    }
}

/// Takes the calling child's borrow.
fn take() -> (Arc<Process>, Box<Borrow>) {
    let child = task::this().process.clone();
    let b = child
        .borrow
        .lock()
        .unwrap()
        .take()
        .expect("a fork child on its parent's thread has a borrow");
    (child, b)
}

/// Ends the calling fork child with Linux wait status `status` and resumes
/// its parent. Runs on the host stack with every host signal blocked.
pub(super) fn child_ends(status: i32) -> ! {
    let tid = task::this().tid();
    let (child, b) = take();
    child.remove_thread(tid);
    unmap_own(&child, &b.inherited);
    child.release_files();
    finish(b, child, Some(status))
}

/// The rest of `execve` in a fork child: the new program starts on a host
/// thread of its own, and the parent resumes. Runs on the host stack with
/// every host signal blocked.
pub(super) fn child_execs(program: String, argv: Vec<CString>, envp: Vec<CString>) -> ! {
    let t = task::this();
    let (tid, mask) = (t.tid(), signal::mask_of(t));
    let (child, b) = take();
    unmap_own(&child, &b.inherited);
    files::exec();
    super::ids::with(|c| c.exec());
    super::fs::set_exe(program.clone());
    child.remove_thread(tid);
    match signal::spawn_program(child.clone(), b.pid, program, argv, envp, mask) {
        Ok(()) => finish(b, child, None),
        Err(_) => {
            eprintln!("anzu: execve: no host thread for process {}", b.pid);
            child.release_files();
            finish(b, child, Some(crate::signal::sig::SIGKILL as i32))
        }
    }
}

/// Puts the parent back: its memory, its task and its signal actions, then
/// returns from its `fork` with the child's id. Reports `status` for the
/// child first, if it ended.
fn finish(b: Box<Borrow>, child: Arc<Process>, status: Option<i32>) -> ! {
    for &(start, len, copy) in &b.copies {
        let mut at = start;
        let (mut cur, mut max) = (0, 0);
        // SAFETY: moves the copy back over the parent's range, which only
        // the child, now gone from here, used meanwhile.
        let kr = unsafe {
            mach2::vm::mach_vm_remap(
                mach_task_self(),
                &mut at,
                len,
                0,
                VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE,
                mach_task_self(),
                copy,
                0,
                &mut cur,
                &mut max,
                mach2::vm_inherit::VM_INHERIT_COPY,
            )
        };
        if kr != 0 {
            eprintln!("anzu: fork: restoring {start:#x}+{len:#x} failed (kern_return {kr})");
            // SAFETY: plain exit; the parent's memory is lost.
            unsafe { libc::_exit(127) };
        }
        // SAFETY: the copy, now moved back.
        unsafe { mach2::vm::mach_vm_deallocate(mach_task_self(), copy, len) };
    }
    // SAFETY: the parent's own ranges, which it gets back as it had them.
    unsafe {
        for &(start, len) in &b.fresh {
            libc::mmap(
                start as *mut _,
                len as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            );
        }
        for (start, r) in b.inherited.iter() {
            libc::mprotect(start as *mut _, (r.end - start) as usize, r.prot as i32);
        }
        // The copies put back are new memory, which the views do not
        // show, and the parent's missing pages fault again.
        b.parent.uffd.forget_all();
        b.parent.uffd.rehide(0, u64::MAX);
        let sp = b.buf.0[SP];
        std::ptr::copy_nonoverlapping(b.frames.as_ptr(), sp as *mut u8, b.frames.len());
    }
    if let Some(st) = status {
        child.report(st);
    }
    drop(child);
    // SAFETY: the parent's task, suspended in fork; the child's task is
    // out of every thread table and unused from here.
    unsafe { task::reinstate(b.parent_task as *mut Task) };
    signal::set_tp_slot(b.tp_slot);
    signal::reinstall_all();
    let buf = b.buf;
    let pid = i64::from(b.pid);
    if b.stopped {
        task::resume_others(&b.parent);
    }
    drop(b);
    // SAFETY: the buffer anzu_fork_save filled; its frames are back.
    unsafe { anzu_fork_resume(&buf, pid) }
}

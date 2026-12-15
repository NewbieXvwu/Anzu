// SPDX-License-Identifier: GPL-3.0-or-later
//! The two places guest and host code meet: entering a program, and the
//! system-call entry the `svc` stubs call.
//!
//! A stub has already saved `x16` and `x30` on the guest stack. The entry
//! saves every other register a Linux system call keeps (all of them but
//! `x0`), the flags and the full vector registers, then calls
//! [`anzu_syscall_dispatch`] on the guest stack. `x18` belongs to the host
//! and is left alone. The SME variant also parks the guest's `TPIDR2_EL0`
//! and zeroes it while host code runs ([thread pointer] design).
//!
//! Both mark the thread's task as running host code (`in_host`) for as long
//! as the guest's own registers are not live, reaching the task through
//! its TSD slot without a call (see [`super::task`]).
//!
//! [thread pointer]: https://github.com/ProjectAnzu/Anzu/blob/main/docs/thread-pointer.md

use std::arch::global_asm;

use super::task::{ANZU_CHECK_INVARIANTS, ANZU_TASK_KEY, assert_in_host, invariant_fail};

/// The registers of a guest at a system call, as the entry saves them.
#[repr(C)]
pub struct Frame {
    /// `x0`–`x30`; `x16` and `x18` are not meaningful.
    pub x: [u64; 31],
    pub nzcv: u64,
    pub fpsr: u64,
    pub fpcr: u64,
    pub tpidr2: u64,
    pub pad: u64,
    pub q: [u128; 32],
}

const _: () = assert!(std::mem::size_of::<Frame>() == 800);

// TPIDR2_EL0 is spelt S3_3_C13_C0_5 so that no SME assembler support is
// needed; the SME variant only ever runs on hosts that passed the check.
global_asm!(
    r#"
    .macro ANZU_SAVE_RESTORE op, opq
    \op x0, x1, [sp, #0]
    \op x2, x3, [sp, #16]
    \op x4, x5, [sp, #32]
    \op x6, x7, [sp, #48]
    \op x8, x9, [sp, #64]
    \op x10, x11, [sp, #80]
    \op x12, x13, [sp, #96]
    \op x14, x15, [sp, #112]
    \op x16, x17, [sp, #128]
    \op x19, x20, [sp, #152]
    \op x21, x22, [sp, #168]
    \op x23, x24, [sp, #184]
    \op x25, x26, [sp, #200]
    \op x27, x28, [sp, #216]
    .endm

    // \reg = this thread's task, through its TSD slot; clobbers \tmp.
    .macro ANZU_TASK reg, tmp
    mrs \reg, tpidrro_el0
    and \reg, \reg, #0xfffffffffffffff8
    adrp \tmp, {task_key}@PAGE
    ldr \tmp, [\tmp, {task_key}@PAGEOFF]
    ldr \reg, [\reg, \tmp, lsl #3]
    .endm

    .macro ANZU_VECTORS opq
    add x9, sp, #288
    \opq q0, q1, [x9, #0]
    \opq q2, q3, [x9, #32]
    \opq q4, q5, [x9, #64]
    \opq q6, q7, [x9, #96]
    \opq q8, q9, [x9, #128]
    \opq q10, q11, [x9, #160]
    \opq q12, q13, [x9, #192]
    \opq q14, q15, [x9, #224]
    \opq q16, q17, [x9, #256]
    \opq q18, q19, [x9, #288]
    \opq q20, q21, [x9, #320]
    \opq q22, q23, [x9, #352]
    \opq q24, q25, [x9, #384]
    \opq q26, q27, [x9, #416]
    \opq q28, q29, [x9, #448]
    \opq q30, q31, [x9, #480]
    .endm

    .macro ANZU_ENTRY name, sme
    .globl \name
    .p2align 2
\name:
    sub sp, sp, #800
    ANZU_SAVE_RESTORE stp
    str x29, [sp, #232]
    mrs x9, nzcv
    stp x30, x9, [sp, #240]
    mrs x9, fpsr
    mrs x10, fpcr
    stp x9, x10, [sp, #256]
    .if \sme
    mrs x11, S3_3_C13_C0_5
    .else
    mov x11, xzr
    .endif
    str x11, [sp, #272]
    ANZU_TASK x9, x10
    adrp x10, {check_flag}@PAGE
    ldr w10, [x10, {check_flag}@PAGEOFF]
    cbz w10, 1f
    ldr w10, [x9]
    cbnz w10, 9f
1:
    mov w10, #1
    str w10, [x9]
    .if \sme
    .globl _anzu_syscall_entry_clear_tpidr2
_anzu_syscall_entry_clear_tpidr2:
    msr S3_3_C13_C0_5, xzr
    .endif
    ANZU_VECTORS stp
    mov x0, sp
    bl {dispatch}
    ANZU_VECTORS ldp
    ldr x11, [sp, #272]
    ANZU_TASK x9, x10
    .if \sme
    msr S3_3_C13_C0_5, x11
    .globl _anzu_syscall_exit_clear_in_host
_anzu_syscall_exit_clear_in_host:
    str wzr, [x9]
    .else
    str wzr, [x9]
    .endif
    adrp x10, {check_flag}@PAGE
    ldr w10, [x10, {check_flag}@PAGEOFF]
    cbz w10, 2f
    ldr w10, [x9]
    cbnz w10, 9f
    .if \sme
    mrs x10, S3_3_C13_C0_5
    cmp x10, x11
    b.ne 9f
    .endif
2:
    ldp x9, x10, [sp, #256]
    msr fpsr, x9
    msr fpcr, x10
    ldp x30, x9, [sp, #240]
    msr nzcv, x9
    ldr x29, [sp, #232]
    ANZU_SAVE_RESTORE ldp
    add sp, sp, #800
    ret
    // Mach-O has no relocation for a conditional branch to an external
    // symbol, so the invariant checks above branch here instead.
9:
    b {asm_fail}
    .endm

    .text
    ANZU_ENTRY _anzu_syscall_entry, 0
    ANZU_ENTRY _anzu_syscall_entry_sme, 1

    // anzu_enter(entry, sp, tp, sme): jumps to a guest entry point with the
    // registers Linux gives a new program (all zero), never returns.
    .globl _anzu_enter
    .p2align 2
_anzu_enter:
    ANZU_TASK x4, x5
    adrp x6, {check_flag}@PAGE
    ldr w6, [x6, {check_flag}@PAGEOFF]
    cbz w6, 3f
    ldr w5, [x4]
    cbz w5, 9f
    cbz x3, 3f
    mrs x5, S3_3_C13_C0_5
    cbnz x5, 9f
3:
    cbz x3, 1f
    msr S3_3_C13_C0_5, x2
1:
    .globl _anzu_enter_clear_in_host
_anzu_enter_clear_in_host:
    str wzr, [x4]
    adrp x6, {check_flag}@PAGE
    ldr w6, [x6, {check_flag}@PAGEOFF]
    cbz w6, 4f
    ldr w5, [x4]
    cbnz w5, 9f
    cbz x3, 4f
    mrs x5, S3_3_C13_C0_5
    cmp x5, x2
    b.ne 9f
4:
    mov sp, x1
    mov x16, x0
    mov x0, xzr
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    mov x13, xzr
    mov x14, xzr
    mov x15, xzr
    mov x17, xzr
    mov x19, xzr
    mov x20, xzr
    mov x21, xzr
    mov x22, xzr
    mov x23, xzr
    mov x24, xzr
    mov x25, xzr
    mov x26, xzr
    mov x27, xzr
    mov x28, xzr
    mov x29, xzr
    mov x30, xzr
    msr nzcv, xzr
    br x16
    // Invariant check failure (see ANZU_ENTRY).
9:
    b {asm_fail}

    // The runtime's SIGTRAP handler recognises this instruction and
    // resumes the context the runtime left for it (see signal.rs).
    .globl _anzu_switch_trap
    .p2align 2
_anzu_switch_trap:
    brk #0xa27

    // Signal restorers for actions without SA_RESTORER: rt_sigreturn
    // through the system-call entry, entered as a stub would.
    .globl _anzu_restore_rt
    .p2align 2
_anzu_restore_rt:
    stp x16, x30, [sp, #-16]!
    mov x8, #139
    bl _anzu_syscall_entry
    brk #0xa28

    .globl _anzu_restore_rt_sme
    .p2align 2
_anzu_restore_rt_sme:
    stp x16, x30, [sp, #-16]!
    mov x8, #139
    bl _anzu_syscall_entry_sme
    brk #0xa28
"#,
    dispatch = sym anzu_syscall_dispatch,
    task_key = sym ANZU_TASK_KEY,
    check_flag = sym ANZU_CHECK_INVARIANTS,
    asm_fail = sym anzu_asm_invariant_fail,
);

unsafe extern "C" {
    pub fn anzu_syscall_entry();
    pub fn anzu_syscall_entry_sme();
    pub fn anzu_enter(entry: u64, sp: u64, tp: u64, sme: u64) -> !;
    pub fn anzu_switch_trap() -> !;
    pub fn anzu_restore_rt();
    pub fn anzu_restore_rt_sme();
    fn anzu_syscall_entry_clear_tpidr2();
    fn anzu_syscall_exit_clear_in_host();
    fn anzu_enter_clear_in_host();
}

/// Whether `pc` is the single instruction between changing `in_host` and
/// clearing or restoring `TPIDR2_EL0` in the SME entry/exit sequences.
pub(super) fn is_tp_boundary_pc(pc: u64) -> bool {
    pc == anzu_syscall_entry_clear_tpidr2 as *const () as u64
        || pc == anzu_syscall_exit_clear_in_host as *const () as u64
        || pc == anzu_enter_clear_in_host as *const () as u64
}

extern "C" fn anzu_asm_invariant_fail() -> ! {
    invariant_fail("entry assembly", "in_host or TPIDR2_EL0 check failed");
}

/// Called by the system-call entry with the guest's registers.
extern "C" fn anzu_syscall_dispatch(frame: &mut Frame) {
    assert_in_host("syscall entry");
    super::signal::syscall(frame);
    assert_in_host("syscall exit");
}

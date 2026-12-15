// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Karpelès Lab Inc.
//
// Borrowed from KarpelesLab/nixvm (revision 0d8142a7985750f0c95a5e6c56db06a7f640379f)
// and adapted for Anzu's direct host-memory and system-register callback API.

//! Software AArch64 EL0 interpreter core.
//!
//! `Aarch64Interp::exec` dispatches on the top-level `op0` field (bits 28:25)
//! to one module per ARM ARM encoding group:
//!
//! * `alu` — data processing (immediate and register)
//! * `branch` — branches, exception generation and system instructions
//! * `ldst` — loads and stores (including exclusives and LSE atomics)
//! * `fp` — scalar floating point
//! * `simd` / `simd_ext` — Advanced SIMD (vector and scalar) and crypto
//!
//! Floating-point arithmetic lives in `fpu` (bit-exact with the ARM ARM
//! pseudocode, including `FPCR` rounding modes, flush-to-zero, default NaN and
//! the `FPSR` exception flags) and crypto/CRC primitives live in `crypto`.

mod alu;
mod branch;
mod crypto;
mod fp;
mod fpu;
mod ldst;
mod simd;
mod simd_ext;

#[cfg(test)]
mod tests;

use crate::mem::{AtomicSize, Memory};
use crate::sysreg::SysRegHandler;
use crate::{CpuState, Exit};

/// Outcome of executing one instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Advance to the next instruction (`pc += 4`).
    Next,
    /// Instruction already set `pc` (branch); do not auto-advance.
    Branched,
    /// `SVC #imm` — hand control to the runtime. `pc` stays on the `SVC`.
    Syscall { imm: u16 },
    /// Undefined / unallocated instruction (`SIGILL`).
    Illegal,
    /// `BRK #imm` — a software breakpoint (`SIGTRAP`); `pc` stays on it.
    Breakpoint { imm: u16 },
    /// An alignment fault (`SIGBUS`/`BUS_ADRALN`): misaligned SP base, or an
    /// atomic/ordered access crossing its 16-byte granule.
    Misaligned { addr: u64, write: bool },
    /// A load/store touched bad guest memory.
    Fault { addr: u64, write: bool },
}

/// NZCV condition flags. (Four is the architectural count.)
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Flags {
    pub(crate) n: bool,
    pub(crate) z: bool,
    pub(crate) c: bool,
    pub(crate) v: bool,
}

impl Flags {
    /// From a 4-bit `NZCV` value (`N` in bit 3).
    pub(crate) fn from_nzcv(nzcv: u32) -> Self {
        Self {
            n: nzcv & 8 != 0,
            z: nzcv & 4 != 0,
            c: nzcv & 2 != 0,
            v: nzcv & 1 != 0,
        }
    }

    /// As a 4-bit `NZCV` value (`N` in bit 3).
    pub(crate) fn nzcv(self) -> u32 {
        (u32::from(self.n) << 3)
            | (u32::from(self.z) << 2)
            | (u32::from(self.c) << 1)
            | u32::from(self.v)
    }
}

/// Local exclusive monitor opened by `LDXR`/`LDAXR`/`LDXP`/`LDAXP`.
///
/// Stores the guest address, width, and loaded value so the matching
/// `STXR`/`STLXR`/`STXP`/`STLXP` executes a real host compare-and-exchange
/// against `value` and fails if either this thread performed an intervening
/// store (`note_store`/`CLREX`) or a concurrent native thread modified the
/// location.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExclusiveMonitor {
    pub(crate) addr: u64,
    pub(crate) size: AtomicSize,
    pub(crate) value: u128,
}

/// A user-mode AArch64 interpreter.
#[derive(Clone)]
pub(crate) struct Aarch64Interp {
    /// `X0`..`X30`. Register 31 is `XZR` (reads 0) or `SP` depending on encoding.
    pub(crate) x: [u64; 31],
    pub(crate) sp: u64,
    pub(crate) pc: u64,
    pub(crate) tpidr: u64,
    /// Backing state for `CNTVCT_EL0`: incremented on every read so guest spin
    /// loops waiting for the counter to advance always terminate.
    pub(crate) cntvct: u64,
    /// `FPCR` (rounding mode, `FZ`, `DN`, `AHP`, `FZ16`) and `FPSR` (cumulative
    /// exception flags and `QC`).
    pub(crate) fpcr: u64,
    pub(crate) fpsr: u64,
    pub(crate) flags: Flags,
    /// SIMD/FP registers `V0`..`V31` (128-bit; D/S/H/B views are the low bits).
    pub(crate) v: [u128; 32],
    /// Local exclusive monitor for `LDXR`/`STXR` and `LDXP`/`STXP`.
    pub(crate) excl: Option<ExclusiveMonitor>,
    /// `PSTATE.DIT` (data-independent timing; `FEAT_DIT`).
    pub(crate) dit: bool,
}

impl Aarch64Interp {
    pub(crate) fn new(entry: u64, stack: u64) -> Self {
        Self {
            x: [0; 31],
            sp: stack,
            pc: entry,
            tpidr: 0,
            cntvct: 0,
            fpcr: 0,
            fpsr: 0,
            flags: Flags::default(),
            v: [0; 32],
            excl: None,
            dit: false,
        }
    }

    pub(crate) fn from_state(state: CpuState) -> Self {
        let mut c = Self::new(state.pc, state.sp);
        c.set_state(state);
        c
    }

    pub(crate) fn state(&self) -> CpuState {
        CpuState {
            x: self.x,
            sp: self.sp,
            pc: self.pc,
            nzcv: self.flags.nzcv() << 28,
            v: self.v,
            fpcr: self.fpcr as u32,
            fpsr: self.fpsr as u32,
            tpidr_el0: self.tpidr,
        }
    }

    pub(crate) fn set_state(&mut self, state: CpuState) {
        self.x = state.x;
        self.sp = state.sp;
        self.pc = state.pc;
        self.flags = Flags::from_nzcv(state.nzcv >> 28);
        self.v = state.v;
        self.fpcr = u64::from(state.fpcr) & branch::FPCR_WRITABLE;
        self.fpsr = u64::from(state.fpsr) & branch::FPSR_WRITABLE;
        self.tpidr = state.tpidr_el0;
        self.excl = None;
    }

    /// Read a register with zero-register semantics (index 31 → 0).
    #[inline]
    pub(crate) fn read_x(&self, i: usize) -> u64 {
        if i == 31 { 0 } else { self.x[i] }
    }

    /// Write a register with zero-register semantics (index 31 → discard).
    #[inline]
    pub(crate) fn write_x(&mut self, i: usize, v: u64) {
        if i != 31 {
            self.x[i] = v;
        }
    }

    /// Read a register with stack-pointer semantics (index 31 → SP).
    #[inline]
    pub(crate) fn read_sp(&self, i: usize) -> u64 {
        if i == 31 { self.sp } else { self.x[i] }
    }

    /// Write a register with stack-pointer semantics (index 31 → SP).
    #[inline]
    pub(crate) fn write_sp(&mut self, i: usize, v: u64) {
        if i == 31 {
            self.sp = v;
        } else {
            self.x[i] = v;
        }
    }

    #[inline]
    pub(crate) fn branch(&mut self, offset: i64) -> Step {
        self.pc = self.pc.wrapping_add(offset as u64);
        Step::Branched
    }

    /// Clears the local exclusive monitor whenever this thread executes a store.
    #[inline]
    pub(crate) fn note_store(&mut self) {
        self.excl = None;
    }

    #[inline]
    pub(crate) fn cond_holds(&self, cond: u32) -> bool {
        let f = &self.flags;
        let r = match cond >> 1 {
            0b000 => f.z,
            0b001 => f.c,
            0b010 => f.n,
            0b011 => f.v,
            0b100 => f.c && !f.z,
            0b101 => f.n == f.v,
            0b110 => f.n == f.v && !f.z,
            _ => true,
        };
        // The low bit inverts, except for AL/NV (both "always").
        if cond & 1 == 1 && cond != 0b1111 {
            !r
        } else {
            r
        }
    }

    #[inline]
    pub(crate) fn exec_dp_imm_op(&mut self, instr: u32) -> Step {
        self.exec_dp_imm(instr)
    }

    #[inline]
    pub(crate) fn exec_ldst_op<M: Memory>(&mut self, instr: u32, mem: &mut M) -> Step {
        self.exec_ldst(instr, mem)
    }

    #[inline]
    pub(crate) fn exec_dp_reg_op(&mut self, instr: u32) -> Step {
        self.exec_dp_reg(instr)
    }

    #[inline]
    pub(crate) fn exec_simd_fp_op(&mut self, instr: u32) -> Step {
        self.exec_simd_fp(instr)
    }

    #[inline]
    pub(crate) fn exec_system_op<M: Memory, S: SysRegHandler>(
        &mut self,
        instr: u32,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Step {
        self.exec_system(instr, mem, sysregs)
    }

    /// Execute one instruction word: dispatch on `op0` (bits 28:25).
    #[inline]
    pub(crate) fn exec<M: Memory, S: SysRegHandler>(
        &mut self,
        instr: u32,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Step {
        match (instr >> 25) & 0xf {
            0b1000 | 0b1001 => self.exec_dp_imm(instr),
            0b0100 | 0b0110 | 0b1100 | 0b1110 => self.exec_ldst(instr, mem),
            0b0101 | 0b1101 => self.exec_dp_reg(instr),
            0b1010 | 0b1011 => self.exec_branch_sys(instr, mem, sysregs),
            0b0111 | 0b1111 => self.exec_simd_fp(instr),
            // 0000 reserved (UDF), 0001/0011 unallocated, 0010 SVE.
            _ => Step::Illegal,
        }
    }

    /// Execute one already-fetched instruction word, advancing `pc` by 4 on
    /// [`Step::Next`].
    #[inline]
    pub(crate) fn step_insn<M: Memory, S: SysRegHandler>(
        &mut self,
        instr: u32,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Option<Exit> {
        let step = self.exec(instr, mem, sysregs);
        // A resumed guest has crossed an exception return (Arm ARM,
        // Synchronization and semaphores). No reservation survives it.
        if !matches!(step, Step::Next | Step::Branched) {
            self.excl = None;
        }
        match step {
            Step::Next => {
                self.pc = self.pc.wrapping_add(4);
                None
            }
            Step::Branched => None,
            Step::Syscall { imm } => Some(Exit::Svc { imm }),
            Step::Breakpoint { imm } => Some(Exit::Brk { imm }),
            Step::Illegal => Some(Exit::Undefined {
                pc: self.pc,
                insn: instr,
            }),
            Step::Fault { addr, write } => Some(Exit::Fault {
                addr,
                write,
                misaligned: false,
            }),
            Step::Misaligned { addr, write } => Some(Exit::Fault {
                addr,
                write,
                misaligned: true,
            }),
        }
    }

    /// Fetch and execute one instruction at `self.pc`.
    #[inline]
    pub(crate) fn step<M: Memory, S: SysRegHandler>(
        &mut self,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Option<Exit> {
        if self.pc & 3 != 0 {
            self.excl = None;
            return Some(Exit::Fault {
                addr: self.pc,
                write: false,
                misaligned: true,
            });
        }
        let instr = match mem.read_u32(self.pc) {
            Ok(w) => w,
            Err(addr) => {
                self.excl = None;
                return Some(Exit::Fault {
                    addr,
                    write: false,
                    misaligned: false,
                });
            }
        };
        self.step_insn(instr, mem, sysregs)
    }

    /// Execute instructions until an [`Exit`] occurs.
    pub(crate) fn run<M: Memory, S: SysRegHandler>(
        &mut self,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Exit {
        // Entering from the runtime behaves like an exception return: the local
        // exclusive monitor starts closed.
        self.excl = None;
        loop {
            if let Some(exit) = self.step(mem, sysregs) {
                return exit;
            }
        }
    }

    /// Execute at most `max_steps` instructions, returning `Some(exit)` if an
    /// exit occurs before the budget is exhausted.
    pub(crate) fn run_steps<M: Memory, S: SysRegHandler>(
        &mut self,
        max_steps: u64,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Option<Exit> {
        self.excl = None;
        for _ in 0..max_steps {
            if let Some(exit) = self.step(mem, sysregs) {
                return Some(exit);
            }
        }
        None
    }
}

/// Extract a 5-bit register field starting at bit `lsb`.
#[inline]
pub(crate) fn reg_field(instr: u32, lsb: u32) -> usize {
    ((instr >> lsb) & 0x1f) as usize
}

/// Architectural `Strip(addr, data)` (`FEAT_PAuth`) for Apple Silicon macOS
/// (`T0SZ = T1SZ = 17` -> 47-bit VA, `TBI0 = 1, TBID0 = 1, TBI1 = 0`, verified
/// against both TTBR0 and TTBR1 `XPACD` outputs on `macos-15` and `macos-26` CI):
/// - `data == true` with bit 55 == 0 (TTBR0 data pointer): TBI applies, so bits
///   `63:56` are preserved and bits `55:47` are cleared.
/// - Otherwise (`XPACI`/`XPACLRI` because `TBID0 = 1`, or bit 55 == 1 because
///   `TBI1 = 0`): TBI is inactive and bit 55 is sign-extended across `63:47`.
///
/// In the Arm ARM pseudocode `Strip()` (`aarch64/functions/pac/strip`), the
/// first case is the `EffectiveTBI(A, !data, el) == '1'` branch and the
/// second the final `else` branch. Its middle branch, taken when TBI is off
/// and `FEAT_MTE_NO_ADDRESS_TAGS` is implemented with
/// `EffectiveMTX(A, !data, el) == '1'`, keeps only bits `59:56` and fills
/// `63:60` and `55:bottom_PAC_bit` with bit 55. `EffectiveMTX` is always 0 for
/// instruction pointers. An Apple M5 Pro (macOS 27.2, `FEAT_MTE4` and
/// `FEAT_MTE_NO_ADDRESS_TAGS` reported) takes that branch for `XPACD` with
/// bit 55 == 1 (`MTX1 = 1`, `TBI1 = 0`):
/// `0xc6c6_af9d_f29c_7da5 -> 0xf6ff_af9d_f29c_7da5`, where this function gives
/// `0xffff_af9d_f29c_7da5`. Its `XPACD` with bit 55 == 0 and all `XPACI`
/// results match this function. The interpreter keeps the M1 result, since a
/// Linux user pointer never has bit 55 set; `aarch64_diff` compares that case
/// on bits `55:0` only on hosts that strip the M5 way.
#[inline]
pub(crate) const fn strip_pac(addr: u64, data: bool) -> u64 {
    let neg = (addr >> 55) & 1 != 0;
    if data && !neg {
        return addr & 0xff00_7fff_ffff_ffff;
    }
    let base = addr & 0x0000_7fff_ffff_ffff;
    if neg {
        base | 0xffff_8000_0000_0000
    } else {
        base
    }
}

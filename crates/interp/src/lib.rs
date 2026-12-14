// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral AArch64 EL0 interpreter for Anzu.
//!
//! The decoder, integer/SIMD/crypto execution and bit-exact soft-float FPU are
//! borrowed from `KarpelesLab/nixvm` (MIT, revision
//! `0d8142a7985750f0c95a5e6c56db06a7f640379f`), wired to Anzu's [`Memory`]
//! trait (with [`HostMemory`] reading/writing host memory directly and using
//! real host atomics for exclusives and LSE instructions) and [`SysRegHandler`]
//! callback for runtime-owned system registers.

pub mod features;
mod interp;
pub mod mem;
pub mod sysreg;

pub use features::{DEFAULT_CTR_EL0, Features, INTERP_FEATURES, INTERP_ID_REGS, IdRegs};
pub use mem::{AtomicRmwOp, AtomicSize, HostMemory, MemOrder, Memory};
pub use sysreg::{DefaultSysRegs, PstateImm, SysRegHandler};

use interp::{Aarch64Interp, Flags};

/// Architectural EL0 CPU state of an AArch64 guest thread.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuState {
    /// General-purpose registers `X0`–`X30`.
    pub x: [u64; 31],
    /// Stack pointer `SP_EL0`.
    pub sp: u64,
    /// Program counter `PC`.
    pub pc: u64,
    /// Condition flags `NZCV` in architectural bits `31:28` (`N`=31, `Z`=30,
    /// `C`=29, `V`=28).
    pub nzcv: u32,
    /// SIMD / floating-point registers `V0`–`V31` (128-bit little-endian).
    pub v: [u128; 32],
    /// Floating-point Control Register `FPCR`.
    pub fpcr: u32,
    /// Floating-point Status Register `FPSR`.
    pub fpsr: u32,
    /// Guest thread pointer (`TPIDR_EL0`).
    pub tpidr_el0: u64,
}

/// Reason [`Interpreter::step`] or [`Interpreter::run`] stopped executing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// `SVC #imm`: `pc` remains on the `SVC` instruction.
    Svc { imm: u16 },
    /// `BRK #imm`: software breakpoint (`SIGTRAP`); `pc` remains on the `BRK`.
    Brk { imm: u16 },
    /// Undefined / unallocated instruction (`SIGILL`) at `pc`.
    Undefined { pc: u64, insn: u32 },
    /// Memory access or alignment fault (`SIGSEGV` / `SIGBUS`).
    Fault {
        addr: u64,
        write: bool,
        misaligned: bool,
    },
}

/// User-mode AArch64 interpreter instance.
#[derive(Clone)]
pub struct Interpreter {
    inner: Aarch64Interp,
}

impl Interpreter {
    /// Creates a new interpreter positioned at `entry` with stack pointer `sp`.
    #[must_use]
    pub fn new(entry: u64, sp: u64) -> Self {
        Self {
            inner: Aarch64Interp::new(entry, sp),
        }
    }

    /// Creates an interpreter initialized from a [`CpuState`] snapshot.
    #[must_use]
    pub fn from_state(state: CpuState) -> Self {
        Self {
            inner: Aarch64Interp::from_state(state),
        }
    }

    /// Copies out the current architectural [`CpuState`].
    #[must_use]
    pub fn state(&self) -> CpuState {
        self.inner.state()
    }

    /// Replaces the architectural [`CpuState`] and clears the exclusive monitor.
    pub fn set_state(&mut self, state: CpuState) {
        self.inner.set_state(state);
    }

    #[must_use]
    pub fn x(&self) -> &[u64; 31] {
        &self.inner.x
    }

    pub fn x_mut(&mut self) -> &mut [u64; 31] {
        &mut self.inner.x
    }

    #[must_use]
    pub fn sp(&self) -> u64 {
        self.inner.sp
    }

    pub fn set_sp(&mut self, sp: u64) {
        self.inner.sp = sp;
    }

    #[must_use]
    pub fn pc(&self) -> u64 {
        self.inner.pc
    }

    pub fn set_pc(&mut self, pc: u64) {
        self.inner.pc = pc;
    }

    /// `NZCV` packed in architectural bits `31:28`.
    #[must_use]
    pub fn nzcv(&self) -> u32 {
        self.inner.flags.nzcv() << 28
    }

    /// Sets `NZCV` from architectural bits `31:28`.
    pub fn set_nzcv(&mut self, nzcv: u32) {
        self.inner.flags = Flags::from_nzcv(nzcv >> 28);
    }

    #[must_use]
    pub fn v(&self) -> &[u128; 32] {
        &self.inner.v
    }

    pub fn v_mut(&mut self) -> &mut [u128; 32] {
        &mut self.inner.v
    }

    #[must_use]
    pub fn fpcr(&self) -> u32 {
        self.inner.fpcr as u32
    }

    pub fn set_fpcr(&mut self, fpcr: u32) {
        self.inner.fpcr = u64::from(fpcr) & 0x07C8_0000;
    }

    #[must_use]
    pub fn fpsr(&self) -> u32 {
        self.inner.fpsr as u32
    }

    pub fn set_fpsr(&mut self, fpsr: u32) {
        self.inner.fpsr = u64::from(fpsr) & 0x0800_009F;
    }

    #[must_use]
    pub fn tpidr_el0(&self) -> u64 {
        self.inner.tpidr
    }

    pub fn set_tpidr_el0(&mut self, value: u64) {
        self.inner.tpidr = value;
    }

    #[must_use]
    pub fn dit(&self) -> bool {
        self.inner.dit
    }

    pub fn set_dit(&mut self, on: bool) {
        self.inner.dit = on;
    }

    /// Clears the local exclusive monitor (`LDXR`/`STXR`).
    pub fn clear_exclusive(&mut self) {
        self.inner.excl = None;
    }

    /// Fetches and executes a single instruction at `pc`.
    ///
    /// Returns `None` if execution should continue, or `Some(Exit)` on `SVC`,
    /// `BRK`, an undefined instruction, or a memory/alignment fault.
    pub fn step<M: Memory, S: SysRegHandler>(
        &mut self,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Option<Exit> {
        self.inner.step(mem, sysregs)
    }

    /// Executes a single already-fetched instruction word against the current
    /// CPU state, advancing `pc` by 4 unless the instruction branched or exited.
    pub fn step_insn<M: Memory, S: SysRegHandler>(
        &mut self,
        insn: u32,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Option<Exit> {
        self.inner.step_insn(insn, mem, sysregs)
    }

    /// Executes instructions in a loop until an [`Exit`] occurs.
    pub fn run<M: Memory, S: SysRegHandler>(&mut self, mem: &mut M, sysregs: &mut S) -> Exit {
        self.inner.run(mem, sysregs)
    }

    /// Executes up to `max_steps` instructions, returning `Some(Exit)` if an
    /// exit occurred before the limit was reached.
    pub fn run_steps<M: Memory, S: SysRegHandler>(
        &mut self,
        max_steps: u64,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Option<Exit> {
        self.inner.run_steps(max_steps, mem, sysregs)
    }
}

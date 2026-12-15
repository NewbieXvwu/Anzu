// SPDX-License-Identifier: GPL-3.0-or-later

//! Callback interface for system registers not owned by the interpreter.
//!
//! The interpreter owns thread-local architectural state that instructions
//! directly mutate (`NZCV`, `DIT`, `SSBS`, `FPCR`, `FPSR`, `TPIDR_EL0`, `TPIDRRO_EL0`,
//! `DCZID_EL0`), reads `CNTFRQ_EL0`, `CNTVCT_EL0` and `CNTVCTSS_EL0` from the handler's
//! [`CounterSource`], and delegates every other `MRS`/`MSR` (such as
//! `CTR_EL0`, `MIDR_EL1`, `MPIDR_EL1`, `REVIDR_EL1`, `ID_AA64*`, `TPIDR2_EL0`,
//! `SVCR`, and `TCO`) to [`SysRegHandler`] so the runtime controls the guest's CPU
//! model and hidden-extension behaviour.
//!
//! The Generic Timer's virtual counter (`CNTFRQ_EL0`, `CNTVCT_EL0` and, with
//! `FEAT_ECV`, `CNTVCTSS_EL0`; Arm ARM D12) comes from the [`CounterSource`]
//! that [`SysRegHandler::counter`] supplies. Without one the interpreter keeps
//! a deterministic counter: a nominal 1 GHz frequency and a count that
//! advances by one per read.
//!
//! `MSR SSBS, #imm` and `MRS`/`MSR` of `SSBS` follow the handler's
//! `ID_AA64PFR1_EL1.SSBS`: 1 enables the immediate form, 2 also the register
//! forms, and 0 leaves all three UNDEFINED.

use crate::features::{DEFAULT_CTR_EL0, INTERP_ID_REGS, IdRegs};

/// Encodes a 16-bit system-register key `op0:op1:CRn:CRm:op2` (instruction
/// bits `20:5`).
#[must_use]
pub const fn key(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

pub const CTR_EL0: u32 = key(3, 3, 0, 0, 1);
pub const MIDR_EL1: u32 = key(3, 0, 0, 0, 0);
pub const MPIDR_EL1: u32 = key(3, 0, 0, 0, 5);
pub const REVIDR_EL1: u32 = key(3, 0, 0, 0, 6);

pub const ID_AA64PFR0_EL1: u32 = key(3, 0, 0, 4, 0);
pub const ID_AA64PFR1_EL1: u32 = key(3, 0, 0, 4, 1);
pub const ID_AA64ZFR0_EL1: u32 = key(3, 0, 0, 4, 4);
pub const ID_AA64SMFR0_EL1: u32 = key(3, 0, 0, 4, 5);
pub const ID_AA64DFR0_EL1: u32 = key(3, 0, 0, 5, 0);
pub const ID_AA64DFR1_EL1: u32 = key(3, 0, 0, 5, 1);
pub const ID_AA64ISAR0_EL1: u32 = key(3, 0, 0, 6, 0);
pub const ID_AA64ISAR1_EL1: u32 = key(3, 0, 0, 6, 1);
pub const ID_AA64ISAR2_EL1: u32 = key(3, 0, 0, 6, 2);
pub const ID_AA64MMFR0_EL1: u32 = key(3, 0, 0, 7, 0);
pub const ID_AA64MMFR1_EL1: u32 = key(3, 0, 0, 7, 1);
pub const ID_AA64MMFR2_EL1: u32 = key(3, 0, 0, 7, 2);
pub const ID_AA64MMFR3_EL1: u32 = key(3, 0, 0, 7, 3);
pub const ID_AA64MMFR4_EL1: u32 = key(3, 0, 0, 7, 4);

pub const CNTFRQ_EL0: u32 = key(3, 3, 14, 0, 0);
pub const CNTVCT_EL0: u32 = key(3, 3, 14, 0, 2);
pub const CNTVCTSS_EL0: u32 = key(3, 3, 14, 0, 6);

pub const TPIDR2_EL0: u32 = key(3, 3, 13, 0, 5);
pub const SVCR: u32 = key(3, 3, 4, 2, 2);
pub const TCO: u32 = key(3, 3, 4, 2, 7);

/// Immediate `MSR` PSTATE field updates not owned by the interpreter
/// (`MSR SVCRSM/SVCRZA/SVCRSMZA, #imm` and `MSR TCO, #imm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PstateImm {
    /// `MSR SVCRSM, #imm` (`op1=011, CRm=001x, op2=011`).
    SvcrSm(bool),
    /// `MSR SVCRZA, #imm` (`op1=011, CRm=010x, op2=011`).
    SvcrZa(bool),
    /// `MSR SVCRSMZA, #imm` (`op1=011, CRm=011x, op2=011`).
    SvcrSmZa(bool),
    /// `MSR TCO, #imm` (`op1=011, CRm=000x, op2=100`).
    Tco(bool),
}

/// The Generic Timer's virtual counter as EL0 sees it.
///
/// Linux gives EL0 `CNTVCT_EL0` and `CNTFRQ_EL0` (`CNTKCTL_EL1.EL0VCTEN`, set
/// by `arch_counter_set_user_access` in `drivers/clocksource/arm_arch_timer.c`)
/// and, on CPUs with `FEAT_ECV`, `CNTVCTSS_EL0`. An embedder that also runs
/// guest code natively supplies the host's counter here, so interpreted and
/// native reads agree.
pub trait CounterSource {
    /// `CNTFRQ_EL0`: the counter frequency in Hz.
    fn frequency(&mut self) -> u64;

    /// `CNTVCT_EL0` and `CNTVCTSS_EL0`: the current virtual count, ordered
    /// after the instructions that precede the read (the self-synchronised
    /// `CNTVCTSS_EL0` semantics, which also satisfy `CNTVCT_EL0`).
    fn count(&mut self) -> u64;
}

/// Callback invoked for `MRS`/`MSR` of system registers the interpreter does
/// not own.
pub trait SysRegHandler {
    /// Handles `MRS Xt, <sysreg>`. Return `None` to raise `Exit::Undefined`.
    fn read(&mut self, reg: u32) -> Option<u64>;

    /// Handles `MSR <sysreg>, Xt`. Return `false` to raise `Exit::Undefined`.
    fn write(&mut self, _reg: u32, _value: u64) -> bool {
        false
    }

    /// Handles immediate PSTATE writes (`SVCRSM`/`SVCRZA`/`SVCRSMZA`/`TCO`).
    /// Return `false` to raise `Exit::Undefined`.
    fn write_pstate_imm(&mut self, _field: PstateImm) -> bool {
        false
    }

    /// Supplies the counter behind `CNTFRQ_EL0`, `CNTVCT_EL0` and
    /// `CNTVCTSS_EL0`. `None` (the default) selects the interpreter's
    /// deterministic counter (nominal 1 GHz, one tick per read), which keeps
    /// runs reproducible.
    ///
    /// `CNTVCTSS_EL0` reads succeed only while [`Self::read`] reports
    /// `ID_AA64MMFR0_EL1.ECV >= 1`, so it follows the handler's CPU model.
    fn counter(&mut self) -> Option<&mut dyn CounterSource> {
        None
    }
}

/// Default handler reporting [`DEFAULT_CTR_EL0`] and the full interpreter ID
/// register set ([`INTERP_ID_REGS`]), matching Linux's EL0 `HWCAP_CPUID` space.
///
/// `TPIDR2_EL0`, `SVCR`, and `TCO` are left unimplemented (`None` / `false`)
/// unless overridden by a runtime handler, and the counter is the
/// interpreter's deterministic one (no [`CounterSource`]).
#[derive(Clone, Copy, Debug)]
pub struct DefaultSysRegs {
    pub ctr_el0: u64,
    pub id_regs: IdRegs,
}

impl Default for DefaultSysRegs {
    fn default() -> Self {
        Self {
            ctr_el0: DEFAULT_CTR_EL0,
            id_regs: INTERP_ID_REGS,
        }
    }
}

impl DefaultSysRegs {
    /// Returns the EL0 `HWCAP_CPUID` value for `reg`, or `None` outside the
    /// Linux-emulated identification space (`MIDR_EL1`, `MPIDR_EL1`,
    /// `REVIDR_EL1`, and `op0=3, op1=0, CRn=0, CRm=1..=7`).
    #[must_use]
    pub fn read_id_reg(&self, reg: u32) -> Option<u64> {
        match reg {
            MIDR_EL1 => Some(self.id_regs.midr_el1),
            MPIDR_EL1 => Some(1 << 31),
            REVIDR_EL1 => Some(0),
            ID_AA64PFR0_EL1 => Some(self.id_regs.id_aa64pfr0_el1),
            ID_AA64PFR1_EL1 => Some(self.id_regs.id_aa64pfr1_el1),
            ID_AA64ISAR0_EL1 => Some(self.id_regs.id_aa64isar0_el1),
            ID_AA64ISAR1_EL1 => Some(self.id_regs.id_aa64isar1_el1),
            ID_AA64ISAR2_EL1 => Some(self.id_regs.id_aa64isar2_el1),
            ID_AA64MMFR0_EL1 => Some(self.id_regs.id_aa64mmfr0_el1),
            ID_AA64MMFR2_EL1 => Some(self.id_regs.id_aa64mmfr2_el1),
            ID_AA64DFR0_EL1 => Some(0x6),
            // Linux emulates the entire EL1 ID space (op0=3, op1=0, CRn=0,
            // CRm=1..=7) at EL0, returning 0 for reserved/unadvertised regs.
            k if (k >> 7) == (3 << 7) && (1..=7).contains(&((k >> 3) & 0xf)) => Some(0),
            _ => None,
        }
    }
}

impl SysRegHandler for DefaultSysRegs {
    fn read(&mut self, reg: u32) -> Option<u64> {
        if reg == CTR_EL0 {
            return Some(self.ctr_el0);
        }
        self.read_id_reg(reg)
    }
}

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Karpelès Lab Inc.
//
// Borrowed from KarpelesLab/nixvm (revision 0d8142a7985750f0c95a5e6c56db06a7f640379f)
// and adapted for Anzu's Memory and SysRegHandler traits.

//! A64 "Branches, Exception Generating and System instructions" (`op0 =
//! 101x`): immediate/conditional/compare/test branches, branch-to-register,
//! `SVC`, `BRK`, hints, barriers, `MRS`/`MSR`, and the cache-maintenance `SYS`
//! ops.
//!
//! The interpreter directly handles architectural state it owns (`NZCV`, `DIT`,
//! `SSBS`, `FPCR`/`FPSR`, `TPIDR_EL0`/`TPIDRRO_EL0`, `DCZID_EL0`), reads `CNTFRQ_EL0`,
//! `CNTVCT_EL0` and `CNTVCTSS_EL0` from the handler's
//! [`CounterSource`](crate::sysreg::CounterSource) (or its
//! own deterministic counter), and delegates every other `MRS`/`MSR`
//! (`CTR_EL0`, `MIDR_EL1`, `MPIDR_EL1`, `REVIDR_EL1`, `ID_AA64*`, `TPIDR2_EL0`,
//! `SVCR`, `TCO`, etc.) to [`SysRegHandler`].

use super::alu::sign_extend;
use super::{Aarch64Interp, Flags, Step, reg_field};
use crate::mem::{CacheOp, Memory};
use crate::sysreg::{
    CNTFRQ_EL0, CNTVCT_EL0, CNTVCTSS_EL0, ID_AA64MMFR0_EL1, ID_AA64PFR1_EL1, PstateImm,
    SysRegHandler, key as sysreg,
};

impl Aarch64Interp {
    pub(super) fn exec_branch_sys<M: Memory, S: SysRegHandler>(
        &mut self,
        instr: u32,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Step {
        match instr >> 29 {
            // B / BL
            0b000 | 0b100 => {
                if instr >> 31 == 1 {
                    self.x[30] = self.pc.wrapping_add(4);
                }
                let off = sign_extend(u64::from(instr & 0x03ff_ffff), 26) << 2;
                self.branch(off)
            }
            // CBZ/CBNZ (bit 25 = 0), TBZ/TBNZ (bit 25 = 1)
            0b001 | 0b101 => {
                let rt = reg_field(instr, 0);
                let nonzero = (instr >> 24) & 1 == 1;
                let taken = if (instr >> 25) & 1 == 0 {
                    let v = self.read_x(rt);
                    let v = if instr >> 31 == 1 { v } else { v & 0xffff_ffff };
                    (v != 0) == nonzero
                } else {
                    let bit = ((instr >> 31) << 5) | ((instr >> 19) & 0x1f);
                    let set = (self.read_x(rt) >> bit) & 1 == 1;
                    set == nonzero
                };
                if taken {
                    let off = if (instr >> 25) & 1 == 0 {
                        sign_extend(u64::from((instr >> 5) & 0x7ffff), 19) << 2
                    } else {
                        sign_extend(u64::from((instr >> 5) & 0x3fff), 14) << 2
                    };
                    self.branch(off)
                } else {
                    Step::Next
                }
            }
            // B.cond (bit 4 = 0) and FEAT_HBC BC.cond (bit 4 = 1).
            0b010 => {
                if (instr >> 24) & 3 != 0 {
                    return Step::Illegal;
                }
                if self.cond_holds(instr & 0xf) {
                    self.branch(sign_extend(u64::from((instr >> 5) & 0x7ffff), 19) << 2)
                } else {
                    Step::Next
                }
            }
            0b110 => match (instr >> 24) & 3 {
                0b00 => {
                    // Exception generation: only SVC reaches the runtime. HVC/
                    // SMC/HLT/DCPSn are UNDEFINED at EL0; BRK is a debug
                    // exception (SIGTRAP/TRAP_BRKPT on Linux).
                    if instr & 0xFFE0_001F == 0xD400_0001 {
                        Step::Syscall {
                            imm: ((instr >> 5) & 0xffff) as u16,
                        }
                    } else if instr & 0xFFE0_001F == 0xD420_0000 {
                        Step::Breakpoint {
                            imm: ((instr >> 5) & 0xffff) as u16,
                        }
                    } else {
                        Step::Illegal
                    }
                }
                0b01 => self.exec_system(instr, mem, sysregs),
                _ => self.exec_branch_reg(instr),
            },
            _ => Step::Illegal,
        }
    }

    /// Unconditional branch (register): `BR`/`BLR`/`RET` and the PAuth forms
    /// (`BRAA`/`BRAB`/`BRAAZ`/`BRABZ`, `BLRAA`/`BLRAB`/`BLRAAZ`/`BLRABZ`,
    /// `RETAA`/`RETAB`) executing as plain branches with keys disabled.
    /// `ERET`/`ERETAA`/`ERETAB` and `DRPS` remain UNDEFINED at EL0.
    fn exec_branch_reg(&mut self, instr: u32) -> Step {
        if (instr >> 16) & 0x1f != 0x1f {
            return Step::Illegal; // op2 != 11111
        }
        let opc = (instr >> 21) & 0xf;
        let op3 = (instr >> 10) & 0x3f;
        let rn = reg_field(instr, 5);
        let op4 = instr & 0x1f;

        let (target_reg, link) = match (opc, op3, op4) {
            // Plain BR / BLR / RET.
            (0b0000 | 0b0010, 0, 0) => (rn, false),
            (0b0001, 0, 0) => (rn, true),
            // BRAAZ / BRABZ (Z=0, op3=00001M, op4=11111).
            (0b0000, 0b000010 | 0b000011, 31) => (rn, false),
            // BLRAAZ / BLRABZ (Z=0, op3=00001M, op4=11111).
            (0b0001, 0b000010 | 0b000011, 31) => (rn, true),
            // RETAA / RETAB (Z=0, op3=00001M, Rn=11111, op4=11111) -> X30.
            (0b0010, 0b000010 | 0b000011, 31) if rn == 31 => (30, false),
            // BRAA / BRAB (Z=1, op3=00001M, Rm in op4).
            (0b1000, 0b000010 | 0b000011, _) => (rn, false),
            // BLRAA / BLRAB (Z=1, op3=00001M, Rm in op4).
            (0b1001, 0b000010 | 0b000011, _) => (rn, true),
            _ => return Step::Illegal,
        };

        let target = self.read_x(target_reg);
        if link {
            self.x[30] = self.pc.wrapping_add(4);
        }
        self.pc = target;
        Step::Branched
    }

    /// The System instruction class (bits 31:22 = `1101010100`).
    pub(super) fn exec_system<M: Memory, S: SysRegHandler>(
        &mut self,
        instr: u32,
        mem: &mut M,
        sysregs: &mut S,
    ) -> Step {
        if (instr >> 22) & 3 != 0 {
            return Step::Illegal; // MRRS/MSRR/SYSP (FEAT_SYSREG128)
        }
        let l = (instr >> 21) & 1;
        let op0 = (instr >> 19) & 3;
        let op1 = (instr >> 16) & 7;
        let crn = (instr >> 12) & 0xf;
        let crm = (instr >> 8) & 0xf;
        let op2 = (instr >> 5) & 7;
        let rt = reg_field(instr, 0);

        match op0 {
            0b00 => {
                if l != 0 {
                    return Step::Illegal;
                }
                // FEAT_WFxT (`WFET Xt`, `WFIT Xt`): behaves like `WFE`/`WFI`
                // and advances immediately so spin-wait loops make progress.
                if op1 == 0b011 && crn == 0b0001 && crm == 0b0000 && matches!(op2, 0b000 | 0b001) {
                    return Step::Next;
                }
                if rt != 31 {
                    return Step::Illegal;
                }
                if crn == 0b0100 {
                    return self.exec_msr_imm(op1, crm, op2, sysregs);
                }
                if op1 != 0b011 {
                    return Step::Illegal;
                }
                match crn {
                    // HINT space: NOP, YIELD, WFE, WFI, SEV, SEVL, BTI*, CSDB,
                    // ESB, PSB, TSB, CLRBHB, CHKFEAT, and PAuth hint forms
                    // (PACI*SP/AUTI*SP/PACIBZ/…) execute as NOPs with PAuth
                    // keys and BTI disabled, except XPACLRI (HINT #7, CRm=0,
                    // op2=7), which strips PAC bits from X30 regardless of key
                    // enable state.
                    0b0010 => {
                        if crm == 0 && op2 == 7 {
                            self.x[30] = super::strip_pac(self.x[30], false);
                        }
                        Step::Next
                    }
                    // Barriers.
                    0b0011 => match op2 {
                        0b010 => {
                            self.excl = None; // CLREX
                            Step::Next
                        }
                        0b100 | 0b101 => {
                            mem.fence(); // DSB / DMB
                            Step::Next
                        }
                        0b110 => Step::Next,             // ISB
                        0b111 if crm == 0 => Step::Next, // SB (FEAT_SB)
                        _ => Step::Illegal,              // DSB nXS, TCOMMIT
                    },
                    _ => Step::Illegal,
                }
            }
            0b01 => {
                if l != 0 {
                    return Step::Illegal; // SYSL
                }
                self.exec_sys(instr, mem)
            }
            _ => {
                let reg_key = (instr >> 5) & 0xffff; // op0:op1:CRn:CRm:op2
                if l == 1 {
                    let Some(v) = self.read_sysreg(reg_key, sysregs) else {
                        return Step::Illegal;
                    };
                    self.write_x(rt, v);
                } else if !self.write_sysreg(reg_key, self.read_x(rt), sysregs) {
                    return Step::Illegal;
                }
                Step::Next
            }
        }
    }

    /// `MSR` (immediate) / the PSTATE-flag instructions (`CRn = 0100`):
    /// `CFINV` (FEAT_FlagM), `XAFLAG`/`AXFLAG` (FEAT_FlagM2), `MSR DIT` and
    /// `MSR SSBS` are owned by the interpreter; `SVCRSM`/`SVCRZA`/`SVCRSMZA` and `TCO` are
    /// forwarded to [`SysRegHandler::write_pstate_imm`].
    fn exec_msr_imm<S: SysRegHandler>(
        &mut self,
        op1: u32,
        crm: u32,
        op2: u32,
        sysregs: &mut S,
    ) -> Step {
        let f = self.flags;
        match (op1, op2) {
            (0b000, 0b000) if crm == 0 => self.flags.c = !f.c, // CFINV
            (0b000, 0b001) if crm == 0 => {
                // XAFLAG: external (IEEE-style) to Arm flag format.
                self.flags = Flags {
                    n: !f.c && !f.z,
                    z: f.z && f.c,
                    c: f.c || f.z,
                    v: !f.c && f.z,
                };
            }
            (0b000, 0b010) if crm == 0 => {
                // AXFLAG
                self.flags = Flags {
                    n: false,
                    z: f.z || f.v,
                    c: f.c && !f.v,
                    v: false,
                };
            }
            (0b011, 0b001) => {
                // MSR SSBS, #imm: needs FEAT_SSBS (ID_AA64PFR1_EL1.SSBS >= 1).
                if ssbs_level(sysregs) < 1 {
                    return Step::Illegal;
                }
                self.ssbs = crm & 1 == 1;
            }
            (0b011, 0b010) => self.dit = crm & 1 == 1, // MSR DIT, #imm
            (0b011, 0b011) => {
                let val = crm & 1 == 1;
                let field = match crm & !1 {
                    0b0010 => PstateImm::SvcrSm(val),
                    0b0100 => PstateImm::SvcrZa(val),
                    0b0110 => PstateImm::SvcrSmZa(val),
                    _ => return Step::Illegal,
                };
                if !sysregs.write_pstate_imm(field) {
                    return Step::Illegal;
                }
            }
            (0b011, 0b100) if crm <= 1 => {
                if !sysregs.write_pstate_imm(PstateImm::Tco(crm & 1 == 1)) {
                    return Step::Illegal;
                }
            }
            _ => return Step::Illegal,
        }
        Step::Next
    }

    /// `SYS` (op0 = 1): the EL0-permitted cache maintenance operations.
    fn exec_sys<M: Memory>(&mut self, instr: u32, mem: &mut M) -> Step {
        let rt = reg_field(instr, 0);
        match (instr >> 5) & 0x3fff {
            SYS_DC_ZVA => {
                // DC ZVA really zeroes guest memory (memset fast paths rely on
                // it). The block is DC_ZVA_BLOCK_BYTES, matching DCZID_EL0.
                let addr = self.read_x(rt) & !(DC_ZVA_BLOCK_BYTES - 1);
                self.note_store();
                if let Err(fault_addr) = mem.write(addr, &[0u8; DC_ZVA_BLOCK_BYTES as usize]) {
                    return Step::Fault {
                        addr: fault_addr,
                        write: true,
                    };
                }
                Step::Next
            }
            SYS_IC_IVAU | SYS_DC_CVAC | SYS_DC_CVAU | SYS_DC_CIVAC | SYS_DC_CVAP | SYS_DC_CVADP => {
                let op = match (instr >> 5) & 0x3fff {
                    SYS_DC_CVAC => CacheOp::DataCleanPoc,
                    SYS_DC_CVAU => CacheOp::DataCleanPou,
                    SYS_DC_CIVAC => CacheOp::DataCleanInvalidatePoc,
                    SYS_DC_CVAP => CacheOp::DataCleanPop,
                    SYS_DC_CVADP => CacheOp::DataCleanPodp,
                    _ => CacheOp::InsnInvalidatePou,
                };
                if let Err(fault_addr) = mem.cache_op(self.read_x(rt), op) {
                    return Step::Fault {
                        addr: fault_addr,
                        write: false,
                    };
                }
                Step::Next
            }
            _ => Step::Illegal,
        }
    }

    /// `MRS`: reads an interpreter-owned system register, or delegates to
    /// `sysregs`.
    pub(super) fn read_sysreg<S: SysRegHandler>(
        &mut self,
        key: u32,
        sysregs: &mut S,
    ) -> Option<u64> {
        Some(match key {
            NZCV => u64::from(self.flags.nzcv()) << 28,
            DIT => u64::from(self.dit) << 24,
            SSBS if ssbs_level(sysregs) >= 2 => u64::from(self.ssbs) << SSBS_BIT,
            SSBS => return None,
            FPCR => self.fpcr,
            FPSR => self.fpsr,
            TPIDR_EL0 => self.tpidr,
            TPIDRRO_EL0 => 0,
            DCZID_EL0 => DCZID_EL0_VAL,
            CNTFRQ_EL0 => match sysregs.counter() {
                Some(counter) => counter.frequency(),
                None => CNTFRQ_EL0_VAL,
            },
            CNTVCT_EL0 => self.read_cntvct(sysregs),
            // `CNTVCTSS_EL0` exists only with `FEAT_ECV`
            // (`ID_AA64MMFR0_EL1.ECV`, bits 63:60, at least 1); it is
            // UNDEFINED otherwise.
            CNTVCTSS_EL0 => {
                let mmfr0 = sysregs.read(ID_AA64MMFR0_EL1)?;
                if (mmfr0 >> 60) & 0xf == 0 {
                    return None;
                }
                self.read_cntvct(sysregs)
            }
            k => return sysregs.read(k),
        })
    }

    /// The virtual count for `CNTVCT_EL0`/`CNTVCTSS_EL0`, from the handler's
    /// [`CounterSource`](crate::sysreg::CounterSource) or the deterministic
    /// counter.
    fn read_cntvct<S: SysRegHandler>(&mut self, sysregs: &mut S) -> u64 {
        if let Some(counter) = sysregs.counter() {
            return counter.count();
        }
        // Advance on every read so `while (cntvct == cntvct) {}`-style spins
        // (and real "did time pass" checks) always terminate.
        self.cntvct = self.cntvct.wrapping_add(1);
        self.cntvct
    }

    /// `MSR` (register): writes an interpreter-owned system register, or
    /// delegates to `sysregs`.
    pub(super) fn write_sysreg<S: SysRegHandler>(
        &mut self,
        key: u32,
        value: u64,
        sysregs: &mut S,
    ) -> bool {
        match key {
            NZCV => self.flags = Flags::from_nzcv((value >> 28) as u32),
            DIT => self.dit = (value >> 24) & 1 == 1,
            // Bit 12 only; every other bit is RES0.
            SSBS if ssbs_level(sysregs) >= 2 => self.ssbs = (value >> SSBS_BIT) & 1 == 1,
            SSBS => return false,
            // FPCR: only the fields this CPU implements are writable (AHP, DN,
            // FZ, RMode, FZ16; the trap enables are RES0 without trapping
            // support).
            FPCR => self.fpcr = value & FPCR_WRITABLE,
            FPSR => self.fpsr = value & FPSR_WRITABLE,
            TPIDR_EL0 => self.tpidr = value,
            k => return sysregs.write(k, value),
        }
        true
    }
}

const NZCV: u32 = sysreg(3, 3, 4, 2, 0);
const DIT: u32 = sysreg(3, 3, 4, 2, 5);
const SSBS: u32 = sysreg(3, 3, 4, 2, 6);

/// `PSTATE.SSBS` in the `SSBS` special-purpose register and in `SPSR_ELx`.
pub(super) const SSBS_BIT: u32 = 12;

/// `ID_AA64PFR1_EL1.SSBS` (bits 7:4) as the handler's CPU model reports it:
/// 1 (`FEAT_SSBS`) enables `MSR SSBS, #imm`, 2 (`FEAT_SSBS2`) also the `SSBS`
/// register for `MRS`/`MSR` (Arm ARM: FEAT_SSBS, FEAT_SSBS2, and C5.2 `SSBS`
/// "present only when FEAT_SSBS2 is implemented", known issue D22789).
/// Without the feature every form is UNDEFINED.
fn ssbs_level<S: SysRegHandler>(sysregs: &mut S) -> u64 {
    sysregs
        .read(ID_AA64PFR1_EL1)
        .map_or(0, |pfr1| (pfr1 >> 4) & 0xf)
}
const FPCR: u32 = sysreg(3, 3, 4, 4, 0);
const FPSR: u32 = sysreg(3, 3, 4, 4, 1);
const TPIDR_EL0: u32 = sysreg(3, 3, 13, 0, 2);
const TPIDRRO_EL0: u32 = sysreg(3, 3, 13, 0, 3);
const DCZID_EL0: u32 = sysreg(3, 3, 0, 0, 7);

/// `FPCR` bits with an effect on this CPU: `AHP`(26) `DN`(25) `FZ`(24)
/// `RMode`(23:22) `FZ16`(19).
pub(super) const FPCR_WRITABLE: u64 = 0x07C8_0000;

/// `FPSR`: `QC`(27), `IDC`(7) and the cumulative `IXC`/`UFC`/`OFC`/`DZC`/
/// `IOC` (4:0); everything else is RES0 in AArch64.
pub(super) const FPSR_WRITABLE: u64 = 0x0800_009F;

/// `DCZID_EL0`: `BS`=4 → `DC ZVA` zeroes `4 << 4` = 64 bytes; `DZP`=0.
const DCZID_EL0_VAL: u64 = 0x4;

/// `DC ZVA`'s block size; must stay in sync with [`DCZID_EL0_VAL`].
pub(super) const DC_ZVA_BLOCK_BYTES: u64 = 64;

/// The deterministic counter's 1 GHz: `CNTVCT_EL0` ticks once per read, so
/// the rate is nominal.
const CNTFRQ_EL0_VAL: u64 = 1_000_000_000;

/// `op1:CRn:CRm:op2` (instruction bits 18:5) of the EL0 cache-maintenance ops.
const fn sys_op(op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

const SYS_DC_ZVA: u32 = sys_op(3, 7, 4, 1);
const SYS_DC_CVAC: u32 = sys_op(3, 7, 10, 1);
const SYS_DC_CVAU: u32 = sys_op(3, 7, 11, 1);
const SYS_DC_CIVAC: u32 = sys_op(3, 7, 14, 1);
const SYS_IC_IVAU: u32 = sys_op(3, 7, 5, 1);
const SYS_DC_CVAP: u32 = sys_op(3, 7, 12, 1);
const SYS_DC_CVADP: u32 = sys_op(3, 7, 13, 1);

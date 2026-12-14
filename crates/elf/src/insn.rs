// SPDX-License-Identifier: GPL-3.0-or-later

//! Decoders for the few A64 instructions the loader has to find.
//!
//! Each matcher takes one little-endian instruction word. Encodings are from
//! the Arm Architecture Reference Manual.

/// System-register encoding `op0:op1:CRn:CRm:op2` (bits `15:0`), as used in
/// A64 `MRS` and `MSR (register)` instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SysReg(pub u16);

impl SysReg {
    /// Constructs a system-register encoding from its architectural tuple.
    pub const fn new(op0: u16, op1: u16, crn: u16, crm: u16, op2: u16) -> Self {
        Self((op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2)
    }

    pub const fn op0(self) -> u16 {
        (self.0 >> 14) & 3
    }

    pub const fn op1(self) -> u16 {
        (self.0 >> 11) & 7
    }

    pub const fn crn(self) -> u16 {
        (self.0 >> 7) & 0xf
    }

    pub const fn crm(self) -> u16 {
        (self.0 >> 3) & 0xf
    }

    pub const fn op2(self) -> u16 {
        self.0 & 7
    }

    /// Whether this register lies in the AArch64 EL0 ID-register block
    /// (`op0 = 3, op1 = 0, CRn = 0, CRm = 4..=7`: `ID_AA64*_EL1`).
    pub const fn is_id_aa64(self) -> bool {
        self.op0() == 3 && self.op1() == 0 && self.crn() == 0 && matches!(self.crm(), 4..=7)
    }
}

pub const MIDR_EL1: SysReg = SysReg::new(3, 0, 0, 0, 0);
pub const MPIDR_EL1: SysReg = SysReg::new(3, 0, 0, 0, 5);
pub const REVIDR_EL1: SysReg = SysReg::new(3, 0, 0, 0, 6);
pub const ID_AA64PFR0_EL1: SysReg = SysReg::new(3, 0, 0, 4, 0);
pub const ID_AA64PFR1_EL1: SysReg = SysReg::new(3, 0, 0, 4, 1);
pub const ID_AA64PFR2_EL1: SysReg = SysReg::new(3, 0, 0, 4, 2);
pub const ID_AA64ZFR0_EL1: SysReg = SysReg::new(3, 0, 0, 4, 4);
pub const ID_AA64SMFR0_EL1: SysReg = SysReg::new(3, 0, 0, 4, 5);
pub const ID_AA64DFR0_EL1: SysReg = SysReg::new(3, 0, 0, 5, 0);
pub const ID_AA64DFR1_EL1: SysReg = SysReg::new(3, 0, 0, 5, 1);
pub const ID_AA64ISAR0_EL1: SysReg = SysReg::new(3, 0, 0, 6, 0);
pub const ID_AA64ISAR1_EL1: SysReg = SysReg::new(3, 0, 0, 6, 1);
pub const ID_AA64ISAR2_EL1: SysReg = SysReg::new(3, 0, 0, 6, 2);
pub const ID_AA64MMFR0_EL1: SysReg = SysReg::new(3, 0, 0, 7, 0);
pub const ID_AA64MMFR1_EL1: SysReg = SysReg::new(3, 0, 0, 7, 1);
pub const ID_AA64MMFR2_EL1: SysReg = SysReg::new(3, 0, 0, 7, 2);
pub const CTR_EL0: SysReg = SysReg::new(3, 3, 0, 0, 1);
pub const SVCR: SysReg = SysReg::new(3, 3, 4, 2, 2);
pub const TCO: SysReg = SysReg::new(3, 3, 4, 2, 7);
pub const TPIDR_EL0: SysReg = SysReg::new(3, 3, 13, 0, 2);
pub const TPIDRRO_EL0: SysReg = SysReg::new(3, 3, 13, 0, 3);
pub const TPIDR2_EL0: SysReg = SysReg::new(3, 3, 13, 0, 5);

/// `PSTATE` field targeted by an immediate `MSR` instruction that the loader
/// must rewrite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PstateImm {
    /// `MSR SVCRSM, #imm` (`smstart sm` / `smstop sm`).
    SvcrSm(u8),
    /// `MSR SVCRZA, #imm` (`smstart za` / `smstop za`).
    SvcrZa(u8),
    /// `MSR SVCRSMZA, #imm` (`smstart` / `smstop`).
    SvcrSmZa(u8),
    /// `MSR TCO, #imm`.
    Tco(u8),
}

/// `svc #imm16`: returns `imm16`.
pub fn svc(insn: u32) -> Option<u16> {
    (insn & 0xffe0_001f == 0xd400_0001).then_some(((insn >> 5) & 0xffff) as u16)
}

/// `mrs Xt, <sysreg>`: returns `(sysreg, t)`.
pub fn mrs(insn: u32) -> Option<(SysReg, u8)> {
    (insn & 0xfff0_0000 == 0xd530_0000).then(|| {
        let reg = SysReg(0x8000 | ((insn >> 5) & 0x7fff) as u16);
        (reg, (insn & 0x1f) as u8)
    })
}

/// `msr <sysreg>, Xt`: returns `(sysreg, t)`.
pub fn msr(insn: u32) -> Option<(SysReg, u8)> {
    (insn & 0xfff0_0000 == 0xd510_0000).then(|| {
        let reg = SysReg(0x8000 | ((insn >> 5) & 0x7fff) as u16);
        (reg, (insn & 0x1f) as u8)
    })
}

/// `msr <SVCRSM|SVCRZA|SVCRSMZA|TCO>, #imm` (including `smstart` and `smstop`).
pub fn msr_pstate_imm(insn: u32) -> Option<PstateImm> {
    // MSR (immediate): 1101_0101_0000_0_op1[2:0]_0100_CRm[3:0]_op2[2:0]_11111
    if insn & 0xfff8_f01f != 0xd500_401f {
        return None;
    }
    let op1 = (insn >> 16) & 7;
    let crm = ((insn >> 8) & 0xf) as u8;
    let op2 = (insn >> 5) & 7;
    match (op1, op2) {
        (3, 3) => match crm >> 1 {
            1 => Some(PstateImm::SvcrSm(crm & 1)),
            2 => Some(PstateImm::SvcrZa(crm & 1)),
            3 => Some(PstateImm::SvcrSmZa(crm & 1)),
            _ => None,
        },
        (3, 4) => Some(PstateImm::Tco(crm)),
        _ => None,
    }
}

/// `mrs Xt, tpidr_el0`: returns `t`.
pub fn mrs_tpidr_el0(insn: u32) -> Option<u8> {
    mrs(insn).and_then(|(reg, rt)| (reg == TPIDR_EL0).then_some(rt))
}

/// `msr tpidr_el0, Xt`: returns `t`.
pub fn msr_tpidr_el0(insn: u32) -> Option<u8> {
    msr(insn).and_then(|(reg, rt)| (reg == TPIDR_EL0).then_some(rt))
}

/// `movz w8, #imm16` or `movz x8, #imm16` with no shift, the form bionic's
/// syscall stubs use to load the syscall number: returns `imm16`.
pub fn movz_x8(insn: u32) -> Option<u16> {
    let base = insn & 0x7fe0_001f; // ignore sf (bit 31): w8 and x8 both work
    (base == 0x5280_0008).then_some(((insn >> 5) & 0xffff) as u16)
}

/// The ShadowCallStack prologue `str x30, [x18], #8`.
pub const SCS_PUSH: u32 = 0xf800_865e;
/// The ShadowCallStack epilogue `ldr x30, [x18, #-8]!`.
pub const SCS_POP: u32 = 0xf85f_8e5e;

/// Whether `insn` writes register 8 in its `Rd`/`Rt` field. Conservative: it
/// answers yes for stores of `x8` too, which only makes number recovery give
/// up a little earlier.
pub fn may_write_x8(insn: u32) -> bool {
    insn & 0x1f == 8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes() {
        assert_eq!(svc(0xd400_0001), Some(0)); // svc #0
        assert_eq!(svc(0xd400_0021), Some(1)); // svc #1
        assert_eq!(svc(0xd400_0002), None); // hvc #0
        assert_eq!(mrs_tpidr_el0(0xd53b_d048), Some(8)); // mrs x8, tpidr_el0
        assert_eq!(msr_tpidr_el0(0xd51b_d040), Some(0)); // msr tpidr_el0, x0
        assert_eq!(mrs_tpidr_el0(0xd53b_d060), None); // mrs x0, tpidrro_el0
        assert_eq!(movz_x8(0x5280_0808), Some(64)); // mov w8, #64
        assert_eq!(movz_x8(0xd280_0bc8), Some(94)); // mov x8, #94
        assert_eq!(movz_x8(0x52a0_0808), None); // mov w8, #0x400000 (shifted)
    }

    #[test]
    fn decodes_sysregs_and_pstate_imm() {
        assert_eq!(mrs(0xd53b_0020), Some((CTR_EL0, 0)));
        assert_eq!(mrs(0xd538_0003), Some((MIDR_EL1, 3)));
        assert_eq!(mrs(0xd538_00a5), Some((MPIDR_EL1, 5)));
        assert_eq!(mrs(0xd538_00c6), Some((REVIDR_EL1, 6)));
        assert_eq!(mrs(0xd538_0401), Some((ID_AA64PFR0_EL1, 1)));
        assert_eq!(mrs(0xd538_0422), Some((ID_AA64PFR1_EL1, 2)));
        assert_eq!(mrs(0xd538_0480), Some((ID_AA64ZFR0_EL1, 0)));
        assert_eq!(mrs(0xd538_04a0), Some((ID_AA64SMFR0_EL1, 0)));
        assert_eq!(mrs(0xd538_0604), Some((ID_AA64ISAR0_EL1, 4)));
        assert_eq!(mrs(0xd538_0627), Some((ID_AA64ISAR1_EL1, 7)));
        assert_eq!(mrs(0xd538_0708), Some((ID_AA64MMFR0_EL1, 8)));
        assert_eq!(mrs(0xd53b_d0a9), Some((TPIDR2_EL0, 9)));
        assert_eq!(msr(0xd51b_d0aa), Some((TPIDR2_EL0, 10)));
        assert_eq!(mrs(0xd53b_424b), Some((SVCR, 11)));
        assert_eq!(msr(0xd51b_424c), Some((SVCR, 12)));
        assert_eq!(mrs(0xd53b_42ed), Some((TCO, 13)));
        assert_eq!(msr(0xd51b_42ee), Some((TCO, 14)));
        assert_eq!(mrs(0xd503_409f), None); // msr immediate, not mrs
        assert_eq!(msr(0xd503_409f), None); // msr immediate, not msr reg

        assert!(ID_AA64PFR0_EL1.is_id_aa64());
        assert!(ID_AA64MMFR2_EL1.is_id_aa64());
        assert!(!MIDR_EL1.is_id_aa64());
        assert!(!CTR_EL0.is_id_aa64());

        assert_eq!(msr_pstate_imm(0xd503_427f), Some(PstateImm::SvcrSm(0))); // smstop sm
        assert_eq!(msr_pstate_imm(0xd503_437f), Some(PstateImm::SvcrSm(1))); // smstart sm
        assert_eq!(msr_pstate_imm(0xd503_447f), Some(PstateImm::SvcrZa(0))); // smstop za
        assert_eq!(msr_pstate_imm(0xd503_457f), Some(PstateImm::SvcrZa(1))); // smstart za
        assert_eq!(msr_pstate_imm(0xd503_467f), Some(PstateImm::SvcrSmZa(0))); // smstop
        assert_eq!(msr_pstate_imm(0xd503_477f), Some(PstateImm::SvcrSmZa(1))); // smstart
        assert_eq!(msr_pstate_imm(0xd503_409f), Some(PstateImm::Tco(0))); // msr tco, #0
        assert_eq!(msr_pstate_imm(0xd503_419f), Some(PstateImm::Tco(1))); // msr tco, #1
        assert_eq!(msr_pstate_imm(0xd503_41bf), None); // msr dit, #1 (must not match)
        assert_eq!(msr_pstate_imm(0xd503_413f), None); // msr ssbs, #1 (must not match)
        assert_eq!(msr_pstate_imm(0xd503_201f), None); // nop
    }
}

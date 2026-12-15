// SPDX-License-Identifier: GPL-3.0-or-later

//! Extensions implemented by the A64 interpreter.
//!
//! Exported as a constant so `anzu-runtime`'s CPU model can intersect the
//! host's capabilities with what the interpreter actually executes, ensuring
//! `AT_HWCAP`/`AT_HWCAP2`, EL0 ID-register reads, and `/proc/cpuinfo` never
//! advertise an instruction the interpreter treats as `UNDEFINED`.
//!
//! Covers `KarpelesLab/nixvm` `CpuFeatures::INTERP` (revision
//! `0d8142a7985750f0c95a5e6c56db06a7f640379f`) plus the Apple Silicon
//! extensions implemented in Anzu (`CSSC`, `HBC`, `WFxT`, `SSBS`, `ECV`).

/// Bitset of AArch64 user-space ISA extensions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features(u64);

impl Features {
    pub const NONE: Self = Self(0);
    pub const FP: Self = Self(1 << 0);
    pub const ASIMD: Self = Self(1 << 1);
    pub const AES: Self = Self(1 << 2);
    pub const PMULL: Self = Self(1 << 3);
    pub const SHA1: Self = Self(1 << 4);
    pub const SHA2: Self = Self(1 << 5);
    pub const CRC32: Self = Self(1 << 6);
    pub const LSE: Self = Self(1 << 7);
    pub const FPHP: Self = Self(1 << 8);
    pub const ASIMDHP: Self = Self(1 << 9);
    pub const ASIMDRDM: Self = Self(1 << 10);
    pub const JSCVT: Self = Self(1 << 11);
    pub const FCMA: Self = Self(1 << 12);
    pub const LRCPC: Self = Self(1 << 13);
    pub const DCPOP: Self = Self(1 << 14);
    pub const SHA3: Self = Self(1 << 15);
    pub const SHA512: Self = Self(1 << 16);
    pub const ASIMDDP: Self = Self(1 << 17);
    pub const ASIMDFHM: Self = Self(1 << 18);
    pub const DIT: Self = Self(1 << 19);
    pub const USCAT: Self = Self(1 << 20);
    pub const ILRCPC: Self = Self(1 << 21);
    pub const FLAGM: Self = Self(1 << 22);
    pub const SB: Self = Self(1 << 23);
    pub const DCPODP: Self = Self(1 << 24);
    pub const FLAGM2: Self = Self(1 << 25);
    pub const FRINT: Self = Self(1 << 26);
    pub const I8MM: Self = Self(1 << 27);
    pub const BF16: Self = Self(1 << 28);
    pub const CSSC: Self = Self(1 << 29);
    pub const HBC: Self = Self(1 << 30);
    pub const WFXT: Self = Self(1 << 31);
    /// `FEAT_ECV` as EL0 sees it: `CNTVCTSS_EL0` (Linux `HWCAP2_ECV`).
    pub const ECV: Self = Self(1 << 32);

    /// `FEAT_SSBS2`: `PSTATE.SSBS` with `MSR SSBS, #imm` and the `SSBS`
    /// register (Linux `HWCAP_SSBS`).
    pub const SSBS: Self = Self(1 << 33);

    /// Raw bitmask representation.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Bitwise union of two feature sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection of two feature sets.
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether every feature in `other` is present in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// Complete set of AArch64 extensions implemented by this interpreter.
pub const INTERP_FEATURES: Features = Features(
    Features::FP.bits()
        | Features::ASIMD.bits()
        | Features::AES.bits()
        | Features::PMULL.bits()
        | Features::SHA1.bits()
        | Features::SHA2.bits()
        | Features::CRC32.bits()
        | Features::LSE.bits()
        | Features::FPHP.bits()
        | Features::ASIMDHP.bits()
        | Features::ASIMDRDM.bits()
        | Features::JSCVT.bits()
        | Features::FCMA.bits()
        | Features::LRCPC.bits()
        | Features::DCPOP.bits()
        | Features::SHA3.bits()
        | Features::SHA512.bits()
        | Features::ASIMDDP.bits()
        | Features::ASIMDFHM.bits()
        | Features::DIT.bits()
        | Features::USCAT.bits()
        | Features::ILRCPC.bits()
        | Features::FLAGM.bits()
        | Features::SB.bits()
        | Features::DCPODP.bits()
        | Features::FLAGM2.bits()
        | Features::FRINT.bits()
        | Features::I8MM.bits()
        | Features::BF16.bits()
        | Features::CSSC.bits()
        | Features::HBC.bits()
        | Features::WFXT.bits()
        | Features::ECV.bits()
        | Features::SSBS.bits(),
);

/// Identification-register values corresponding to [`INTERP_FEATURES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRegs {
    /// `MIDR_EL1` (Arm Neoverse-N1 r0p0).
    pub midr_el1: u64,
    /// `ID_AA64PFR0_EL1` (`EL0=1`, `EL1=1`, `FP=1`, `AdvSIMD=1`, `DIT=1`).
    pub id_aa64pfr0_el1: u64,
    /// `ID_AA64PFR1_EL1` (`SSBS=2`).
    pub id_aa64pfr1_el1: u64,
    /// `ID_AA64ISAR0_EL1` (`AES=2`, `SHA1=1`, `SHA2=2`, `CRC32=1`, `Atomic=2`,
    /// `RDM=1`, `SHA3=1`, `DP=1`, `FHM=1`, `TS=2`).
    pub id_aa64isar0_el1: u64,
    /// `ID_AA64ISAR1_EL1` (`DPB=2`, `JSCVT=1`, `FCMA=1`, `LRCPC=2`,
    /// `FRINTTS=1`, `SB=1`, `BF16=1`, `I8MM=1`).
    pub id_aa64isar1_el1: u64,
    /// `ID_AA64ISAR2_EL1` (`WFxT=2`, `BC/HBC=1`, `CSSC=1`).
    pub id_aa64isar2_el1: u64,
    /// `ID_AA64MMFR0_EL1` (`TGran4=0xf`, `TGran64=0xf`, `ECV=1`).
    pub id_aa64mmfr0_el1: u64,
    /// `ID_AA64MMFR2_EL1` (`AT=1`, LSE2 unaligned atomicity).
    pub id_aa64mmfr2_el1: u64,
}

/// Default identification-register values for the interpreter's full feature set.
pub const INTERP_ID_REGS: IdRegs = IdRegs {
    midr_el1: 0x410F_D0C0,
    id_aa64pfr0_el1: 0x0001_0000_0011_0011,
    id_aa64pfr1_el1: 0x20,
    id_aa64isar0_el1: 0x0021_1001_1021_2120,
    id_aa64isar1_el1: 0x0010_1011_0021_1002,
    id_aa64isar2_el1: 0x0010_0000_0010_0002,
    id_aa64mmfr0_el1: 0x1000_0000_FF00_0000,
    id_aa64mmfr2_el1: 1 << 32,
};

/// Default `CTR_EL0` reported when no runtime override is supplied:
/// bit 31 RES1, `CWG=ERG=4` (64-byte granules), `DminLine=IminLine=4` (64-byte
/// cache lines), `L1Ip=PIPT`, `IDC=0`, `DIC=0`.
pub const DEFAULT_CTR_EL0: u64 = 0x8444_C004;

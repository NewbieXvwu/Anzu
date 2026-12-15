// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral AArch64 CPU model: computes the advertised `AT_HWCAP` and
//! `AT_HWCAP2` words, the emulated system registers (`MIDR_EL1`, `MPIDR_EL1`,
//! `REVIDR_EL1`, `CTR_EL0`, and `ID_AA64*`), and `/proc/cpuinfo` from the
//! intersection of the host's capabilities and the interpreter's extension set
//! (see `docs/isa-usage.md`).

use std::fmt::Write as _;

use anzu_abi::auxv::*;

/// Arm64 feature flags, named after Darwin's `hw.optional.arm.*` sysctls.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Features(u64);

impl Features {
    pub const EMPTY: Self = Self(0);

    // Armv8.0 base
    pub const FP: Self = Self(1 << 0);
    pub const ASIMD: Self = Self(1 << 1);

    // Armv8.0 – Armv8.4 extensions (Darwin `hw.optional.arm.FEAT_*`).
    // Scalar (`FEAT_FPHP`) and vector (`FEAT_ASIMDHP`) half-precision FP have
    // separate `ID_AA64PFR0_EL1` fields and HWCAP bits; `FEAT_FP16` is their
    // union for Darwin's single `hw.optional.arm.FEAT_FP16` sysctl.
    pub const FEAT_FPHP: Self = Self(1 << 2);
    pub const FEAT_ASIMDHP: Self = Self(1 << 3);
    pub const FEAT_FP16: Self = Self(Self::FEAT_FPHP.0 | Self::FEAT_ASIMDHP.0);
    pub const FEAT_AES: Self = Self(1 << 4);
    pub const FEAT_PMULL: Self = Self(1 << 5);
    pub const FEAT_SHA1: Self = Self(1 << 6);
    pub const FEAT_SHA256: Self = Self(1 << 7);
    pub const FEAT_SHA512: Self = Self(1 << 8);
    pub const FEAT_CRC32: Self = Self(1 << 9);
    pub const FEAT_LSE: Self = Self(1 << 10);
    pub const FEAT_RDM: Self = Self(1 << 11);
    pub const FEAT_SHA3: Self = Self(1 << 12);
    pub const FEAT_DOTPROD: Self = Self(1 << 13);
    pub const FEAT_FHM: Self = Self(1 << 14);
    pub const FEAT_FLAGM: Self = Self(1 << 15);
    pub const FEAT_FLAGM2: Self = Self(1 << 16);
    pub const FEAT_DIT: Self = Self(1 << 17);
    pub const FEAT_DPB: Self = Self(1 << 18);
    pub const FEAT_DPB2: Self = Self(1 << 19);
    pub const FEAT_JSCVT: Self = Self(1 << 20);
    pub const FEAT_FCMA: Self = Self(1 << 21);
    pub const FEAT_LRCPC: Self = Self(1 << 22);
    pub const FEAT_LRCPC2: Self = Self(1 << 23);
    pub const FEAT_FRINTTS: Self = Self(1 << 24);
    pub const FEAT_SB: Self = Self(1 << 25);
    pub const FEAT_LSE2: Self = Self(1 << 26);

    // Armv8.6 extensions (M2+ and interpreter)
    pub const FEAT_BF16: Self = Self(1 << 27);
    pub const FEAT_I8MM: Self = Self(1 << 28);

    // Extensions present on some Apple/Arm64 hosts that Anzu does not
    // advertise by default (either absent from the interpreter or in the
    // never-advertised set).
    pub const CPUID: Self = Self(1 << 29);
    pub const FEAT_PAUTH: Self = Self(1 << 30);
    pub const FEAT_SSBS: Self = Self(1 << 31);
    pub const FEAT_BTI: Self = Self(1 << 32);
    pub const FEAT_SVE: Self = Self(1 << 33);
    pub const FEAT_SVE2: Self = Self(1 << 34);
    pub const FEAT_SME: Self = Self(1 << 35);
    pub const FEAT_SME2: Self = Self(1 << 36);
    pub const FEAT_SME2P1: Self = Self(1 << 37);
    pub const FEAT_MTE: Self = Self(1 << 38);
    pub const FEAT_MTE3: Self = Self(1 << 39);
    pub const FEAT_MOPS: Self = Self(1 << 40);
    pub const FEAT_GCS: Self = Self(1 << 41);
    pub const FEAT_CSSC: Self = Self(1 << 42);
    pub const FEAT_HBC: Self = Self(1 << 43);
    pub const FEAT_WFXT: Self = Self(1 << 44);
    pub const FEAT_EBF16: Self = Self(1 << 45);
    pub const FEAT_ECV: Self = Self(1 << 46);
    pub const FEAT_AFP: Self = Self(1 << 47);
    pub const FEAT_RPRES: Self = Self(1 << 48);

    /// Features Anzu never advertises by default, regardless of host or
    /// interpreter support (`docs/isa-usage.md`).
    pub const NEVER_ADVERTISED: Self = Self(
        Self::CPUID.0
            | Self::FEAT_SVE.0
            | Self::FEAT_SVE2.0
            | Self::FEAT_SME.0
            | Self::FEAT_SME2.0
            | Self::FEAT_SME2P1.0
            | Self::FEAT_MTE.0
            | Self::FEAT_MTE3.0
            | Self::FEAT_MOPS.0
            | Self::FEAT_GCS.0
            | Self::FEAT_BTI.0,
    );

    /// Baseline Armv8.0 features (`FP` and `ASIMD`), used by the conservative
    /// profile.
    pub const ARMV8_0_BASE: Self = Self(Self::FP.0 | Self::ASIMD.0);

    /// Features Anzu always advertises when the interpreter supports them
    /// (CRC32 for ART's boot image, LSE to keep outline atomics off
    /// exclusives, plus baseline FP and AdvSIMD).
    pub const ALWAYS_ADVERTISED: Self =
        Self(Self::FP.0 | Self::ASIMD.0 | Self::FEAT_CRC32.0 | Self::FEAT_LSE.0);

    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[inline]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Feature dependencies enforced by shared AArch64 ID-register fields:
    /// `(dependent, prerequisite)`. Each dependent is encoded as a higher value
    /// in its prerequisite's ID-register nibble (e.g. `ID_AA64ISAR0_EL1.AES` = 2
    /// for `FEAT_PMULL`), so it cannot be advertised without its prerequisite.
    const DEPENDENCIES: &[(Self, Self)] = &[
        (Self::FEAT_FPHP, Self::FP),
        (Self::FEAT_ASIMDHP, Self::ASIMD),
        (Self::FEAT_PMULL, Self::FEAT_AES),
        (Self::FEAT_SHA512, Self::FEAT_SHA256),
        (Self::FEAT_FLAGM2, Self::FEAT_FLAGM),
        (Self::FEAT_DPB2, Self::FEAT_DPB),
        (Self::FEAT_LRCPC2, Self::FEAT_LRCPC),
        (Self::FEAT_EBF16, Self::FEAT_BF16),
    ];

    /// Drops any dependent feature whose prerequisite is absent, iterating to a
    /// fixed point so `features()`, ID registers, `AT_HWCAP*`, and `/proc/cpuinfo`
    /// always agree.
    #[must_use]
    pub const fn normalize_dependencies(self) -> Self {
        let mut cur = self;
        loop {
            let mut next = cur;
            let mut i = 0;
            while i < Self::DEPENDENCIES.len() {
                let (dep, req) = Self::DEPENDENCIES[i];
                if next.contains(dep) && !next.contains(req) {
                    next = next.difference(dep);
                }
                i += 1;
            }
            if next.0 == cur.0 {
                return cur;
            }
            cur = next;
        }
    }
}

/// One-to-one mapping between [`anzu_interp::Features`] flags and their
/// single-bit [`Features`] counterparts.
///
/// One row per interpreter flag so adding an extension to `anzu-interp`
/// without updating this table fails the unit tests rather than silently
/// dropping the bit.
pub const INTERP_FEATURE_MAP: &[(anzu_interp::Features, Features)] = &[
    (anzu_interp::Features::FP, Features::FP),
    (anzu_interp::Features::ASIMD, Features::ASIMD),
    (anzu_interp::Features::FPHP, Features::FEAT_FPHP),
    (anzu_interp::Features::ASIMDHP, Features::FEAT_ASIMDHP),
    (anzu_interp::Features::AES, Features::FEAT_AES),
    (anzu_interp::Features::PMULL, Features::FEAT_PMULL),
    (anzu_interp::Features::SHA1, Features::FEAT_SHA1),
    (anzu_interp::Features::SHA2, Features::FEAT_SHA256),
    (anzu_interp::Features::SHA512, Features::FEAT_SHA512),
    (anzu_interp::Features::CRC32, Features::FEAT_CRC32),
    (anzu_interp::Features::LSE, Features::FEAT_LSE),
    (anzu_interp::Features::ASIMDRDM, Features::FEAT_RDM),
    (anzu_interp::Features::SHA3, Features::FEAT_SHA3),
    (anzu_interp::Features::ASIMDDP, Features::FEAT_DOTPROD),
    (anzu_interp::Features::ASIMDFHM, Features::FEAT_FHM),
    (anzu_interp::Features::FLAGM, Features::FEAT_FLAGM),
    (anzu_interp::Features::FLAGM2, Features::FEAT_FLAGM2),
    (anzu_interp::Features::DIT, Features::FEAT_DIT),
    (anzu_interp::Features::DCPOP, Features::FEAT_DPB),
    (anzu_interp::Features::DCPODP, Features::FEAT_DPB2),
    (anzu_interp::Features::JSCVT, Features::FEAT_JSCVT),
    (anzu_interp::Features::FCMA, Features::FEAT_FCMA),
    (anzu_interp::Features::LRCPC, Features::FEAT_LRCPC),
    (anzu_interp::Features::ILRCPC, Features::FEAT_LRCPC2),
    (anzu_interp::Features::FRINT, Features::FEAT_FRINTTS),
    (anzu_interp::Features::SB, Features::FEAT_SB),
    (anzu_interp::Features::USCAT, Features::FEAT_LSE2),
    (anzu_interp::Features::BF16, Features::FEAT_BF16),
    (anzu_interp::Features::I8MM, Features::FEAT_I8MM),
    (anzu_interp::Features::CSSC, Features::FEAT_CSSC),
    (anzu_interp::Features::HBC, Features::FEAT_HBC),
    (anzu_interp::Features::WFXT, Features::FEAT_WFXT),
    (anzu_interp::Features::ECV, Features::FEAT_ECV),
];

/// Converts an [`anzu_interp::Features`] bitset into [`Features`] via
/// [`INTERP_FEATURE_MAP`].
#[must_use]
pub const fn from_interp_features(interp: anzu_interp::Features) -> Features {
    let mut out = 0u64;
    let mut i = 0;
    while i < INTERP_FEATURE_MAP.len() {
        let (src, dst) = INTERP_FEATURE_MAP[i];
        if interp.contains(src) {
            out |= dst.bits();
        }
        i += 1;
    }
    Features(out)
}

/// Converts a [`Features`] bitset into [`anzu_interp::Features`] via
/// [`INTERP_FEATURE_MAP`], ignoring host-only and never-advertised flags that
/// have no interpreter counterpart.
#[must_use]
pub const fn to_interp_features(features: Features) -> anzu_interp::Features {
    let mut out = anzu_interp::Features::NONE;
    let mut i = 0;
    while i < INTERP_FEATURE_MAP.len() {
        let (dst, src) = INTERP_FEATURE_MAP[i];
        if features.contains(src) {
            out = out.union(dst);
        }
        i += 1;
    }
    out
}

/// `AT_HWCAP` bits that Anzu never advertises by default.
pub const NEVER_ADVERTISED_HWCAP: u64 = HWCAP_CPUID | HWCAP_SVE | HWCAP_GCS;

/// `AT_HWCAP2` bits that Anzu never advertises by default.
pub const NEVER_ADVERTISED_HWCAP2: u64 = HWCAP2_SVE2
    | HWCAP2_BTI
    | HWCAP2_MTE
    | HWCAP2_MTE3
    | HWCAP2_SME
    | HWCAP2_SME2
    | HWCAP2_SME2P1
    | HWCAP2_MOPS;

/// Darwin `hw.optional.arm.*` sysctl names paired with their [`Features`] bit.
pub const DARWIN_FEATURE_SYSCTLS: &[(&str, Features)] = &[
    ("hw.optional.arm.AdvSIMD", Features::ASIMD),
    ("hw.optional.arm.FEAT_FP16", Features::FEAT_FP16),
    ("hw.optional.arm.FEAT_AES", Features::FEAT_AES),
    ("hw.optional.arm.FEAT_PMULL", Features::FEAT_PMULL),
    ("hw.optional.arm.FEAT_SHA1", Features::FEAT_SHA1),
    ("hw.optional.arm.FEAT_SHA256", Features::FEAT_SHA256),
    ("hw.optional.arm.FEAT_SHA512", Features::FEAT_SHA512),
    ("hw.optional.arm.FEAT_CRC32", Features::FEAT_CRC32),
    ("hw.optional.arm.FEAT_LSE", Features::FEAT_LSE),
    ("hw.optional.arm.FEAT_RDM", Features::FEAT_RDM),
    ("hw.optional.arm.FEAT_SHA3", Features::FEAT_SHA3),
    ("hw.optional.arm.FEAT_DotProd", Features::FEAT_DOTPROD),
    ("hw.optional.arm.FEAT_FHM", Features::FEAT_FHM),
    ("hw.optional.arm.FEAT_FlagM", Features::FEAT_FLAGM),
    ("hw.optional.arm.FEAT_FlagM2", Features::FEAT_FLAGM2),
    ("hw.optional.arm.FEAT_DIT", Features::FEAT_DIT),
    ("hw.optional.arm.FEAT_DPB", Features::FEAT_DPB),
    ("hw.optional.arm.FEAT_DPB2", Features::FEAT_DPB2),
    ("hw.optional.arm.FEAT_JSCVT", Features::FEAT_JSCVT),
    ("hw.optional.arm.FEAT_FCMA", Features::FEAT_FCMA),
    ("hw.optional.arm.FEAT_LRCPC", Features::FEAT_LRCPC),
    ("hw.optional.arm.FEAT_LRCPC2", Features::FEAT_LRCPC2),
    ("hw.optional.arm.FEAT_FRINTTS", Features::FEAT_FRINTTS),
    ("hw.optional.arm.FEAT_SB", Features::FEAT_SB),
    ("hw.optional.arm.FEAT_LSE2", Features::FEAT_LSE2),
    ("hw.optional.arm.FEAT_BF16", Features::FEAT_BF16),
    ("hw.optional.arm.FEAT_I8MM", Features::FEAT_I8MM),
    ("hw.optional.arm.FEAT_PAuth", Features::FEAT_PAUTH),
    ("hw.optional.arm.FEAT_SSBS", Features::FEAT_SSBS),
    ("hw.optional.arm.FEAT_BTI", Features::FEAT_BTI),
    ("hw.optional.arm.FEAT_SME", Features::FEAT_SME),
    ("hw.optional.arm.FEAT_SME2", Features::FEAT_SME2),
    ("hw.optional.arm.FEAT_SME2p1", Features::FEAT_SME2P1),
    ("hw.optional.arm.FEAT_MTE", Features::FEAT_MTE),
    ("hw.optional.arm.FEAT_MTE3", Features::FEAT_MTE3),
    ("hw.optional.arm.FEAT_CSSC", Features::FEAT_CSSC),
    ("hw.optional.arm.FEAT_HBC", Features::FEAT_HBC),
    ("hw.optional.arm.FEAT_WFxT", Features::FEAT_WFXT),
    ("hw.optional.arm.FEAT_EBF16", Features::FEAT_EBF16),
    ("hw.optional.arm.FEAT_ECV", Features::FEAT_ECV),
    ("hw.optional.arm.FEAT_AFP", Features::FEAT_AFP),
    ("hw.optional.arm.FEAT_RPRES", Features::FEAT_RPRES),
];

/// Host CPU properties collected once at startup (from Darwin sysctls on
/// Apple hosts, or constructed directly in tests).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostCpu {
    /// Features reported by the host.
    pub features: Features,
    /// Instruction cache minimum line size in bytes (e.g. 64 or 128).
    pub icache_line: u32,
    /// Data cache minimum line size in bytes (e.g. 64 or 128).
    pub dcache_line: u32,
    /// Logical CPU count (`hw.logicalcpu`), clamped to at least 1.
    pub cpus: u32,
    /// Darwin `hw.cpufamily` value (0 when unknown or virtualized).
    pub cpu_family: u32,
}

/// Emulated EL0-visible system register values describing the advertised CPU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SysRegs {
    pub midr_el1: u64,
    pub mpidr_el1: u64,
    pub revidr_el1: u64,
    pub ctr_el0: u64,
    pub id_aa64pfr0_el1: u64,
    pub id_aa64pfr1_el1: u64,
    pub id_aa64pfr2_el1: u64,
    pub id_aa64zfr0_el1: u64,
    pub id_aa64smfr0_el1: u64,
    pub id_aa64isar0_el1: u64,
    pub id_aa64isar1_el1: u64,
    pub id_aa64isar2_el1: u64,
    pub id_aa64mmfr0_el1: u64,
    pub id_aa64mmfr1_el1: u64,
    pub id_aa64mmfr2_el1: u64,
    pub id_aa64dfr0_el1: u64,
    pub id_aa64dfr1_el1: u64,
}

/// System-register key encoding `op0:op1:CRn:CRm:op2` (instruction bits 20:5).
pub const fn sysreg_key(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

pub const SYSREG_MIDR_EL1: u32 = sysreg_key(3, 0, 0, 0, 0);
pub const SYSREG_MPIDR_EL1: u32 = sysreg_key(3, 0, 0, 0, 5);
pub const SYSREG_REVIDR_EL1: u32 = sysreg_key(3, 0, 0, 0, 6);
pub const SYSREG_ID_AA64PFR0_EL1: u32 = sysreg_key(3, 0, 0, 4, 0);
pub const SYSREG_ID_AA64PFR1_EL1: u32 = sysreg_key(3, 0, 0, 4, 1);
pub const SYSREG_ID_AA64PFR2_EL1: u32 = sysreg_key(3, 0, 0, 4, 2);
pub const SYSREG_ID_AA64ZFR0_EL1: u32 = sysreg_key(3, 0, 0, 4, 4);
pub const SYSREG_ID_AA64SMFR0_EL1: u32 = sysreg_key(3, 0, 0, 4, 5);
pub const SYSREG_ID_AA64DFR0_EL1: u32 = sysreg_key(3, 0, 0, 5, 0);
pub const SYSREG_ID_AA64DFR1_EL1: u32 = sysreg_key(3, 0, 0, 5, 1);
pub const SYSREG_ID_AA64ISAR0_EL1: u32 = sysreg_key(3, 0, 0, 6, 0);
pub const SYSREG_ID_AA64ISAR1_EL1: u32 = sysreg_key(3, 0, 0, 6, 1);
pub const SYSREG_ID_AA64ISAR2_EL1: u32 = sysreg_key(3, 0, 0, 6, 2);
pub const SYSREG_ID_AA64MMFR0_EL1: u32 = sysreg_key(3, 0, 0, 7, 0);
pub const SYSREG_ID_AA64MMFR1_EL1: u32 = sysreg_key(3, 0, 0, 7, 1);
pub const SYSREG_ID_AA64MMFR2_EL1: u32 = sysreg_key(3, 0, 0, 7, 2);
pub const SYSREG_CTR_EL0: u32 = sysreg_key(3, 3, 0, 0, 1);

impl SysRegs {
    /// Looks up the emulated value for a system register encoding
    /// (`op0:op1:CRn:CRm:op2`, instruction bits 20:5). Returns `None` outside
    /// `CTR_EL0` and the EL0-visible ID space (`op0=3, op1=0, CRn=0`).
    #[must_use]
    pub const fn get(&self, key: u32) -> Option<u64> {
        Some(match key {
            SYSREG_MIDR_EL1 => self.midr_el1,
            SYSREG_MPIDR_EL1 => self.mpidr_el1,
            SYSREG_REVIDR_EL1 => self.revidr_el1,
            SYSREG_CTR_EL0 => self.ctr_el0,
            SYSREG_ID_AA64PFR0_EL1 => self.id_aa64pfr0_el1,
            SYSREG_ID_AA64PFR1_EL1 => self.id_aa64pfr1_el1,
            SYSREG_ID_AA64PFR2_EL1 => self.id_aa64pfr2_el1,
            SYSREG_ID_AA64ZFR0_EL1 => self.id_aa64zfr0_el1,
            SYSREG_ID_AA64SMFR0_EL1 => self.id_aa64smfr0_el1,
            SYSREG_ID_AA64DFR0_EL1 => self.id_aa64dfr0_el1,
            SYSREG_ID_AA64DFR1_EL1 => self.id_aa64dfr1_el1,
            SYSREG_ID_AA64ISAR0_EL1 => self.id_aa64isar0_el1,
            SYSREG_ID_AA64ISAR1_EL1 => self.id_aa64isar1_el1,
            SYSREG_ID_AA64ISAR2_EL1 => self.id_aa64isar2_el1,
            SYSREG_ID_AA64MMFR0_EL1 => self.id_aa64mmfr0_el1,
            SYSREG_ID_AA64MMFR1_EL1 => self.id_aa64mmfr1_el1,
            SYSREG_ID_AA64MMFR2_EL1 => self.id_aa64mmfr2_el1,
            // Remaining registers in the EL0 ID space (op0=3, op1=0, CRn=0,
            // CRm=1..=7) read as zero when unimplemented.
            k if k & 0xff80 == 0xc000 && matches!((k >> 3) & 0xf, 1..=7) => 0,
            _ => return None,
        })
    }
}

/// Fills the `__ANZU_DATA` slot table with the emulated system-register
/// values from `regs`, leaving runtime-owned slots (`SYSCALL_ENTRY`,
/// `TP_TSD_OFFSET`) zeroed for the caller to populate.
#[must_use]
pub const fn sysreg_slots(regs: &SysRegs) -> [u64; anzu_image::slot::COUNT] {
    use anzu_image::slot;
    let mut slots = [0u64; slot::COUNT];
    slots[(slot::CTR_EL0 / 8) as usize] = regs.ctr_el0;
    slots[(slot::MIDR_EL1 / 8) as usize] = regs.midr_el1;
    slots[(slot::MPIDR_EL1 / 8) as usize] = regs.mpidr_el1;
    slots[(slot::REVIDR_EL1 / 8) as usize] = regs.revidr_el1;
    slots[(slot::ID_AA64PFR0_EL1 / 8) as usize] = regs.id_aa64pfr0_el1;
    slots[(slot::ID_AA64PFR1_EL1 / 8) as usize] = regs.id_aa64pfr1_el1;
    slots[(slot::ID_AA64PFR2_EL1 / 8) as usize] = regs.id_aa64pfr2_el1;
    slots[(slot::ID_AA64ZFR0_EL1 / 8) as usize] = regs.id_aa64zfr0_el1;
    slots[(slot::ID_AA64SMFR0_EL1 / 8) as usize] = regs.id_aa64smfr0_el1;
    slots[(slot::ID_AA64DFR0_EL1 / 8) as usize] = regs.id_aa64dfr0_el1;
    slots[(slot::ID_AA64DFR1_EL1 / 8) as usize] = regs.id_aa64dfr1_el1;
    slots[(slot::ID_AA64ISAR0_EL1 / 8) as usize] = regs.id_aa64isar0_el1;
    slots[(slot::ID_AA64ISAR1_EL1 / 8) as usize] = regs.id_aa64isar1_el1;
    slots[(slot::ID_AA64ISAR2_EL1 / 8) as usize] = regs.id_aa64isar2_el1;
    slots[(slot::ID_AA64MMFR0_EL1 / 8) as usize] = regs.id_aa64mmfr0_el1;
    slots[(slot::ID_AA64MMFR1_EL1 / 8) as usize] = regs.id_aa64mmfr1_el1;
    slots[(slot::ID_AA64MMFR2_EL1 / 8) as usize] = regs.id_aa64mmfr2_el1;
    slots
}

/// Complete guest-visible CPU model computed from `host ∩ interpreter`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CpuModel {
    features: Features,
    hwcap: u64,
    hwcap2: u64,
    regs: SysRegs,
    cpus: u32,
    cpuinfo: String,
}

impl CpuModel {
    /// Builds the guest CPU model for `host` using the default interpreter
    /// feature set ([`anzu_interp::INTERP_FEATURES`]).
    #[must_use]
    pub fn from_host(host: HostCpu) -> Self {
        Self::new(host, from_interp_features(anzu_interp::INTERP_FEATURES))
    }

    /// Builds the guest CPU model from the intersection of `host` and
    /// `interp`, stripping [`Features::NEVER_ADVERTISED`] and keeping
    /// [`Features::ALWAYS_ADVERTISED`] whenever `interp` supports them.
    #[must_use]
    pub fn new(host: HostCpu, interp: Features) -> Self {
        let effective = host
            .features
            .intersection(interp)
            .union(Features::ALWAYS_ADVERTISED.intersection(interp))
            .difference(Features::NEVER_ADVERTISED);
        Self::from_features(host, effective)
    }

    /// Builds a guest CPU model using a resolved [`crate::profile::Profile`].
    pub fn with_profile(
        host: HostCpu,
        interp: Features,
        profile: &crate::profile::Profile,
    ) -> Result<Self, crate::profile::ProfileError> {
        let effective = profile.resolve(host.features, interp)?;
        Ok(Self::from_features(host, effective))
    }

    /// Builds a guest CPU model for `host` using the default interpreter
    /// feature set and `profile`.
    pub fn from_host_with_profile(
        host: HostCpu,
        profile: &crate::profile::Profile,
    ) -> Result<Self, crate::profile::ProfileError> {
        Self::with_profile(
            host,
            from_interp_features(anzu_interp::INTERP_FEATURES),
            profile,
        )
    }

    /// Builds a guest CPU model directly from a resolved effective feature set
    /// (always stripping [`Features::NEVER_ADVERTISED`]).
    #[must_use]
    pub(crate) fn from_features(host: HostCpu, effective: Features) -> Self {
        let effective = effective
            .difference(Features::NEVER_ADVERTISED)
            .normalize_dependencies();
        let cpus = host.cpus.max(1);
        let regs = build_sysregs(
            effective,
            host.icache_line,
            host.dcache_line,
            host.cpu_family,
        );
        let (hwcap, hwcap2) = derive_hwcaps(&regs);
        let cpuinfo = format_cpuinfo(cpus, regs.midr_el1, hwcap, hwcap2);

        Self {
            features: effective,
            hwcap,
            hwcap2,
            regs,
            cpus,
            cpuinfo,
        }
    }

    /// Effective feature flags advertised to the guest.
    #[must_use]
    pub const fn features(&self) -> Features {
        self.features
    }

    /// `AT_HWCAP` value for the guest auxiliary vector.
    #[must_use]
    pub const fn hwcap(&self) -> u64 {
        self.hwcap
    }

    /// `AT_HWCAP2` value for the guest auxiliary vector.
    #[must_use]
    pub const fn hwcap2(&self) -> u64 {
        self.hwcap2
    }

    /// Emulated EL0-visible system registers (`MIDR_EL1`, `CTR_EL0`,
    /// `ID_AA64*`, ...).
    #[must_use]
    pub const fn regs(&self) -> &SysRegs {
        &self.regs
    }

    /// Number of CPUs reported to the guest.
    #[must_use]
    pub const fn cpus(&self) -> u32 {
        self.cpus
    }

    /// Linux arm64 `/proc/cpuinfo` text, one block per CPU.
    #[must_use]
    pub fn cpuinfo(&self) -> &str {
        &self.cpuinfo
    }
}

/// Converts a cache line size in bytes to the 4-bit `log2(words)` encoding
/// used by `CTR_EL0.{IminLine, DminLine, ERG, CWG}`. Defaults to 64 bytes
/// (encoded as 4) when `bytes < 4`.
const fn cache_line_log2_words(bytes: u32) -> u64 {
    if bytes < 4 {
        return 4;
    }
    let words = bytes / 4;
    let log2 = words.ilog2();
    if log2 > 15 { 15 } else { log2 as u64 }
}

/// Builds `CTR_EL0` with host cache line sizes and `IDC` (bit 28) and `DIC`
/// (bit 29) cleared so guests keep issuing cache maintenance instructions.
const fn build_ctr_el0(icache_line: u32, dcache_line: u32) -> u64 {
    let imin = cache_line_log2_words(icache_line);
    let dmin = cache_line_log2_words(dcache_line);
    let l1ip_pipt = 3u64 << 14;
    let erg = dmin << 20;
    let cwg = dmin << 24;
    let res1 = 1u64 << 31;
    res1 | cwg | erg | (dmin << 16) | l1ip_pipt | imin
}

/// Maps Darwin's `hw.cpufamily` to an architectural `MIDR_EL1`. Unknown or
/// virtualized families (`0`, as on CI's Apple M1 Virtual) use Arm Neoverse-N1
/// r0p0 (`0x410f_d0c0`).
const fn midr_for_family(cpu_family: u32) -> u64 {
    // Public Darwin `CPUFAMILY_ARM_*` constants (`mach/machine.h`).
    const CPUFAMILY_ARM_FIRESTORM_ICESTORM: u32 = 0x1b58_8bb3; // M1
    const CPUFAMILY_ARM_AVALANCHE_BLIZZARD: u32 = 0xda33_d83d; // M2
    const CPUFAMILY_ARM_EVEREST_SAWTOOTH: u32 = 0x8765_edea; // M3
    const CPUFAMILY_ARM_DONAN: u32 = 0x6f51_29ac; // M4
    const CPUFAMILY_ARM_BRAVA: u32 = 0x17d5_b93a; // M4 Pro / Max
    const CPUFAMILY_ARM_TAHITI: u32 = 0x75d4_acb9; // M4 Max / Ultra
    const CPUFAMILY_ARM_HIDRA: u32 = 0x1d5a_87e8; // M5

    match cpu_family {
        CPUFAMILY_ARM_FIRESTORM_ICESTORM => 0x610f_0230,
        CPUFAMILY_ARM_AVALANCHE_BLIZZARD => 0x610f_0330,
        CPUFAMILY_ARM_EVEREST_SAWTOOTH => 0x610f_0490,
        CPUFAMILY_ARM_DONAN | CPUFAMILY_ARM_BRAVA | CPUFAMILY_ARM_TAHITI => 0x610f_0530,
        CPUFAMILY_ARM_HIDRA => 0x610f_0630,
        _ => 0x410f_d0c0,
    }
}

const fn build_sysregs(
    f: Features,
    icache_line: u32,
    dcache_line: u32,
    cpu_family: u32,
) -> SysRegs {
    // ID_AA64PFR0_EL1: EL0=1, EL1=1; FP/AdvSIMD signed (0xf=none, 0=base, 1=FP16); DIT.
    // SVE (bits 35:32) stays 0.
    let fp_field: u64 = if f.contains(Features::FP) {
        if f.contains(Features::FEAT_FPHP) {
            1
        } else {
            0
        }
    } else {
        0xf
    };
    let simd_field: u64 = if f.contains(Features::ASIMD) {
        if f.contains(Features::FEAT_ASIMDHP) {
            1
        } else {
            0
        }
    } else {
        0xf
    };
    let dit_field: u64 = if f.contains(Features::FEAT_DIT) { 1 } else { 0 };
    let id_aa64pfr0_el1 = 0x11 | (fp_field << 16) | (simd_field << 20) | (dit_field << 48);

    // ID_AA64ISAR0_EL1
    let aes: u64 = if f.contains(Features::FEAT_AES) {
        if f.contains(Features::FEAT_PMULL) {
            2
        } else {
            1
        }
    } else {
        0
    };
    let sha1: u64 = if f.contains(Features::FEAT_SHA1) {
        1
    } else {
        0
    };
    let sha2: u64 = if f.contains(Features::FEAT_SHA256) {
        if f.contains(Features::FEAT_SHA512) {
            2
        } else {
            1
        }
    } else {
        0
    };
    let crc32: u64 = if f.contains(Features::FEAT_CRC32) {
        1
    } else {
        0
    };
    let atomic: u64 = if f.contains(Features::FEAT_LSE) { 2 } else { 0 };
    let rdm: u64 = if f.contains(Features::FEAT_RDM) { 1 } else { 0 };
    let sha3: u64 = if f.contains(Features::FEAT_SHA3) {
        1
    } else {
        0
    };
    let dp: u64 = if f.contains(Features::FEAT_DOTPROD) {
        1
    } else {
        0
    };
    let fhm: u64 = if f.contains(Features::FEAT_FHM) { 1 } else { 0 };
    let ts: u64 = if f.contains(Features::FEAT_FLAGM) {
        if f.contains(Features::FEAT_FLAGM2) {
            2
        } else {
            1
        }
    } else {
        0
    };
    let id_aa64isar0_el1 = (aes << 4)
        | (sha1 << 8)
        | (sha2 << 12)
        | (crc32 << 16)
        | (atomic << 20)
        | (rdm << 28)
        | (sha3 << 32)
        | (dp << 44)
        | (fhm << 48)
        | (ts << 52);

    // ID_AA64ISAR1_EL1 (PAuth fields APA/API/GPA/GPI stay 0).
    let dpb: u64 = if f.contains(Features::FEAT_DPB) {
        if f.contains(Features::FEAT_DPB2) {
            2
        } else {
            1
        }
    } else {
        0
    };
    let jscvt: u64 = if f.contains(Features::FEAT_JSCVT) {
        1
    } else {
        0
    };
    let fcma: u64 = if f.contains(Features::FEAT_FCMA) {
        1
    } else {
        0
    };
    let lrcpc: u64 = if f.contains(Features::FEAT_LRCPC) {
        if f.contains(Features::FEAT_LRCPC2) {
            2
        } else {
            1
        }
    } else {
        0
    };
    let frintts: u64 = if f.contains(Features::FEAT_FRINTTS) {
        1
    } else {
        0
    };
    let sb: u64 = if f.contains(Features::FEAT_SB) { 1 } else { 0 };
    let bf16: u64 = if f.contains(Features::FEAT_BF16) {
        if f.contains(Features::FEAT_EBF16) {
            2
        } else {
            1
        }
    } else {
        0
    };
    let i8mm: u64 = if f.contains(Features::FEAT_I8MM) {
        1
    } else {
        0
    };
    let id_aa64isar1_el1 = dpb
        | (jscvt << 12)
        | (fcma << 16)
        | (lrcpc << 20)
        | (frintts << 32)
        | (sb << 36)
        | (bf16 << 44)
        | (i8mm << 52);

    // ID_AA64PFR1_EL1: SSBS (bits 7:4); BT=0, MTE=0, SME=0, GCS=0.
    let ssbs: u64 = if f.contains(Features::FEAT_SSBS) {
        2
    } else {
        0
    };
    let id_aa64pfr1_el1 = ssbs << 4;

    // ID_AA64ISAR2_EL1: WFxT (3:0), RPRES (7:4), BC/HBC (23:20), CSSC (55:52).
    let wfxt: u64 = if f.contains(Features::FEAT_WFXT) {
        2
    } else {
        0
    };
    let rpres: u64 = if f.contains(Features::FEAT_RPRES) {
        1
    } else {
        0
    };
    let bc: u64 = if f.contains(Features::FEAT_HBC) { 1 } else { 0 };
    let cssc: u64 = if f.contains(Features::FEAT_CSSC) {
        1
    } else {
        0
    };
    let id_aa64isar2_el1 = wfxt | (rpres << 4) | (bc << 20) | (cssc << 52);

    // ID_AA64MMFR0_EL1: TGran4=0xf, TGran64=0xf, ECV (63:60).
    let ecv: u64 = if f.contains(Features::FEAT_ECV) { 1 } else { 0 };
    let id_aa64mmfr0_el1 = 0xFF00_0000 | (ecv << 60);

    // ID_AA64MMFR1_EL1: AFP (47:44).
    let afp: u64 = if f.contains(Features::FEAT_AFP) { 1 } else { 0 };
    let id_aa64mmfr1_el1 = afp << 44;

    // ID_AA64MMFR2_EL1: AT (bits 35:32) indicates LSE2 (`HWCAP_USCAT`).
    let at: u64 = if f.contains(Features::FEAT_LSE2) {
        1
    } else {
        0
    };
    let id_aa64mmfr2_el1 = at << 32;

    SysRegs {
        midr_el1: midr_for_family(cpu_family),
        // Linux safe EL0 MPIDR: RES1 bit 31 set, affinity 0.
        mpidr_el1: 1 << 31,
        revidr_el1: 0,
        ctr_el0: build_ctr_el0(icache_line, dcache_line),
        id_aa64pfr0_el1,
        id_aa64pfr1_el1,
        id_aa64pfr2_el1: 0,
        // SVE/SVE2 absent.
        id_aa64zfr0_el1: 0,
        // SME/SME2/SME2p1 absent.
        id_aa64smfr0_el1: 0,
        id_aa64isar0_el1,
        id_aa64isar1_el1,
        id_aa64isar2_el1,
        id_aa64mmfr0_el1,
        id_aa64mmfr1_el1,
        id_aa64mmfr2_el1,
        // Linux safe EL0 DFR0: DebugVer=6 (Armv8 debug).
        id_aa64dfr0_el1: 0x6,
        id_aa64dfr1_el1: 0,
    }
}

#[inline]
const fn ufield(reg: u64, shift: u32) -> u64 {
    (reg >> shift) & 0xf
}

#[inline]
const fn sfield(reg: u64, shift: u32) -> i64 {
    ((reg << (60 - shift)) as i64) >> 60
}

/// Derives `(AT_HWCAP, AT_HWCAP2)` directly from the emulated ID registers so
/// auxv, rewritten `mrs` reads and `/proc/cpuinfo` always describe the exact
/// same CPU. `HWCAP_CPUID` and all other never-advertised bits are kept clear.
const fn derive_hwcaps(r: &SysRegs) -> (u64, u64) {
    let mut h = 0u64;
    let mut h2 = 0u64;

    let fp = sfield(r.id_aa64pfr0_el1, 16);
    let simd = sfield(r.id_aa64pfr0_el1, 20);
    if fp >= 0 {
        h |= HWCAP_FP;
    }
    if fp >= 1 {
        h |= HWCAP_FPHP;
    }
    if simd >= 0 {
        h |= HWCAP_ASIMD;
    }
    if simd >= 1 {
        h |= HWCAP_ASIMDHP;
    }
    if ufield(r.id_aa64pfr0_el1, 48) >= 1 {
        h |= HWCAP_DIT;
    }

    let isar0 = r.id_aa64isar0_el1;
    if ufield(isar0, 4) >= 1 {
        h |= HWCAP_AES;
    }
    if ufield(isar0, 4) >= 2 {
        h |= HWCAP_PMULL;
    }
    if ufield(isar0, 8) >= 1 {
        h |= HWCAP_SHA1;
    }
    if ufield(isar0, 12) >= 1 {
        h |= HWCAP_SHA2;
    }
    if ufield(isar0, 12) >= 2 {
        h |= HWCAP_SHA512;
    }
    if ufield(isar0, 16) >= 1 {
        h |= HWCAP_CRC32;
    }
    if ufield(isar0, 20) >= 2 {
        h |= HWCAP_ATOMICS;
    }
    if ufield(isar0, 28) >= 1 {
        h |= HWCAP_ASIMDRDM;
    }
    if ufield(isar0, 32) >= 1 {
        h |= HWCAP_SHA3;
    }
    if ufield(isar0, 44) >= 1 {
        h |= HWCAP_ASIMDDP;
    }
    if ufield(isar0, 48) >= 1 {
        h |= HWCAP_ASIMDFHM;
    }
    if ufield(isar0, 52) >= 1 {
        h |= HWCAP_FLAGM;
    }
    if ufield(isar0, 52) >= 2 {
        h2 |= HWCAP2_FLAGM2;
    }

    let isar1 = r.id_aa64isar1_el1;
    if ufield(isar1, 0) >= 1 {
        h |= HWCAP_DCPOP;
    }
    if ufield(isar1, 0) >= 2 {
        h2 |= HWCAP2_DCPODP;
    }
    if ufield(isar1, 12) >= 1 {
        h |= HWCAP_JSCVT;
    }
    if ufield(isar1, 16) >= 1 {
        h |= HWCAP_FCMA;
    }
    if ufield(isar1, 20) >= 1 {
        h |= HWCAP_LRCPC;
    }
    if ufield(isar1, 20) >= 2 {
        h |= HWCAP_ILRCPC;
    }
    if ufield(isar1, 32) >= 1 {
        h2 |= HWCAP2_FRINT;
    }
    if ufield(isar1, 36) >= 1 {
        h |= HWCAP_SB;
    }
    if ufield(isar1, 44) >= 1 {
        h2 |= HWCAP2_BF16;
    }
    if ufield(isar1, 44) >= 2 {
        h2 |= HWCAP2_EBF16;
    }
    if ufield(isar1, 52) >= 1 {
        h2 |= HWCAP2_I8MM;
    }

    if ufield(r.id_aa64pfr1_el1, 4) >= 2 {
        h |= HWCAP_SSBS;
    }

    let isar2 = r.id_aa64isar2_el1;
    if ufield(isar2, 0) >= 2 {
        h2 |= HWCAP2_WFXT;
    }
    if ufield(isar2, 4) >= 1 {
        h2 |= HWCAP2_RPRES;
    }
    if ufield(isar2, 20) >= 1 {
        h2 |= HWCAP2_HBC;
    }
    if ufield(isar2, 52) >= 1 {
        h2 |= HWCAP2_CSSC;
    }

    if ufield(r.id_aa64mmfr0_el1, 60) >= 1 {
        h2 |= HWCAP2_ECV;
    }
    if ufield(r.id_aa64mmfr1_el1, 44) >= 1 {
        h2 |= HWCAP2_AFP;
    }
    if ufield(r.id_aa64mmfr2_el1, 32) >= 1 {
        h |= HWCAP_USCAT;
    }

    (h & !NEVER_ADVERTISED_HWCAP, h2 & !NEVER_ADVERTISED_HWCAP2)
}

/// Linux arm64 `/proc/cpuinfo` feature names for `AT_HWCAP` bits, in bit order
/// (per Linux `Documentation/arch/arm64/elf_hwcaps.rst`).
const HWCAP_NAMES: &[(u64, &str)] = &[
    (HWCAP_FP, "fp"),
    (HWCAP_ASIMD, "asimd"),
    (HWCAP_EVTSTRM, "evtstrm"),
    (HWCAP_AES, "aes"),
    (HWCAP_PMULL, "pmull"),
    (HWCAP_SHA1, "sha1"),
    (HWCAP_SHA2, "sha2"),
    (HWCAP_CRC32, "crc32"),
    (HWCAP_ATOMICS, "atomics"),
    (HWCAP_FPHP, "fphp"),
    (HWCAP_ASIMDHP, "asimdhp"),
    (HWCAP_CPUID, "cpuid"),
    (HWCAP_ASIMDRDM, "asimdrdm"),
    (HWCAP_JSCVT, "jscvt"),
    (HWCAP_FCMA, "fcma"),
    (HWCAP_LRCPC, "lrcpc"),
    (HWCAP_DCPOP, "dcpop"),
    (HWCAP_SHA3, "sha3"),
    (HWCAP_SM3, "sm3"),
    (HWCAP_SM4, "sm4"),
    (HWCAP_ASIMDDP, "asimddp"),
    (HWCAP_SHA512, "sha512"),
    (HWCAP_SVE, "sve"),
    (HWCAP_ASIMDFHM, "asimdfhm"),
    (HWCAP_DIT, "dit"),
    (HWCAP_USCAT, "uscat"),
    (HWCAP_ILRCPC, "ilrcpc"),
    (HWCAP_FLAGM, "flagm"),
    (HWCAP_SSBS, "ssbs"),
    (HWCAP_SB, "sb"),
    (HWCAP_PACA, "paca"),
    (HWCAP_PACG, "pacg"),
    (HWCAP_GCS, "gcs"),
];

/// Linux arm64 `/proc/cpuinfo` feature names for `AT_HWCAP2` bits, in bit order.
const HWCAP2_NAMES: &[(u64, &str)] = &[
    (HWCAP2_DCPODP, "dcpodp"),
    (HWCAP2_SVE2, "sve2"),
    (HWCAP2_FLAGM2, "flagm2"),
    (HWCAP2_FRINT, "frint"),
    (HWCAP2_I8MM, "i8mm"),
    (HWCAP2_BF16, "bf16"),
    (HWCAP2_DGH, "dgh"),
    (HWCAP2_RNG, "rng"),
    (HWCAP2_BTI, "bti"),
    (HWCAP2_MTE, "mte"),
    (HWCAP2_ECV, "ecv"),
    (HWCAP2_AFP, "afp"),
    (HWCAP2_RPRES, "rpres"),
    (HWCAP2_MTE3, "mte3"),
    (HWCAP2_SME, "sme"),
    (HWCAP2_WFXT, "wfxt"),
    (HWCAP2_EBF16, "ebf16"),
    (HWCAP2_CSSC, "cssc"),
    (HWCAP2_SME2, "sme2"),
    (HWCAP2_SME2P1, "sme2p1"),
    (HWCAP2_MOPS, "mops"),
    (HWCAP2_HBC, "hbc"),
    (HWCAP2_LRCPC3, "lrcpc3"),
    (HWCAP2_LSE128, "lse128"),
];

fn format_features(hwcap: u64, hwcap2: u64) -> String {
    let mut names = Vec::new();
    for &(bit, name) in HWCAP_NAMES {
        if hwcap & bit != 0 {
            names.push(name);
        }
    }
    for &(bit, name) in HWCAP2_NAMES {
        if hwcap2 & bit != 0 {
            names.push(name);
        }
    }
    names.join(" ")
}

fn format_cpuinfo(cpus: u32, midr: u64, hwcap: u64, hwcap2: u64) -> String {
    let features = format_features(hwcap, hwcap2);
    let implementer = (midr >> 24) & 0xff;
    let variant = (midr >> 20) & 0xf;
    let part = (midr >> 4) & 0xfff;
    let revision = midr & 0xf;

    let mut out = String::new();
    for i in 0..cpus {
        let _ = writeln!(out, "processor\t: {i}");
        // Apple Silicon's CNTFRQ_EL0 is 24 MHz -> 48.00 BogoMIPS on Linux.
        let _ = writeln!(out, "BogoMIPS\t: 48.00");
        let _ = writeln!(out, "Features\t: {features}");
        let _ = writeln!(out, "CPU implementer\t: 0x{implementer:02x}");
        let _ = writeln!(out, "CPU architecture: 8");
        let _ = writeln!(out, "CPU variant\t: 0x{variant:x}");
        let _ = writeln!(out, "CPU part\t: 0x{part:03x}");
        let _ = writeln!(out, "CPU revision\t: {revision}");
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Apple M1 virtual machine (GitHub Actions macOS runners): Armv8.4 base,
    /// no BTI/BF16/I8MM/SME/MTE, `hw.cpufamily = 0`.
    fn host_m1_vm() -> HostCpu {
        HostCpu {
            features: Features(
                Features::FP.bits()
                    | Features::ASIMD.bits()
                    | Features::FEAT_FP16.bits()
                    | Features::FEAT_AES.bits()
                    | Features::FEAT_PMULL.bits()
                    | Features::FEAT_SHA1.bits()
                    | Features::FEAT_SHA256.bits()
                    | Features::FEAT_SHA512.bits()
                    | Features::FEAT_CRC32.bits()
                    | Features::FEAT_LSE.bits()
                    | Features::FEAT_RDM.bits()
                    | Features::FEAT_SHA3.bits()
                    | Features::FEAT_DOTPROD.bits()
                    | Features::FEAT_FHM.bits()
                    | Features::FEAT_FLAGM.bits()
                    | Features::FEAT_FLAGM2.bits()
                    | Features::FEAT_DIT.bits()
                    | Features::FEAT_DPB.bits()
                    | Features::FEAT_DPB2.bits()
                    | Features::FEAT_JSCVT.bits()
                    | Features::FEAT_FCMA.bits()
                    | Features::FEAT_LRCPC.bits()
                    | Features::FEAT_LRCPC2.bits()
                    | Features::FEAT_FRINTTS.bits()
                    | Features::FEAT_SB.bits()
                    | Features::FEAT_LSE2.bits()
                    | Features::FEAT_PAUTH.bits(),
            ),
            icache_line: 64,
            dcache_line: 64,
            cpus: 3,
            cpu_family: 0,
        }
    }

    /// Apple M4: M1 base + Armv8.6 (BTI, BF16, EBF16, I8MM) + SME/SME2.
    fn host_m4() -> HostCpu {
        let mut h = host_m1_vm();
        h.features = h.features.union(Features(
            Features::FEAT_BTI.bits()
                | Features::FEAT_BF16.bits()
                | Features::FEAT_EBF16.bits()
                | Features::FEAT_I8MM.bits()
                | Features::FEAT_SME.bits()
                | Features::FEAT_SME2.bits()
                | Features::FEAT_ECV.bits()
                | Features::FEAT_AFP.bits()
                | Features::FEAT_RPRES.bits(),
        ));
        h.icache_line = 128;
        h.dcache_line = 128;
        h.cpus = 10;
        h.cpu_family = 0x6f51_29ac;
        h
    }

    /// Apple M5: M4 + MTE/MTE3, CSSC, HBC, WFxT, SME2p1.
    fn host_m5() -> HostCpu {
        let mut h = host_m4();
        h.features = h.features.union(Features(
            Features::FEAT_MTE.bits()
                | Features::FEAT_MTE3.bits()
                | Features::FEAT_CSSC.bits()
                | Features::FEAT_HBC.bits()
                | Features::FEAT_WFXT.bits()
                | Features::FEAT_SME2P1.bits(),
        ));
        h.cpus = 14;
        h.cpu_family = 0x1d5a_87e8;
        h
    }

    #[test]
    fn m1_vm_profile() {
        let m = CpuModel::from_host(host_m1_vm());
        // All Armv8.4 interpreter features, without CPUID/BF16/I8MM/PAuth.
        assert_eq!(m.hwcap(), 0x2FB3_F7FB);
        assert_eq!(m.hwcap2(), HWCAP2_DCPODP | HWCAP2_FLAGM2 | HWCAP2_FRINT);
        assert_eq!(m.hwcap2() & (HWCAP2_BF16 | HWCAP2_I8MM), 0);
        // CRC32 and LSE always present.
        assert_ne!(m.hwcap() & HWCAP_CRC32, 0);
        assert_ne!(m.hwcap() & HWCAP_ATOMICS, 0);
        // Virtual M1 reports cpufamily 0 -> Neoverse-N1 MIDR.
        assert_eq!(m.regs().midr_el1, 0x410f_d0c0);
        // 64-byte I/D lines (log2(16) = 4), IDC (bit 28) & DIC (bit 29) clear.
        assert_eq!(m.regs().ctr_el0, 0x8444_c004);
        assert_eq!(m.regs().ctr_el0 & ((1 << 28) | (1 << 29)), 0);
        // SVE / SME / MTE / GCS registers stay zero.
        assert_eq!(m.regs().id_aa64pfr1_el1, 0);
        assert_eq!(m.regs().id_aa64zfr0_el1, 0);
        assert_eq!(m.regs().id_aa64smfr0_el1, 0);
        assert_eq!(m.regs().id_aa64isar2_el1, 0);
    }

    #[test]
    fn m4_hides_sme_and_bti_but_advertises_hwcap2() {
        let m = CpuModel::from_host(host_m4());
        assert_eq!(m.hwcap(), 0x2FB3_F7FB);
        assert_eq!(
            m.hwcap2(),
            HWCAP2_DCPODP | HWCAP2_FLAGM2 | HWCAP2_FRINT | HWCAP2_BF16 | HWCAP2_I8MM | HWCAP2_ECV
        );
        // SME, SME2, BTI, EBF16 must not be advertised.
        assert_eq!(
            m.hwcap2() & (HWCAP2_SME | HWCAP2_SME2 | HWCAP2_BTI | HWCAP2_EBF16),
            0
        );
        assert_eq!(m.regs().id_aa64smfr0_el1, 0);
        assert_eq!(m.regs().id_aa64zfr0_el1, 0);
        assert_eq!(m.regs().id_aa64pfr1_el1, 0);
        // 128-byte I/D cache lines (log2(32) = 5), IDC & DIC clear.
        assert_eq!(m.regs().ctr_el0, 0x8555_c005);
        assert_eq!(m.regs().ctr_el0 & ((1 << 28) | (1 << 29)), 0);
        assert_eq!(m.regs().midr_el1 >> 24, 0x61);
    }

    #[test]
    fn m5_hides_mte_sme2p1_and_advertises_cssc_hbc_wfxt() {
        let m = CpuModel::from_host(host_m5());
        assert_eq!(m.hwcap(), 0x2FB3_F7FB);
        assert_eq!(
            m.hwcap2(),
            HWCAP2_DCPODP
                | HWCAP2_FLAGM2
                | HWCAP2_FRINT
                | HWCAP2_BF16
                | HWCAP2_I8MM
                | HWCAP2_CSSC
                | HWCAP2_HBC
                | HWCAP2_WFXT
                | HWCAP2_ECV
        );
        assert_eq!(
            m.hwcap2()
                & (HWCAP2_MTE
                    | HWCAP2_MTE3
                    | HWCAP2_SME
                    | HWCAP2_SME2
                    | HWCAP2_SME2P1
                    | HWCAP2_BTI
                    | HWCAP2_EBF16
                    | HWCAP2_AFP
                    | HWCAP2_RPRES),
            0
        );
        assert_eq!(m.regs().id_aa64pfr1_el1, 0);
        assert_eq!(m.regs().id_aa64smfr0_el1, 0);
        assert_eq!(
            m.regs().id_aa64isar2_el1,
            anzu_interp::INTERP_ID_REGS.id_aa64isar2_el1
        );
    }

    #[test]
    fn advertised_subset_of_interp_and_never_advertised_excluded() {
        // Construct a hypothetical host and interpreter that both claim every
        // feature, including every forbidden extension (CPUID, SVE, SVE2, SME,
        // SME2, SME2p1, MTE, MTE3, MOPS, GCS, BTI).
        let all = Features(!0u64);
        let max_host = HostCpu {
            features: all,
            icache_line: 64,
            dcache_line: 128,
            cpus: 4,
            cpu_family: 0,
        };

        // Check every realistic host against the real interpreter, plus the
        // maximal host against both the interpreter set and an all-features interp.
        let interp_features = from_interp_features(anzu_interp::INTERP_FEATURES);
        let interp_model = CpuModel::new(max_host, interp_features);
        for (host, interp) in [
            (host_m1_vm(), interp_features),
            (host_m4(), interp_features),
            (host_m5(), interp_features),
            (max_host, interp_features),
            (max_host, all),
        ] {
            let m = CpuModel::new(host, interp);
            // Every advertised feature bit is in the interpreter's set.
            assert_eq!(
                m.features().difference(interp),
                Features::EMPTY,
                "advertised feature outside interpreter set"
            );
            // No never-advertised feature or HWCAP bit appears.
            assert!(!m.features().intersects(Features::NEVER_ADVERTISED));
            assert_eq!(m.hwcap() & NEVER_ADVERTISED_HWCAP, 0);
            assert_eq!(m.hwcap2() & NEVER_ADVERTISED_HWCAP2, 0);
            // For the real interpreter, HWCAP/HWCAP2 are a subset of the
            // interpreter's own maximum HWCAP/HWCAP2.
            if interp == interp_features {
                assert_eq!(m.hwcap() & !interp_model.hwcap(), 0);
                assert_eq!(m.hwcap2() & !interp_model.hwcap2(), 0);
            }
            // CRC32 and LSE are always advertised.
            assert_ne!(m.hwcap() & HWCAP_CRC32, 0);
            assert_ne!(m.hwcap() & HWCAP_ATOMICS, 0);
            // SVE, SME, MTE, GCS, BTI ID registers/fields are zero.
            assert_eq!(ufield(m.regs().id_aa64pfr0_el1, 32), 0); // SVE
            assert_eq!(ufield(m.regs().id_aa64pfr1_el1, 0), 0); // BT
            assert_eq!(ufield(m.regs().id_aa64pfr1_el1, 8), 0); // MTE
            assert_eq!(ufield(m.regs().id_aa64pfr1_el1, 24), 0); // SME
            assert_eq!(ufield(m.regs().id_aa64pfr1_el1, 44), 0); // GCS
            if interp == interp_features {
                assert_eq!(m.regs().id_aa64pfr1_el1, 0);
            }
            assert_eq!(m.regs().id_aa64zfr0_el1, 0);
            assert_eq!(m.regs().id_aa64smfr0_el1, 0);
        }
    }

    #[test]
    fn cpuinfo_has_one_block_per_cpu_and_matches_hwcaps() {
        for host in [host_m1_vm(), host_m4(), host_m5()] {
            let m = CpuModel::from_host(host);
            let text = m.cpuinfo();
            let blocks: Vec<&str> = text.trim_end().split("\n\n").collect();
            assert_eq!(blocks.len(), host.cpus as usize);

            let expected_features = format_features(m.hwcap(), m.hwcap2());
            for (idx, block) in blocks.iter().enumerate() {
                let lines: Vec<&str> = block.lines().collect();
                assert_eq!(lines[0], format!("processor\t: {idx}"));
                assert_eq!(lines[2], format!("Features\t: {expected_features}"));
                assert!(lines.contains(&"CPU architecture: 8"));
            }

            // Never-advertised feature names must not appear in /proc/cpuinfo.
            let tokens: Vec<&str> = expected_features.split_whitespace().collect();
            for forbidden in [
                "cpuid", "sve", "sve2", "sme", "sme2", "sme2p1", "mte", "mte3", "mops", "gcs",
                "bti",
            ] {
                assert!(!tokens.contains(&forbidden), "{forbidden} in {tokens:?}");
            }
            assert!(tokens.contains(&"crc32"));
            assert!(tokens.contains(&"atomics"));
            assert!(tokens.contains(&"flagm2"));
            assert!(tokens.contains(&"frint"));
            if host.features.contains(Features::FEAT_I8MM) {
                assert!(tokens.contains(&"i8mm"));
                assert!(tokens.contains(&"bf16"));
            } else {
                assert!(!tokens.contains(&"i8mm"));
                assert!(!tokens.contains(&"bf16"));
            }
        }
    }

    #[test]
    fn sysreg_lookup_matches_nixvm_interp_values() {
        let m = CpuModel::from_host(host_m4());
        let r = m.regs();
        // Matches nixvm CpuFeatures::INTERP ID registers verbatim.
        assert_eq!(r.get(SYSREG_ID_AA64PFR0_EL1), Some(0x0001_0000_0011_0011));
        assert_eq!(r.get(SYSREG_ID_AA64ISAR0_EL1), Some(0x0021_1001_1021_2120));
        assert_eq!(r.get(SYSREG_ID_AA64ISAR1_EL1), Some(0x0010_1011_0021_1002));
        assert_eq!(r.get(SYSREG_ID_AA64MMFR2_EL1), Some(1 << 32));
        // TGran4/TGran64 not implemented, ECV=1 (the M4 has FEAT_ECV).
        assert_eq!(r.get(SYSREG_ID_AA64MMFR0_EL1), Some(0x1000_0000_FF00_0000));
        assert_eq!(r.get(SYSREG_ID_AA64DFR0_EL1), Some(0x6));
        assert_eq!(r.get(SYSREG_ID_AA64PFR1_EL1), Some(0));
        assert_eq!(r.get(SYSREG_ID_AA64ZFR0_EL1), Some(0));
        assert_eq!(r.get(SYSREG_ID_AA64SMFR0_EL1), Some(0));
        assert_eq!(r.get(SYSREG_MPIDR_EL1), Some(1 << 31));
        assert_eq!(r.get(SYSREG_REVIDR_EL1), Some(0));
        assert_eq!(r.get(SYSREG_CTR_EL0), Some(0x8555_c005));
        // Unimplemented EL0 ID space reads as 0; non-ID register returns None.
        assert_eq!(r.get(sysreg_key(3, 0, 0, 7, 3)), Some(0));
        assert_eq!(r.get(sysreg_key(3, 3, 4, 2, 0)), None); // NZCV
    }

    #[test]
    fn split_icache_and_dcache_line_sizes_in_ctr_el0() {
        let mut h = host_m1_vm();
        h.icache_line = 64;
        h.dcache_line = 128;
        let m = CpuModel::from_host(h);
        // IminLine = 4 (64B), DminLine = ERG = CWG = 5 (128B), L1Ip = PIPT (3), RES1 = 1.
        assert_eq!(m.regs().ctr_el0, 0x8555_c004);
    }

    #[test]
    fn sysreg_slots_match_sysregs_get_for_every_slot() {
        use anzu_image::slot;

        // Distinct non-zero sentinel per register so no two slots can be swapped.
        let sentinel = SysRegs {
            midr_el1: 0x0101,
            mpidr_el1: 0x0202,
            revidr_el1: 0x0303,
            ctr_el0: 0x0404,
            id_aa64pfr0_el1: 0x0505,
            id_aa64pfr1_el1: 0x0606,
            id_aa64pfr2_el1: 0x0707,
            id_aa64zfr0_el1: 0x0808,
            id_aa64smfr0_el1: 0x0909,
            id_aa64isar0_el1: 0x0a0a,
            id_aa64isar1_el1: 0x0b0b,
            id_aa64isar2_el1: 0x0c0c,
            id_aa64mmfr0_el1: 0x0d0d,
            id_aa64mmfr1_el1: 0x0e0e,
            id_aa64mmfr2_el1: 0x0f0f,
            id_aa64dfr0_el1: 0x1010,
            id_aa64dfr1_el1: 0x1111,
        };
        let model = CpuModel::from_host(host_m4());

        let mapping = [
            (slot::CTR_EL0, SYSREG_CTR_EL0),
            (slot::MIDR_EL1, SYSREG_MIDR_EL1),
            (slot::MPIDR_EL1, SYSREG_MPIDR_EL1),
            (slot::REVIDR_EL1, SYSREG_REVIDR_EL1),
            (slot::ID_AA64PFR0_EL1, SYSREG_ID_AA64PFR0_EL1),
            (slot::ID_AA64PFR1_EL1, SYSREG_ID_AA64PFR1_EL1),
            (slot::ID_AA64PFR2_EL1, SYSREG_ID_AA64PFR2_EL1),
            (slot::ID_AA64ZFR0_EL1, SYSREG_ID_AA64ZFR0_EL1),
            (slot::ID_AA64SMFR0_EL1, SYSREG_ID_AA64SMFR0_EL1),
            (slot::ID_AA64DFR0_EL1, SYSREG_ID_AA64DFR0_EL1),
            (slot::ID_AA64DFR1_EL1, SYSREG_ID_AA64DFR1_EL1),
            (slot::ID_AA64ISAR0_EL1, SYSREG_ID_AA64ISAR0_EL1),
            (slot::ID_AA64ISAR1_EL1, SYSREG_ID_AA64ISAR1_EL1),
            (slot::ID_AA64ISAR2_EL1, SYSREG_ID_AA64ISAR2_EL1),
            (slot::ID_AA64MMFR0_EL1, SYSREG_ID_AA64MMFR0_EL1),
            (slot::ID_AA64MMFR1_EL1, SYSREG_ID_AA64MMFR1_EL1),
            (slot::ID_AA64MMFR2_EL1, SYSREG_ID_AA64MMFR2_EL1),
        ];
        // Runtime-owned slots (SYSCALL_ENTRY, TP_TSD_OFFSET) plus all sysreg slots.
        assert_eq!(mapping.len() + 2, slot::COUNT);

        for regs in [&sentinel, model.regs()] {
            let slots = sysreg_slots(regs);
            assert_eq!(slots[(slot::SYSCALL_ENTRY / 8) as usize], 0);
            assert_eq!(slots[(slot::TP_TSD_OFFSET / 8) as usize], 0);
            for (offset, key) in mapping {
                assert_eq!(
                    Some(slots[(offset / 8) as usize]),
                    regs.get(key),
                    "slot offset {offset} disagreed with SysRegs::get({key:#x})"
                );
            }
        }
    }

    #[test]
    fn interp_feature_conversion_round_trips_every_flag() {
        let mut seen_interp = 0u64;
        let mut seen_cpu = 0u64;

        for &(interp_flag, cpu_flag) in INTERP_FEATURE_MAP {
            assert_eq!(
                interp_flag.bits().count_ones(),
                1,
                "expected single-bit anzu_interp::Features flag, got {interp_flag:?}"
            );
            assert_eq!(
                cpu_flag.bits().count_ones(),
                1,
                "expected single-bit cpu::Features flag, got {cpu_flag:?}"
            );
            assert_eq!(
                seen_interp & interp_flag.bits(),
                0,
                "duplicate anzu_interp::Features flag in INTERP_FEATURE_MAP: {interp_flag:?}"
            );
            assert_eq!(
                seen_cpu & cpu_flag.bits(),
                0,
                "duplicate cpu::Features flag in INTERP_FEATURE_MAP: {cpu_flag:?}"
            );
            seen_interp |= interp_flag.bits();
            seen_cpu |= cpu_flag.bits();

            // Round-trip both directions for every mapped flag.
            assert_eq!(from_interp_features(interp_flag), cpu_flag);
            assert_eq!(to_interp_features(cpu_flag), interp_flag);
            assert_eq!(
                to_interp_features(from_interp_features(interp_flag)),
                interp_flag
            );
            assert_eq!(from_interp_features(to_interp_features(cpu_flag)), cpu_flag);
        }

        // Every bit advertised by anzu_interp::INTERP_FEATURES must appear in
        // INTERP_FEATURE_MAP (so adding an extension in anzu-interp fails this
        // test if the table is not updated).
        assert_eq!(
            seen_interp,
            anzu_interp::INTERP_FEATURES.bits(),
            "INTERP_FEATURE_MAP does not match anzu_interp::INTERP_FEATURES"
        );
        assert_eq!(
            to_interp_features(from_interp_features(anzu_interp::INTERP_FEATURES)),
            anzu_interp::INTERP_FEATURES
        );

        // Host-only and never-advertised cpu::Features flags are disjoint from
        // the interpreter table and convert to NONE.
        let host_only = [
            Features::CPUID,
            Features::FEAT_PAUTH,
            Features::FEAT_SSBS,
            Features::FEAT_BTI,
            Features::FEAT_SVE,
            Features::FEAT_SVE2,
            Features::FEAT_SME,
            Features::FEAT_SME2,
            Features::FEAT_SME2P1,
            Features::FEAT_MTE,
            Features::FEAT_MTE3,
            Features::FEAT_MOPS,
            Features::FEAT_GCS,
            Features::FEAT_EBF16,
            Features::FEAT_AFP,
            Features::FEAT_RPRES,
        ];
        let mut all_defined_cpu = seen_cpu;
        for flag in host_only {
            assert_eq!(flag.bits().count_ones(), 1);
            assert_eq!(seen_cpu & flag.bits(), 0);
            assert_eq!(to_interp_features(flag), anzu_interp::Features::NONE);
            all_defined_cpu |= flag.bits();
        }
        // Every defined single-bit flag in cpu::Features is accounted for
        // (bits 0..=48, 33 interpreter + 16 host-only/never-advertised).
        assert_eq!(all_defined_cpu, (1u64 << 49) - 1);

        // FEAT_FP16 is the composite of FEAT_FPHP and FEAT_ASIMDHP.
        assert_eq!(
            Features::FEAT_FP16,
            Features::FEAT_FPHP.union(Features::FEAT_ASIMDHP)
        );
        assert_eq!(
            to_interp_features(Features::FEAT_FP16),
            anzu_interp::Features::FPHP.union(anzu_interp::Features::ASIMDHP)
        );
    }

    #[test]
    fn interp_id_regs_match_cpu_model_for_maximal_host() {
        let max_host = HostCpu {
            features: Features(!0u64),
            icache_line: 64,
            dcache_line: 64,
            cpus: 1,
            cpu_family: 0,
        };
        let m = CpuModel::from_host(max_host);
        let r = m.regs();
        assert_eq!(r.midr_el1, anzu_interp::INTERP_ID_REGS.midr_el1);
        assert_eq!(
            r.id_aa64pfr0_el1,
            anzu_interp::INTERP_ID_REGS.id_aa64pfr0_el1
        );
        assert_eq!(
            r.id_aa64isar0_el1,
            anzu_interp::INTERP_ID_REGS.id_aa64isar0_el1
        );
        assert_eq!(
            r.id_aa64isar1_el1,
            anzu_interp::INTERP_ID_REGS.id_aa64isar1_el1
        );
        assert_eq!(
            r.id_aa64isar2_el1,
            anzu_interp::INTERP_ID_REGS.id_aa64isar2_el1
        );
        assert_eq!(
            r.id_aa64mmfr2_el1,
            anzu_interp::INTERP_ID_REGS.id_aa64mmfr2_el1
        );
    }

    #[test]
    fn id_aa64isar2_bc_field_is_bits_23_20_and_drives_hwcap2_hbc() {
        let host = HostCpu {
            features: Features::ARMV8_0_BASE.union(Features::FEAT_HBC),
            icache_line: 64,
            dcache_line: 64,
            cpus: 1,
            cpu_family: 0,
        };
        let model = CpuModel::from_features(host, host.features);
        assert_eq!(model.regs().id_aa64isar2_el1, 1 << 20);
        assert_ne!(model.hwcap2() & HWCAP2_HBC, 0);
        assert_eq!(model.regs().id_aa64isar2_el1 & (0xf << 44), 0);

        // Bits 47:44 (PCDPHINT) must not advertise HWCAP2_HBC.
        let mut pcdphint = *model.regs();
        pcdphint.id_aa64isar2_el1 = 1 << 44;
        assert_eq!(derive_hwcaps(&pcdphint).1 & HWCAP2_HBC, 0);
    }

    #[test]
    fn audit_profile() {
        let p = crate::profile::Profile::parse("default -aes").unwrap();
        let m = CpuModel::from_host_with_profile(host_m1_vm(), &p).unwrap();
        assert_eq!(
            m.features().contains(Features::FEAT_PMULL),
            m.hwcap() & HWCAP_PMULL != 0
        );
    }

    #[test]
    fn removing_prerequisite_clears_dependent_across_features_id_auxv_and_cpuinfo() {
        fn has_cpuinfo_tok(model: &CpuModel, tok: &str) -> bool {
            model
                .cpuinfo()
                .lines()
                .find_map(|l| l.strip_prefix("Features\t: "))
                .unwrap()
                .split_whitespace()
                .any(|t| t == tok)
        }

        struct Case {
            host: HostCpu,
            drop_req_spec: &'static str,
            drop_dep_spec: &'static str,
            add_dep_only_spec: &'static str,
            add_both_spec: &'static str,
            req: Features,
            dep: Features,
            id_field: fn(&SysRegs) -> u64,
            req_hwcap: (u64, u64),
            dep_hwcap: (u64, u64),
            req_tok: &'static str,
            dep_tok: &'static str,
        }

        let cases = [
            Case {
                host: host_m1_vm(),
                drop_req_spec: "default -aes",
                drop_dep_spec: "default -pmull",
                add_dep_only_spec: "conservative +pmull",
                add_both_spec: "conservative +aes +pmull",
                req: Features::FEAT_AES,
                dep: Features::FEAT_PMULL,
                id_field: |r| ufield(r.id_aa64isar0_el1, 4),
                req_hwcap: (HWCAP_AES, 0),
                dep_hwcap: (HWCAP_PMULL, 0),
                req_tok: "aes",
                dep_tok: "pmull",
            },
            Case {
                host: host_m1_vm(),
                drop_req_spec: "default -sha256",
                drop_dep_spec: "default -sha512",
                add_dep_only_spec: "conservative +sha512",
                add_both_spec: "conservative +sha256 +sha512",
                req: Features::FEAT_SHA256,
                dep: Features::FEAT_SHA512,
                id_field: |r| ufield(r.id_aa64isar0_el1, 12),
                req_hwcap: (HWCAP_SHA2, 0),
                dep_hwcap: (HWCAP_SHA512, 0),
                req_tok: "sha2",
                dep_tok: "sha512",
            },
            Case {
                host: host_m1_vm(),
                drop_req_spec: "default -lrcpc",
                drop_dep_spec: "default -lrcpc2",
                add_dep_only_spec: "conservative +lrcpc2",
                add_both_spec: "conservative +lrcpc +lrcpc2",
                req: Features::FEAT_LRCPC,
                dep: Features::FEAT_LRCPC2,
                id_field: |r| ufield(r.id_aa64isar1_el1, 20),
                req_hwcap: (HWCAP_LRCPC, 0),
                dep_hwcap: (HWCAP_ILRCPC, 0),
                req_tok: "lrcpc",
                dep_tok: "ilrcpc",
            },
            Case {
                host: host_m1_vm(),
                drop_req_spec: "default -flagm",
                drop_dep_spec: "default -flagm2",
                add_dep_only_spec: "conservative +flagm2",
                add_both_spec: "conservative +flagm +flagm2",
                req: Features::FEAT_FLAGM,
                dep: Features::FEAT_FLAGM2,
                id_field: |r| ufield(r.id_aa64isar0_el1, 52),
                req_hwcap: (HWCAP_FLAGM, 0),
                dep_hwcap: (0, HWCAP2_FLAGM2),
                req_tok: "flagm",
                dep_tok: "flagm2",
            },
            Case {
                host: host_m1_vm(),
                drop_req_spec: "default -dpb",
                drop_dep_spec: "default -dpb2",
                add_dep_only_spec: "conservative +dpb2",
                add_both_spec: "conservative +dpb +dpb2",
                req: Features::FEAT_DPB,
                dep: Features::FEAT_DPB2,
                id_field: |r| ufield(r.id_aa64isar1_el1, 0),
                req_hwcap: (HWCAP_DCPOP, 0),
                dep_hwcap: (0, HWCAP2_DCPODP),
                req_tok: "dcpop",
                dep_tok: "dcpodp",
            },
            Case {
                host: host_m5(),
                drop_req_spec: "aggressive -bf16",
                drop_dep_spec: "aggressive -ebf16",
                add_dep_only_spec: "conservative +ebf16",
                add_both_spec: "conservative +bf16 +ebf16",
                req: Features::FEAT_BF16,
                dep: Features::FEAT_EBF16,
                id_field: |r| ufield(r.id_aa64isar1_el1, 44),
                req_hwcap: (0, HWCAP2_BF16),
                dep_hwcap: (0, HWCAP2_EBF16),
                req_tok: "bf16",
                dep_tok: "ebf16",
            },
        ];

        for c in cases {
            let check_hwcap = |m: &CpuModel, bits: (u64, u64)| {
                (m.hwcap() & bits.0) != 0 || (m.hwcap2() & bits.1) != 0
            };

            // Removing the prerequisite clears both prerequisite and dependent
            // everywhere (including direct Profile::resolve).
            let p_req = crate::profile::Profile::parse(c.drop_req_spec).unwrap();
            let resolved = p_req
                .resolve(
                    c.host.features,
                    from_interp_features(anzu_interp::INTERP_FEATURES),
                )
                .unwrap();
            assert!(!resolved.contains(c.req), "{}", c.drop_req_spec);
            assert!(!resolved.contains(c.dep), "{}", c.drop_req_spec);

            let m = CpuModel::from_host_with_profile(c.host, &p_req).unwrap();
            assert!(!m.features().contains(c.req), "{}", c.drop_req_spec);
            assert!(!m.features().contains(c.dep), "{}", c.drop_req_spec);
            assert_eq!((c.id_field)(m.regs()), 0, "{}", c.drop_req_spec);
            assert!(!check_hwcap(&m, c.req_hwcap), "{}", c.drop_req_spec);
            assert!(!check_hwcap(&m, c.dep_hwcap), "{}", c.drop_req_spec);
            assert!(!has_cpuinfo_tok(&m, c.req_tok), "{}", c.drop_req_spec);
            assert!(!has_cpuinfo_tok(&m, c.dep_tok), "{}", c.drop_req_spec);

            // Removing only the dependent keeps the prerequisite at level 1.
            let p_dep = crate::profile::Profile::parse(c.drop_dep_spec).unwrap();
            let m_dep = CpuModel::from_host_with_profile(c.host, &p_dep).unwrap();
            assert!(m_dep.features().contains(c.req), "{}", c.drop_dep_spec);
            assert!(!m_dep.features().contains(c.dep), "{}", c.drop_dep_spec);
            assert_eq!((c.id_field)(m_dep.regs()), 1, "{}", c.drop_dep_spec);
            assert!(check_hwcap(&m_dep, c.req_hwcap), "{}", c.drop_dep_spec);
            assert!(!check_hwcap(&m_dep, c.dep_hwcap), "{}", c.drop_dep_spec);
            assert!(has_cpuinfo_tok(&m_dep, c.req_tok), "{}", c.drop_dep_spec);
            assert!(!has_cpuinfo_tok(&m_dep, c.dep_tok), "{}", c.drop_dep_spec);

            // Adding a dependent without its prerequisite leaves both off so
            // features(), ID registers, auxv, and cpuinfo stay consistent.
            let p_only = crate::profile::Profile::parse(c.add_dep_only_spec).unwrap();
            let m_only = CpuModel::from_host_with_profile(c.host, &p_only).unwrap();
            assert!(
                !m_only.features().contains(c.req),
                "{}",
                c.add_dep_only_spec
            );
            assert!(
                !m_only.features().contains(c.dep),
                "{}",
                c.add_dep_only_spec
            );
            assert_eq!((c.id_field)(m_only.regs()), 0, "{}", c.add_dep_only_spec);
            assert!(
                !check_hwcap(&m_only, c.req_hwcap),
                "{}",
                c.add_dep_only_spec
            );
            assert!(
                !check_hwcap(&m_only, c.dep_hwcap),
                "{}",
                c.add_dep_only_spec
            );
            assert!(
                !has_cpuinfo_tok(&m_only, c.req_tok),
                "{}",
                c.add_dep_only_spec
            );
            assert!(
                !has_cpuinfo_tok(&m_only, c.dep_tok),
                "{}",
                c.add_dep_only_spec
            );

            // Adding both prerequisite and dependent enables level 2 everywhere.
            let p_both = crate::profile::Profile::parse(c.add_both_spec).unwrap();
            let m_both = CpuModel::from_host_with_profile(c.host, &p_both).unwrap();
            assert!(m_both.features().contains(c.req), "{}", c.add_both_spec);
            assert!(m_both.features().contains(c.dep), "{}", c.add_both_spec);
            assert_eq!((c.id_field)(m_both.regs()), 2, "{}", c.add_both_spec);
            assert!(check_hwcap(&m_both, c.req_hwcap), "{}", c.add_both_spec);
            assert!(check_hwcap(&m_both, c.dep_hwcap), "{}", c.add_both_spec);
            assert!(has_cpuinfo_tok(&m_both, c.req_tok), "{}", c.add_both_spec);
            assert!(has_cpuinfo_tok(&m_both, c.dep_tok), "{}", c.add_both_spec);
        }

        // Direct CpuModel::from_features also drops FP16 bits when FP/ASIMD are absent.
        let orphan_hp = CpuModel::from_features(
            host_m1_vm(),
            Features::FEAT_FPHP.union(Features::FEAT_ASIMDHP),
        );
        assert!(!orphan_hp.features().contains(Features::FEAT_FPHP));
        assert!(!orphan_hp.features().contains(Features::FEAT_ASIMDHP));
        assert_eq!(orphan_hp.hwcap() & (HWCAP_FPHP | HWCAP_ASIMDHP), 0);
    }
}

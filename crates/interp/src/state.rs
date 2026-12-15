// SPDX-License-Identifier: GPL-3.0-or-later

//! Architectural EL0 register-state layout shared between translated native
//! code, runtime entry/exit stubs, and the AArch64 interpreter.
//!
//! [`CpuState`] has a fixed `#[repr(C, align(16))]` layout so Darwin assembly
//! stubs can save native registers into it before entering the interpreter and
//! reload them when the dispatcher returns [`crate::Exit::Translated`].
//!
//! # Layout (`800` bytes, 16-byte aligned)
//!
//! | Offset | Size | Field | Contents |
//! | --- | --- | --- | --- |
//! | `0x000` (`0`) | `248` | `x` | `X0`–`X30` (`x[i]` at `i * 8`) |
//! | `0x0F8` (`248`) | `8` | `sp` | `SP_EL0` |
//! | `0x100` (`256`) | `8` | `pc` | Guest `PC` |
//! | `0x108` (`264`) | `8` | `tpidr_el0` | Guest thread pointer (`TPIDR_EL0`) |
//! | `0x110` (`272`) | `4` | `nzcv` | Condition flags in bits `31:28` (`N`=31, `Z`=30, `C`=29, `V`=28) |
//! | `0x114` (`276`) | `4` | `fpcr` | Floating-point Control Register (`FPCR`) |
//! | `0x118` (`280`) | `4` | `fpsr` | Floating-point Status Register (`FPSR`) |
//! | `0x11C` (`284`) | `4` | `pstate` | Other `PSTATE` bits in their `SPSR_ELx` positions: `DIT` (bit `24`); all other bits zero |
//! | `0x120` (`288`) | `512` | `v` | `V0`–`V31` (`v[i]` at `288 + i * 16`, 128-bit little-endian) |

/// Architectural EL0 CPU state of an AArch64 guest thread.
///
/// The `#[repr(C, align(16))]` layout is part of the handover ABI between
/// translated native code and the interpreter; see the [`crate::state`] module
/// documentation and associated `OFFSET_*` constants for exact byte offsets.
#[repr(C, align(16))]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CpuState {
    /// General-purpose registers `X0`–`X30` (offset `0`, 248 bytes).
    pub x: [u64; 31],
    /// Stack pointer `SP_EL0` (offset `248`, 8 bytes).
    pub sp: u64,
    /// Program counter `PC` (offset `256`, 8 bytes).
    pub pc: u64,
    /// Guest thread pointer `TPIDR_EL0` (offset `264`, 8 bytes).
    pub tpidr_el0: u64,
    /// Condition flags `NZCV` in architectural bits `31:28` (`N`=31, `Z`=30,
    /// `C`=29, `V`=28; offset `272`, 4 bytes).
    pub nzcv: u32,
    /// Floating-point Control Register `FPCR` (offset `276`, 4 bytes).
    pub fpcr: u32,
    /// Floating-point Status Register `FPSR` (offset `280`, 4 bytes).
    pub fpsr: u32,
    /// `PSTATE` bits other than `NZCV`, in their `SPSR_ELx` positions
    /// (offset `284`, 4 bytes). Currently only `DIT` (bit 24) is stored; every
    /// other bit reads as zero and is ignored on load.
    pub pstate: u32,
    /// SIMD / floating-point registers `V0`–`V31` (128-bit little-endian;
    /// offset `288`, 512 bytes, 16-byte aligned for `stp`/`ldp qN, qM`).
    pub v: [u128; 32],
}

impl CpuState {
    /// Total size of [`CpuState`] in bytes.
    pub const SIZE: usize = 800;
    /// Required alignment of [`CpuState`] in bytes.
    pub const ALIGN: usize = 16;

    /// Byte offset of `x[0]` (`X0`–`X30` occupy `0..248`).
    pub const OFFSET_X: usize = 0;
    /// Byte offset of `sp` (`SP_EL0`).
    pub const OFFSET_SP: usize = 248;
    /// Byte offset of `pc`.
    pub const OFFSET_PC: usize = 256;
    /// Byte offset of `tpidr_el0`.
    pub const OFFSET_TPIDR_EL0: usize = 264;
    /// Byte offset of `nzcv`.
    pub const OFFSET_NZCV: usize = 272;
    /// Byte offset of `fpcr`.
    pub const OFFSET_FPCR: usize = 276;
    /// Byte offset of `fpsr`.
    pub const OFFSET_FPSR: usize = 280;
    /// Byte offset of `pstate`.
    pub const OFFSET_PSTATE: usize = 284;
    /// `PSTATE.DIT` bit inside [`Self::pstate`] (bit 24, matching `SPSR_ELx`
    /// and `MRS Xt, DIT`).
    pub const PSTATE_DIT: u32 = 1 << 24;
    /// Byte offset of `v[0]` (`V0`–`V31` occupy `288..800`).
    pub const OFFSET_V: usize = 288;

    /// Byte offset of general-purpose register `X{reg}` (`0..=30`).
    #[must_use]
    pub const fn offset_x(reg: usize) -> usize {
        assert!(reg < 31, "general-purpose register index out of range");
        Self::OFFSET_X + reg * 8
    }

    /// Byte offset of SIMD/FP register `V{reg}` (`0..=31`).
    #[must_use]
    pub const fn offset_v(reg: usize) -> usize {
        assert!(reg < 32, "vector register index out of range");
        Self::OFFSET_V + reg * 16
    }
}

#[cfg(test)]
mod tests {
    use super::CpuState;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn cpu_state_c_abi_size_alignment_and_offsets() {
        assert_eq!(size_of::<CpuState>(), CpuState::SIZE);
        assert_eq!(align_of::<CpuState>(), CpuState::ALIGN);

        assert_eq!(offset_of!(CpuState, x), CpuState::OFFSET_X);
        assert_eq!(offset_of!(CpuState, sp), CpuState::OFFSET_SP);
        assert_eq!(offset_of!(CpuState, pc), CpuState::OFFSET_PC);
        assert_eq!(offset_of!(CpuState, tpidr_el0), CpuState::OFFSET_TPIDR_EL0);
        assert_eq!(offset_of!(CpuState, nzcv), CpuState::OFFSET_NZCV);
        assert_eq!(offset_of!(CpuState, fpcr), CpuState::OFFSET_FPCR);
        assert_eq!(offset_of!(CpuState, fpsr), CpuState::OFFSET_FPSR);
        assert_eq!(offset_of!(CpuState, pstate), CpuState::OFFSET_PSTATE);
        assert_eq!(CpuState::OFFSET_PSTATE + 4, CpuState::OFFSET_V);
        assert_eq!(offset_of!(CpuState, v), CpuState::OFFSET_V);

        assert_eq!(CpuState::offset_x(0), 0);
        assert_eq!(CpuState::offset_x(29), 232);
        assert_eq!(CpuState::offset_x(30), 240);
        assert_eq!(CpuState::offset_v(0), 288);
        assert_eq!(CpuState::offset_v(31), 784);
        assert_eq!(CpuState::OFFSET_V % 16, 0);
        assert_eq!(CpuState::OFFSET_V + 32 * 16, CpuState::SIZE);
    }
}

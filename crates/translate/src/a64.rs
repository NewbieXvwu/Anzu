// SPDX-License-Identifier: GPL-3.0-or-later
//! Encoders for the A64 instructions the translator emits. Encodings are
//! from the Arm Architecture Reference Manual; every one is checked against
//! an assembler's output in the tests.

/// The stack pointer as a base register.
pub const SP: u32 = 31;
/// The zero register as a source.
pub const XZR: u32 = 31;

pub const NOP: u32 = 0xd503_201f;

/// `b` from `from` to `to`, or `None` when out of range (±128 MiB).
pub fn b(from: u64, to: u64) -> Option<u32> {
    let delta = to.wrapping_sub(from) as i64;
    let range = 1i64 << 27;
    (delta % 4 == 0 && (-range..range).contains(&delta))
        .then_some(0x1400_0000 | ((delta >> 2) as u32 & 0x03ff_ffff))
}

/// `adrp xd, target` at `pc`, or `None` when out of range (±4 GiB).
pub fn adrp(rd: u32, pc: u64, target: u64) -> Option<u32> {
    let pages = ((target & !0xfff) as i64 - (pc & !0xfff) as i64) >> 12;
    ((-(1i64 << 20))..(1i64 << 20)).contains(&pages).then(|| {
        let imm = pages as u32 & 0x1f_ffff;
        0x9000_0000 | ((imm & 3) << 29) | ((imm >> 2) << 5) | rd
    })
}

/// `ldr xt, [xn, #imm]`, `imm` a multiple of 8 below 32 KiB.
pub fn ldr_imm(rt: u32, rn: u32, imm: u64) -> u32 {
    assert!(imm.is_multiple_of(8) && imm < 0x8000);
    0xf940_0000 | ((imm / 8) as u32) << 10 | rn << 5 | rt
}

/// `ldr xt, [xn, xm]`.
pub fn ldr_reg(rt: u32, rn: u32, rm: u32) -> u32 {
    0xf860_6800 | rm << 16 | rn << 5 | rt
}

/// `str xt, [xn, xm]`.
pub fn str_reg(rt: u32, rn: u32, rm: u32) -> u32 {
    0xf820_6800 | rm << 16 | rn << 5 | rt
}

/// `stp xt1, xt2, [sp, #-16]!`.
pub fn push_pair(rt1: u32, rt2: u32) -> u32 {
    0xa9bf_03e0 | rt2 << 10 | rt1
}

/// `ldp xt1, xt2, [sp], #16`.
pub fn pop_pair(rt1: u32, rt2: u32) -> u32 {
    0xa8c1_03e0 | rt2 << 10 | rt1
}

/// `str xt, [sp, #-16]!`.
pub fn push(rt: u32) -> u32 {
    0xf81f_0fe0 | rt
}

/// `ldr xt, [sp], #16`.
pub fn pop(rt: u32) -> u32 {
    0xf841_07e0 | rt
}

/// `blr xn`.
pub fn blr(rn: u32) -> u32 {
    0xd63f_0000 | rn << 5
}

/// `mov xd, #0` (`movz xd, #0`).
pub fn movz_zero(rd: u32) -> u32 {
    0xd280_0000 | rd
}

/// `mrs xt, tpidrro_el0`.
pub fn mrs_tpidrro_el0(rt: u32) -> u32 {
    0xd53b_d060 | rt
}

/// `mrs xt, tpidr2_el0`.
pub fn mrs_tpidr2_el0(rt: u32) -> u32 {
    0xd53b_d0a0 | rt
}

/// `msr tpidr2_el0, xt`.
pub fn msr_tpidr2_el0(rt: u32) -> u32 {
    0xd51b_d0a0 | rt
}

/// Any `mrs` or `msr` of `tpidr_el0`, whatever the register.
pub fn is_tpidr_el0_access(insn: u32) -> bool {
    insn & 0xffdf_ffe0 == 0xd51b_d040
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected words come from `llvm-mc -triple=aarch64 -show-encoding`.
    #[test]
    fn encodes() {
        assert_eq!(b(0x1000, 0x1000), Some(0x1400_0000));
        assert_eq!(b(0x1000, 0x1008), Some(0x1400_0002));
        assert_eq!(b(0x1008, 0x1000), Some(0x17ff_fffe));
        assert_eq!(b(0, 1 << 27), None);
        assert_eq!(b(1 << 27, 0), Some(0x1600_0000));
        assert_eq!(adrp(16, 0x4000, 0x4000), Some(0x9000_0010));
        assert_eq!(adrp(16, 0x4000, 0x5000), Some(0xb000_0010)); // +1 page
        assert_eq!(adrp(16, 0x4000, 0xc000), Some(0x9000_0050)); // +8 pages
        assert_eq!(adrp(0, 0x5000, 0x4000), Some(0xf0ff_ffe0)); // -1 page
        assert_eq!(ldr_imm(16, 16, 8), 0xf940_0610); // ldr x16, [x16, #8]
        assert_eq!(ldr_reg(3, 3, 16), 0xf870_6863); // ldr x3, [x3, x16]
        assert_eq!(str_reg(31, 17, 16), 0xf830_6a3f); // str xzr, [x17, x16]
        assert_eq!(push_pair(16, 30), 0xa9bf_7bf0); // stp x16, x30, [sp, #-16]!
        assert_eq!(pop_pair(16, 30), 0xa8c1_7bf0); // ldp x16, x30, [sp], #16
        assert_eq!(push_pair(29, 30), 0xa9bf_7bfd);
        assert_eq!(pop_pair(29, 30), 0xa8c1_7bfd);
        assert_eq!(push(16), 0xf81f_0ff0); // str x16, [sp, #-16]!
        assert_eq!(pop(16), 0xf841_07f0); // ldr x16, [sp], #16
        assert_eq!(blr(16), 0xd63f_0200);
        assert_eq!(movz_zero(0), 0xd280_0000);
        assert_eq!(movz_zero(8), 0xd280_0008);
        assert_eq!(movz_zero(31), 0xd280_001f);
        assert_eq!(mrs_tpidrro_el0(0), 0xd53b_d060);
        assert_eq!(mrs_tpidr2_el0(8), 0xd53b_d0a8);
        assert_eq!(msr_tpidr2_el0(1), 0xd51b_d0a1);
        assert!(is_tpidr_el0_access(0xd53b_d040)); // mrs x0, tpidr_el0
        assert!(is_tpidr_el0_access(0xd51b_d05f)); // msr tpidr_el0, xzr
        assert!(!is_tpidr_el0_access(0xd53b_d060)); // tpidrro_el0
        assert!(!is_tpidr_el0_access(0xd53b_d0a0)); // tpidr2_el0
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Decoders for the few A64 instructions the loader has to find.
//!
//! Each matcher takes one little-endian instruction word. Encodings are from
//! the Arm Architecture Reference Manual.

/// `svc #imm16`: returns `imm16`.
pub fn svc(insn: u32) -> Option<u16> {
    (insn & 0xffe0_001f == 0xd400_0001).then_some(((insn >> 5) & 0xffff) as u16)
}

/// `mrs Xt, tpidr_el0`: returns `t`.
pub fn mrs_tpidr_el0(insn: u32) -> Option<u8> {
    (insn & 0xffff_ffe0 == 0xd53b_d040).then_some((insn & 0x1f) as u8)
}

/// `msr tpidr_el0, Xt`: returns `t`.
pub fn msr_tpidr_el0(insn: u32) -> Option<u8> {
    (insn & 0xffff_ffe0 == 0xd51b_d040).then_some((insn & 0x1f) as u8)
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
}

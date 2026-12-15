// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Karpelès Lab Inc.
//
// Interpreter unit tests ported from KarpelesLab/nixvm
// (revision 0d8142a7985750f0c95a5e6c56db06a7f640379f) to run against
// Anzu's direct HostMemory over an aligned heap buffer.

// FP tests compare exactly-representable results (integers, halves) by value.
#![allow(clippy::float_cmp)]

use super::crypto::{AES_INV_SBOX, AES_SBOX, pack_u32_lanes, u32_lanes};
use super::fpu::{FPCR_AH, IOC};
use super::*;
use crate::mem::{AtomicRmwOp, AtomicSize, HostMemory, MemOrder, Memory};
use crate::sysreg::{DefaultSysRegs, SysRegHandler};

const PAGE_SIZE: u64 = 4096;
const CTR_EL0_VAL: u64 = crate::features::DEFAULT_CTR_EL0;
const DC_ZVA_BLOCK_BYTES: u64 = super::branch::DC_ZVA_BLOCK_BYTES;

#[derive(Clone, Copy)]
struct Prot;

impl Prot {
    const fn rw() -> Self {
        Self
    }
    const fn rx() -> Self {
        Self
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Block64([u8; 64]);

/// Heap-backed memory whose real host address is the guest address.
///
/// Mapped regions delegate directly to [`HostMemory`]; unmapped addresses
/// return `Err(addr)` so fault tests also exercise the exact error path.
struct HeapMem {
    buf: Box<[Block64]>,
    host: HostMemory,
    mapped: Vec<(u64, u64)>,
}

impl HeapMem {
    fn new(size: u64) -> Self {
        let blocks = (size as usize).div_ceil(64).max(1);
        let buf = vec![Block64([0u8; 64]); blocks].into_boxed_slice();
        // SAFETY: `HeapMem` only forwards addresses verified to lie inside
        // `self.buf`, whose size is a multiple of 64 bytes and 64-byte aligned.
        let host = unsafe { HostMemory::new() };
        Self {
            buf,
            host,
            mapped: Vec::new(),
        }
    }

    fn base(&self) -> u64 {
        self.buf.as_ptr() as u64
    }

    fn end(&self) -> u64 {
        self.base() + (self.buf.len() * 64) as u64
    }

    fn map(&mut self, addr: u64, len: u64, _prot: Prot) -> Result<(), u64> {
        let end = addr.checked_add(len).ok_or(addr)?;
        assert!(addr >= self.base() && end <= self.end());
        self.mapped.push((addr, end));
        Ok(())
    }

    fn check(&self, addr: u64, len: usize) -> Result<(), u64> {
        let end = addr.checked_add(len as u64).ok_or(addr)?;
        if self.mapped.iter().any(|&(s, e)| addr >= s && end <= e) {
            Ok(())
        } else {
            Err(addr)
        }
    }

    fn write_init(&mut self, addr: u64, data: &[u8]) -> Result<(), u64> {
        self.write(addr, data)
    }

    fn read_u64(&self, addr: u64) -> Result<u64, u64> {
        let mut buf = [0u8; 8];
        self.read(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }
}

impl Memory for HeapMem {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), u64> {
        self.check(addr, buf.len())?;
        self.host.read(addr, buf)
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), u64> {
        self.check(addr, data.len())?;
        self.host.write(addr, data)
    }

    fn atomic_load(&self, addr: u64, size: AtomicSize, order: MemOrder) -> Result<u128, u64> {
        self.check(addr, size.bytes())?;
        self.host.atomic_load(addr, size, order)
    }

    fn atomic_store(
        &mut self,
        addr: u64,
        size: AtomicSize,
        value: u128,
        order: MemOrder,
    ) -> Result<(), u64> {
        self.check(addr, size.bytes())?;
        self.host.atomic_store(addr, size, value, order)
    }

    fn atomic_compare_exchange(
        &mut self,
        addr: u64,
        size: AtomicSize,
        expected: u128,
        new: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        self.check(addr, size.bytes())?;
        self.host
            .atomic_compare_exchange(addr, size, expected, new, order)
    }

    fn atomic_rmw(
        &mut self,
        addr: u64,
        size: AtomicSize,
        op: AtomicRmwOp,
        operand: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        self.check(addr, size.bytes())?;
        self.host.atomic_rmw(addr, size, op, operand, order)
    }

    fn fence(&self) {
        self.host.fence();
    }
}

fn cpu() -> Aarch64Interp {
    Aarch64Interp::new(0x1_0000, 0x2_0000)
}

/// A scratch memory for instructions that don't touch it.
fn scratch() -> HeapMem {
    HeapMem::new(PAGE_SIZE)
}

fn exec(c: &mut Aarch64Interp, instr: u32, m: &mut HeapMem) -> Step {
    c.exec(instr, m, &mut DefaultSysRegs::default())
}

#[test]
fn fmov_ins_sshll() {
    let (mut c, mut m) = (cpu(), scratch());
    // fmov s0, w1  (GP -> FP low 32); fmov w3, s0 (back)
    c.x[1] = 0x1234_5678;
    exec(&mut c, 0x1E27_0020, &mut m);
    assert_eq!(c.v[0], 0x1234_5678);
    exec(&mut c, 0x1E26_0003, &mut m);
    assert_eq!(c.x[3], 0x1234_5678);
    // mov v0.s[1], w2  (insert GP into element 1)
    c.v[0] = 0;
    c.x[2] = 0xAABB;
    exec(&mut c, 0x4E0C_1C40, &mut m);
    assert_eq!(c.v[0], 0xAABB_u128 << 32);
    // sshll v0.2d, v0.2s, #0  ([-1, 2] -> [-1, 2] widened & sign-extended)
    c.v[0] = (2u128 << 32) | 0xFFFF_FFFF;
    exec(&mut c, 0x0F20_A400, &mut m);
    assert_eq!(c.v[0], (2u128 << 64) | u128::from(u64::MAX));
}

#[test]
fn simd_modified_immediate_movi_mvni() {
    let (mut c, mut m) = (cpu(), scratch());
    exec(&mut c, 0x4F00_0400, &mut m); // movi v0.4s, #0
    assert_eq!(c.v[0], 0);
    c.v[3] = 0xdead; // must not be treated as an LDP/STP pair
    exec(&mut c, 0x2F00_0403, &mut m); // mvni v3.2s, #0  -> low 64 bits all ones
    assert_eq!(c.v[3], 0xFFFF_FFFF_FFFF_FFFF);
}

#[test]
fn movz_movk_build_64bit_immediate() {
    let (mut c, mut m) = (cpu(), scratch());
    assert!(matches!(exec(&mut c, 0xD282_0001, &mut m), Step::Next)); // movz x1,#0x1000
    assert_eq!(c.x[1], 0x1000);
    assert!(matches!(exec(&mut c, 0xF2A0_0021, &mut m), Step::Next)); // movk x1,#1,lsl#16
    assert_eq!(c.x[1], 0x1_1000);
}

#[test]
fn add_sub_immediate() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[0] = 100;
    exec(&mut c, 0x9100_1401, &mut m); // add x1,x0,#5
    assert_eq!(c.x[1], 105);
    exec(&mut c, 0xD100_2802, &mut m); // sub x2,x0,#10
    assert_eq!(c.x[2], 90);
}

#[test]
fn add_extended_register() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 0x1000;
    c.x[2] = 0x1FF;
    exec(&mut c, 0x8B22_0020, &mut m); // add x0,x1,w2,uxtb -> 0x1000 + 0xFF
    assert_eq!(c.x[0], 0x10FF);
}

#[test]
fn add_shifted_register() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[0] = 10;
    c.x[1] = 20;
    exec(&mut c, 0x8B01_0002, &mut m); // add x2,x0,x1
    assert_eq!(c.x[2], 30);
}

#[test]
fn cmp_sets_flags_for_branch() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 6;
    exec(&mut c, 0xF100_183F, &mut m); // cmp x1,#6  (subs xzr,x1,#6)
    assert!(c.flags.z, "6 == 6 sets Z");
    assert!(c.cond_holds(0b0000), "EQ holds");
    assert!(!c.cond_holds(0b0001), "NE does not hold");
}

#[test]
fn bitfield_shifts_and_extends() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 0x1234;
    exec(&mut c, 0xD37C_EC20, &mut m); // lsl x0,x1,#4
    assert_eq!(c.x[0], 0x1234 << 4);
    exec(&mut c, 0xD344_FC20, &mut m); // lsr x0,x1,#4
    assert_eq!(c.x[0], 0x1234 >> 4);

    c.x[1] = (-16i64) as u64;
    exec(&mut c, 0x9344_FC20, &mut m); // asr x0,x1,#4
    assert_eq!(c.x[0] as i64, -1);

    c.x[1] = 0x1234_5678_9abc_def0;
    exec(&mut c, 0x5300_1C20, &mut m); // uxtb w0,w1  -> 0xf0
    assert_eq!(c.x[0], 0xf0);
    c.x[1] = 0x80; // high bit of the byte set
    exec(&mut c, 0x9340_1C20, &mut m); // sxtb x0,x1  -> sign-extended
    assert_eq!(c.x[0] as i64, -128);
}

#[test]
fn logical_immediate() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 0x1_2345;
    exec(&mut c, 0x9240_1C20, &mut m); // and x0,x1,#0xff
    assert_eq!(c.x[0], 0x45);
}

#[test]
fn mul_and_madd() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 6;
    c.x[2] = 7;
    exec(&mut c, 0x9B02_7C20, &mut m); // mul x0,x1,x2
    assert_eq!(c.x[0], 42);
    c.x[3] = 1;
    exec(&mut c, 0x9B02_0C20, &mut m); // madd x0,x1,x2,x3
    assert_eq!(c.x[0], 43);
}

#[test]
fn udiv_sdiv_and_div_by_zero() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 100;
    c.x[2] = 7;
    exec(&mut c, 0x9AC2_0820, &mut m); // udiv x0,x1,x2
    assert_eq!(c.x[0], 14);
    c.x[1] = (-100i64) as u64;
    exec(&mut c, 0x9AC2_0C20, &mut m); // sdiv x0,x1,x2
    assert_eq!(c.x[0] as i64, -14);
    c.x[2] = 0;
    exec(&mut c, 0x9AC2_0820, &mut m); // udiv by zero -> 0
    assert_eq!(c.x[0], 0);
}

#[test]
fn lslv_variable_shift() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 1;
    c.x[2] = 4;
    exec(&mut c, 0x9AC2_2020, &mut m); // lslv x0,x1,x2
    assert_eq!(c.x[0], 16);
}

#[test]
fn csel_and_csinc_use_flags() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 111;
    c.x[2] = 222;
    c.flags.z = true; // EQ holds
    exec(&mut c, 0x9A82_0020, &mut m); // csel x0,x1,x2,eq -> x1
    assert_eq!(c.x[0], 111);
    c.flags.z = false; // EQ fails
    exec(&mut c, 0x9A82_0020, &mut m); // csel -> x2
    assert_eq!(c.x[0], 222);
    // csinc x0,x1,x2,eq with EQ false -> x2 + 1
    exec(&mut c, 0x9A82_0420, &mut m);
    assert_eq!(c.x[0], 223);
}

#[test]
fn mov_via_orr() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[5] = 0xabcd;
    exec(&mut c, 0xAA05_03E0, &mut m); // mov x0,x5  (orr x0,xzr,x5)
    assert_eq!(c.x[0], 0xabcd);
}

#[test]
fn ldr_str_roundtrip() {
    let mut c = cpu();
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    c.x[1] = base + 0x40; // base address (mapped)
    c.x[0] = 0x1122_3344_5566_7788;
    assert!(matches!(exec(&mut c, 0xF900_0020, &mut m), Step::Next)); // str x0,[x1]
    c.x[0] = 0;
    assert!(matches!(exec(&mut c, 0xF940_0022, &mut m), Step::Next)); // ldr x2,[x1]
    assert_eq!(c.x[2], 0x1122_3344_5566_7788);
}

#[test]
fn store_to_unmapped_faults() {
    let mut c = cpu();
    let mut m = HeapMem::new(PAGE_SIZE);
    c.x[1] = m.base(); // not mapped
    assert!(matches!(
        exec(&mut c, 0xF900_0020, &mut m),
        Step::Fault { write: true, .. }
    ));
}

/// A summation loop exercises add(reg), add(imm), cmp, and b.ne.
#[test]
fn sum_loop_runs_control_flow() {
    let mut mem = HeapMem::new(4 * PAGE_SIZE);
    let base = mem.base();
    let program: [u32; 8] = [
        0xD280_0000, // movz x0,#0      ; sum
        0xD280_0021, // movz x1,#1      ; i
        0x8B01_0000, // add  x0,x0,x1   ; loop:
        0x9100_0421, // add  x1,x1,#1
        0xF100_183F, // cmp  x1,#6
        0x54FF_FFA1, // b.ne loop  (-12)
        0xD280_0BA8, // movz x8,#93     ; __NR_exit
        0xD400_0001, // svc
    ];
    mem.map(base, PAGE_SIZE, Prot::rx()).unwrap();
    let mut bytes = Vec::new();
    for w in program {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    mem.write_init(base, &bytes).unwrap();

    let mut c = Aarch64Interp::new(base, base + 3 * PAGE_SIZE);
    assert_eq!(
        c.run(&mut mem, &mut DefaultSysRegs::default()),
        Exit::Svc { imm: 0 }
    );
    assert_eq!(c.x[8], 93, "exit syscall");
    assert_eq!(c.x[0], 15, "sum of 1..=5");
}

/// BL saves the return address; RET restores it.
#[test]
fn bl_ret_calls_subroutine() {
    let mut mem = HeapMem::new(4 * PAGE_SIZE);
    let base = mem.base();
    let program: [u32; 5] = [
        0x9400_0003, // bl  +12  -> subroutine
        0xD280_0BA8, // movz x8,#93
        0xD400_0001, // svc
        0xD280_00E0, // movz x0,#7   ; subroutine
        0xD65F_03C0, // ret
    ];
    mem.map(base, PAGE_SIZE, Prot::rx()).unwrap();
    let mut bytes = Vec::new();
    for w in program {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    mem.write_init(base, &bytes).unwrap();

    let mut c = Aarch64Interp::new(base, base + 3 * PAGE_SIZE);
    assert_eq!(
        c.run(&mut mem, &mut DefaultSysRegs::default()),
        Exit::Svc { imm: 0 }
    );
    assert_eq!(c.x[0], 7, "subroutine set x0");
    assert_eq!(c.x[8], 93);
}

/// STP pre-index pushes a register pair; LDP post-index pops it and
/// restores SP — the shape of every function prologue/epilogue.
#[test]
fn stp_ldp_push_pop_roundtrip() {
    let mut mem = HeapMem::new(8 * PAGE_SIZE);
    let base = mem.base();
    mem.map(base, PAGE_SIZE, Prot::rx()).unwrap();
    mem.map(base + 4 * PAGE_SIZE, PAGE_SIZE, Prot::rw())
        .unwrap();
    let sp = base + 5 * PAGE_SIZE;

    let program: [u32; 7] = [
        0xD282_4680, // movz x0,#0x1234
        0xD28A_CF01, // movz x1,#0x5678
        0xA9BF_07E0, // stp x0,x1,[sp,#-16]!
        0xD280_0000, // movz x0,#0    (clobber)
        0xD280_0001, // movz x1,#0
        0xA8C1_07E0, // ldp x0,x1,[sp],#16
        0xD400_0001, // svc
    ];
    let mut bytes = Vec::new();
    for w in program {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    mem.write_init(base, &bytes).unwrap();

    let mut c = Aarch64Interp::new(base, sp);
    assert_eq!(
        c.run(&mut mem, &mut DefaultSysRegs::default()),
        Exit::Svc { imm: 0 }
    );
    assert_eq!(c.x[0], 0x1234, "x0 restored from stack");
    assert_eq!(c.x[1], 0x5678, "x1 restored from stack");
    assert_eq!(c.sp, sp, "sp restored to its original value");
}

#[test]
fn indexed_and_register_offset_load_store() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();

    // str x0,[x1,#-8]!  (pre-index, writes back x1)
    c.x[1] = base + 0x100;
    c.x[0] = 0xAABB_CCDD;
    assert!(matches!(exec(&mut c, 0xF81F_8C20, &mut m), Step::Next));
    assert_eq!(c.x[1], base + 0xF8, "pre-index writeback");

    // ldur x2,[x1]  (unscaled offset 0)
    assert!(matches!(exec(&mut c, 0xF840_0022, &mut m), Step::Next));
    assert_eq!(c.x[2], 0xAABB_CCDD);

    // ldr x3,[x5,x6]  (register offset)
    c.x[5] = base;
    c.x[6] = 0xF8;
    assert!(matches!(exec(&mut c, 0xF866_68A3, &mut m), Step::Next));
    assert_eq!(c.x[3], 0xAABB_CCDD);
}

#[test]
fn ldrsb_sign_extends() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    c.x[1] = base + 0x200;
    c.x[0] = 0x80;
    exec(&mut c, 0x3900_0020, &mut m); // strb w0,[x1]
    exec(&mut c, 0x3880_0022, &mut m); // ldrsb x2,[x1]
    assert_eq!(c.x[2] as i64, -128, "signed byte load sign-extends");
}

#[test]
fn exclusive_store_load_roundtrip() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    c.x[1] = base + 0x40;
    c.x[3] = 0x42;
    // stxr w2,x3,[x1] with no open monitor fails (status 1), no store
    assert!(matches!(exec(&mut c, 0xC802_7C23, &mut m), Step::Next));
    assert_eq!(c.x[2], 1, "store-exclusive without a monitor fails");
    assert_eq!(m.read_u64(base + 0x40).unwrap(), 0);
    // ldxr x0,[x1] ; stxr w2,x3,[x1] succeeds (status 0)
    assert!(matches!(exec(&mut c, 0xC85F_7C20, &mut m), Step::Next));
    assert_eq!(c.x[0], 0);
    assert!(matches!(exec(&mut c, 0xC802_7C23, &mut m), Step::Next));
    assert_eq!(c.x[2], 0, "store-exclusive after load-exclusive succeeds");
    assert_eq!(m.read_u64(base + 0x40).unwrap(), 0x42);
}

#[test]
fn ldxr_stxr_sequence_reports_success() {
    // The real usage order (LDXR opens the monitor, then STXR consumes
    // it), unlike `exclusive_store_load_roundtrip` above which only
    // exercises the always-succeeds default.
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    let addr = base + 0x40;
    m.write(addr, &0x42u64.to_le_bytes()).unwrap();
    c.x[1] = addr;
    // ldxr x0,[x1]
    assert!(matches!(exec(&mut c, 0xC85F_7C20, &mut m), Step::Next));
    assert_eq!(c.x[0], 0x42);
    c.x[3] = 0x99;
    // stxr w2,x3,[x1] — monitor is open, so this succeeds (status 0).
    assert!(matches!(exec(&mut c, 0xC802_7C23, &mut m), Step::Next));
    assert_eq!(c.x[2], 0, "STXR reports success while the monitor is open");
    let mut buf = [0u8; 8];
    m.read(addr, &mut buf).unwrap();
    assert_eq!(u64::from_le_bytes(buf), 0x99, "STXR's store took effect");
}

#[test]
fn intervening_store_clears_exclusive_monitor() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    let addr = base + 0x40;
    m.write(addr, &0x42u64.to_le_bytes()).unwrap();
    c.x[1] = addr;
    assert!(matches!(exec(&mut c, 0xC85F_7C20, &mut m), Step::Next)); // ldxr x0,[x1]
    c.x[4] = 0x1234;
    assert!(matches!(exec(&mut c, 0xB900_0024, &mut m), Step::Next)); // str w4,[x1] (unrelated store)
    c.x[3] = 0x99;
    // stxr w2,x3,[x1] — monitor was cleared by the plain store above.
    assert!(matches!(exec(&mut c, 0xC802_7C23, &mut m), Step::Next));
    assert_eq!(
        c.x[2], 1,
        "STXR reports failure once the monitor is cleared"
    );
    let mut buf = [0u8; 8];
    m.read(addr, &mut buf).unwrap();
    assert_eq!(
        u64::from_le_bytes(buf) & 0xffff_ffff,
        0x1234,
        "failed STXR must not have written memory"
    );
}

#[test]
fn cas_success_and_failure_paths() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    let addr = base + 0x300;
    m.write(addr, &0x1111_1111u32.to_le_bytes()).unwrap();
    c.x[0] = addr;

    // cas w1,w2,[x0] with a mismatching compare value: no swap, but the
    // original memory value is still returned in w1.
    c.x[1] = 0xdead_beef;
    c.x[2] = 0x2222_2222;
    assert!(matches!(exec(&mut c, 0x88a1_7c02, &mut m), Step::Next));
    assert_eq!(
        c.x[1], 0x1111_1111,
        "CAS returns the original value even on mismatch"
    );
    let mut buf = [0u8; 4];
    m.read(addr, &mut buf).unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0x1111_1111,
        "no swap on a failed compare"
    );

    // cas w1,w2,[x0] with a matching compare value: swap happens.
    c.x[1] = 0x1111_1111;
    c.x[2] = 0x2222_2222;
    assert!(matches!(exec(&mut c, 0x88a1_7c02, &mut m), Step::Next));
    assert_eq!(c.x[1], 0x1111_1111, "CAS still returns the pre-swap value");
    m.read(addr, &mut buf).unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0x2222_2222,
        "swap happens on a matching compare"
    );
}

#[test]
fn swp_round_trip() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    let addr = base + 0x300;
    m.write(addr, &0x1234_5678u32.to_le_bytes()).unwrap();
    c.x[0] = addr;
    c.x[1] = 0xAAAA_BBBB; // new value (Ws)
    // swp w1,w2,[x0]
    assert!(matches!(exec(&mut c, 0xb821_8002, &mut m), Step::Next));
    assert_eq!(c.x[2], 0x1234_5678, "SWP returns the original value");
    let mut buf = [0u8; 4];
    m.read(addr, &mut buf).unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0xAAAA_BBBB,
        "SWP stores the new value"
    );
}

#[test]
fn ldadd_ldset_ldclr_return_old_value_and_update_memory() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    let addr = base + 0x300;
    m.write(addr, &0x0000_000fu32.to_le_bytes()).unwrap();
    c.x[0] = addr;
    let mut buf = [0u8; 4];

    // ldadd w1,w2,[x0]: w2 = old; mem = old + w1.
    c.x[1] = 0x10;
    assert!(matches!(exec(&mut c, 0xb821_0002, &mut m), Step::Next));
    assert_eq!(c.x[2], 0x0f, "LDADD returns the original value");
    m.read(addr, &mut buf).unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0x1f,
        "LDADD writes old+rs back to memory"
    );

    // ldset w1,w2,[x0]: w2 = old; mem = old | w1.
    c.x[1] = 0xf0;
    assert!(matches!(exec(&mut c, 0xb821_3002, &mut m), Step::Next));
    assert_eq!(c.x[2], 0x1f, "LDSET returns the original value");
    m.read(addr, &mut buf).unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0xff,
        "LDSET writes old|rs back to memory"
    );

    // ldclr w1,w2,[x0]: w2 = old; mem = old & !w1.
    c.x[1] = 0x0f;
    assert!(matches!(exec(&mut c, 0xb821_1002, &mut m), Step::Next));
    assert_eq!(c.x[2], 0xff, "LDCLR returns the original value");
    m.read(addr, &mut buf).unwrap();
    assert_eq!(
        u32::from_le_bytes(buf),
        0xf0,
        "LDCLR writes old&!rs back to memory"
    );
}

#[test]
fn stadd_updates_memory_without_register_writeback() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    let addr = base + 0x300;
    m.write(addr, &0x5u32.to_le_bytes()).unwrap();
    c.x[0] = addr;
    c.x[1] = 0x3;
    // stadd w1,[x0] — same encoding as LDADD with Rt == 31 (no result).
    assert!(matches!(exec(&mut c, 0xb821_001f, &mut m), Step::Next));
    let mut buf = [0u8; 4];
    m.read(addr, &mut buf).unwrap();
    assert_eq!(u32::from_le_bytes(buf), 0x8, "STADD still updates memory");
}

#[test]
fn msr_mrs_tpidr_roundtrip() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[0] = 0x1234_5678;
    exec(&mut c, 0xD51B_D040, &mut m); // msr tpidr_el0, x0
    assert_eq!(c.tpidr, 0x1234_5678);
    exec(&mut c, 0xD53B_D041, &mut m); // mrs x1, tpidr_el0
    assert_eq!(c.x[1], 0x1234_5678);
}

#[test]
fn tbz_tests_a_bit() {
    let (mut c, mut m) = (cpu(), scratch());
    c.pc = 0x1000;
    c.x[0] = 0; // bit 3 clear -> TBZ taken
    assert!(matches!(exec(&mut c, 0x3618_0040, &mut m), Step::Branched));
    assert_eq!(c.pc, 0x1008);
    c.pc = 0x1000;
    c.x[0] = 8; // bit 3 set -> TBZ not taken
    assert!(matches!(exec(&mut c, 0x3618_0040, &mut m), Step::Next));
}

#[test]
fn adc_sbc_use_carry() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[0] = 10;
    c.x[1] = 3;
    c.flags.c = true;
    exec(&mut c, 0x9A01_0002, &mut m); // adc x2,x0,x1 -> 10+3+1
    assert_eq!(c.x[2], 14);
    c.flags.c = false;
    exec(&mut c, 0xDA01_0002, &mut m); // sbc x2,x0,x1 -> 10-3-1
    assert_eq!(c.x[2], 6);
}

#[test]
fn shl_scalar_and_vector_mov() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = 0xff;
    exec(&mut c, 0x5F74_5421, &mut m); // shl d1,d1,#52
    assert_eq!(c.v[1], 0xff << 52);
    c.v[0] = 0x1234_5678_9abc_def0;
    exec(&mut c, 0x4EA0_1C02, &mut m); // mov v2.16b, v0.16b (orr)
    assert_eq!(c.v[2], c.v[0]);
}

#[test]
fn svc_traps_without_advancing() {
    let (mut c, mut m) = (cpu(), scratch());
    c.pc = 0x1_0004;
    assert!(matches!(
        exec(&mut c, 0xD400_0001, &mut m),
        Step::Syscall { imm: 0 }
    ));
    assert_eq!(c.pc, 0x1_0004);
    c.x[0] = 0;
    c.pc = c.pc.wrapping_add(4);
    assert_eq!(c.pc, 0x1_0008);
}

/// Load a scalar `f64` into `v[n]`'s low 64 bits.
fn setd(c: &mut Aarch64Interp, n: usize, x: f64) {
    c.v[n] = u128::from(x.to_bits());
}
/// Load a scalar `f32` into `v[n]`'s low 32 bits.
fn sets(c: &mut Aarch64Interp, n: usize, x: f32) {
    c.v[n] = u128::from(x.to_bits());
}
fn getd(c: &Aarch64Interp, n: usize) -> f64 {
    f64::from_bits(c.v[n] as u64)
}
fn gets(c: &Aarch64Interp, n: usize) -> f32 {
    f32::from_bits(c.v[n] as u32)
}

#[test]
fn fp_arithmetic_double() {
    let (mut c, mut m) = (cpu(), scratch());
    setd(&mut c, 1, 3.5);
    setd(&mut c, 2, 2.0);
    c.v[0] = u128::MAX; // ensure upper bits get cleared
    exec(&mut c, 0x1E62_2820, &mut m); // fadd d0,d1,d2
    assert_eq!(getd(&c, 0), 5.5);
    assert_eq!(c.v[0] >> 64, 0, "upper bits cleared");
    exec(&mut c, 0x1E62_3820, &mut m); // fsub d0,d1,d2
    assert_eq!(getd(&c, 0), 1.5);
    exec(&mut c, 0x1E62_0820, &mut m); // fmul d0,d1,d2
    assert_eq!(getd(&c, 0), 7.0);
    exec(&mut c, 0x1E62_1820, &mut m); // fdiv d0,d1,d2
    assert_eq!(getd(&c, 0), 1.75);
    exec(&mut c, 0x1E62_4820, &mut m); // fmax d0,d1,d2
    assert_eq!(getd(&c, 0), 3.5);
    exec(&mut c, 0x1E62_5820, &mut m); // fmin d0,d1,d2
    assert_eq!(getd(&c, 0), 2.0);
    exec(&mut c, 0x1E62_8820, &mut m); // fnmul d0,d1,d2 -> -(3.5*2)
    assert_eq!(getd(&c, 0), -7.0);
}

#[test]
fn fp_arithmetic_single() {
    let (mut c, mut m) = (cpu(), scratch());
    sets(&mut c, 1, 1.5);
    sets(&mut c, 2, 4.0);
    exec(&mut c, 0x1E22_2820, &mut m); // fadd s0,s1,s2
    assert_eq!(gets(&c, 0), 5.5);
    exec(&mut c, 0x1E22_0820, &mut m); // fmul s0,s1,s2
    assert_eq!(gets(&c, 0), 6.0);
}

#[test]
fn fp_one_source_ops() {
    let (mut c, mut m) = (cpu(), scratch());
    setd(&mut c, 1, -3.25);
    exec(&mut c, 0x1E60_C020, &mut m); // fabs d0,d1
    assert_eq!(getd(&c, 0), 3.25);
    exec(&mut c, 0x1E61_4020, &mut m); // fneg d0,d1
    assert_eq!(getd(&c, 0), 3.25);
    setd(&mut c, 1, 9.0);
    exec(&mut c, 0x1E61_C020, &mut m); // fsqrt d0,d1
    assert_eq!(getd(&c, 0), 3.0);
    setd(&mut c, 1, 2.7);
    exec(&mut c, 0x1E65_C020, &mut m); // frintz d0,d1 (toward zero)
    assert_eq!(getd(&c, 0), 2.0);
    exec(&mut c, 0x1E65_4020, &mut m); // frintm d0,d1 (floor)
    assert_eq!(getd(&c, 0), 2.0);
    exec(&mut c, 0x1E64_C020, &mut m); // frintp d0,d1 (ceil)
    assert_eq!(getd(&c, 0), 3.0);
    setd(&mut c, 1, 2.5);
    exec(&mut c, 0x1E64_4020, &mut m); // frintn d0,d1 (ties to even -> 2)
    assert_eq!(getd(&c, 0), 2.0);
    exec(&mut c, 0x1E66_4020, &mut m); // frinta d0,d1 (ties away -> 3)
    assert_eq!(getd(&c, 0), 3.0);
}

#[test]
fn fcvt_single_double_roundtrip() {
    let (mut c, mut m) = (cpu(), scratch());
    sets(&mut c, 1, 1.5);
    exec(&mut c, 0x1E22_C020, &mut m); // fcvt d0,s1  (single -> double)
    assert_eq!(getd(&c, 0), 1.5);
    setd(&mut c, 1, 1.5);
    exec(&mut c, 0x1E62_4020, &mut m); // fcvt s0,d1  (double -> single)
    assert_eq!(gets(&c, 0), 1.5);
}

#[test]
fn fmov_immediate() {
    let (mut c, mut m) = (cpu(), scratch());
    exec(&mut c, 0x1E6E_1000, &mut m); // fmov d0,#1.0
    assert_eq!(getd(&c, 0), 1.0);
    exec(&mut c, 0x1E60_1000, &mut m); // fmov d0,#2.0
    assert_eq!(getd(&c, 0), 2.0);
    exec(&mut c, 0x1E2E_1000, &mut m); // fmov s0,#1.0
    assert_eq!(gets(&c, 0), 1.0);
}

#[test]
fn scvtf_fcvtzs_roundtrip_integer() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = (-42i64) as u64;
    exec(&mut c, 0x9E62_0020, &mut m); // scvtf d0,x1
    assert_eq!(getd(&c, 0), -42.0);
    // round-trip back to an integer with FCVTZS
    exec(&mut c, 0x9E78_0000, &mut m); // fcvtzs x0,d0
    assert_eq!(c.x[0] as i64, -42);
    // unsigned conversion round-trip
    c.x[3] = 300;
    exec(&mut c, 0x9E63_0060, &mut m); // ucvtf d0,x3
    assert_eq!(getd(&c, 0), 300.0);
    setd(&mut c, 0, 300.0);
    exec(&mut c, 0x9E79_0000, &mut m); // fcvtzu x0,d0
    assert_eq!(c.x[0], 300);
    // saturation: NaN -> 0, +inf -> i64::MAX
    setd(&mut c, 0, f64::NAN);
    exec(&mut c, 0x9E78_0000, &mut m); // fcvtzs x0,d0
    assert_eq!(c.x[0], 0, "NaN converts to 0");
    setd(&mut c, 0, f64::INFINITY);
    exec(&mut c, 0x9E78_0000, &mut m); // fcvtzs x0,d0
    assert_eq!(c.x[0] as i64, i64::MAX, "+inf saturates");
    // W-form: fcvtzs w0,s1 truncates toward zero
    sets(&mut c, 1, -2.9);
    exec(&mut c, 0x1E38_0020, &mut m); // fcvtzs w0,s1
    assert_eq!(c.x[0] as i32, -2);
}

#[test]
fn fcmp_sets_flags() {
    let (mut c, mut m) = (cpu(), scratch());
    setd(&mut c, 1, 1.0);
    setd(&mut c, 2, 2.0);
    exec(&mut c, 0x1E62_2020, &mut m); // fcmp d1,d2  (1 < 2)
    assert!(
        c.flags.n && !c.flags.z && !c.flags.c && !c.flags.v,
        "less-than"
    );
    setd(&mut c, 2, 1.0);
    exec(&mut c, 0x1E62_2020, &mut m); // fcmp d1,d2  (equal)
    assert!(!c.flags.n && c.flags.z && c.flags.c && !c.flags.v, "equal");
    setd(&mut c, 2, 0.5);
    exec(&mut c, 0x1E62_2020, &mut m); // fcmp d1,d2  (1 > 0.5)
    assert!(
        !c.flags.n && !c.flags.z && c.flags.c && !c.flags.v,
        "greater-than"
    );
    setd(&mut c, 1, f64::NAN);
    exec(&mut c, 0x1E62_2020, &mut m); // fcmp d1,d2  (unordered)
    assert!(
        !c.flags.n && !c.flags.z && c.flags.c && c.flags.v,
        "unordered"
    );
    // compare against #0.0
    setd(&mut c, 1, 0.0);
    exec(&mut c, 0x1E60_2028, &mut m); // fcmp d1,#0.0
    assert!(c.flags.z && c.flags.c, "d1 == 0.0");
}

#[test]
fn fcsel_picks_by_condition() {
    let (mut c, mut m) = (cpu(), scratch());
    setd(&mut c, 1, 11.0);
    setd(&mut c, 2, 22.0);
    c.flags.z = true; // EQ holds
    exec(&mut c, 0x1E62_0C20, &mut m); // fcsel d0,d1,d2,eq
    assert_eq!(getd(&c, 0), 11.0);
    c.flags.z = false; // EQ fails
    exec(&mut c, 0x1E62_0C20, &mut m);
    assert_eq!(getd(&c, 0), 22.0);
}

#[test]
fn fccmp_conditional() {
    let (mut c, mut m) = (cpu(), scratch());
    setd(&mut c, 1, 1.0);
    setd(&mut c, 2, 1.0);
    c.flags.z = true; // EQ holds -> perform the compare (1.0 == 1.0)
    exec(&mut c, 0x1E62_0420, &mut m); // fccmp d1,d2,#0,eq
    assert!(c.flags.z && c.flags.c, "compare taken: equal");
    c.flags = Flags::default();
    c.flags.z = false; // EQ fails -> load nzcv = 0xF (all set)
    exec(&mut c, 0x1E62_042F, &mut m); // fccmp d1,d2,#0xf,eq
    assert!(
        c.flags.n && c.flags.z && c.flags.c && c.flags.v,
        "nzcv loaded"
    );
}

#[test]
fn vector_add_sub_cmeq() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = (5u128 << 64) | 3;
    c.v[2] = (7u128 << 64) | 4;
    exec(&mut c, 0x4EE2_8420, &mut m); // add v0.2d,v1.2d,v2.2d
    assert_eq!(c.v[0], (12u128 << 64) | 7);
    exec(&mut c, 0x6EA2_8420, &mut m); // sub v0.4s,v1.4s,v2.4s
    // low 32: 3-4 = -1 (0xFFFFFFFF); next 32: 0; high 64: 5-7=-2 lane, 0 lane
    assert_eq!(c.v[0] & 0xffff_ffff, 0xffff_ffff);
    c.v[1] = 0x1111_2222;
    c.v[2] = 0x1111_9999;
    exec(&mut c, 0x6EA2_8C20, &mut m); // cmeq v0.4s,v1.4s,v2.4s
    assert_eq!(c.v[0] & 0xffff_ffff, 0, "low lane differs -> 0");
    assert_eq!(
        (c.v[0] >> 32) & 0xffff_ffff,
        0xffff_ffff,
        "high lane equal -> all ones"
    );
}

#[test]
fn sbfx_ubfx_extract_bitfield() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 0x1234_5678_9abc_def0;
    // sbfx x0,x1,#4,#8 -> bits[11:4] = 0xef, sign-extended (top bit set)
    exec(&mut c, 0x9344_2C20, &mut m);
    assert_eq!(c.x[0] as i64, -17);
    // ubfx x0,x1,#4,#8 -> same bits, zero-extended
    exec(&mut c, 0xD344_2C20, &mut m);
    assert_eq!(c.x[0], 0xef);
}

#[test]
fn ccmp_feeds_csel() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 5;
    c.x[3] = 111;
    c.x[4] = 222;
    // ccmp x1,#5,#0,eq with EQ holding -> real compare: 5-5=0 -> Z set
    c.flags.z = true;
    assert!(matches!(exec(&mut c, 0xFA45_0820, &mut m), Step::Next));
    assert!(c.flags.z && c.flags.c, "5 == 5 sets Z and C");
    // csel x0,x3,x4,eq now sees Z set -> picks x3
    assert!(matches!(exec(&mut c, 0x9A84_0060, &mut m), Step::Next));
    assert_eq!(c.x[0], 111);

    // ccmp x1,#5,#0xf,ne with NE failing -> flags loaded from nzcv=0xf
    c.flags = Flags::default();
    c.flags.z = true; // NE fails since Z is set
    assert!(matches!(exec(&mut c, 0xFA45_182F, &mut m), Step::Next));
    assert!(
        c.flags.n && c.flags.z && c.flags.c && c.flags.v,
        "nzcv literal loaded when outer cond fails"
    );
    // csel x0,x3,x4,eq still sees Z set -> picks x3 again
    assert!(matches!(exec(&mut c, 0x9A84_0060, &mut m), Step::Next));
    assert_eq!(c.x[0], 111);
    // flip Z off directly and re-run csel -> now picks x4
    c.flags.z = false;
    assert!(matches!(exec(&mut c, 0x9A84_0060, &mut m), Step::Next));
    assert_eq!(c.x[0], 222);
}

#[test]
fn rev_rbit_clz_ops() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 0x1122_3344_5566_7788;
    exec(&mut c, 0xDAC0_0C20, &mut m); // rev x0,x1
    assert_eq!(c.x[0], 0x8877_6655_4433_2211);
    exec(&mut c, 0xDAC0_0020, &mut m); // rbit x0,x1
    assert_eq!(c.x[0], 0x11ee_66aa_22cc_4488);
    exec(&mut c, 0xDAC0_1020, &mut m); // clz x0,x1
    assert_eq!(c.x[0], 3);
}

#[test]
fn ldr_literal_and_ldpsw() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    c.pc = base;
    m.write(base + 16, &0x1122_3344_5566_7788u64.to_le_bytes())
        .unwrap();
    // ldr x2, .+16  (imm19=4 -> byte offset 16)
    assert!(matches!(exec(&mut c, 0x5800_0082, &mut m), Step::Next));
    assert_eq!(c.x[2], 0x1122_3344_5566_7788);

    // ldpsw x0,x1,[x2]: two consecutive words, first sign-extended
    c.x[2] = base + 0x100;
    m.write(base + 0x100, &(-1i32).to_le_bytes()).unwrap();
    m.write(base + 0x104, &5i32.to_le_bytes()).unwrap();
    assert!(matches!(exec(&mut c, 0x6940_0440, &mut m), Step::Next));
    assert_eq!(c.x[0] as i64, -1, "LDPSW sign-extends the first word");
    assert_eq!(c.x[1], 5);
}

#[test]
fn neon_dup_umov_roundtrip() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 0xDEAD_BEEF;
    exec(&mut c, 0x4E04_0C20, &mut m); // dup v0.4s, w1
    let expect = (0xDEAD_BEEFu128 << 96)
        | (0xDEAD_BEEFu128 << 64)
        | (0xDEAD_BEEFu128 << 32)
        | 0xDEAD_BEEFu128;
    assert_eq!(c.v[0], expect);
    exec(&mut c, 0x0E0C_3C00, &mut m); // umov w0, v0.s[1]
    assert_eq!(c.x[0], 0xDEAD_BEEF);
}

#[test]
fn neon_dup_element_and_smov() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = 0x8442_0201;
    exec(&mut c, 0x0E07_0420, &mut m); // dup v0.8b, v1.b[3]  (byte 3 = 0x84)
    assert_eq!(c.v[0], 0x8484_8484_8484_8484);
    exec(&mut c, 0x4E07_2C20, &mut m); // smov x0, v1.b[3]  (sign-extend 0x84)
    assert_eq!(c.x[0] as i64, -124);
}

#[test]
fn neon_vector_compares() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = 0x0000_0000_0000_000A_FFFF_FFFD_0000_0005u128;
    c.v[2] = 0x0000_0001_0000_000A_FFFF_FFFD_0000_0003u128;
    exec(&mut c, 0x4EA2_3420, &mut m); // cmgt v0.4s,v1.4s,v2.4s
    assert_eq!(c.v[0], 0xffff_ffffu128);
    exec(&mut c, 0x4EA2_3C20, &mut m); // cmge v0.4s,v1.4s,v2.4s
    assert_eq!(c.v[0], 0xffff_ffff_ffff_ffff_ffff_ffffu128);
    exec(&mut c, 0x6EA2_3420, &mut m); // cmhi v0.4s,v1.4s,v2.4s
    assert_eq!(c.v[0], 0xffff_ffffu128);
    exec(&mut c, 0x6EA2_3C20, &mut m); // cmhs v0.4s,v1.4s,v2.4s
    assert_eq!(c.v[0], 0xffff_ffff_ffff_ffff_ffff_ffffu128);
}

#[test]
fn neon_sshl_ushl_signed_shift_amount() {
    let (mut c, mut m) = (cpu(), scratch());
    // lanes: [1, 0x8000_0000, 0x1000_0000, 0xFFFF_FFFF]
    c.v[1] = 0xFFFF_FFFF_1000_0000_8000_0000_0000_0001u128;
    // shift amounts (low byte, signed): [4, -4, 31, -1]
    c.v[2] = 0xFFFF_FFFF_0000_001F_FFFF_FFFC_0000_0004u128;
    exec(&mut c, 0x4EA2_4420, &mut m); // sshl v0.4s,v1.4s,v2.4s
    assert_eq!(c.v[0], 0xFFFF_FFFF_0000_0000_F800_0000_0000_0010u128);
    exec(&mut c, 0x6EA2_4420, &mut m); // ushl v0.4s,v1.4s,v2.4s
    assert_eq!(c.v[0], 0x7FFF_FFFF_0000_0000_0800_0000_0000_0010u128);
}

#[test]
fn neon_cnt_rbit() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[0] = u128::from_le_bytes([
        0x00, 0x01, 0x03, 0xff, 0x80, 0x0f, 0xf0, 0x55, 1, 1, 1, 1, 1, 1, 1, 1,
    ]);
    // cnt v1.8b, v0.8b ; addv b2, v1.8b  (popcount, as nginx uses it)
    exec(&mut c, 0x0E20_5801, &mut m);
    assert_eq!(
        c.v[1],
        u128::from(u64::from_le_bytes([0, 1, 2, 8, 1, 4, 4, 4]))
    );
    exec(&mut c, 0x0E31_B822, &mut m);
    assert_eq!(c.v[2], 24);
    exec(&mut c, 0x4E20_5803, &mut m); // cnt v3.16b, v0.16b
    assert_eq!(c.v[3] >> 64, u128::from(u64::from_le_bytes([1; 8])));
    exec(&mut c, 0x2E60_5804, &mut m); // rbit v4.8b, v0.8b
    assert_eq!(
        c.v[4],
        u128::from(u64::from_le_bytes([
            0x00, 0x80, 0xc0, 0xff, 0x01, 0xf0, 0x0f, 0xaa
        ]))
    );
}

#[test]
fn simd_compare_zero_and_fp_int_conversions() {
    let (mut c, mut m) = (cpu(), scratch());
    // cmeq d0, d0, #0 (scalar) on zero and nonzero
    c.v[0] = 0;
    exec(&mut c, 0x5EE0_9800, &mut m);
    assert_eq!(c.v[0], u128::from(u64::MAX));
    exec(&mut c, 0x5EE0_9800, &mut m);
    assert_eq!(c.v[0], 0);
    // cmlt v1.4s, v2.4s, #0
    c.v[2] = u128::from_le_bytes([
        1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0x80,
    ]);
    exec(&mut c, 0x4EA0_A841, &mut m);
    assert_eq!(c.v[1], 0xffff_ffff_0000_0000_ffff_ffff_0000_0000);
    // scvtf d0, d0 ; ucvtf d1, d1
    c.v[0] = u128::from((-3i64) as u64);
    exec(&mut c, 0x5E61_D800, &mut m);
    assert_eq!(f64::from_bits(c.v[0] as u64), -3.0);
    c.v[1] = u128::from(u64::MAX);
    exec(&mut c, 0x7E61_D821, &mut m);
    assert_eq!(f64::from_bits(c.v[1] as u64), 18_446_744_073_709_551_615.0);
    // fcvtzs d2, d2 (toward zero) ; fcvtas x0, d0 (ties away)
    c.v[2] = u128::from((-2.7f64).to_bits());
    exec(&mut c, 0x5EE1_B842, &mut m);
    assert_eq!(c.v[2] as u64 as i64, -2);
    c.v[0] = u128::from(2.5f64.to_bits());
    exec(&mut c, 0x9E64_0000, &mut m);
    assert_eq!(c.x[0], 3);
    // fcvtms x0, d0 (floor) ; fcvtns x0, d0 (ties to even)
    c.v[0] = u128::from((-2.5f64).to_bits());
    exec(&mut c, 0x9E70_0000, &mut m);
    assert_eq!(c.x[0] as i64, -3);
    exec(&mut c, 0x9E60_0000, &mut m);
    assert_eq!(c.x[0] as i64, -2);
    // scvtf d0, w0, #2 ; fcvtzs w0, d0, #2  (fixed point, 2 fraction bits)
    c.x[0] = 10;
    exec(&mut c, 0x1E42_F800, &mut m);
    assert_eq!(f64::from_bits(c.v[0] as u64), 2.5);
    c.v[0] = u128::from((-1.3f64).to_bits());
    exec(&mut c, 0x1E58_F800, &mut m);
    assert_eq!(c.x[0], u64::from((-5i32) as u32));
    // frintx / frinti d0, d0 use FPCR.RMode (default: nearest even)
    c.v[0] = u128::from(2.5f64.to_bits());
    exec(&mut c, 0x1E67_4000, &mut m);
    assert_eq!(f64::from_bits(c.v[0] as u64), 2.0);
    c.v[0] = u128::from(2.5f64.to_bits());
    c.fpcr = 1 << 22; // round toward +inf
    exec(&mut c, 0x1E67_C000, &mut m);
    assert_eq!(f64::from_bits(c.v[0] as u64), 3.0);
}

#[test]
fn neon_not_addv_uaddlv() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = 0x1234_5678_9ABC_DEF0_1122_3344_5566_7788u128;
    exec(&mut c, 0x6E20_5820, &mut m); // not v0.16b, v1.16b (mvn)
    assert_eq!(c.v[0], !c.v[1]);

    // bytes 1..=16 (little-endian lane order)
    c.v[1] = 0x100F_0E0D_0C0B_0A09_0807_0605_0403_0201u128;
    exec(&mut c, 0x4E31_B820, &mut m); // addv b0, v1.16b
    assert_eq!(c.v[0], 136);
    exec(&mut c, 0x6E30_3820, &mut m); // uaddlv h0, v1.16b
    assert_eq!(c.v[0], 136);
}

#[test]
fn neon_ld1_st1_multiple_structures() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    c.x[1] = base + 0x40;
    c.v[0] = 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00u128;
    // st1 {v0.16b},[x1]
    assert!(matches!(exec(&mut c, 0x4C00_7020, &mut m), Step::Next));
    // ld1 {v0.16b},[x1],#16 (post-index, clobber v0 first)
    c.v[0] = 0;
    assert!(matches!(exec(&mut c, 0x4CDF_7020, &mut m), Step::Next));
    assert_eq!(c.v[0], 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00u128);
    assert_eq!(c.x[1], base + 0x50, "post-index advanced by 16 bytes");
}

#[test]
fn neon_ld1_st1_two_registers() {
    // The 2-register form (`{v0.16b, v1.16b}`) aarch64 memcpy uses — the
    // gap that stopped apk on aarch64. Store the pair, reload it, and
    // check the post-index advances by 2 * 16 bytes.
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    c.x[2] = base + 0x40;
    c.v[0] = 0x0101_0101_0101_0101_0101_0101_0101_0101u128;
    c.v[1] = 0x0202_0202_0202_0202_0202_0202_0202_0202u128;
    // st1 {v0.16b, v1.16b}, [x2]   (opcode 0b1010)
    assert!(matches!(exec(&mut c, 0x4C00_A040, &mut m), Step::Next));
    c.v[0] = 0;
    c.v[1] = 0;
    // ld1 {v0.16b, v1.16b}, [x2], #32  (post-index by the 2-reg total)
    assert!(matches!(exec(&mut c, 0x4CDF_A040, &mut m), Step::Next));
    assert_eq!(c.v[0], 0x0101_0101_0101_0101_0101_0101_0101_0101u128);
    assert_eq!(c.v[1], 0x0202_0202_0202_0202_0202_0202_0202_0202u128);
    assert_eq!(c.x[2], base + 0x60, "post-index advanced by 2*16 bytes");
}

/// Coverage scan: execute every instruction word listed in
/// `NIXVM_SCAN_WORDS` (lines of `<hex word> <mnemonic …>`, e.g. from
#[test]
fn neon_dup_element_scalar() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[5] = (0xDEAD_BEEF_0000_0001u128 << 64) | 7;
    c.v[30] = u128::MAX;
    exec(&mut c, 0x5e18_04be, &mut m); // mov d30, v5.d[1]
    assert_eq!(c.v[30], 0xDEAD_BEEF_0000_0001);
}

#[test]
fn simd_ldst_register_offset() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    c.x[1] = base;
    c.x[3] = 0x40;
    c.v[0] = 0x0011_2233_4455_6677_8899_AABB_CCDD_EEFFu128;
    assert!(matches!(exec(&mut c, 0x3ca3_6820, &mut m), Step::Next)); // str q0,[x1,x3]
    c.x[2] = base;
    c.x[4] = 4; // lsl #4 -> +0x40
    assert!(matches!(exec(&mut c, 0x3ce4_7841, &mut m), Step::Next)); // ldr q1,[x2,x4,lsl #4]
    assert_eq!(c.v[1], c.v[0]);
    c.x[5] = base + 0x48;
    c.x[6] = u64::from((-1i32) as u32); // sxtw #3 -> -8
    assert!(matches!(exec(&mut c, 0xfc66_d8a3, &mut m), Step::Next)); // ldr d3,[x5,w6,sxtw #3]
    assert_eq!(c.v[3], 0x8899_AABB_CCDD_EEFF);
    c.x[11] = base + 0x80;
    c.x[0] = 1;
    c.v[2] = 0x5a;
    assert!(matches!(exec(&mut c, 0x3c20_6962, &mut m), Step::Next)); // str b2,[x11,x0]
    let mut b = [0u8; 1];
    m.read(base + 0x81, &mut b).unwrap();
    assert_eq!(b[0], 0x5a);
}

#[test]
fn neon_ins_element() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = (0xAAAA_AAAA_AAAA_AAAAu128 << 64) | 0x1111;
    c.v[2] = 0x2222;
    exec(&mut c, 0x6e08_4422, &mut m); // mov v2.d[0], v1.d[1]
    assert_eq!(c.v[2], 0xAAAA_AAAA_AAAA_AAAA);
    c.v[0] = 0x0123_4567_89AB_CDEF;
    exec(&mut c, 0x6e18_0401, &mut m); // mov v1.d[1], v0.d[0]
    assert_eq!(c.v[1], (0x0123_4567_89AB_CDEFu128 << 64) | 0x1111);
    c.v[3] = 0;
    c.v[4] = 0x5555_5555u128 << 32;
    exec(&mut c, 0x6e1c_2483, &mut m); // mov v3.s[3], v4.s[1]
    assert_eq!(c.v[3], 0x5555_5555u128 << 96);
    c.v[5] = 0;
    c.v[6] = 0x7f;
    exec(&mut c, 0x6e1f_04c5, &mut m); // mov v5.b[15], v6.b[0]
    assert_eq!(c.v[5], 0x7fu128 << 120);
    c.v[7] = u128::MAX;
    c.v[8] = 0x1234u128 << 112;
    exec(&mut c, 0x6e0a_7507, &mut m); // mov v7.h[2], v8.h[7]
    assert_eq!(c.v[7], !(0xffffu128 << 32) | (0x1234u128 << 32));
}

#[test]
fn neon_pmull_carryless_multiply() {
    let (mut c, mut m) = (cpu(), scratch());
    // 64x64: x^63 * x^63 = x^126, and (x+1)^2 = x^2+1 (no carries).
    c.v[20] = (3u128 << 64) | (1u128 << 63);
    exec(&mut c, 0x0ef4_e280, &mut m); // pmull v0.1q, v20.1d, v20.1d
    assert_eq!(c.v[0], 1u128 << 126);
    exec(&mut c, 0x4ef4_e282, &mut m); // pmull2 v2.1q, v20.2d, v20.2d
    assert_eq!(c.v[2], 5);
    // A GHASH-sized check against a reference carry-less multiply.
    let (a, b) = (0x8765_4321_0fed_cba9u64, 0xdead_beef_cafe_f00du64);
    let mut want = 0u128;
    for i in 0..64 {
        if (b >> i) & 1 == 1 {
            want ^= u128::from(a) << i;
        }
    }
    c.v[20] = u128::from(a);
    c.v[21] = u128::from(b);
    exec(&mut c, 0x0ef5_e280, &mut m); // pmull v0.1q, v20.1d, v21.1d
    assert_eq!(c.v[0], want);
    // 8x8 lanes: 0x03*0x03 = 0x05, 0xff*0x02 = 0x1fe.
    c.v[2] = 0x0000_0000_0000_ff03u128 | (0x0000_0000_0000_0003u128 << 64);
    c.v[3] = 0x0000_0000_0000_0203u128 | (0x0000_0000_0000_0003u128 << 64);
    exec(&mut c, 0x0e23_e041, &mut m); // pmull v1.8h, v2.8b, v3.8b
    assert_eq!(c.v[1], 0x01fe_0005u128);
    exec(&mut c, 0x4e23_e041, &mut m); // pmull2 v1.8h, v2.16b, v3.16b
    assert_eq!(c.v[1], 0x0005u128);
}

#[test]
fn neon_single_structure_lanes_and_replicate() {
    // `ld1 {v1.s}[0],[x0]` stopped apk's TLS on aarch64 ("Illegal
    // instruction"). Encodings from clang; memory holds bytes 0x10.. at x0.
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let data: Vec<u8> = (0x10..0x30).collect();
    m.write(base, &data).unwrap();
    let mut c = cpu();
    let ones = u128::MAX;

    // ld1 {v1.s}[0],[x0]: lane 0 loaded, lanes 1..3 kept.
    c.x[0] = base;
    c.v[1] = ones;
    assert!(matches!(exec(&mut c, 0x0d40_8001, &mut m), Step::Next));
    assert_eq!(c.v[1], (ones << 32) | 0x1312_1110);
    // ld1 {v1.s}[3],[x0],#4: lane 3, post-index by 4.
    assert!(matches!(exec(&mut c, 0x4ddf_9001, &mut m), Step::Next));
    assert_eq!(c.v[1] >> 96, 0x1312_1110);
    assert_eq!(c.x[0], base + 4);
    // ld1 {v3.b}[9],[x0],x4: byte lane 9, post-index by register.
    c.x[4] = 3;
    c.v[3] = 0;
    assert!(matches!(exec(&mut c, 0x4dc4_0403, &mut m), Step::Next));
    assert_eq!(c.v[3], 0x14u128 << 72);
    assert_eq!(c.x[0], base + 7);
    // ld1 {v4.d}[1],[x0]: 64-bit lane 1.
    c.x[0] = base;
    c.v[4] = 0xAAAA;
    assert!(matches!(exec(&mut c, 0x4d40_8404, &mut m), Step::Next));
    assert_eq!(c.v[4], (0x1716_1514_1312_1110u128 << 64) | 0xAAAA);
    // st1 {v2.h}[5],[x1]: stores halfword lane 5 only.
    c.x[1] = base + 0x100;
    c.v[2] = 0xBEEFu128 << 80;
    assert!(matches!(exec(&mut c, 0x4d00_4822, &mut m), Step::Next));
    let mut out = [0u8; 4];
    m.read(base + 0x100, &mut out).unwrap();
    assert_eq!(out, [0xEF, 0xBE, 0, 0]);
    // ld1r {v5.4s},[x0]: replicate across all four lanes.
    assert!(matches!(exec(&mut c, 0x4d40_c805, &mut m), Step::Next));
    assert_eq!(c.v[5], 0x1312_1110_1312_1110_1312_1110_1312_1110u128);
    // ld1r {v6.8b},[x0],#1: 64-bit replicate zeroes the upper half.
    c.v[6] = ones;
    assert!(matches!(exec(&mut c, 0x0ddf_c006, &mut m), Step::Next));
    assert_eq!(c.v[6], 0x1010_1010_1010_1010u128);
    assert_eq!(c.x[0], base + 1);
    // ld2 {v7.s,v8.s}[1],[x0]: consecutive elements to consecutive regs.
    c.x[0] = base;
    c.v[7] = 0;
    c.v[8] = 0;
    assert!(matches!(exec(&mut c, 0x0d60_9007, &mut m), Step::Next));
    assert_eq!(c.v[7], 0x1312_1110u128 << 32);
    assert_eq!(c.v[8], 0x1716_1514u128 << 32);
    // st2 {v7.s,v8.s}[1],[x1],#8: writes both lanes back, post-index 8.
    c.x[1] = base + 0x200;
    assert!(matches!(exec(&mut c, 0x0dbf_9027, &mut m), Step::Next));
    let mut out = [0u8; 8];
    m.read(base + 0x200, &mut out).unwrap();
    assert_eq!(out, [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]);
    assert_eq!(c.x[1], base + 0x208);
    // ld4r {v10-v13.16b},[x0]: four bytes, each replicated into its reg.
    assert!(matches!(exec(&mut c, 0x4d60_e00a, &mut m), Step::Next));
    for (i, b) in [0x10u8, 0x11, 0x12, 0x13].iter().enumerate() {
        assert_eq!(c.v[10 + i], u128::from_le_bytes([*b; 16]));
    }
}

/// Pack four `f32` lanes into a 128-bit vector register value (lane 0 low).
fn quad_f32(a: f32, b: f32, c: f32, d: f32) -> u128 {
    (u128::from(d.to_bits()) << 96)
        | (u128::from(c.to_bits()) << 64)
        | (u128::from(b.to_bits()) << 32)
        | u128::from(a.to_bits())
}
/// Pack four 32-bit lanes into a 128-bit vector register value.
fn quad_u32(a: u32, b: u32, c: u32, d: u32) -> u128 {
    (u128::from(d) << 96) | (u128::from(c) << 64) | (u128::from(b) << 32) | u128::from(a)
}
/// Pack four 16-bit lanes into the low 64 bits of a vector register value.
fn quad_u16(a: u16, b: u16, c: u16, d: u16) -> u128 {
    (u128::from(d) << 48) | (u128::from(c) << 32) | (u128::from(b) << 16) | u128::from(a)
}

#[test]
fn fmadd_fmsub_fnmadd_fnmsub() {
    let (mut c, mut m) = (cpu(), scratch());
    sets(&mut c, 1, 2.0);
    sets(&mut c, 2, 3.0);
    sets(&mut c, 3, 1.0);
    exec(&mut c, 0x1F02_0C20, &mut m); // fmadd s0,s1,s2,s3 -> 1.0 + 2.0*3.0
    assert_eq!(gets(&c, 0), 7.0);

    setd(&mut c, 1, 2.0);
    setd(&mut c, 2, 3.0);
    setd(&mut c, 3, 1.0);
    exec(&mut c, 0x1F42_8C20, &mut m); // fmsub d0,d1,d2,d3 -> 1.0 - 2.0*3.0
    assert_eq!(getd(&c, 0), -5.0);
    exec(&mut c, 0x1F62_0C20, &mut m); // fnmadd d0,d1,d2,d3 -> -1.0 - 2.0*3.0
    assert_eq!(getd(&c, 0), -7.0);
    exec(&mut c, 0x1F62_8C20, &mut m); // fnmsub d0,d1,d2,d3 -> 2.0*3.0 - 1.0
    assert_eq!(getd(&c, 0), 5.0);
}

#[test]
fn fcvt_half_precision_roundtrip() {
    let (mut c, mut m) = (cpu(), scratch());
    sets(&mut c, 1, 1.5);
    exec(&mut c, 0x1E23_C020, &mut m); // fcvt h0,s1  (single -> half)
    assert_eq!(c.v[0] as u16, 0x3E00, "1.5 as f16");
    c.v[1] = c.v[0]; // fcvt s0,h1 reads h1, so move the half result there first
    exec(&mut c, 0x1EE2_4020, &mut m); // fcvt s0,h1  (half -> single)
    assert_eq!(gets(&c, 0), 1.5);

    setd(&mut c, 1, 0.5);
    exec(&mut c, 0x1E63_C020, &mut m); // fcvt h0,d1  (double -> half)
    assert_eq!(c.v[0] as u16, 0x3800, "0.5 as f16");
    c.v[1] = c.v[0];
    exec(&mut c, 0x1EE2_C020, &mut m); // fcvt d0,h1  (half -> double)
    assert_eq!(getd(&c, 0), 0.5);
}

#[test]
fn neon_fp_vector_arithmetic_4s() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_f32(1.0, 2.0, 3.0, 4.0);
    c.v[2] = quad_f32(1.0, 1.0, 1.0, 2.0);
    exec(&mut c, 0x4E22_D420, &mut m); // fadd v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_f32(2.0, 3.0, 4.0, 6.0));
    exec(&mut c, 0x6E22_DC20, &mut m); // fmul v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_f32(1.0, 2.0, 3.0, 8.0));

    c.v[0] = quad_f32(10.0, 10.0, 10.0, 10.0);
    exec(&mut c, 0x4E22_CC20, &mut m); // fmla v0.4s, v1.4s, v2.4s  (v0 += v1*v2)
    assert_eq!(c.v[0], quad_f32(11.0, 12.0, 13.0, 18.0));

    c.v[1] = quad_f32(-1.0, -2.0, 3.0, -4.0);
    exec(&mut c, 0x4EA0_F820, &mut m); // fabs v0.4s, v1.4s
    assert_eq!(c.v[0], quad_f32(1.0, 2.0, 3.0, 4.0));

    c.v[1] = quad_f32(4.0, 9.0, 16.0, 25.0);
    exec(&mut c, 0x6EA1_F820, &mut m); // fsqrt v0.4s, v1.4s
    assert_eq!(c.v[0], quad_f32(2.0, 3.0, 4.0, 5.0));
}

#[test]
fn neon_integer_mul_mla_abs_neg_minmax() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32(2, 3, 4, 5);
    c.v[2] = quad_u32(10, 10, 10, 10);
    exec(&mut c, 0x4EA2_9C20, &mut m); // mul v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(20, 30, 40, 50));

    c.v[0] = quad_u32(1, 1, 1, 1);
    exec(&mut c, 0x4EA2_9420, &mut m); // mla v0.4s, v1.4s, v2.4s  (v0 += v1*v2)
    assert_eq!(c.v[0], quad_u32(21, 31, 41, 51));

    c.v[1] = quad_u32((-1i32) as u32, (-2i32) as u32, 3, (-4i32) as u32);
    exec(&mut c, 0x4EA0_B820, &mut m); // abs v0.4s, v1.4s
    assert_eq!(c.v[0], quad_u32(1, 2, 3, 4));
    exec(&mut c, 0x6EA0_B820, &mut m); // neg v0.4s, v1.4s  (v1 is still [-1,-2,3,-4])
    assert_eq!(c.v[0], quad_u32(1, 2, (-3i32) as u32, 4));

    c.v[1] = quad_u32(5, 5, (-1i32) as u32, 100);
    c.v[2] = quad_u32(3, 3, 1, 200);
    exec(&mut c, 0x4EA2_6420, &mut m); // smax v0.4s, v1.4s, v2.4s (signed: -1 < 1)
    assert_eq!(c.v[0], quad_u32(5, 5, 1, 200));
    exec(&mut c, 0x6EA2_6C20, &mut m); // umin v0.4s, v1.4s, v2.4s (unsigned: -1 is huge)
    assert_eq!(c.v[0], quad_u32(3, 3, 1, 100));
}

#[test]
fn neon_saddl_uaddl_widening_add() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u16(1, 2, 3, 0xFFFF); // last lane is -1 as i16
    c.v[2] = quad_u16(10, 20, 30, 1);
    exec(&mut c, 0x0E62_0020, &mut m); // saddl v0.4s, v1.4h, v2.4h
    assert_eq!(c.v[0], quad_u32(11, 22, 33, 0), "signed: -1 + 1 == 0");
    exec(&mut c, 0x2E62_0020, &mut m); // uaddl v0.4s, v1.4h, v2.4h
    assert_eq!(
        c.v[0],
        quad_u32(11, 22, 33, 0x1_0000),
        "unsigned: 0xFFFF + 1"
    );
}

#[test]
fn fpcr_fpsr_read_zero() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[0] = 0xdead;
    exec(&mut c, 0xD53B_4400, &mut m); // mrs x0, fpcr
    assert_eq!(c.x[0], 0, "FPCR reads 0");
    exec(&mut c, 0xD51B_4400, &mut m); // msr fpcr, x0  (ignored, no panic)
}

// The expected values in the NEON/CRC tests below were cross-checked
// against native execution of the same instructions on aarch64 hardware
// (Apple Silicon, via inline asm), not just hand-derived from the ARM
// ARM pseudocode — see the interp NEON-widening task notes.

#[test]
fn tbl_tbx_and_ext() {
    let (mut c, mut m) = (cpu(), scratch());
    // tbl v0.8b, {v1.16b}, v2.8b: 1-register table lookup; indices past
    // the 16-byte table (16, 255, ...) read as 0, and the 8B form zeroes
    // the upper 64 bits of Vd.
    c.v[1] = u128::from_le_bytes([
        100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115,
    ]);
    c.v[2] = u128::from_le_bytes([0, 5, 15, 16, 255, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    exec(&mut c, 0x0E02_0020, &mut m);
    assert_eq!(
        c.v[0].to_le_bytes(),
        [100, 105, 115, 0, 0, 103, 100, 100, 0, 0, 0, 0, 0, 0, 0, 0]
    );

    // tbx v0.8b, {v1.16b}, v2.8b: same indices, but out-of-range leaves
    // the destination byte unchanged instead of zeroing it.
    c.v[0] = u128::from_le_bytes([9, 9, 9, 9, 9, 9, 9, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
    exec(&mut c, 0x0E02_1020, &mut m);
    assert_eq!(
        c.v[0].to_le_bytes(),
        [100, 105, 115, 9, 9, 103, 100, 100, 0, 0, 0, 0, 0, 0, 0, 0]
    );

    // ext v0.16b, v1.16b, v2.16b, #4: 16 bytes of Vn:Vm starting at 4.
    c.v[1] = u128::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    c.v[2] = u128::from_le_bytes([
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    ]);
    exec(&mut c, 0x6E02_2020, &mut m);
    assert_eq!(
        c.v[0].to_le_bytes(),
        [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
    );
}

#[test]
fn zip_uzp_trn_permute() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32(0x10, 0x11, 0x12, 0x13);
    c.v[2] = quad_u32(0x20, 0x21, 0x22, 0x23);
    exec(&mut c, 0x4E82_3820, &mut m); // zip1 v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x10, 0x20, 0x11, 0x21));
    exec(&mut c, 0x4E82_7820, &mut m); // zip2 v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x12, 0x22, 0x13, 0x23));
    exec(&mut c, 0x4E82_1820, &mut m); // uzp1 v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x10, 0x12, 0x20, 0x22));
    exec(&mut c, 0x4E82_5820, &mut m); // uzp2 v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x11, 0x13, 0x21, 0x23));
    exec(&mut c, 0x4E82_2820, &mut m); // trn1 v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x10, 0x20, 0x12, 0x22));
    exec(&mut c, 0x4E82_6820, &mut m); // trn2 v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x11, 0x21, 0x13, 0x23));
}

#[test]
fn rev64_rev32_rev16_vector() {
    let (mut c, mut m) = (cpu(), scratch());
    let bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
    c.v[1] = u128::from_le_bytes(bytes);
    exec(&mut c, 0x4EA0_0820, &mut m); // rev64 v0.4s, v1.4s
    assert_eq!(
        c.v[0].to_le_bytes(),
        [4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11]
    );
    exec(&mut c, 0x6E60_0820, &mut m); // rev32 v0.8h, v1.8h
    assert_eq!(
        c.v[0].to_le_bytes(),
        [2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13]
    );
    exec(&mut c, 0x4E20_1820, &mut m); // rev16 v0.16b, v1.16b
    assert_eq!(
        c.v[0].to_le_bytes(),
        [1, 0, 3, 2, 5, 4, 7, 6, 9, 8, 11, 10, 13, 12, 15, 14]
    );
}

#[test]
fn xtn_sqxtn_uqxtn_sqxtun_narrow() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32(0x0001_FFFF, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF);
    exec(&mut c, 0x0E61_2820, &mut m); // xtn v0.4h, v1.4s: plain truncation.
    assert_eq!(c.v[0], quad_u16(0xFFFF, 0xFFFF, 0x0000, 0xFFFF));
    exec(&mut c, 0x0E61_4820, &mut m); // sqxtn v0.4h, v1.4s: signed-saturate.
    assert_eq!(c.v[0], quad_u16(0x7FFF, 0x7FFF, 0x8000, 0xFFFF));
    exec(&mut c, 0x2E61_4820, &mut m); // uqxtn v0.4h, v1.4s: unsigned-saturate.
    assert_eq!(c.v[0], quad_u16(0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF));
    exec(&mut c, 0x2E61_2820, &mut m); // sqxtun v0.4h, v1.4s: signed->unsigned saturate.
    assert_eq!(c.v[0], quad_u16(0xFFFF, 0xFFFF, 0x0000, 0x0000));
}

#[test]
fn addhn_uaddw_saddw_wide() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32(0xFFFF_FFFF, 0x0001_0000, 0x8000_0000, 1);
    c.v[2] = quad_u32(1, 0x0000_FFFF, 0x8000_0000, 1);
    exec(&mut c, 0x0E62_4020, &mut m); // addhn v0.4h, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u16(0, 1, 0, 0));

    c.v[1] = quad_u32(1, 2, 3, 4);
    c.v[2] = quad_u16(0xFFFF, 1, 2, 3);
    exec(&mut c, 0x2E62_1020, &mut m); // uaddw v0.4s, v1.4s, v2.4h
    assert_eq!(c.v[0], quad_u32(0x1_0000, 3, 5, 7));
    exec(&mut c, 0x0E62_1020, &mut m); // saddw v0.4s, v1.4s, v2.4h
    assert_eq!(c.v[0], quad_u32(0, 3, 5, 7));
}

#[test]
fn sqadd_uqadd_sqsub_uqsub_saturate() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32(0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 5);
    c.v[2] = quad_u32(1, 0xFFFF_FFFF, 1, 3);
    exec(&mut c, 0x4EA2_0C20, &mut m); // sqadd v0.4s, v1.4s, v2.4s
    assert_eq!(
        c.v[0],
        quad_u32(0x7FFF_FFFF, 0x8000_0000, 0, 8),
        "SQADD clamps at INT32_MAX/INT32_MIN instead of wrapping"
    );
    exec(&mut c, 0x6EA2_0C20, &mut m); // uqadd v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x8000_0000, 0xFFFF_FFFF, 0xFFFF_FFFF, 8));
    exec(&mut c, 0x4EA2_2C20, &mut m); // sqsub v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x7FFF_FFFE, 0x8000_0001, 0xFFFF_FFFE, 2));
    exec(&mut c, 0x6EA2_2C20, &mut m); // uqsub v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(0x7FFF_FFFE, 0, 0xFFFF_FFFE, 2));
}

#[test]
fn sqshl_uqshl_sqrshl_uqrshl_register() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32(1, 0x4000_0000, 0xFFFF_FFFF, 0x8000_0000);
    // Shift amounts (low signed byte of each Vm lane): 4, 2, -1, -4.
    c.v[2] = quad_u32(4, 2, 0xFFFF_FFFF, 0xFFFF_FFFC);
    exec(&mut c, 0x4EA2_4C20, &mut m); // sqshl v0.4s, v1.4s, v2.4s
    assert_eq!(
        c.v[0],
        quad_u32(0x10, 0x7FFF_FFFF, 0xFFFF_FFFF, 0xF800_0000)
    );
    exec(&mut c, 0x6EA2_4C20, &mut m); // uqshl v0.4s, v1.4s, v2.4s
    assert_eq!(
        c.v[0],
        quad_u32(0x10, 0xFFFF_FFFF, 0x7FFF_FFFF, 0x0800_0000)
    );
    exec(&mut c, 0x4EA2_5C20, &mut m); // sqrshl v0.4s, v1.4s, v2.4s (rounding right shift)
    assert_eq!(c.v[0], quad_u32(0x10, 0x7FFF_FFFF, 0, 0xF800_0000));
    exec(&mut c, 0x6EA2_5C20, &mut m); // uqrshl v0.4s, v1.4s, v2.4s
    assert_eq!(
        c.v[0],
        quad_u32(0x10, 0xFFFF_FFFF, 0x8000_0000, 0x0800_0000)
    );
}

#[test]
fn suqadd_usqadd_saturating_accumulate() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[0] = quad_u32(5, (-5i32) as u32, 0x7FFF_FFFF, (-2_000_000_000i32) as u32);
    c.v[1] = quad_u32(10, 3, 10, 0xFFFF_FFFF);
    exec(&mut c, 0x4EA0_3820, &mut m); // suqadd v0.4s, v1.4s (signed acc + unsigned addend)
    assert_eq!(
        c.v[0],
        quad_u32(15, (-2i32) as u32, 0x7FFF_FFFF, 0x7FFF_FFFF)
    );

    c.v[0] = quad_u32(5, 3, 0xFFFF_FFF0, 0);
    c.v[1] = quad_u32(10, (-5i32) as u32, 10, (-1i32) as u32);
    exec(&mut c, 0x6EA0_3820, &mut m); // usqadd v0.4s, v1.4s (unsigned acc + signed addend)
    assert_eq!(c.v[0], quad_u32(15, 0, 0xFFFF_FFFA, 0));
}

#[test]
fn addp_smaxp_sminp_umaxp_uminp_pairwise() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32(1, 2, 3, 4);
    c.v[2] = quad_u32(10, 20, 30, 40);
    exec(&mut c, 0x4EA2_BC20, &mut m); // addp v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(3, 7, 30, 70));
    exec(&mut c, 0x4EA2_A420, &mut m); // smaxp v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(2, 4, 20, 40));
    exec(&mut c, 0x4EA2_AC20, &mut m); // sminp v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(1, 3, 10, 30));
    exec(&mut c, 0x6EA2_A420, &mut m); // umaxp v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(2, 4, 20, 40));
    exec(&mut c, 0x6EA2_AC20, &mut m); // uminp v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_u32(1, 3, 10, 30));

    // addp d0, v1.2d (scalar pairwise: the two 64-bit halves of one register)
    c.v[1] = (200u128 << 64) | 0x64;
    exec(&mut c, 0x5EF1_B820, &mut m);
    assert_eq!(c.v[0], 300);
}

#[test]
fn faddp_fmaxp_vector_and_scalar() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_f32(1.0, 2.0, 3.0, 4.0);
    c.v[2] = quad_f32(10.0, 20.0, 30.0, 40.0);
    exec(&mut c, 0x6E22_D420, &mut m); // faddp v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_f32(3.0, 7.0, 30.0, 70.0));
    exec(&mut c, 0x6E22_F420, &mut m); // fmaxp v0.4s, v1.4s, v2.4s
    assert_eq!(c.v[0], quad_f32(2.0, 4.0, 20.0, 40.0));

    // faddp s0, v1.2s (scalar pairwise)
    c.v[1] = quad_f32(3.5, 4.5, 0.0, 0.0);
    exec(&mut c, 0x7E30_D820, &mut m);
    assert_eq!(f32::from_bits(c.v[0] as u32), 8.0);
}

/// `FEAT_AFP` `AH` changes the lane results of `FMAX`/`FMIN` for NaNs and
/// opposite signed zeros, and of `FMAXNM`/`FMINNM` for a signalling NaN.
/// Fixed lane data exercises those differences on Linux, which has no AFP,
/// without an AFP-capable host or random draws.
#[test]
fn afp_vector_min_max_lanes() {
    let (mut c, mut m) = (cpu(), scratch());
    let (q, qsn, sn) = (0x7FC0_0001u32, 0x7FC0_0002u32, 0x7F80_0002u32);
    let (one, zp, zn) = (0x3F80_0000u32, 0, 0x8000_0000u32);
    let ah = u64::from(FPCR_AH);
    let ioc = u64::from(IOC);

    // 4S, P1: (q,one) (one,sn) (+0,-0) (-0,+0).
    let (a1, b1) = (quad_u32(q, one, zp, zn), quad_u32(one, sn, zn, zp));
    for (fpcr, fmax, fmin, flags) in [
        (0, quad_u32(q, qsn, zp, zp), quad_u32(q, qsn, zn, zn), ioc),
        (
            ah,
            quad_u32(one, sn, zn, zp),
            quad_u32(one, sn, zn, zp),
            ioc,
        ),
    ] {
        for (instr, want, name) in [(0x4E22_F420, fmax, "fmax"), (0x4EA2_F420, fmin, "fmin")] {
            c.fpcr = fpcr;
            c.fpsr = 0;
            c.v[1] = a1;
            c.v[2] = b1;
            exec(&mut c, instr, &mut m); // fmax/fmin v0.4s, v1.4s, v2.4s
            assert_eq!((c.v[0], c.fpsr), (want, flags), "{name} AH={}", fpcr != 0);
        }
    }

    // 4S, P2: (q,one) (one,sn) (q,sn) (+0,-0).
    let (a2, b2) = (quad_u32(q, one, q, zp), quad_u32(one, sn, sn, zn));
    for (fpcr, fmaxnm, fminnm, flags) in [
        (
            0,
            quad_u32(one, qsn, qsn, zp),
            quad_u32(one, qsn, qsn, zn),
            ioc,
        ),
        (
            ah,
            quad_u32(one, qsn, q, zp),
            quad_u32(one, qsn, q, zn),
            ioc,
        ),
    ] {
        for (instr, want, name) in [
            (0x4E22_C420, fmaxnm, "fmaxnm"),
            (0x4EA2_C420, fminnm, "fminnm"),
        ] {
            c.fpcr = fpcr;
            c.fpsr = 0;
            c.v[1] = a2;
            c.v[2] = b2;
            exec(&mut c, instr, &mut m); // fmaxnm/fminnm v0.4s, v1.4s, v2.4s
            assert_eq!((c.v[0], c.fpsr), (want, flags), "{name} AH={}", fpcr != 0);
        }
    }

    // 2D: (qNaN,one) (-0,+0) for FMAX/FMIN; (qNaN,+0) (sNaN,-0) for the NM
    // forms. The quiet bit of a double is bit 51 (0x0008_0000_0000_0000).
    let pack2 = |lo: u64, hi: u64| (u128::from(hi) << 64) | u128::from(lo);
    let (qd, snqd) = (0x7FF8_0000_0000_0001u64, 0x7FF8_0000_0000_0002u64);
    let (one_d, sn_d, zn_d) = (
        0x3FF0_0000_0000_0000u64,
        0x7FF0_0000_0000_0002u64,
        0x8000_0000_0000_0000u64,
    );
    let (ad, bd) = (pack2(qd, zn_d), pack2(one_d, 0));
    for (fpcr, fmax, fmin, flags) in [
        (0, pack2(qd, 0), pack2(qd, zn_d), 0),
        (ah, pack2(one_d, 0), pack2(one_d, 0), ioc),
    ] {
        for (instr, want, name) in [(0x4E62_F420, fmax, "fmax"), (0x4EE2_F420, fmin, "fmin")] {
            c.fpcr = fpcr;
            c.fpsr = 0;
            c.v[1] = ad;
            c.v[2] = bd;
            exec(&mut c, instr, &mut m); // fmax/fmin v0.2d, v1.2d, v2.2d
            assert_eq!(
                (c.v[0], c.fpsr),
                (want, flags),
                "{name}.2d AH={}",
                fpcr != 0
            );
        }
    }
    let (an, bn) = (pack2(qd, 0), pack2(sn_d, zn_d));
    for (fpcr, fmaxnm, fminnm, flags) in [
        (0, pack2(snqd, 0), pack2(snqd, zn_d), ioc),
        (ah, pack2(qd, 0), pack2(qd, zn_d), ioc),
    ] {
        for (instr, want, name) in [
            (0x4E62_C420, fmaxnm, "fmaxnm"),
            (0x4EE2_C420, fminnm, "fminnm"),
        ] {
            c.fpcr = fpcr;
            c.fpsr = 0;
            c.v[1] = an;
            c.v[2] = bn;
            exec(&mut c, instr, &mut m); // fmaxnm/fminnm v0.2d, v1.2d, v2.2d
            assert_eq!(
                (c.v[0], c.fpsr),
                (want, flags),
                "{name}.2d AH={}",
                fpcr != 0
            );
        }
    }
}

#[test]
fn smaxv_sminv_umaxv_uminv_across_lanes() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = quad_u32((-5i32) as u32, 10, (-20i32) as u32, 3);
    exec(&mut c, 0x4EB0_A820, &mut m); // smaxv s0, v1.4s
    assert_eq!(c.v[0] as u32, 10);
    exec(&mut c, 0x4EB1_A820, &mut m); // sminv s0, v1.4s
    assert_eq!(c.v[0] as u32 as i32, -20);
    exec(&mut c, 0x6EB0_A820, &mut m); // umaxv s0, v1.4s (unsigned: -5's bit pattern is huge)
    assert_eq!(c.v[0] as u32, (-5i32) as u32);
    exec(&mut c, 0x6EB1_A820, &mut m); // uminv s0, v1.4s
    assert_eq!(c.v[0] as u32, 3);
}

#[test]
fn crc32x_and_crc32cx_known_vectors() {
    let (mut c, mut m) = (cpu(), scratch());
    // CRC32X/CRC32CX over the 8-byte ASCII chunk "01234567", seeded with
    // 0xFFFFFFFF — cross-checked against native `crc32x`/`crc32cx`
    // execution on real aarch64 hardware.
    c.x[1] = 0xFFFF_FFFF;
    c.x[2] = 0x3736_3534_3332_3130;
    exec(&mut c, 0x9AC2_4C20, &mut m); // crc32x w0, w1, x2
    assert_eq!(c.x[0] as u32, 0xd27f_c50a);
    exec(&mut c, 0x9AC2_5C20, &mut m); // crc32cx w0, w1, x2
    assert_eq!(c.x[0] as u32, 0x53dd_dcdf);

    // Byte-at-a-time CRC32B of "123456789" (seeded 0xFFFFFFFF, then
    // bit-complemented) must match the standard CRC-32 check value.
    c.x[1] = 0xFFFF_FFFF;
    for &byte in b"123456789" {
        c.x[2] = u64::from(byte);
        exec(&mut c, 0x1AC2_4020, &mut m); // crc32b w0, w1, w2
        c.x[1] = c.x[0];
    }
    assert_eq!(!(c.x[1] as u32), 0xcbf4_3926);
}

#[test]
fn unknown_instruction_is_illegal() {
    let (mut c, mut m) = (cpu(), scratch());
    assert!(matches!(exec(&mut c, 0x0000_0000, &mut m), Step::Illegal));
}

#[test]
fn run_faults_on_unmapped_pc() {
    let mut mem = HeapMem::new(PAGE_SIZE);
    let base = mem.base();
    let mut c = Aarch64Interp::new(base, base);
    assert_eq!(
        c.run(&mut mem, &mut DefaultSysRegs::default()),
        Exit::Fault {
            addr: base,
            write: false,
            misaligned: false,
        }
    );
}

#[test]
fn fmul_by_element() {
    let (mut c, mut m) = (cpu(), scratch());
    // fmul s0, s1, v2.s[0]  (encoding cross-checked via clang+objdump)
    c.v[1] = u128::from(3.0f32.to_bits());
    c.v[2] = quad_f32(2.0, 100.0, 100.0, 100.0); // index 0 -> 2.0
    exec(&mut c, 0x5F82_9020, &mut m);
    assert_eq!(f32::from_bits(c.v[0] as u32), 6.0);

    // fmul v0.4s, v1.4s, v2.s[1] (vector by-element, index 1 -> 5.0)
    c.v[1] = quad_f32(1.0, 2.0, 3.0, 4.0);
    c.v[2] = quad_f32(10.0, 5.0, 10.0, 10.0);
    exec(&mut c, 0x4FA2_9020, &mut m);
    assert_eq!(
        c.v[0],
        quad_f32(5.0, 10.0, 15.0, 20.0),
        "each lane of v1 * v2.s[1] (5.0)"
    );
}

#[test]
fn fmla_by_element_accumulates() {
    let (mut c, mut m) = (cpu(), scratch());
    // fmla v0.4s, v1.4s, v2.s[1]  (Vd += Vn * Vm[index])
    c.v[0] = quad_f32(1.0, 1.0, 1.0, 1.0); // pre-existing accumulator
    c.v[1] = quad_f32(1.0, 2.0, 3.0, 4.0);
    c.v[2] = quad_f32(10.0, 5.0, 10.0, 10.0); // index 1 -> 5.0
    exec(&mut c, 0x4FA2_1020, &mut m);
    assert_eq!(c.v[0], quad_f32(6.0, 11.0, 16.0, 21.0));
}

#[test]
fn frecpe_then_frecps_converges_toward_reciprocal() {
    let (mut c, mut m) = (cpu(), scratch());
    let x = 4.0f32;
    // frecpe s0, s1  (initial estimate of 1/x)
    c.v[1] = u128::from(x.to_bits());
    exec(&mut c, 0x5EA1_D820, &mut m);
    let estimate = f32::from_bits(c.v[0] as u32);
    // The architected 8-bit estimate (RecipEstimate table): 511/2048.
    assert_eq!(estimate, 0.249_511_72, "FRECPE(4.0) is the 8-bit estimate");

    // One Newton-Raphson refinement step: y1 = y0 * frecps(x, y0) roughly
    // doubles the estimate's precision.
    c.v[1] = u128::from(x.to_bits()); // s1 = x
    c.v[2] = u128::from(estimate.to_bits()); // s2 = y0
    exec(&mut c, 0x5E22_FC20, &mut m); // frecps s0, s1, s2 -> 2.0 - x*y0
    let step = f32::from_bits(c.v[0] as u32);
    let refined = estimate * step;
    assert!(
        (refined - 1.0 / x).abs() < 1e-6,
        "refined={refined} should converge to 1/x={}",
        1.0 / x
    );
}

#[test]
fn fcmeq_vector_vs_zero_mask() {
    let (mut c, mut m) = (cpu(), scratch());
    // fcmeq v0.4s, v1.4s, #0.0
    c.v[1] = quad_f32(0.0, -0.0, 1.0, f32::NAN);
    exec(&mut c, 0x4EA0_D820, &mut m);
    assert_eq!(
        c.v[0],
        quad_u32(u32::MAX, u32::MAX, 0, 0),
        "lanes 0/1 (+0.0/-0.0) compare equal to zero, lane 2 (1.0) and \
         lane 3 (NaN, unordered) do not"
    );
}

#[test]
fn fabd_scalar_and_vector() {
    let (mut c, mut m) = (cpu(), scratch());
    // fabd s0, s1, s2 -> |5.0 - 8.0| = 3.0
    c.v[1] = u128::from(5.0f32.to_bits());
    c.v[2] = u128::from(8.0f32.to_bits());
    exec(&mut c, 0x7EA2_D420, &mut m);
    assert_eq!(f32::from_bits(c.v[0] as u32), 3.0);

    // fabd v0.4s, v1.4s, v2.4s
    c.v[1] = quad_f32(1.0, -2.0, 10.0, 0.0);
    c.v[2] = quad_f32(4.0, 2.0, 3.0, -5.0);
    exec(&mut c, 0x6EA2_D420, &mut m);
    assert_eq!(c.v[0], quad_f32(3.0, 4.0, 7.0, 5.0));
}

#[test]
fn ldnp_stnp_pair_roundtrip() {
    // LDNP/STNP share the plain LDP/STP decode path in this
    // interpreter (both addressing modes are identical; only the
    // non-temporal cache hint differs, which this model doesn't need to
    // simulate), so this doubles as regression coverage for that reuse.
    let mut c = cpu();
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    c.x[2] = base + 0x40; // base (mapped)
    c.x[0] = 0x1111_1111_1111_1111;
    c.x[1] = 0x2222_2222_2222_2222;
    assert!(matches!(
        exec(&mut c, 0xA800_0440, &mut m), // stnp x0, x1, [x2]
        Step::Next
    ));
    c.x[0] = 0;
    c.x[1] = 0;
    assert!(matches!(
        exec(&mut c, 0xA840_0440, &mut m), // ldnp x0, x1, [x2]
        Step::Next
    ));
    assert_eq!(c.x[0], 0x1111_1111_1111_1111);
    assert_eq!(c.x[1], 0x2222_2222_2222_2222);
}

#[test]
fn prfm_decodes_as_noop() {
    let (mut c, mut m) = (cpu(), scratch());
    // prfm pldl1keep, [x0] — point at an address with no mapping at
    // all; a real load would fault here, but a prefetch hint must not.
    c.x[0] = 0xDEAD_0000;
    let pc_before = c.pc;
    assert!(matches!(exec(&mut c, 0xF980_0000, &mut m), Step::Next));
    assert_eq!(c.x[0], 0xDEAD_0000, "PRFM must not touch any register");
    assert_eq!(
        c.pc, pc_before,
        "exec() itself doesn't advance pc; run() does"
    );

    // prfm pldl1keep, [x0, x1] (register-offset form) and the unscaled
    // immediate form must equally be no-ops, not faults.
    c.x[1] = 8;
    assert!(matches!(exec(&mut c, 0xF8A1_6800, &mut m), Step::Next));
}

#[test]
fn mrs_ctr_el0_returns_constant() {
    let (mut c, mut m) = (cpu(), scratch());
    // mrs x0, ctr_el0
    assert!(matches!(exec(&mut c, 0xD53B_0020, &mut m), Step::Next));
    assert_eq!(c.x[0], CTR_EL0_VAL);
}

#[test]
fn mrs_cntvct_el0_increases_across_reads() {
    let (mut c, mut m) = (cpu(), scratch());
    // mrs x0, cntvct_el0 (twice)
    assert!(matches!(exec(&mut c, 0xD53B_E040, &mut m), Step::Next));
    let first = c.x[0];
    assert!(matches!(exec(&mut c, 0xD53B_E040, &mut m), Step::Next));
    let second = c.x[0];
    assert!(
        second > first,
        "a spin on CNTVCT_EL0 must observe it advance"
    );
}

#[test]
fn dc_zva_zeroes_a_64_byte_block() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    // Fill a region spanning the target block (and its neighbours) with
    // a recognizable non-zero pattern first.
    let region = base + 0x100;
    m.write(region, &[0xAAu8; 256]).unwrap();
    let mut c = cpu();
    // DC ZVA's address isn't block-aligned; the real block touched must
    // still be exactly the DCZID_EL0_VAL-sized, block-aligned one.
    let unaligned_off = 0x72usize;
    c.x[0] = region + unaligned_off as u64;
    // dc zva, x0
    assert!(matches!(exec(&mut c, 0xD50B_7420, &mut m), Step::Next));
    let mut buf = [0u8; 256];
    m.read(region, &mut buf).unwrap();
    let block = DC_ZVA_BLOCK_BYTES as usize;
    let aligned_off = unaligned_off & !(block - 1);
    assert!(
        buf[..aligned_off].iter().all(|&b| b == 0xAA),
        "before the block"
    );
    assert!(
        buf[aligned_off..aligned_off + block]
            .iter()
            .all(|&b| b == 0),
        "the DC ZVA block itself"
    );
    assert!(
        buf[aligned_off + block..].iter().all(|&b| b == 0xAA),
        "after the block"
    );
}

#[test]
fn dmb_isb_decode_as_noops() {
    let (mut c, mut m) = (cpu(), scratch());
    c.pc = 0x1000;
    // dmb sy — exec() itself never advances pc (run() does), so a
    // Step::Next with pc unchanged is exactly "this was a no-op".
    assert!(matches!(exec(&mut c, 0xD503_3FBF, &mut m), Step::Next));
    assert_eq!(c.pc, 0x1000);
    // isb (sy)
    assert!(matches!(exec(&mut c, 0xD503_3FDF, &mut m), Step::Next));
    assert_eq!(c.pc, 0x1000);
}

/// `AESE v0.16b, v1.16b` with `Vd=0`, `Vn = 00 01 02 .. 0f` (byte `i` ==
/// `i`). Expected result captured from native execution of the real
/// `AESE` instruction on this host's Apple Silicon CPU (`FEAT_AES`) —
/// see the module-level comment above `AES_SBOX`.
#[test]
fn aese_matches_hardware_vector() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[0] = 0; // Vd
    c.v[1] = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100; // Vn = 00..0f
    // aese v0.16b, v1.16b
    assert!(matches!(exec(&mut c, 0x4E28_4820, &mut m), Step::Next));
    assert_eq!(c.v[0], 0x2b6f_7cfe_c577_d730_7bab_01f2_7667_6b63);
}

/// AES S-box generated from the GF(2^8) multiplicative inverse plus the
/// standard affine transform, independently of the hardcoded
/// `AES_SBOX`/`AES_INV_SBOX` tables — catches a transcription error in
/// either table that a self-consistency check alone couldn't.
#[test]
fn aes_sbox_matches_generated_table() {
    fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        for _ in 0..8 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        p
    }
    let mut inv = [0u8; 256];
    for a in 1..=255u16 {
        for b in 1..=255u16 {
            if gf_mul(a as u8, b as u8) == 1 {
                inv[a as usize] = b as u8;
                break;
            }
        }
    }
    let rol = |x: u8, n: u32| x.rotate_left(n);
    for i in 0..256usize {
        let b = inv[i];
        let generated = b ^ rol(b, 1) ^ rol(b, 2) ^ rol(b, 3) ^ rol(b, 4) ^ 0x63;
        assert_eq!(AES_SBOX[i], generated, "AES_SBOX[{i:#04x}]");
        assert_eq!(AES_INV_SBOX[generated as usize], i as u8, "AES_INV_SBOX");
    }
}

/// `SHA256H q0, q1, v2.4s` with distinguishable (non-repeating-nibble)
/// inputs. Expected result captured from native execution of the real
/// `SHA256H` instruction on this host's Apple Silicon CPU
/// (`FEAT_SHA256`) — see the module-level comment above `sha1_f`.
#[test]
fn sha256h_matches_hardware_vector() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[0] = 0xfeed_face_0def_aced_8bad_f00d_dead_beef; // Qd = abcd
    c.v[1] = 0xba5e_ba11_5ca1_ab1e_1337_c0de_cafe_babe; // Qn = efgh
    c.v[2] = 0xc0ff_ee11_ba1d_2323_0fac_ade1_000f_f1ce; // Vm.4S = W+K
    // sha256h q0, q1, v2.4s
    assert!(matches!(exec(&mut c, 0x5E02_4020, &mut m), Step::Next));
    assert_eq!(c.v[0], 0xea32_0a6e_642e_88ee_9b73_03d0_dd3d_d598);
}

/// A full SHA-256 block compression, built only from `SHA256SU0`/
/// `SHA256SU1` (message schedule) and `SHA256H`/`SHA256H2` (compression
/// rounds) plus `ADD`/`INS` for the surrounding bookkeeping a real
/// SHA-256 implementation does in registers, checked against the
/// well-known `SHA-256("abc")` digest. This is the strongest available
/// check that the ARM-specific packing derived empirically for these
/// four instructions (see the module-level comment above `sha1_f`) is
/// actually self-consistent end to end, not just matching one captured
/// vector.
#[test]
fn sha256_block_compression_matches_known_digest() {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    // SHA-256("abc"), from the FIPS 180-4 example / any `sha256sum`.
    const EXPECT: [u32; 8] = [
        0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61,
        0xf20015ad,
    ];

    // SHA-256("abc"), padded to one 64-byte block.
    let mut block = [0u8; 64];
    block[0..3].copy_from_slice(b"abc");
    block[3] = 0x80;
    block[63] = 0x18; // bit length 24, big-endian in the last byte
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
    }
    // Message schedule extension via SHA256SU0 + SHA256SU1, 4 words at a
    // time: W[16..19] needs W[0..15], SU0(W[i-16..i-13], W[i-12..i-9])
    // then SU1(<su0 result>, W[i-8..i-5], W[i-4..i-1]).
    let (mut c, mut m) = (cpu(), scratch());
    for i in (16..64).step_by(4) {
        let wd = pack4(&w, i - 16);
        let wn = pack4(&w, i - 12);
        let wm8 = pack4(&w, i - 8);
        let wm4 = pack4(&w, i - 4);
        c.v[0] = wd; // Vd = W[i-16..i-13]
        c.v[1] = wn;
        // sha256su0 v0.4s, v1.4s
        assert!(matches!(exec(&mut c, 0x5E28_2820, &mut m), Step::Next));
        c.v[2] = wm8;
        c.v[3] = wm4;
        // sha256su1 v0.4s, v2.4s, v3.4s
        assert!(matches!(exec(&mut c, 0x5E03_6040, &mut m), Step::Next));
        for (j, word) in u32_lanes(c.v[0]).into_iter().enumerate() {
            w[i + j] = word;
        }
    }

    let abcd0 = pack_u32_lanes([H0[0], H0[1], H0[2], H0[3]]);
    let efgh0 = pack_u32_lanes([H0[4], H0[5], H0[6], H0[7]]);
    c.v[10] = abcd0; // ABCD_SAVED
    c.v[11] = efgh0; // EFGH_SAVED
    c.v[0] = abcd0;
    c.v[1] = efgh0;
    for i in (0..64).step_by(4) {
        let wk = pack_u32_lanes([
            w[i].wrapping_add(K[i]),
            w[i + 1].wrapping_add(K[i + 1]),
            w[i + 2].wrapping_add(K[i + 2]),
            w[i + 3].wrapping_add(K[i + 3]),
        ]);
        c.v[2] = wk;
        c.v[10] = c.v[0]; // save pre-round ABCD for SHA256H2
        // sha256h q0, q1, v2.4s
        assert!(matches!(exec(&mut c, 0x5E02_4020, &mut m), Step::Next));
        // sha256h2 q1, q10, v2.4s
        assert!(matches!(exec(&mut c, 0x5E02_5141, &mut m), Step::Next));
    }
    let final_a = u32_lanes(c.v[0]);
    let final_e = u32_lanes(c.v[1]);
    let digest = [
        H0[0].wrapping_add(final_a[0]),
        H0[1].wrapping_add(final_a[1]),
        H0[2].wrapping_add(final_a[2]),
        H0[3].wrapping_add(final_a[3]),
        H0[4].wrapping_add(final_e[0]),
        H0[5].wrapping_add(final_e[1]),
        H0[6].wrapping_add(final_e[2]),
        H0[7].wrapping_add(final_e[3]),
    ];
    assert_eq!(digest, EXPECT);
}

/// Pack `w[i..i+4]` into a `V.4S` register value, lane 0 = `w[i]` — the
/// words are already plain `u32` values (`sha256_block_compression_
/// matches_known_digest` converts the input bytes with
/// `u32::from_be_bytes`, since SHA message words are big-endian), so
/// packing them into lanes is just `pack_u32_lanes`, no further
/// byte-order fixup needed.
fn pack4(w: &[u32; 64], i: usize) -> u128 {
    pack_u32_lanes([w[i], w[i + 1], w[i + 2], w[i + 3]])
}

/// What EL0 code under Linux may not touch must SIGILL, as on hardware:
/// `DAIF` (UMA clear), `MSR` (immediate), set/way-free EL1 cache ops,
/// debug/hypervisor calls, the PMU and physical counter, unimplemented
/// feature registers, and non-emulated parts of the ID space.
#[test]
fn el0_inaccessible_system_instructions_are_undefined() {
    let (mut c, mut m) = (cpu(), scratch());
    for word in [
        0xD53B_4220u32, // mrs x0, daif
        0xD503_42DF,    // msr daifset, #2
        0xD508_751F,    // ic iallu
        0xD508_7620,    // dc ivac, x0
        0xD400_0002,    // hvc #0
        0xD53B_9D00,    // mrs x0, pmccntr_el0
        0xD53B_2400,    // mrs x0, rndr (FEAT_RNG not advertised)
        0xD53B_E020,    // mrs x0, cntpct_el0
        0xD538_0020,    // mrs x0, s3_0_c0_c0_1 (not emulated)
        0xD538_4240,    // mrs x0, currentel
        0xD538_0800,    // mrs x0, s3_0_c0_c8_0 (outside the ID space)
        0xD51B_D060,    // msr tpidrro_el0, x0 (read-only at EL0)
        0xD503_31FF,    // sb with CRm != 0 (unallocated)
        0x0000_0001,    // udf #1
    ] {
        assert!(
            matches!(exec(&mut c, word, &mut m), Step::Illegal),
            "{word:#010x} should be UNDEFINED at EL0"
        );
    }
}

/// `BRK #imm` is a breakpoint (SIGTRAP), not an undefined instruction;
/// its immediate is reported and the pc stays on it.
#[test]
fn brk_is_a_breakpoint_with_its_immediate() {
    let (mut c, mut m) = (cpu(), scratch());
    assert!(matches!(
        exec(&mut c, 0xD420_0000, &mut m),
        Step::Breakpoint { imm: 0 }
    ));
    assert!(matches!(
        exec(&mut c, 0xD43E_8000, &mut m), // brk #0xf400
        Step::Breakpoint { imm: 0xf400 }
    ));
}

/// The ID registers Linux emulates for EL0 agree with `AT_HWCAP`.
#[test]
fn id_registers_match_advertised_features() {
    let (mut c, mut m) = (cpu(), scratch());
    let mut mrs = |word: u32| {
        assert!(matches!(exec(&mut c, word, &mut m), Step::Next));
        c.x[0]
    };
    // AES=2 (with PMULL), SHA1=1, SHA2=2, CRC32=1, Atomic=2, RDM, SHA3,
    // DP, FHM, TS=2.
    assert_eq!(mrs(0xD538_0600), 0x0021_1001_1021_2120); // id_aa64isar0_el1
    // DPB=2, JSCVT, FCMA, LRCPC=2, FRINTTS, SB, BF16, I8MM.
    assert_eq!(mrs(0xD538_0620), 0x0010_1011_0021_1002); // id_aa64isar1_el1
    assert_eq!(mrs(0xD538_0400), 0x0001_0000_0011_0011); // id_aa64pfr0_el1
    assert_eq!(mrs(0xD538_0740), 1 << 32); // id_aa64mmfr2_el1: AT (LSE2)
    assert_eq!(mrs(0xD538_0000), 0x410F_D0C0); // midr_el1
    assert_eq!(mrs(0xD538_0700), 0x1000_0000_FF00_0000); // id_aa64mmfr0_el1: ECV
    assert_eq!(mrs(0xD53B_00E0), 4); // dczid_el0: 64-byte DC ZVA
}

/// Hint-space instructions from extensions this CPU lacks (PAuth, BTI)
/// are architecturally NOPs and must leave every register alone.
#[test]
fn unimplemented_hints_are_nops() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[30] = 0x1234_5678;
    c.x[16] = 0xabcd;
    for word in [
        0xD503_233Fu32,
        0xD503_23BF,
        0xD503_245F,
        0xD503_20FF,
        0xD503_201F,
    ] {
        assert!(matches!(exec(&mut c, word, &mut m), Step::Next));
    }
    assert_eq!((c.x[30], c.x[16]), (0x1234_5678, 0xabcd));
}

#[test]
fn nzcv_fpcr_fpsr_roundtrip_and_masking() {
    let (mut c, mut m) = (cpu(), scratch());
    c.x[1] = 0xA000_0000; // N and C
    exec(&mut c, 0xD51B_4201, &mut m); // msr nzcv, x1
    assert!(c.flags.n && !c.flags.z && c.flags.c && !c.flags.v);
    exec(&mut c, 0xD53B_4202, &mut m); // mrs x2, nzcv
    assert_eq!(c.x[2], 0xA000_0000);
    // FPCR keeps only AHP/DN/FZ/RMode; FPSR only QC/IDC/IXC..IOC.
    c.x[1] = u64::MAX;
    exec(&mut c, 0xD51B_4401, &mut m); // msr fpcr, x1
    exec(&mut c, 0xD53B_4402, &mut m); // mrs x2, fpcr
    assert_eq!(c.x[2], 0x07C8_0000);
    exec(&mut c, 0xD51B_4421, &mut m); // msr fpsr, x1
    exec(&mut c, 0xD53B_4422, &mut m); // mrs x2, fpsr
    assert_eq!(c.x[2], 0x0800_009F);
}

/// `FPCR.{FIZ, AH}` are writable only when the handler's CPU model reports
/// `ID_AA64MMFR1_EL1.AFP` (bits 47:44); otherwise RES0. `NEP` stays RES0.
#[test]
fn fpcr_fiz_ah_need_afp() {
    struct Afp(u64);
    impl SysRegHandler for Afp {
        fn read(&mut self, reg: u32) -> Option<u64> {
            (reg == crate::sysreg::ID_AA64MMFR1_EL1).then_some(self.0 << 44)
        }
    }
    for (afp, want) in [(0, 0x07C8_0000), (1, 0x07C8_0003)] {
        let (mut c, mut m) = (cpu(), scratch());
        c.x[1] = u64::MAX;
        let mut sys = Afp(afp);
        c.exec(0xD51B_4401, &mut m, &mut sys); // msr fpcr, x1
        c.exec(0xD53B_4402, &mut m, &mut sys); // mrs x2, fpcr
        assert_eq!(c.x[2], want, "AFP={afp}");
    }
}

/// `CLREX` closes the exclusive monitor, so a following store-exclusive
/// fails.
#[test]
fn clrex_breaks_an_exclusive_pair() {
    let mut m = HeapMem::new(4 * PAGE_SIZE);
    let base = m.base();
    m.map(base, PAGE_SIZE, Prot::rw()).unwrap();
    let mut c = cpu();
    c.x[1] = base + 0x40;
    exec(&mut c, 0xC85F_7C20, &mut m); // ldxr x0, [x1]
    exec(&mut c, 0xD503_3F5F, &mut m); // clrex
    exec(&mut c, 0xC802_7C23, &mut m); // stxr w2, x3, [x1]
    assert_eq!(c.x[2], 1);
}

/// Regressions from real programs: perl's `add d1, d1, d2` (scalar
/// integer ADD on a D register) and ripgrep's `uaddlp v5.8h, v5.16b`.
#[test]
fn scalar_add_and_uaddlp_from_real_programs() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[1] = (0xdead_u128 << 64) | u128::from(u64::MAX);
    c.v[2] = 2;
    assert!(matches!(exec(&mut c, 0x5EE2_8421, &mut m), Step::Next)); // add d1, d1, d2
    assert_eq!(c.v[1], 1, "wraps, and the upper half is zeroed");
    c.v[5] = u128::from_le_bytes([1, 2, 255, 255, 0, 0, 7, 9, 10, 20, 30, 40, 128, 128, 1, 0]);
    assert!(matches!(exec(&mut c, 0x6E20_28A5, &mut m), Step::Next)); // uaddlp v5.8h, v5.16b
    let lanes: Vec<u16> = (0..8).map(|i| (c.v[5] >> (16 * i)) as u16).collect();
    assert_eq!(lanes, [3, 510, 0, 16, 30, 70, 256, 1]);
}

/// Regression from a Go binary's startup (yq): `sri v4.4s, v30.4s, #20`.
#[test]
fn sri_from_go_runtime() {
    let (mut c, mut m) = (cpu(), scratch());
    c.v[4] = 0xFFFF_FFFF_1234_5678_0000_0000_AAAA_AAAA;
    c.v[30] = 0x8000_0000_FFFF_FFFF_1234_5678_0000_0001;
    assert!(matches!(exec(&mut c, 0x6F2C_47C4, &mut m), Step::Next));
    // Each lane keeps its top 20 bits and takes n >> 20 below them.
    let expect = |d: u32, n: u32| (d & !(u32::MAX >> 20)) | (n >> 20);
    let lanes: Vec<u32> = (0..4).map(|i| (c.v[4] >> (32 * i)) as u32).collect();
    assert_eq!(
        lanes,
        [
            expect(0xAAAA_AAAA, 1),
            expect(0, 0x1234_5678),
            expect(0x1234_5678, 0xFFFF_FFFF),
            expect(0xFFFF_FFFF, 0x8000_0000)
        ]
    );
}

#[test]
fn strip_pac_follows_apple_tcr_layout() {
    // TTBR0 data pointer: TBI keeps bits 63:56, clears 55:47.
    assert_eq!(
        strip_pac(0x5a7f_8000_1234_5678, true),
        0x5a00_0000_1234_5678
    );
    // TTBR0 instruction pointer: TBID0 = 1, so bit 55 is sign-extended.
    assert_eq!(
        strip_pac(0x5a7f_8000_1234_5678, false),
        0x0000_0000_1234_5678
    );
    // Upper half (bit 55 set), data and instruction: sign-extended.
    assert_eq!(
        strip_pac(0xc6c6_af9d_f29c_7da5, true),
        0xffff_af9d_f29c_7da5
    );
    assert_eq!(
        strip_pac(0x0080_0000_0000_1000, false),
        0xffff_8000_0000_1000
    );
}

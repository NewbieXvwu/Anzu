// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests for the basic-block cache, translated-boundary dispatcher, and
//! `#[repr(C)]` `CpuState` handover layout.

use std::collections::BTreeMap;
use std::time::Instant;

use anzu_interp::{
    BlockCache, CpuState, DefaultSysRegs, Dispatcher, Exit, Interpreter, Memory,
    run_until_translated,
};

/// Simple host-neutral byte-addressed guest memory backed by sparse pages.
struct SparseMem {
    pages: BTreeMap<u64, [u8; 4096]>,
}

impl SparseMem {
    fn new() -> Self {
        Self {
            pages: BTreeMap::new(),
        }
    }

    fn write_insns(&mut self, base: u64, insns: &[u32]) {
        for (i, &w) in insns.iter().enumerate() {
            let addr = base + (i as u64) * 4;
            for (b, byte) in w.to_le_bytes().iter().enumerate() {
                self.write_byte(addr + b as u64, *byte);
            }
        }
    }

    fn map_zero(&mut self, base: u64, len: usize) {
        for off in 0..len {
            self.write_byte(base + off as u64, 0);
        }
    }

    fn write_byte(&mut self, addr: u64, val: u8) {
        let page = addr & !0xfff;
        let off = (addr & 0xfff) as usize;
        self.pages.entry(page).or_insert([0u8; 4096])[off] = val;
    }

    fn read_byte(&self, addr: u64) -> Result<u8, u64> {
        let page = addr & !0xfff;
        let off = (addr & 0xfff) as usize;
        self.pages.get(&page).map(|p| p[off]).ok_or(addr)
    }
}

impl Memory for SparseMem {
    fn read(&self, addr: u64, dst: &mut [u8]) -> Result<(), u64> {
        for (i, slot) in dst.iter_mut().enumerate() {
            *slot = self.read_byte(addr.wrapping_add(i as u64))?;
        }
        Ok(())
    }

    fn write(&mut self, addr: u64, src: &[u8]) -> Result<(), u64> {
        // Verify every byte is mapped before mutating.
        for i in 0..src.len() {
            let a = addr.wrapping_add(i as u64);
            if !self.pages.contains_key(&(a & !0xfff)) {
                return Err(a);
            }
        }
        for (i, &val) in src.iter().enumerate() {
            self.write_byte(addr.wrapping_add(i as u64), val);
        }
        Ok(())
    }
}

// A64 instruction encoders for readable, self-documenting tests.
const fn movz_x(rd: u32, imm16: u16) -> u32 {
    0xD280_0000 | ((imm16 as u32) << 5) | rd
}
const fn movk_x(rd: u32, imm16: u16, shift: u32) -> u32 {
    0xF280_0000 | ((shift / 16) << 21) | ((imm16 as u32) << 5) | rd
}
const fn add_x_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
    0x9100_0000 | ((imm12 & 0xfff) << 10) | (rn << 5) | rd
}
const fn subs_x_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
    0xF100_0000 | ((imm12 & 0xfff) << 10) | (rn << 5) | rd
}
const fn add_x_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8B00_0000 | (rm << 16) | (rn << 5) | rd
}
const fn eor_x_reg(rd: u32, rn: u32, rm: u32) -> u32 {
    0xCA00_0000 | (rm << 16) | (rn << 5) | rd
}
const fn mov_x_reg(rd: u32, rm: u32) -> u32 {
    0xAA00_03E0 | (rm << 16) | rd
}
const fn bl_off(bytes: i64) -> u32 {
    assert!(bytes % 4 == 0);
    0x9400_0000 | (((bytes >> 2) as u32) & 0x03ff_ffff)
}
const fn b_cond(cond: u32, bytes: i64) -> u32 {
    assert!(bytes % 4 == 0);
    0x5400_0000 | ((((bytes >> 2) as u32) & 0x7ffff) << 5) | (cond & 0xf)
}
const fn cbnz_x(rt: u32, bytes: i64) -> u32 {
    assert!(bytes % 4 == 0);
    0xB500_0000 | ((((bytes >> 2) as u32) & 0x7ffff) << 5) | rt
}
const fn blr(rn: u32) -> u32 {
    0xD63F_0000 | (rn << 5)
}
const fn ret_x(rn: u32) -> u32 {
    0xD65F_0000 | (rn << 5)
}
const fn svc(imm: u16) -> u32 {
    0xD400_0001 | ((imm as u32) << 5)
}
const fn brk(imm: u16) -> u32 {
    0xD420_0000 | ((imm as u32) << 5)
}
const fn str_x_imm(rt: u32, rn: u32, imm_bytes: u32) -> u32 {
    assert!(imm_bytes.is_multiple_of(8));
    0xF900_0000 | ((imm_bytes / 8) << 10) | (rn << 5) | rt
}
const fn ldr_x_imm(rt: u32, rn: u32, imm_bytes: u32) -> u32 {
    assert!(imm_bytes.is_multiple_of(8));
    0xF940_0000 | ((imm_bytes / 8) << 10) | (rn << 5) | rt
}

#[test]
fn interpreted_and_translated_crossings_and_lookup_granularity() {
    const INTERP_BASE: u64 = 0x0010_0000;
    const INTERP_HELPER: u64 = 0x0010_0100;
    const TRANSLATED_RANGE_START: u64 = 0x0020_0000;
    const TRANSLATED_RANGE_END: u64 = 0x0020_4000;
    const TRANSLATED_ADD: u64 = 0x0020_0040;
    const TRANSLATED_MUL: u64 = 0x0020_0100;
    const TRANSLATED_CALLER: u64 = 0x0020_0200;
    const STACK_TOP: u64 = 0x0030_0F00;

    let mut mem = SparseMem::new();
    mem.map_zero(0x0030_0000, 4096);

    // Interpreted entry at INTERP_BASE:
    //   0x00: mov  x19, x30            // save translated caller's return address
    //   0x04: movz x0, #10
    //   0x08: movz x1, #32
    //   0x0c: bl   TRANSLATED_ADD      // crossing #1 (direct BL into translated)
    //   0x10: bl   INTERP_HELPER       // internal interpreted call (+3)
    //   0x14: movz x9, #0x0100
    //   0x18: movk x9, #0x0020, lsl #16 // x9 = TRANSLATED_MUL
    //   0x1c: movz x1, #4
    //   0x20: blr  x9                  // crossing #2 (indirect BLR into translated)
    //   0x24: add  x0, x0, #5
    //   0x28: mov  x30, x19
    //   0x2c: ret                      // crossing #3 (RET back to translated caller)
    let bl_to_translated_add = (TRANSLATED_ADD as i64) - ((INTERP_BASE + 0x0c) as i64);
    let bl_to_interp_helper = (INTERP_HELPER as i64) - ((INTERP_BASE + 0x10) as i64);
    mem.write_insns(
        INTERP_BASE,
        &[
            mov_x_reg(19, 30),
            movz_x(0, 10),
            movz_x(1, 32),
            bl_off(bl_to_translated_add),
            bl_off(bl_to_interp_helper),
            movz_x(9, 0x0100),
            movk_x(9, 0x0020, 16),
            movz_x(1, 4),
            blr(9),
            add_x_imm(0, 0, 5),
            mov_x_reg(30, 19),
            ret_x(30),
        ],
    );

    // Interpreted helper at INTERP_HELPER: loops 3 times adding 1 to x0, then returns.
    //   0x00: movz x2, #3
    //   0x04: add  x0, x0, #1
    //   0x08: subs x2, x2, #1
    //   0x0c: cbnz x2, -8              // branch back to 0x04
    //   0x10: ret                      // return to INTERP_BASE + 0x14
    mem.write_insns(
        INTERP_HELPER,
        &[
            movz_x(2, 3),
            add_x_imm(0, 0, 1),
            subs_x_imm(2, 2, 1),
            cbnz_x(2, -8),
            ret_x(30),
        ],
    );

    let mut cpu = Interpreter::new(INTERP_BASE, STACK_TOP);
    cpu.x_mut()[30] = TRANSLATED_CALLER;
    cpu.set_tpidr_el0(0xCAFE_BABE_1234_5678);
    cpu.v_mut()[0] = 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00;

    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();

    let mut lookups: Vec<u64> = Vec::new();
    let is_translated = |pc: u64, log: &mut Vec<u64>| {
        log.push(pc);
        (TRANSLATED_RANGE_START..TRANSLATED_RANGE_END).contains(&pc)
    };

    // Crossing #1: BL TRANSLATED_ADD
    let exit1 = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| is_translated(pc, &mut lookups),
        |_, _, _, _| panic!("unexpected syscall"),
    );
    assert_eq!(exit1, Exit::Translated { pc: TRANSLATED_ADD });
    assert_eq!(cpu.pc(), TRANSLATED_ADD);
    assert_eq!(cpu.x()[0], 10);
    assert_eq!(cpu.x()[1], 32);
    assert_eq!(cpu.x()[30], INTERP_BASE + 0x10);
    assert_eq!(cpu.tpidr_el0(), 0xCAFE_BABE_1234_5678);
    assert_eq!(cpu.v()[0], 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00);
    // Lookup was called ONLY at entry (INTERP_BASE) and the BL target (TRANSLATED_ADD),
    // NOT for the 3 preceding sequential instructions.
    assert_eq!(lookups, vec![INTERP_BASE, TRANSLATED_ADD]);

    // Calling run_until_translated when already at a translated PC exits immediately.
    lookups.clear();
    let immediate = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| is_translated(pc, &mut lookups),
        |_, _, _, _| panic!("unexpected syscall"),
    );
    assert_eq!(immediate, Exit::Translated { pc: TRANSLATED_ADD });
    assert_eq!(lookups, vec![TRANSLATED_ADD]);

    // Simulate native execution of TRANSLATED_ADD: x0 = x0 + x1 (42), return to x30.
    cpu.x_mut()[0] = cpu.x()[0] + cpu.x()[1];
    let ret1 = cpu.x()[30];
    cpu.set_pc(ret1);

    // Crossing #2: BL INTERP_HELPER (+3 -> 45), then BLR x9 -> TRANSLATED_MUL.
    lookups.clear();
    let exit2 = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| is_translated(pc, &mut lookups),
        |_, _, _, _| panic!("unexpected syscall"),
    );
    assert_eq!(exit2, Exit::Translated { pc: TRANSLATED_MUL });
    assert_eq!(cpu.pc(), TRANSLATED_MUL);
    assert_eq!(cpu.x()[0], 45);
    assert_eq!(cpu.x()[1], 4);
    assert_eq!(cpu.x()[30], INTERP_BASE + 0x24);
    // Lookups: entry (INTERP_BASE+0x10), BL INTERP_HELPER, 2 taken loop back-edges
    // (the 3rd iteration falls through without branching!), RET to INTERP_BASE+0x14,
    // and BLR TRANSLATED_MUL.
    assert_eq!(
        lookups,
        vec![
            INTERP_BASE + 0x10,
            INTERP_HELPER,
            INTERP_HELPER + 0x04,
            INTERP_HELPER + 0x04,
            INTERP_BASE + 0x14,
            TRANSLATED_MUL,
        ]
    );

    // Simulate native execution of TRANSLATED_MUL: x0 = x0 * x1 (180), return to x30.
    cpu.x_mut()[0] = cpu.x()[0] * cpu.x()[1];
    let ret2 = cpu.x()[30];
    cpu.set_pc(ret2);

    // Crossing #3: add x0, x0, #5 (185), restore x30, RET -> TRANSLATED_CALLER.
    lookups.clear();
    let exit3 = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| is_translated(pc, &mut lookups),
        |_, _, _, _| panic!("unexpected syscall"),
    );
    assert_eq!(
        exit3,
        Exit::Translated {
            pc: TRANSLATED_CALLER
        }
    );
    assert_eq!(cpu.pc(), TRANSLATED_CALLER);
    assert_eq!(cpu.x()[0], 185);
    assert_eq!(cpu.sp(), STACK_TOP);
    assert_eq!(lookups, vec![INTERP_BASE + 0x24, TRANSLATED_CALLER]);
}

#[test]
fn syscalls_run_through_callback_and_continue_or_redirect() {
    const CODE: u64 = 0x0010_0000;
    const STACK: u64 = 0x0030_0800;
    const TRANSLATED_DONE: u64 = 0x0040_0000;
    const TRANSLATED_SIG: u64 = 0x0040_0100;

    let mut mem = SparseMem::new();
    mem.map_zero(0x0030_0000, 4096);

    // Program:
    //   movz x0, #0x1234
    //   str  x0, [sp, #0]
    //   movz x8, #1           // syscall 1: read u64 at [x0 = sp], return val + 10
    //   add  x0, sp, #0
    //   svc  #0
    //   mov  x19, x0          // x19 = 0x1234 + 10 = 0x123e
    //   movz x8, #2           // syscall 2: return 100
    //   svc  #7
    //   add  x0, x19, x0      // x0 = 0x123e + 100 = 0x12a2
    //   ret                   // returns to TRANSLATED_DONE
    mem.write_insns(
        CODE,
        &[
            movz_x(0, 0x1234),
            str_x_imm(0, 31, 0),
            movz_x(8, 1),
            add_x_imm(0, 31, 0),
            svc(0),
            mov_x_reg(19, 0),
            movz_x(8, 2),
            svc(7),
            add_x_reg(0, 19, 0),
            ret_x(30),
        ],
    );

    let mut cpu = Interpreter::new(CODE, STACK);
    cpu.x_mut()[30] = TRANSLATED_DONE;
    let mut sysregs = DefaultSysRegs::default();
    let mut cache = BlockCache::new();
    let mut seen: Vec<(u64, u16)> = Vec::new();

    let exit = run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        &mut cache,
        |pc| pc >= TRANSLATED_DONE,
        |c, m, _cache, imm| {
            let nr = c.x()[8];
            seen.push((nr, imm));
            match nr {
                1 => {
                    let ptr = c.x()[0];
                    let mut buf = [0u8; 8];
                    m.read(ptr, &mut buf).expect("readable stack slot");
                    let val = u64::from_le_bytes(buf);
                    c.x_mut()[0] = val + 10;
                }
                2 => {
                    c.x_mut()[0] = 100;
                }
                _ => panic!("unexpected syscall {nr}"),
            }
        },
    );

    assert_eq!(
        exit,
        Exit::Translated {
            pc: TRANSLATED_DONE
        }
    );
    assert_eq!(seen, vec![(1, 0), (2, 7)]);
    assert_eq!(cpu.x()[0], 0x1234 + 10 + 100);

    // Syscall that redirects PC into translated code (e.g. signal delivery / rt_sigreturn).
    let code2 = CODE + 0x100;
    mem.write_insns(code2, &[movz_x(8, 139), svc(0), brk(1)]);
    let mut cpu2 = Interpreter::new(code2, STACK);
    let exit2 = run_until_translated(
        &mut cpu2,
        &mut mem,
        &mut sysregs,
        &mut cache,
        |pc| pc >= TRANSLATED_DONE,
        |c, _m, _cache, _imm| {
            assert_eq!(c.x()[8], 139);
            c.x_mut()[0] = 0xDEAD;
            c.set_pc(TRANSLATED_SIG);
        },
    );
    assert_eq!(exit2, Exit::Translated { pc: TRANSLATED_SIG });
    assert_eq!(cpu2.x()[0], 0xDEAD);
}

#[test]
fn block_cache_invalidation_and_self_modifying_code() {
    const CODE: u64 = 0x0010_0000;
    const DONE: u64 = 0x0020_0000;

    let mut mem = SparseMem::new();
    // Block of 3 instructions spanning CODE..CODE+12:
    //   0x00: movz x0, #1
    //   0x04: add  x0, x0, #2
    //   0x08: ret
    mem.write_insns(CODE, &[movz_x(0, 1), add_x_imm(0, 0, 2), ret_x(30)]);

    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();
    assert!(disp.cache().is_empty());

    // First run populates the cache.
    let mut cpu = Interpreter::new(CODE, 0);
    cpu.x_mut()[30] = DONE;
    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| pc == DONE,
        |_, _, _, _| {},
    );
    assert_eq!(exit, Exit::Translated { pc: DONE });
    assert_eq!(cpu.x()[0], 3);
    assert_eq!(disp.cache().len(), 1);

    // Overwrite the second instruction in memory WITHOUT invalidating: the
    // cached decoded block still runs the old instruction.
    mem.write_insns(CODE + 4, &[add_x_imm(0, 0, 40)]);
    cpu.set_pc(CODE);
    cpu.x_mut()[0] = 0;
    cpu.x_mut()[30] = DONE;
    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| pc == DONE,
        |_, _, _, _| {},
    );
    assert_eq!(exit, Exit::Translated { pc: DONE });
    assert_eq!(cpu.x()[0], 3);

    // Invalidating a disjoint range leaves the cached block intact.
    disp.invalidate(CODE + 12..CODE + 24);
    assert_eq!(disp.cache().len(), 1);
    disp.invalidate(CODE - 8..CODE);
    assert_eq!(disp.cache().len(), 1);

    // Invalidating the modified instruction in the middle of the block evicts it,
    // so re-execution picks up the self-modified instruction.
    disp.invalidate(CODE + 4..CODE + 8);
    assert!(disp.cache().is_empty());

    cpu.set_pc(CODE);
    cpu.x_mut()[0] = 0;
    cpu.x_mut()[30] = DONE;
    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| pc == DONE,
        |_, _, _, _| {},
    );
    assert_eq!(exit, Exit::Translated { pc: DONE });
    assert_eq!(cpu.x()[0], 41);
    assert_eq!(disp.cache().len(), 1);
}

#[test]
fn faults_brk_and_undefined_return_as_before() {
    const CODE: u64 = 0x0010_0000;
    let mut mem = SparseMem::new();
    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();

    // BRK #0x55 right at the end of mapped memory: speculative block decode
    // must not fault on the unmapped word following BRK.
    mem.write_insns(CODE, &[movz_x(0, 7), brk(0x55)]);
    let mut cpu = Interpreter::new(CODE, 0);
    assert_eq!(
        disp.run_until_translated(&mut cpu, &mut mem, &mut sysregs, |_| false, |_, _, _, _| {}),
        Exit::Brk { imm: 0x55 }
    );
    assert_eq!(cpu.pc(), CODE + 4);
    assert_eq!(cpu.x()[0], 7);

    // Undefined instruction (`UDF #0` = 0x0000_0000).
    let udf_addr = CODE + 0x100;
    mem.write_insns(udf_addr, &[movz_x(1, 9), 0x0000_0000]);
    let mut cpu = Interpreter::new(udf_addr, 0);
    assert_eq!(
        disp.run_until_translated(&mut cpu, &mut mem, &mut sysregs, |_| false, |_, _, _, _| {}),
        Exit::Undefined {
            pc: udf_addr + 4,
            insn: 0,
        }
    );
    assert_eq!(cpu.x()[1], 9);

    // Misaligned PC fetch fault.
    let mut cpu = Interpreter::new(CODE + 2, 0);
    assert_eq!(
        disp.run_until_translated(&mut cpu, &mut mem, &mut sysregs, |_| false, |_, _, _, _| {}),
        Exit::Fault {
            addr: CODE + 2,
            write: false,
            misaligned: true,
        }
    );

    // Unmapped fetch fault.
    let mut cpu = Interpreter::new(0x0090_0000, 0);
    assert_eq!(
        disp.run_until_translated(&mut cpu, &mut mem, &mut sysregs, |_| false, |_, _, _, _| {}),
        Exit::Fault {
            addr: 0x0090_0000,
            write: false,
            misaligned: false,
        }
    );

    // Data load fault mid-block (loading from unmapped address 0x0080_0000).
    let fault_addr = CODE + 0x200;
    mem.write_insns(
        fault_addr,
        &[
            movz_x(2, 0),
            movk_x(2, 0x0080, 16),
            ldr_x_imm(3, 2, 0),
            brk(0),
        ],
    );
    let mut cpu = Interpreter::new(fault_addr, 0);
    assert_eq!(
        disp.run_until_translated(&mut cpu, &mut mem, &mut sysregs, |_| false, |_, _, _, _| {}),
        Exit::Fault {
            addr: 0x0080_0000,
            write: false,
            misaligned: false,
        }
    );
    assert_eq!(cpu.pc(), fault_addr + 8);
}

#[test]
fn cpu_state_round_trips_every_register() {
    let mut state = CpuState::default();
    for (i, slot) in state.x.iter_mut().enumerate() {
        *slot = 0x1000_0000_0000_0000 | (i as u64);
    }
    state.sp = 0x0000_7FFF_FFFF_F000;
    state.pc = 0x0000_0100_0000_4000;
    state.tpidr_el0 = 0x0000_0001_0000_8080;
    state.nzcv = 0xA000_0000; // N=1, Z=0, C=1, V=0
    state.fpcr = 0x03C0_0000; // RMode=3, FZ=1, DN=1
    state.fpsr = 0x0800_001F; // QC + all 5 IEEE exception flags
    for (i, slot) in state.v.iter_mut().enumerate() {
        *slot = (u128::from(i as u64) << 64) | u128::from(0xA5A5_0000 + i as u64);
    }

    let interp = Interpreter::from_state(state.clone());
    assert_eq!(interp.state(), state);
}

#[test]
fn dispatcher_throughput_baseline() {
    const CODE: u64 = 0x0010_0000;
    const ITERS: u64 = 600_000;
    const INSNS_PER_ITER: u64 = 5;
    const TOTAL_INSNS: u64 = ITERS * INSNS_PER_ITER + 1; // +1 for final brk

    // Tight 5-instruction loop:
    //   0x00: add  x0, x0, x1
    //   0x04: eor  x2, x0, x1
    //   0x08: add  x0, x0, #1
    //   0x0c: subs x1, x1, #1
    //   0x10: b.ne -16            (cond = 1 = NE)
    //   0x14: brk  #0
    let mut mem = SparseMem::new();
    mem.write_insns(
        CODE,
        &[
            add_x_reg(0, 0, 1),
            eor_x_reg(2, 0, 1),
            add_x_imm(0, 0, 1),
            subs_x_imm(1, 1, 1),
            b_cond(1, -16),
            brk(0),
        ],
    );

    let mut cpu = Interpreter::new(CODE, 0);
    cpu.x_mut()[1] = ITERS;
    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();

    let start = Instant::now();
    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |_| false,
        |_, _, _, _| panic!("unexpected syscall"),
    );
    let elapsed = start.elapsed();

    assert_eq!(exit, Exit::Brk { imm: 0 });
    assert_eq!(cpu.x()[1], 0);
    // Sum of (i + 1) for i = 1..=ITERS = ITERS * (ITERS + 1) / 2 + ITERS.
    let expected_x0 = ITERS * (ITERS + 1) / 2 + ITERS;
    assert_eq!(cpu.x()[0], expected_x0);

    let secs = elapsed.as_secs_f64().max(1e-9);
    let mips = (TOTAL_INSNS as f64 / secs) / 1e6;
    println!("dispatcher baseline: {TOTAL_INSNS} instructions in {secs:.4} s ({mips:.2} MIPS)");
}

#[test]
fn syscall_callback_can_rewrite_and_invalidate_block_cache() {
    const CALLER: u64 = 0x0010_0000;
    const HELPER: u64 = 0x0010_0100;
    const DONE: u64 = 0x0020_0000;

    let mut mem = SparseMem::new();
    // Caller:
    //   0x00: mov  x19, x30
    //   0x04: bl   HELPER          // first call: caches HELPER, x0 = 1
    //   0x08: mov  x20, x0         // save first result (1)
    //   0x0c: movz x8, #99         // syscall rewrites HELPER and invalidates cache
    //   0x10: svc  #0
    //   0x14: bl   HELPER          // second call: must run patched HELPER, x0 = 42
    //   0x18: add  x0, x20, x0     // x0 = 1 + 42 = 43
    //   0x1c: mov  x30, x19
    //   0x20: ret                  // returns to DONE
    let bl_first = (HELPER as i64) - ((CALLER + 0x04) as i64);
    let bl_second = (HELPER as i64) - ((CALLER + 0x14) as i64);
    mem.write_insns(
        CALLER,
        &[
            mov_x_reg(19, 30),
            bl_off(bl_first),
            mov_x_reg(20, 0),
            movz_x(8, 99),
            svc(0),
            bl_off(bl_second),
            add_x_reg(0, 20, 0),
            mov_x_reg(30, 19),
            ret_x(30),
        ],
    );
    mem.write_insns(HELPER, &[movz_x(0, 1), ret_x(30)]);

    let mut cpu = Interpreter::new(CALLER, 0);
    cpu.x_mut()[30] = DONE;
    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();

    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| pc == DONE,
        |c, m, cache, _imm| {
            assert_eq!(c.x()[8], 99);
            // Patch HELPER in guest memory and invalidate its cached block
            // directly from inside the syscall callback.
            m.write(HELPER, &movz_x(0, 42).to_le_bytes())
                .expect("writable helper page");
            cache.invalidate(HELPER..HELPER + 4);
        },
    );

    assert_eq!(exit, Exit::Translated { pc: DONE });
    assert_eq!(cpu.x()[20], 1);
    assert_eq!(cpu.x()[0], 43);
}

#[test]
fn page_boundary_fallthrough_checks_lookup_but_mid_page_split_does_not() {
    const PAGE_SIZE: u64 = 16 * 1024;
    const PAGE_END: u64 = 0x0010_4000;
    const START_NEAR_END: u64 = PAGE_END - 8;

    let mut mem = SparseMem::new();
    // Two sequential instructions at the end of an untranslated 16 KiB page,
    // falling straight through into PAGE_END (a translated page) with no branch.
    mem.write_insns(START_NEAR_END, &[movz_x(0, 1), add_x_imm(0, 0, 2)]);

    let mut cpu = Interpreter::new(START_NEAR_END, 0);
    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();
    let mut lookups = Vec::new();

    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| {
            lookups.push(pc);
            pc >= PAGE_END
        },
        |_, _, _, _| panic!("unexpected syscall"),
    );

    assert_eq!(exit, Exit::Translated { pc: PAGE_END });
    assert_eq!(cpu.pc(), PAGE_END);
    assert_eq!(cpu.x()[0], 3);
    assert_eq!(lookups, vec![START_NEAR_END, PAGE_END]);

    // A straight-line block exceeding MAX_BLOCK_INSNS (64) entirely inside a
    // single 16 KiB page splits mid-page without querying `lookup`.
    const MID_PAGE: u64 = 0x0020_0000;
    let mut long_block = vec![add_x_imm(0, 0, 1); 70];
    long_block.push(brk(0));
    assert!((long_block.len() as u64) * 4 < PAGE_SIZE);
    mem.write_insns(MID_PAGE, &long_block);

    let mut cpu2 = Interpreter::new(MID_PAGE, 0);
    lookups.clear();
    let exit2 = disp.run_until_translated(
        &mut cpu2,
        &mut mem,
        &mut sysregs,
        |pc| {
            lookups.push(pc);
            false
        },
        |_, _, _, _| panic!("unexpected syscall"),
    );

    assert_eq!(exit2, Exit::Brk { imm: 0 });
    assert_eq!(cpu2.x()[0], 70);
    assert_eq!(lookups, vec![MID_PAGE]);
}

#[test]
fn dispatcher_handles_pauth_branches_and_rejects_eretaa() {
    let mut mem = SparseMem::new();
    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();

    const ENTRY: u64 = 0x4000;
    const CALLEE: u64 = 0x8000;
    const TRANSLATED: u64 = 0xC000;

    // ENTRY: blraaz x1 -> CALLEE; then braa x2, sp -> TRANSLATED.
    mem.write_insns(
        ENTRY,
        &[
            0xD63F_083F, // blraaz x1
            0xD71F_085F, // braa x2, sp
        ],
    );
    // CALLEE: add x0, x0, #7; retaa (returns to ENTRY + 4 via X30).
    mem.write_insns(
        CALLEE,
        &[
            0x9100_1C00, // add x0, x0, #7
            0xD65F_0BFF, // retaa
        ],
    );

    let mut cpu = Interpreter::new(ENTRY, 0x10000);
    cpu.x_mut()[0] = 35;
    cpu.x_mut()[1] = CALLEE;
    cpu.x_mut()[2] = TRANSLATED;

    let mut lookups = Vec::new();
    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| {
            lookups.push(pc);
            pc == TRANSLATED
        },
        |_, _, _, _| panic!("unexpected syscall"),
    );
    assert_eq!(exit, Exit::Translated { pc: TRANSLATED });
    assert_eq!(cpu.x()[0], 42);
    assert_eq!(cpu.pc(), TRANSLATED);
    assert_eq!(lookups, vec![ENTRY, CALLEE, ENTRY + 4, TRANSLATED]);

    // ERETAA must decode as Undefined in the block cache too.
    const BAD: u64 = 0x14000;
    mem.write_insns(BAD, &[0xD69F_0BFF]);
    let mut cpu2 = Interpreter::new(BAD, 0x10000);
    let exit2 = disp.run_until_translated(
        &mut cpu2,
        &mut mem,
        &mut sysregs,
        |_| false,
        |_, _, _, _| panic!("unexpected syscall"),
    );
    assert_eq!(
        exit2,
        Exit::Undefined {
            pc: BAD,
            insn: 0xD69F_0BFF
        }
    );
}

#[test]
fn dispatcher_executes_hbc_bc_cond() {
    let mut mem = SparseMem::new();
    let mut sysregs = DefaultSysRegs::default();
    let mut disp = Dispatcher::new();

    const CODE: u64 = 0x0010_0000;
    const TARGET: u64 = 0x0010_0020;
    // Set Z=1 via CMP X0, #0 (`subs xzr, x0, #0`), then `bc.eq TARGET`,
    // fallback `movz x1, #99; brk #0`, and at TARGET `movz x1, #42; brk #0`.
    mem.write_insns(
        CODE,
        &[
            0xF100_001F, // cmp x0, #0
            0x5400_00F0, // bc.eq +28 -> TARGET (0x100004 + 28 = 0x100020)
            0xD280_0C61, // movz x1, #99
            brk(0),
        ],
    );
    mem.write_insns(
        TARGET,
        &[
            0xD280_0541, // movz x1, #42
            brk(0),
        ],
    );

    let mut cpu = Interpreter::new(CODE, 0);
    cpu.x_mut()[0] = 0;
    let mut lookups = Vec::new();
    let exit = disp.run_until_translated(
        &mut cpu,
        &mut mem,
        &mut sysregs,
        |pc| {
            lookups.push(pc);
            false
        },
        |_, _, _, _| panic!("unexpected syscall"),
    );
    assert_eq!(exit, Exit::Brk { imm: 0 });
    assert_eq!(cpu.x()[1], 42);
    assert_eq!(lookups, vec![CODE, TARGET]);
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Integration tests exercising `anzu-interp`'s public API directly against
//! [`HostMemory`] (heap buffers), concurrent native threads, and custom
//! [`SysRegHandler`] callbacks.

use std::sync::atomic::{AtomicU64, Ordering};

use anzu_interp::sysreg::{
    CTR_EL0, ID_AA64ISAR0_EL1, ID_AA64ISAR1_EL1, ID_AA64ISAR2_EL1, ID_AA64MMFR2_EL1,
    ID_AA64PFR0_EL1, MIDR_EL1, PstateImm, SVCR, TCO, TPIDR2_EL0,
};
use anzu_interp::{
    AtomicSize, CacheOp, CpuState, DefaultSysRegs, Exit, Features, HostMemory, INTERP_FEATURES,
    INTERP_ID_REGS, Interpreter, MemOrder, Memory, SysRegHandler,
};

#[repr(C, align(64))]
struct AlignedBuf {
    bytes: [u8; 4096],
}

impl AlignedBuf {
    fn new() -> Box<Self> {
        Box::new(Self { bytes: [0; 4096] })
    }

    fn write_program(&mut self, words: &[u32]) {
        for (i, w) in words.iter().enumerate() {
            self.bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
    }

    fn base(&self) -> u64 {
        self.bytes.as_ptr() as u64
    }
}

/// Runs a hand-assembled AArch64 program directly from a heap buffer via
/// `HostMemory`: a loop summing 1..=10, an `ldxr`/`stlxr` exclusive increment,
/// an `ldaddal` LSE atomic add, and `svc #0` exiting with all registers intact.
#[test]
fn hand_assembled_loop_exclusive_ldadd_and_svc() {
    let mut buf = AlignedBuf::new();
    let program: [u32; 14] = [
        0xD280_0000, // movz x0, #0          ; sum = 0
        0xD280_0021, // movz x1, #1          ; i = 1
        0x8B01_0000, // add  x0, x0, x1      ; loop: sum += i
        0x9100_0421, // add  x1, x1, #1      ; i += 1
        0xF100_2C3F, // cmp  x1, #11         ; i == 11?
        0x54FF_FFA1, // b.ne loop (-12)
        // Exclusive increment of [x10]: 7 -> 8
        0xC85F_7D42, // retry: ldxr x2, [x10]
        0x9100_0442, // add  x2, x2, #1
        0xC803_FD42, // stlxr w3, x2, [x10]
        0x35FF_FFA3, // cbnz w3, retry (-12)
        // LSE atomic add of +100 on [x10]: old=8 returned in x4, mem becomes 108
        0xD280_0C85, // movz x5, #100
        0xF8E5_0144, // ldaddal x5, x4, [x10]
        // Exit via Linux syscall 93 (exit)
        0xD280_0BA8, // movz x8, #93
        0xD400_0001, // svc  #0
    ];
    buf.write_program(&program);

    let data_off = 0x200usize;
    buf.bytes[data_off..data_off + 8].copy_from_slice(&7u64.to_le_bytes());

    let entry = buf.base();
    let sp = entry + 0x1000;
    let data_addr = entry + data_off as u64;

    let mut cpu = Interpreter::new(entry, sp);
    cpu.x_mut()[10] = data_addr;
    cpu.set_tpidr_el0(0xCAFE_BABE_1234_5678);

    // SAFETY: `program` only fetches from `buf` and touches `data_addr` inside `buf`.
    let mut mem = unsafe { HostMemory::new() };
    let mut sysregs = DefaultSysRegs::default();

    let exit = cpu.run(&mut mem, &mut sysregs);
    assert_eq!(exit, Exit::Svc { imm: 0 });
    assert_eq!(cpu.pc(), entry + 13 * 4, "pc stays on the svc instruction");
    assert_eq!(cpu.x()[0], 55, "sum of 1..=10");
    assert_eq!(cpu.x()[1], 11);
    assert_eq!(cpu.x()[2], 8, "value stored by stlxr");
    assert_eq!(cpu.x()[3], 0, "stlxr succeeded");
    assert_eq!(cpu.x()[4], 8, "ldaddal returned previous value");
    assert_eq!(cpu.x()[8], 93, "syscall number in x8");
    assert_eq!(cpu.tpidr_el0(), 0xCAFE_BABE_1234_5678);

    let final_val = u64::from_le_bytes(buf.bytes[data_off..data_off + 8].try_into().unwrap());
    assert_eq!(final_val, 108);
}

/// Proves that `LDXR`/`STLXR` and `LDADDAL` execute real host atomic
/// operations by racing the interpreter against a concurrent native Rust
/// thread incrementing the exact same `AtomicU64` words.
#[test]
fn concurrent_native_thread_and_interpreter_atomics_never_lose_updates() {
    const ITERS: u64 = 5_000;

    #[repr(C, align(64))]
    struct Shared {
        excl_word: AtomicU64,
        lse_word: AtomicU64,
    }
    let shared = Box::new(Shared {
        excl_word: AtomicU64::new(0),
        lse_word: AtomicU64::new(0),
    });
    let excl_addr = (&shared.excl_word as *const AtomicU64) as u64;
    let lse_addr = (&shared.lse_word as *const AtomicU64) as u64;

    let mut code = AlignedBuf::new();
    let program: [u32; 12] = [
        // Loop x9 times:
        // 1) LDXR/STLXR increment [x10]
        0xC85F_7D42, // retry: ldxr x2, [x10]
        0x9100_0442, // add  x2, x2, #1
        0xC803_FD42, // stlxr w3, x2, [x10]
        0x35FF_FFA3, // cbnz w3, retry (-12)
        // 2) LDADDAL increment [x11] by x1 (= 1)
        0xF8E1_017F, // ldaddal x1, xzr, [x11]
        // 3) Decrement loop counter x9
        0xF100_0529, // subs x9, x9, #1
        0x54FF_FF41, // b.ne top (-24)
        0xD503_3BBF, // dmb ish
        0xD400_0001, // svc #0
        0,
        0,
        0,
    ];
    code.write_program(&program);

    let entry = code.base();
    let sp = entry + 0x1000;

    std::thread::scope(|s| {
        let shared_ref = &*shared;
        let native = s.spawn(move || {
            for _ in 0..ITERS {
                shared_ref.excl_word.fetch_add(1, Ordering::AcqRel);
                shared_ref.lse_word.fetch_add(1, Ordering::AcqRel);
            }
        });

        let mut cpu = Interpreter::new(entry, sp);
        cpu.x_mut()[1] = 1;
        cpu.x_mut()[9] = ITERS;
        cpu.x_mut()[10] = excl_addr;
        cpu.x_mut()[11] = lse_addr;

        // SAFETY: `program` accesses only `code` and `shared`, both live for this scope.
        let mut mem = unsafe { HostMemory::new() };
        let mut sysregs = DefaultSysRegs::default();
        assert_eq!(cpu.run(&mut mem, &mut sysregs), Exit::Svc { imm: 0 });

        native.join().unwrap();
    });

    assert_eq!(
        shared.excl_word.load(Ordering::SeqCst),
        2 * ITERS,
        "ldxr/stlxr must not lose updates against native AtomicU64"
    );
    assert_eq!(
        shared.lse_word.load(Ordering::SeqCst),
        2 * ITERS,
        "ldaddal must not lose updates against native AtomicU64"
    );
}

/// Tests 128-bit host atomic operations (`LDXP`/`STLXP` and `CASPAL`) against
/// `HostMemory`.
#[test]
fn pair_exclusive_and_caspal_128bit_host_atomics() {
    let mut buf = AlignedBuf::new();
    let data_off = 0x200usize;
    buf.bytes[data_off..data_off + 8].copy_from_slice(&0x1111_2222_3333_4444u64.to_le_bytes());
    buf.bytes[data_off + 8..data_off + 16].copy_from_slice(&0x5555_6666_7777_8888u64.to_le_bytes());

    let program: [u32; 8] = [
        // ldaxp x0, x1, [x10]
        0xC87F_8540,
        // add x0, x0, #1 ; add x1, x1, #2
        0x9100_0400,
        0x9100_0821,
        // stlxp w6, x0, x1, [x10]
        0xC826_8540,
        // caspal x0, x1, x2, x3, [x10]  (expected x0:x1 matches, swaps in x2:x3)
        0x4860_FD42,
        // caspal x4, x5, x2, x3, [x10]  (expected x4:x5 mismatches, returns x2:x3 in x4:x5)
        0x4864_FD42,
        0xD400_0001, // svc #0
        0,
    ];
    buf.write_program(&program);

    let entry = buf.base();
    let mut cpu = Interpreter::new(entry, entry + 0x1000);
    cpu.x_mut()[2] = 0xAAAA_BBBB_CCCC_DDDD;
    cpu.x_mut()[3] = 0xEEEE_FFFF_0000_1111;
    cpu.x_mut()[4] = 0;
    cpu.x_mut()[5] = 0;
    cpu.x_mut()[10] = entry + data_off as u64;

    // SAFETY: all memory accesses stay inside `buf`.
    let mut mem = unsafe { HostMemory::new() };
    let mut sysregs = DefaultSysRegs::default();
    assert_eq!(cpu.run(&mut mem, &mut sysregs), Exit::Svc { imm: 0 });

    assert_eq!(cpu.x()[6], 0, "stlxp succeeded");
    assert_eq!(cpu.x()[0], 0x1111_2222_3333_4445);
    assert_eq!(cpu.x()[1], 0x5555_6666_7777_888A);
    assert_eq!(cpu.x()[4], 0xAAAA_BBBB_CCCC_DDDD);
    assert_eq!(cpu.x()[5], 0xEEEE_FFFF_0000_1111);

    let lo = u64::from_le_bytes(buf.bytes[data_off..data_off + 8].try_into().unwrap());
    let hi = u64::from_le_bytes(buf.bytes[data_off + 8..data_off + 16].try_into().unwrap());
    assert_eq!((lo, hi), (0xAAAA_BBBB_CCCC_DDDD, 0xEEEE_FFFF_0000_1111));
}

/// Verifies that `MRS`/`MSR` of runtime-owned system registers (`CTR_EL0`,
/// `MIDR_EL1`, `ID_AA64*`, `TPIDR2_EL0`, `SVCR`, `TCO`) and immediate PSTATE
/// writes (`SVCRSM`/`SVCRZA`/`SVCRSMZA`/`TCO`) are routed through
/// [`SysRegHandler`].
#[test]
fn sysreg_callback_handles_runtime_owned_registers() {
    struct MockRuntimeSysRegs {
        writes: Vec<(u32, u64)>,
        pstate_writes: Vec<PstateImm>,
    }

    impl SysRegHandler for MockRuntimeSysRegs {
        fn read(&mut self, reg: u32) -> Option<u64> {
            match reg {
                CTR_EL0 => Some(0x8444_8004),
                MIDR_EL1 => Some(0x610F_0001),
                ID_AA64PFR0_EL1 => Some(0x11_0011),
                ID_AA64ISAR0_EL1 => Some(0x21_2120),
                TPIDR2_EL0 => Some(0),
                SVCR => Some(0),
                TCO => Some(0),
                _ => None,
            }
        }

        fn write(&mut self, reg: u32, value: u64) -> bool {
            if matches!(reg, TPIDR2_EL0 | SVCR | TCO) {
                self.writes.push((reg, value));
                true
            } else {
                false
            }
        }

        fn write_pstate_imm(&mut self, field: PstateImm) -> bool {
            self.pstate_writes.push(field);
            true
        }
    }

    let mut cpu = Interpreter::new(0x1000, 0x2000);
    // SAFETY: none of the system instructions below access memory.
    let mut mem = unsafe { HostMemory::new() };
    let mut handler = MockRuntimeSysRegs {
        writes: Vec::new(),
        pstate_writes: Vec::new(),
    };

    // MRS of runtime-owned registers:
    assert_eq!(cpu.step_insn(0xD53B_0020, &mut mem, &mut handler), None); // mrs x0, ctr_el0
    assert_eq!(cpu.step_insn(0xD538_0001, &mut mem, &mut handler), None); // mrs x1, midr_el1
    assert_eq!(cpu.step_insn(0xD538_0402, &mut mem, &mut handler), None); // mrs x2, id_aa64pfr0_el1
    assert_eq!(cpu.step_insn(0xD538_0603, &mut mem, &mut handler), None); // mrs x3, id_aa64isar0_el1
    assert_eq!(cpu.step_insn(0xD53B_D0A4, &mut mem, &mut handler), None); // mrs x4, tpidr2_el0
    assert_eq!(cpu.step_insn(0xD53B_4245, &mut mem, &mut handler), None); // mrs x5, svcr
    assert_eq!(cpu.step_insn(0xD53B_42E6, &mut mem, &mut handler), None); // mrs x6, tco
    assert_eq!(cpu.x()[0], 0x8444_8004);
    assert_eq!(cpu.x()[1], 0x610F_0001);
    assert_eq!(cpu.x()[2], 0x11_0011);
    assert_eq!(cpu.x()[3], 0x21_2120);
    assert_eq!((cpu.x()[4], cpu.x()[5], cpu.x()[6]), (0, 0, 0));

    // MSR (register) of TPIDR2_EL0, SVCR, TCO:
    cpu.x_mut()[7] = 0x1234;
    assert_eq!(cpu.step_insn(0xD51B_D0A7, &mut mem, &mut handler), None); // msr tpidr2_el0, x7
    assert_eq!(cpu.step_insn(0xD51B_4247, &mut mem, &mut handler), None); // msr svcr, x7
    assert_eq!(cpu.step_insn(0xD51B_42E7, &mut mem, &mut handler), None); // msr tco, x7
    assert_eq!(
        handler.writes,
        vec![(TPIDR2_EL0, 0x1234), (SVCR, 0x1234), (TCO, 0x1234)]
    );

    // MSR (immediate) of SVCRSM, SVCRZA, SVCRSMZA, TCO:
    assert_eq!(cpu.step_insn(0xD503_437F, &mut mem, &mut handler), None); // msr svcrsm, #1
    assert_eq!(cpu.step_insn(0xD503_447F, &mut mem, &mut handler), None); // msr svcrza, #0
    assert_eq!(cpu.step_insn(0xD503_477F, &mut mem, &mut handler), None); // msr svcrsmza, #1
    assert_eq!(cpu.step_insn(0xD503_419F, &mut mem, &mut handler), None); // msr tco, #1
    assert_eq!(
        handler.pstate_writes,
        vec![
            PstateImm::SvcrSm(true),
            PstateImm::SvcrZa(false),
            PstateImm::SvcrSmZa(true),
            PstateImm::Tco(true),
        ]
    );

    // Interpreter-owned TPIDR_EL0 still updates CpuState directly:
    assert_eq!(cpu.step_insn(0xD51B_D047, &mut mem, &mut handler), None); // msr tpidr_el0, x7
    assert_eq!(cpu.state().tpidr_el0, 0x1234);
}

#[test]
fn exits_for_null_fault_brk_undefined_and_cpu_state_roundtrip() {
    let state = CpuState {
        x: [0x11; 31],
        sp: 0x4000,
        pc: 0x1000,
        nzcv: 0xA000_0000,
        v: [0x22; 32],
        fpcr: 0x0300_0000,
        fpsr: 0x0800_0001,
        tpidr_el0: 0x9999,
    };
    let mut cpu = Interpreter::from_state(state.clone());
    assert_eq!(cpu.state(), state);

    // SAFETY: null reads/writes are rejected by HostMemory before dereference.
    let mut mem = unsafe { HostMemory::new() };
    let mut sysregs = DefaultSysRegs::default();

    // Null load faults with addr = 0.
    cpu.x_mut()[1] = 0;
    assert_eq!(
        cpu.step_insn(0xF940_0020, &mut mem, &mut sysregs), // ldr x0, [x1]
        Some(Exit::Fault {
            addr: 0,
            write: false,
            misaligned: false,
        })
    );

    // BRK #0x42
    assert_eq!(
        cpu.step_insn(0xD420_0840, &mut mem, &mut sysregs),
        Some(Exit::Brk { imm: 0x42 })
    );

    // UDF #0
    assert_eq!(
        cpu.step_insn(0x0000_0000, &mut mem, &mut sysregs),
        Some(Exit::Undefined {
            pc: 0x1000,
            insn: 0,
        })
    );

    // Misaligned PC fault on step()
    cpu.set_pc(0x1002);
    assert_eq!(
        cpu.step(&mut mem, &mut sysregs),
        Some(Exit::Fault {
            addr: 0x1002,
            write: false,
            misaligned: true,
        })
    );
}

#[test]
fn exported_features_and_id_regs_agree() {
    assert!(INTERP_FEATURES.contains(Features::FP));
    assert!(INTERP_FEATURES.contains(Features::ASIMD));
    assert!(INTERP_FEATURES.contains(Features::LSE));
    assert!(INTERP_FEATURES.contains(Features::USCAT));
    assert!(INTERP_FEATURES.contains(Features::I8MM));
    assert!(INTERP_FEATURES.contains(Features::BF16));
    assert!(INTERP_FEATURES.contains(Features::CSSC));
    assert!(INTERP_FEATURES.contains(Features::HBC));
    assert!(INTERP_FEATURES.contains(Features::WFXT));

    let mut sysregs = DefaultSysRegs::default();
    assert_eq!(sysregs.read(MIDR_EL1), Some(INTERP_ID_REGS.midr_el1));
    assert_eq!(
        sysregs.read(ID_AA64PFR0_EL1),
        Some(INTERP_ID_REGS.id_aa64pfr0_el1)
    );
    assert_eq!(
        sysregs.read(ID_AA64ISAR0_EL1),
        Some(INTERP_ID_REGS.id_aa64isar0_el1)
    );
    assert_eq!(
        sysregs.read(ID_AA64ISAR1_EL1),
        Some(INTERP_ID_REGS.id_aa64isar1_el1)
    );
    assert_eq!(
        sysregs.read(ID_AA64ISAR2_EL1),
        Some(INTERP_ID_REGS.id_aa64isar2_el1)
    );
    assert_eq!(
        sysregs.read(ID_AA64MMFR2_EL1),
        Some(INTERP_ID_REGS.id_aa64mmfr2_el1)
    );
}

#[test]
fn cssc_unary_and_minmax_register_and_immediate() {
    let mut mem = unsafe { HostMemory::new() };
    let mut sysregs = DefaultSysRegs::default();

    // 1-source: CTZ (0b000110), CNT (0b000111), ABS (0b001000).
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[1] = 0xFFFF_FFFF_8000_0000; // low 32 bits = i32::MIN
    assert_eq!(cpu.step_insn(0x5AC0_2020, &mut mem, &mut sysregs), None); // abs w0, w1
    assert_eq!(cpu.x()[0], 0x8000_0000); // zero-extended i32::MIN

    cpu.x_mut()[1] = i64::MIN as u64;
    assert_eq!(cpu.step_insn(0xDAC0_2020, &mut mem, &mut sysregs), None); // abs x0, x1
    assert_eq!(cpu.x()[0], i64::MIN as u64);

    cpu.x_mut()[1] = (-42i64) as u64;
    assert_eq!(cpu.step_insn(0xDAC0_2020, &mut mem, &mut sysregs), None); // abs x0, x1
    assert_eq!(cpu.x()[0], 42);

    cpu.x_mut()[1] = 0xFFFF_FFFF_0000_00F0; // low 32 bits popcnt = 4
    assert_eq!(cpu.step_insn(0x5AC0_1C20, &mut mem, &mut sysregs), None); // cnt w0, w1
    assert_eq!(cpu.x()[0], 4);
    assert_eq!(cpu.step_insn(0xDAC0_1C20, &mut mem, &mut sysregs), None); // cnt x0, x1
    assert_eq!(cpu.x()[0], 36);

    cpu.x_mut()[1] = 0x0001_0000_0000_0000; // low 32 bits == 0 -> ctz32 = 32, ctz64 = 48
    assert_eq!(cpu.step_insn(0x5AC0_1820, &mut mem, &mut sysregs), None); // ctz w0, w1
    assert_eq!(cpu.x()[0], 32);
    assert_eq!(cpu.step_insn(0xDAC0_1820, &mut mem, &mut sysregs), None); // ctz x0, x1
    assert_eq!(cpu.x()[0], 48);
    assert_eq!(cpu.step_insn(0xDAC0_1BE0, &mut mem, &mut sysregs), None); // ctz x0, xzr
    assert_eq!(cpu.x()[0], 64);

    // 2-source register: SMAX, UMAX, SMIN, UMIN (32- and 64-bit).
    cpu.x_mut()[1] = 0xFFFF_FFFF_FFFF_FF9C; // -100 as i64 and i32
    cpu.x_mut()[2] = 5;
    assert_eq!(cpu.step_insn(0x1AC2_6020, &mut mem, &mut sysregs), None); // smax w0, w1, w2
    assert_eq!(cpu.x()[0], 5);
    assert_eq!(cpu.step_insn(0x1AC2_6420, &mut mem, &mut sysregs), None); // umax w0, w1, w2
    assert_eq!(cpu.x()[0], 0xFFFF_FF9C);
    assert_eq!(cpu.step_insn(0x9AC2_6820, &mut mem, &mut sysregs), None); // smin x0, x1, x2
    assert_eq!(cpu.x()[0], (-100i64) as u64);
    assert_eq!(cpu.step_insn(0x9AC2_6C20, &mut mem, &mut sysregs), None); // umin x0, x1, x2
    assert_eq!(cpu.x()[0], 5);

    // Immediate: SMAX/SMIN signed imm8 (-128..=127), UMAX/UMIN unsigned imm8 (0..=255).
    cpu.x_mut()[1] = 0xDEAD_BEEF_FFFF_FF00; // low 32 = -256
    assert_eq!(cpu.step_insn(0x11C2_0020, &mut mem, &mut sysregs), None); // smax w0, w1, #-128
    assert_eq!(cpu.x()[0], (-128i32 as u32) as u64);
    cpu.x_mut()[1] = (-200i64) as u64;
    assert_eq!(cpu.step_insn(0x91C3_FC20, &mut mem, &mut sysregs), None); // smax x0, x1, #-1
    assert_eq!(cpu.x()[0], (-1i64) as u64);
    cpu.x_mut()[1] = 10;
    assert_eq!(cpu.step_insn(0x91C7_FC20, &mut mem, &mut sysregs), None); // umax x0, x1, #255
    assert_eq!(cpu.x()[0], 255);
    cpu.x_mut()[1] = 500;
    assert_eq!(cpu.step_insn(0x11C9_FC20, &mut mem, &mut sysregs), None); // smin w0, w1, #127
    assert_eq!(cpu.x()[0], 127);
    assert_eq!(cpu.step_insn(0x91CF_FC20, &mut mem, &mut sysregs), None); // umin x0, x1, #255
    assert_eq!(cpu.x()[0], 255);

    // Reserved encodings in DP-imm 0b011 (ADDG/SUBG MTE, bit22=0 or bit20=1) stay Undefined.
    for bad in [0x9180_0020u32, 0xD180_0020, 0x91D0_0020] {
        let mut c = Interpreter::new(0x1000, 0x2000);
        assert_eq!(
            c.step_insn(bad, &mut mem, &mut sysregs),
            Some(Exit::Undefined {
                pc: 0x1000,
                insn: bad
            })
        );
    }
}

#[test]
fn hbc_bc_cond_and_wfxt_instructions() {
    let mut mem = unsafe { HostMemory::new() };
    let mut sysregs = DefaultSysRegs::default();

    // BC.EQ #16 (0x5400_0090) and BC.NE #16 (0x5400_0091)
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.set_nzcv(0x4000_0000); // Z = 1
    assert_eq!(cpu.step_insn(0x5400_0090, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.pc(), 0x1010);
    assert_eq!(cpu.step_insn(0x5400_0091, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.pc(), 0x1014);

    // WFET XZR / WFET X0 / WFIT XZR / WFIT X1 advance PC without touching state.
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[0] = u64::MAX;
    cpu.x_mut()[1] = 12345;
    cpu.set_nzcv(0xF000_0000);
    let before = cpu.state();
    for (idx, insn) in [0xD503_101Fu32, 0xD503_1000, 0xD503_103F, 0xD503_1021]
        .into_iter()
        .enumerate()
    {
        assert_eq!(cpu.step_insn(insn, &mut mem, &mut sysregs), None);
        assert_eq!(cpu.pc(), 0x1000 + 4 * (idx as u64 + 1));
        assert_eq!(cpu.x(), &before.x);
        assert_eq!(cpu.nzcv(), before.nzcv);
    }
}

#[test]
fn dpb_and_dpb2_invoke_host_cache_maintenance_and_fault_on_null() {
    struct LogMem(std::cell::RefCell<Vec<(u64, CacheOp)>>);
    impl Memory for LogMem {
        fn read(&self, _addr: u64, _buf: &mut [u8]) -> Result<(), u64> {
            Ok(())
        }
        fn write(&mut self, _addr: u64, _data: &[u8]) -> Result<(), u64> {
            Ok(())
        }
        fn cache_op(&self, addr: u64, op: CacheOp) -> Result<(), u64> {
            self.0.borrow_mut().push((addr, op));
            Ok(())
        }
    }
    let mut rec = LogMem(std::cell::RefCell::new(Vec::new()));
    let mut sysregs = DefaultSysRegs::default();
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[0] = 0x1234_5000;
    assert_eq!(cpu.step_insn(0xD50B_7C20, &mut rec, &mut sysregs), None); // dc cvap, x0
    assert_eq!(cpu.step_insn(0xD50B_7D20, &mut rec, &mut sysregs), None); // dc cvadp, x0
    assert_eq!(
        *rec.0.borrow(),
        vec![
            (0x1234_5000, CacheOp::DataCleanPop),
            (0x1234_5000, CacheOp::DataCleanPodp),
        ]
    );

    // HostMemory executes valid cache-line ops cleanly and rejects NULL.
    let mut buf = AlignedBuf::new();
    let mut host = unsafe { HostMemory::new() };
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[0] = std::ptr::from_mut(buf.as_mut()) as u64;
    assert_eq!(cpu.step_insn(0xD50B_7C20, &mut host, &mut sysregs), None);
    assert_eq!(cpu.step_insn(0xD50B_7D20, &mut host, &mut sysregs), None);
    cpu.x_mut()[0] = 0;
    assert_eq!(
        cpu.step_insn(0xD50B_7C20, &mut host, &mut sysregs),
        Some(Exit::Fault {
            addr: 0,
            write: false,
            misaligned: false,
        })
    );
}

#[test]
fn lse2_aligned_ldp_stp_single_copy_atomic_uses_host_atomics_without_tearing() {
    // 1. Verify Memory::atomic_load / atomic_store (AtomicSize::U128) is invoked
    //    when LDP/STP hits a 16-byte-aligned address.
    #[repr(C, align(16))]
    struct PairMem {
        buf: [u8; 32],
        loads: std::cell::Cell<usize>,
        stores: usize,
    }
    impl Memory for PairMem {
        fn read(&self, _addr: u64, _buf: &mut [u8]) -> Result<(), u64> {
            panic!("expected 16-byte atomic_load, got non-atomic read");
        }
        fn write(&mut self, _addr: u64, _data: &[u8]) -> Result<(), u64> {
            panic!("expected 16-byte atomic_store, got non-atomic write");
        }
        fn atomic_load(&self, addr: u64, size: AtomicSize, _order: MemOrder) -> Result<u128, u64> {
            assert_eq!(size, AtomicSize::U128);
            assert_eq!(addr, 0x2000);
            self.loads.set(self.loads.get() + 1);
            Ok(u128::from_le_bytes(self.buf[..16].try_into().unwrap()))
        }
        fn atomic_store(
            &mut self,
            addr: u64,
            size: AtomicSize,
            value: u128,
            _order: MemOrder,
        ) -> Result<(), u64> {
            assert_eq!(size, AtomicSize::U128);
            assert_eq!(addr, 0x2000);
            self.stores += 1;
            self.buf[..16].copy_from_slice(&value.to_le_bytes());
            Ok(())
        }
    }

    let mut mem = PairMem {
        buf: [0; 32],
        loads: std::cell::Cell::new(0),
        stores: 0,
    };
    let mut sysregs = DefaultSysRegs::default();
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[0] = 0x1111_2222_3333_4444;
    cpu.x_mut()[1] = 0x5555_6666_7777_8888;
    cpu.x_mut()[2] = 0x2000;
    assert_eq!(cpu.step_insn(0xA900_0440, &mut mem, &mut sysregs), None); // stp x0, x1, [x2]
    assert_eq!(mem.stores, 1);
    assert_eq!(cpu.step_insn(0xA940_1043, &mut mem, &mut sysregs), None); // ldp x3, x4, [x2]
    assert_eq!(mem.loads.get(), 1);
    assert_eq!(cpu.x()[3], 0x1111_2222_3333_4444);
    assert_eq!(cpu.x()[4], 0x5555_6666_7777_8888);

    // 2. Multi-threaded tear-freedom: a native thread alternates writing two
    //    16-byte patterns via HostMemory::atomic_store(U128) while the
    //    interpreter executes `stp`/`ldp` concurrently at the same 16-byte
    //    aligned address; neither thread may ever observe a torn pair.
    #[repr(C, align(16))]
    struct SharedPair {
        val: std::cell::UnsafeCell<u128>,
    }
    unsafe impl Sync for SharedPair {}
    let shared = Box::new(SharedPair {
        val: std::cell::UnsafeCell::new(0),
    });
    let addr = shared.val.get() as u64;
    const PAT_A: u64 = 0xAAAA_AAAA_AAAA_AAAA;
    const PAT_B: u64 = 0x5555_5555_5555_5555;
    let done = std::sync::atomic::AtomicBool::new(false);

    std::thread::scope(|s| {
        s.spawn(|| {
            let mut host = unsafe { HostMemory::new() };
            for i in 0..20_000u64 {
                let half = if i & 1 == 0 { PAT_A } else { PAT_B };
                let both = u128::from(half) | (u128::from(half) << 64);
                host.atomic_store(addr, AtomicSize::U128, both, MemOrder::Relaxed)
                    .unwrap();
                let seen = host
                    .atomic_load(addr, AtomicSize::U128, MemOrder::Relaxed)
                    .unwrap();
                let lo = seen as u64;
                let hi = (seen >> 64) as u64;
                assert_eq!(
                    lo, hi,
                    "native reader saw torn 16-byte pair: {lo:#x} vs {hi:#x}"
                );
            }
            done.store(true, Ordering::Release);
        });

        let mut interp_mem = unsafe { HostMemory::new() };
        let mut sr = DefaultSysRegs::default();
        let mut c = Interpreter::new(0x1000, 0x2000);
        c.x_mut()[2] = addr;
        let mut i = 0u64;
        while !done.load(Ordering::Acquire) {
            let half = if i & 1 == 0 { PAT_A } else { PAT_B };
            c.x_mut()[0] = half;
            c.x_mut()[1] = half;
            assert_eq!(c.step_insn(0xA900_0440, &mut interp_mem, &mut sr), None);
            assert_eq!(c.step_insn(0xA940_1043, &mut interp_mem, &mut sr), None);
            assert_eq!(
                c.x()[3],
                c.x()[4],
                "interpreter LDP saw torn 16-byte pair: {:#x} vs {:#x}",
                c.x()[3],
                c.x()[4]
            );
            i += 1;
        }
    });
}

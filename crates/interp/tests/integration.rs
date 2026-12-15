// SPDX-License-Identifier: GPL-3.0-or-later

//! Integration tests exercising `anzu-interp`'s public API directly against
//! [`HostMemory`] (heap buffers), concurrent native threads, and custom
//! [`SysRegHandler`] callbacks.

use std::sync::atomic::{AtomicU64, Ordering};

use anzu_interp::sysreg::{
    CTR_EL0, ID_AA64ISAR0_EL1, ID_AA64ISAR1_EL1, ID_AA64MMFR0_EL1, ID_AA64MMFR2_EL1,
    ID_AA64PFR0_EL1, MIDR_EL1, PstateImm, SVCR, TCO, TPIDR2_EL0,
};
use anzu_interp::{
    AtomicSize, CacheOp, CounterSource, CpuState, DefaultSysRegs, Exit, Features, HostMemory,
    INTERP_FEATURES, INTERP_ID_REGS, Interpreter, MemOrder, Memory, SysRegHandler,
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

const MRS_X0_CNTVCT: u32 = 0xD53B_E040; // mrs x0, cntvct_el0
const MRS_X1_CNTFRQ: u32 = 0xD53B_E001; // mrs x1, cntfrq_el0
const MRS_X2_CNTVCTSS: u32 = 0xD53B_E0C2; // mrs x2, cntvctss_el0
const MSR_CNTVCT_X0: u32 = 0xD51B_E040; // msr cntvct_el0, x0

/// A counter that reports a fixed frequency and steps by 7 on each read.
struct TestCounter {
    frequency: u64,
    next: u64,
}

impl CounterSource for TestCounter {
    fn frequency(&mut self) -> u64 {
        self.frequency
    }

    fn count(&mut self) -> u64 {
        let count = self.next;
        self.next += 7;
        count
    }
}

/// The interpreter's default ID registers with an embedder counter and a
/// chosen `ID_AA64MMFR0_EL1.ECV`.
struct CounterSysRegs {
    regs: DefaultSysRegs,
    counter: Option<TestCounter>,
}

impl CounterSysRegs {
    fn new(counter: Option<TestCounter>, ecv: bool) -> Self {
        let mut regs = DefaultSysRegs::default();
        regs.id_regs.id_aa64mmfr0_el1 &= !(0xf << 60);
        if ecv {
            regs.id_regs.id_aa64mmfr0_el1 |= 1 << 60;
        }
        Self { regs, counter }
    }
}

impl SysRegHandler for CounterSysRegs {
    fn read(&mut self, reg: u32) -> Option<u64> {
        self.regs.read(reg)
    }

    fn counter(&mut self) -> Option<&mut dyn CounterSource> {
        self.counter.as_mut().map(|c| c as &mut dyn CounterSource)
    }
}

/// Without a `CounterSource` the fallback counter reports a nominal 1 GHz
/// and advances monotonically across `CNTVCT_EL0` and `CNTVCTSS_EL0` reads.
#[test]
fn default_counter_is_deterministic() {
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    // SAFETY: none of the system instructions below access memory.
    let mut mem = unsafe { HostMemory::new() };
    let mut sysregs = DefaultSysRegs::default();

    assert_eq!(cpu.step_insn(MRS_X1_CNTFRQ, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.x()[1], 1_000_000_000);
    assert_eq!(cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut sysregs), None);
    let t0 = cpu.x()[0];
    assert!(t0 >= 1);
    assert_eq!(cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut sysregs), None);
    let t1 = cpu.x()[0];
    assert!(t1 > t0, "expected {t1} > {t0}");
    // The default CPU model has FEAT_ECV, so CNTVCTSS_EL0 shares the counter.
    assert_eq!(cpu.step_insn(MRS_X2_CNTVCTSS, &mut mem, &mut sysregs), None);
    let t2 = cpu.x()[2];
    assert!(t2 > t1, "expected {t2} > {t1}");
}

/// `CNTFRQ_EL0` and `CNTVCT_EL0` come from the handler's `CounterSource`,
/// and the counter registers stay read-only at EL0.
#[test]
fn counter_source_backs_cntfrq_and_cntvct() {
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    // SAFETY: none of the system instructions below access memory.
    let mut mem = unsafe { HostMemory::new() };
    let counter = TestCounter {
        frequency: 24_000_000,
        next: 0x1234_5678_9000,
    };
    let mut sysregs = CounterSysRegs::new(Some(counter), false);

    assert_eq!(cpu.step_insn(MRS_X1_CNTFRQ, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.x()[1], 24_000_000);
    assert_eq!(cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.x()[0], 0x1234_5678_9000);
    assert_eq!(cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.x()[0], 0x1234_5678_9007);

    let pc = cpu.pc();
    assert_eq!(
        cpu.step_insn(MSR_CNTVCT_X0, &mut mem, &mut sysregs),
        Some(Exit::Undefined {
            pc,
            insn: MSR_CNTVCT_X0,
        })
    );
}

/// `CNTVCTSS_EL0` reads the source's count when the handler's
/// `ID_AA64MMFR0_EL1` advertises `FEAT_ECV`, and is UNDEFINED otherwise.
#[test]
fn cntvctss_follows_ecv() {
    // SAFETY: none of the system instructions below access memory.
    let mut mem = unsafe { HostMemory::new() };
    let counter = || TestCounter {
        frequency: 24_000_000,
        next: 500,
    };

    let mut cpu = Interpreter::new(0x1000, 0x2000);
    let mut with_ecv = CounterSysRegs::new(Some(counter()), true);
    assert_eq!(with_ecv.read(ID_AA64MMFR0_EL1).unwrap() >> 60, 1);
    assert_eq!(
        cpu.step_insn(MRS_X2_CNTVCTSS, &mut mem, &mut with_ecv),
        None
    );
    assert_eq!(cpu.x()[2], 500);
    assert_eq!(cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut with_ecv), None);
    assert_eq!(cpu.x()[0], 507);

    // With ECV but no source, CNTVCTSS_EL0 shares the deterministic counter.
    let mut deterministic = CounterSysRegs::new(None, true);
    assert_eq!(
        cpu.step_insn(MRS_X2_CNTVCTSS, &mut mem, &mut deterministic),
        None
    );
    assert_eq!(
        cpu.step_insn(MRS_X0_CNTVCT, &mut mem, &mut deterministic),
        None
    );
    assert!(
        cpu.x()[0] > cpu.x()[2],
        "expected {} > {}",
        cpu.x()[0],
        cpu.x()[2]
    );

    let mut cpu = Interpreter::new(0x1000, 0x2000);
    let mut without_ecv = CounterSysRegs::new(Some(counter()), false);
    assert_eq!(
        cpu.step_insn(MRS_X2_CNTVCTSS, &mut mem, &mut without_ecv),
        Some(Exit::Undefined {
            pc: 0x1000,
            insn: MRS_X2_CNTVCTSS,
        })
    );
    assert_eq!(cpu.x()[2], 0);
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
    assert!(INTERP_FEATURES.contains(Features::ECV));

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
        sysregs.read(ID_AA64MMFR2_EL1),
        Some(INTERP_ID_REGS.id_aa64mmfr2_el1)
    );
    // ECV (bits 63:60) = 1: CNTVCTSS_EL0.
    assert_eq!(
        sysregs.read(ID_AA64MMFR0_EL1),
        Some(INTERP_ID_REGS.id_aa64mmfr0_el1)
    );
    assert_eq!(INTERP_ID_REGS.id_aa64mmfr0_el1 >> 60, 1);
}

struct BufMem {
    base: u64,
    bytes: Vec<u8>,
}

impl BufMem {
    fn new(base: u64, size: usize) -> Self {
        Self {
            base,
            bytes: vec![0; size],
        }
    }

    fn write_insns(&mut self, addr: u64, insns: &[u32]) {
        for (i, w) in insns.iter().enumerate() {
            self.write(addr + (i as u64) * 4, &w.to_le_bytes()).unwrap();
        }
    }
}

impl Memory for BufMem {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), u64> {
        let end = addr.checked_add(buf.len() as u64).ok_or(addr)?;
        if addr < self.base || end > self.base + self.bytes.len() as u64 {
            return Err(addr);
        }
        let off = (addr - self.base) as usize;
        buf.copy_from_slice(&self.bytes[off..off + buf.len()]);
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), u64> {
        let end = addr.checked_add(data.len() as u64).ok_or(addr)?;
        if addr < self.base || end > self.base + self.bytes.len() as u64 {
            return Err(addr);
        }
        let off = (addr - self.base) as usize;
        self.bytes[off..off + data.len()].copy_from_slice(data);
        Ok(())
    }
}

#[test]
fn hint_space_all_immediates_and_xpaclri() {
    let mut mem = BufMem::new(0x1000, 0x1000);
    let mut sysregs = DefaultSysRegs::default();

    for imm7 in 0u32..128 {
        let insn = 0xD503_201F | (imm7 << 5);
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        cpu.x_mut()[0] = 0x1122_3344_5566_7788;
        cpu.x_mut()[16] = 0xABCD_0001_0000_0001;
        cpu.x_mut()[17] = 0x55AA_1234_5678_9ABC;
        cpu.x_mut()[30] = 0x2345_6700_0001_2340; // bit 55 = 0, top bits non-zero
        cpu.set_nzcv(0xA000_0000);
        let before = cpu.state();

        let exit = cpu.step_insn(insn, &mut mem, &mut sysregs);
        assert_eq!(exit, None, "HINT #{imm7} ({insn:#010x}) failed");
        assert_eq!(cpu.pc(), 0x1004);
        assert_eq!(cpu.nzcv(), before.nzcv);
        assert_eq!(cpu.sp(), before.sp);
        assert_eq!(cpu.x()[16], before.x[16]);
        assert_eq!(cpu.x()[17], before.x[17]);

        if imm7 == 7 {
            // XPACLRI strips bits 63:47 (sign-extending bit 55 = 0) from X30.
            assert_eq!(cpu.x()[30], 0x0000_6700_0001_2340);
        } else {
            assert_eq!(cpu.x()[30], before.x[30], "HINT #{imm7} modified X30");
        }
    }

    // XPACLRI with bit 55 = 1 sign-extends 1s into bits 63:47.
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[30] = 0x1281_2345_6789_ABCD;
    assert_eq!(cpu.step_insn(0xD503_20FF, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.x()[30], 0xFFFF_A345_6789_ABCD);
}

#[test]
fn pauth_data_processing_pac_aut_xpac_and_pacga() {
    let mut mem = BufMem::new(0x1000, 0x1000);
    let mut sysregs = DefaultSysRegs::default();

    // All 16 PAC* / AUT* 1-source forms execute as identity with keys disabled.
    let identity_words: &[u32] = &[
        0xDAC1_0020, // pacia x0, x1
        0xDAC1_03E0, // pacia x0, sp
        0xDAC1_0420, // pacib x0, x1
        0xDAC1_0820, // pacda x0, x1
        0xDAC1_0C20, // pacdb x0, x1
        0xDAC1_1020, // autia x0, x1
        0xDAC1_13E0, // autia x0, sp
        0xDAC1_1420, // autib x0, x1
        0xDAC1_1820, // autda x0, x1
        0xDAC1_1C20, // autdb x0, x1
        0xDAC1_23E0, // paciza x0
        0xDAC1_27E0, // pacizb x0
        0xDAC1_2BE0, // pacdza x0
        0xDAC1_2FE0, // pacdzb x0
        0xDAC1_33E0, // autiza x0
        0xDAC1_37E0, // autizb x0
        0xDAC1_3BE0, // autdza x0
        0xDAC1_3FE0, // autdzb x0
    ];
    for &insn in identity_words {
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        cpu.x_mut()[0] = 0xDEAD_BEEF_1234_5678;
        cpu.x_mut()[1] = 0xCAFE_BABE_0000_0042;
        assert_eq!(cpu.step_insn(insn, &mut mem, &mut sysregs), None);
        assert_eq!(cpu.x()[0], 0xDEAD_BEEF_1234_5678, "{insn:#010x}");
        assert_eq!(cpu.x()[1], 0xCAFE_BABE_0000_0042);
        assert_eq!(cpu.pc(), 0x1004);
    }

    // Invalid Rn != 31 for Z-forms and XPAC*, or sf == 0, must be Undefined.
    for &bad in &[
        0xDAC1_2020, // paciza with rn=1
        0xDAC1_4020, // xpaci with rn=1
        0xDAC1_4420, // xpacd with rn=1
        0x5AC1_0020, // sf=0 pacia
        0x1AC2_3020, // sf=0 pacga
    ] {
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        assert_eq!(
            cpu.step_insn(bad, &mut mem, &mut sysregs),
            Some(Exit::Undefined {
                pc: 0x1000,
                insn: bad
            })
        );
    }

    // Darwin uses TBI0 = 1, TBID0 = 1, TBI1 = 0: XPACI strips 63:47 for both
    // halves, while XPACD preserves 63:56 when bit 55 == 0 and fills 63:47 when
    // bit 55 == 1. Also check the exact vectors captured on macOS runners.
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[0] = 0xAB12_3456_789A_BCDE; // bit 55 = 0, top byte = 0xAB
    cpu.x_mut()[1] = 0xAB92_3456_789A_BCDE; // bit 55 = 1, top byte = 0xAB
    cpu.x_mut()[2] = 0xAB12_3456_789A_BCDE; // bit 55 = 0, top byte = 0xAB
    cpu.x_mut()[3] = 0xAB92_3456_789A_BCDE; // bit 55 = 1, top byte = 0xAB
    cpu.x_mut()[4] = 0x4450_F636_0D2B_CD25; // macOS CI vector (bit 55 = 0)
    cpu.x_mut()[5] = 0xF388_6E69_DF54_8368; // macOS CI vector (bit 55 = 1)
    assert_eq!(cpu.step_insn(0xDAC1_43E0, &mut mem, &mut sysregs), None); // xpaci x0
    assert_eq!(cpu.step_insn(0xDAC1_43E1, &mut mem, &mut sysregs), None); // xpaci x1
    assert_eq!(cpu.step_insn(0xDAC1_47E2, &mut mem, &mut sysregs), None); // xpacd x2
    assert_eq!(cpu.step_insn(0xDAC1_47E3, &mut mem, &mut sysregs), None); // xpacd x3
    assert_eq!(cpu.step_insn(0xDAC1_47E4, &mut mem, &mut sysregs), None); // xpacd x4
    assert_eq!(cpu.step_insn(0xDAC1_47E5, &mut mem, &mut sysregs), None); // xpacd x5
    assert_eq!(cpu.x()[0], 0x0000_3456_789A_BCDE);
    assert_eq!(cpu.x()[1], 0xFFFF_B456_789A_BCDE);
    assert_eq!(cpu.x()[2], 0xAB00_3456_789A_BCDE);
    assert_eq!(cpu.x()[3], 0xFFFF_B456_789A_BCDE);
    assert_eq!(cpu.x()[4], 0x4400_7636_0D2B_CD25);
    assert_eq!(cpu.x()[5], 0xFFFF_EE69_DF54_8368);

    // PACGA writes 0 (preserving the architectural zero low 32 bits).
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[0] = 0xFFFF_FFFF_FFFF_FFFF;
    cpu.x_mut()[1] = 0x1234_5678_9ABC_DEF0;
    cpu.x_mut()[2] = 0x0FED_CBA9_8765_4321;
    assert_eq!(cpu.step_insn(0x9AC2_3020, &mut mem, &mut sysregs), None); // pacga x0, x1, x2
    assert_eq!(cpu.x()[0], 0);
    cpu.x_mut()[0] = 0x1111_2222_3333_4444;
    assert_eq!(cpu.step_insn(0x9ADF_3020, &mut mem, &mut sysregs), None); // pacga x0, x1, sp
    assert_eq!(cpu.x()[0], 0);
}

#[test]
fn pauth_branches_and_bti_no_landing_pad_checks() {
    let mut mem = BufMem::new(0x1000, 0x1000);
    let mut sysregs = DefaultSysRegs::default();

    // BRAAZ / BRABZ / BRAA / BRAB jump to Xn without modifying X30.
    for &(insn, rn) in &[
        (0xD61F_083F, 1usize), // braaz x1
        (0xD61F_0C5F, 2),      // brabz x2
        (0xD71F_0822, 1),      // braa x1, x2
        (0xD71F_083F, 1),      // braa x1, sp
        (0xD71F_0C43, 2),      // brab x2, x3
    ] {
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        cpu.x_mut()[rn] = 0x1400;
        cpu.x_mut()[30] = 0x9999;
        assert_eq!(cpu.step_insn(insn, &mut mem, &mut sysregs), None);
        assert_eq!(cpu.pc(), 0x1400, "{insn:#010x}");
        assert_eq!(cpu.x()[30], 0x9999);
    }

    // BLRAAZ / BLRABZ / BLRAA / BLRAB set X30 = pc + 4 and branch to old Xn.
    for &(insn, rn) in &[
        (0xD63F_087F, 3usize), // blraaz x3
        (0xD63F_0C9F, 4),      // blrabz x4
        (0xD73F_0864, 3),      // blraa x3, x4
        (0xD73F_0C85, 4),      // blrab x4, x5
        (0xD63F_0BDF, 30),     // blraaz x30 (reads old X30 before linking)
    ] {
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        cpu.x_mut()[rn] = 0x1500;
        assert_eq!(cpu.step_insn(insn, &mut mem, &mut sysregs), None);
        assert_eq!(cpu.pc(), 0x1500, "{insn:#010x}");
        assert_eq!(cpu.x()[30], 0x1004);
    }

    // RETAA / RETAB branch to X30 (even though their Rn field is 31).
    for &insn in &[0xD65F_0BFF, 0xD65F_0FFF] {
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        cpu.x_mut()[30] = 0x1600;
        assert_eq!(cpu.step_insn(insn, &mut mem, &mut sysregs), None);
        assert_eq!(cpu.pc(), 0x1600, "{insn:#010x}");
    }

    // ERETAA, ERETAB, and malformed RETAA (Rn != 31) remain Undefined at EL0.
    for &bad in &[0xD69F_0BFF, 0xD69F_0FFF, 0xD65F_0BDF] {
        let mut cpu = Interpreter::new(0x1000, 0x2000);
        assert_eq!(
            cpu.step_insn(bad, &mut mem, &mut sysregs),
            Some(Exit::Undefined {
                pc: 0x1000,
                insn: bad
            })
        );
    }

    // BTI: indirect branch directly to a non-BTI instruction (ADD X0, X0, #1)
    // executes with no landing-pad fault, and BTI c/j/jc are NOPs.
    let target = 0x1200u64;
    mem.write_insns(
        0x1000,
        &[
            0xD61F_083F, // braaz x1 -> 0x1200 (not a BTI landing pad)
        ],
    );
    mem.write_insns(
        target,
        &[
            0x9100_0400, // add x0, x0, #1
            0xD503_245F, // bti c
            0xD503_249F, // bti j
            0xD503_24DF, // bti jc
            0xD420_0000, // brk #0
        ],
    );
    let mut cpu = Interpreter::new(0x1000, 0x2000);
    cpu.x_mut()[0] = 41;
    cpu.x_mut()[1] = target;
    assert_eq!(cpu.run(&mut mem, &mut sysregs), Exit::Brk { imm: 0 });
    assert_eq!(cpu.x()[0], 42);
}

#[test]
fn pauth_ldraa_and_ldrab_with_and_without_writeback() {
    let mut mem = BufMem::new(0x1000, 0x2000);
    let mut sysregs = DefaultSysRegs::default();

    let base = 0x2000u64;
    mem.write(base, &0x1111_1111_1111_1111u64.to_le_bytes())
        .unwrap();
    mem.write(base + 16, &0x2222_2222_2222_2222u64.to_le_bytes())
        .unwrap();
    mem.write(base - 16, &0x3333_3333_3333_3333u64.to_le_bytes())
        .unwrap();
    mem.write(base + 24, &0x4444_4444_4444_4444u64.to_le_bytes())
        .unwrap();
    mem.write(base - 24, &0x5555_5555_5555_5555u64.to_le_bytes())
        .unwrap();
    mem.write(base - 4096, &0x6666_6666_6666_6666u64.to_le_bytes())
        .unwrap();

    // Offset forms (W=0): base register unchanged.
    let mut cpu = Interpreter::new(0x1000, base);
    cpu.x_mut()[1] = base;
    assert_eq!(cpu.step_insn(0xF820_0420, &mut mem, &mut sysregs), None); // ldraa x0, [x1]
    assert_eq!(cpu.x()[0], 0x1111_1111_1111_1111);
    assert_eq!(cpu.x()[1], base);

    assert_eq!(cpu.step_insn(0xF820_2420, &mut mem, &mut sysregs), None); // ldraa x0, [x1, #16]
    assert_eq!(cpu.x()[0], 0x2222_2222_2222_2222);
    assert_eq!(cpu.x()[1], base);

    assert_eq!(cpu.step_insn(0xF87F_E420, &mut mem, &mut sysregs), None); // ldraa x0, [x1, #-16]
    assert_eq!(cpu.x()[0], 0x3333_3333_3333_3333);
    assert_eq!(cpu.x()[1], base);

    // Minimum signed offset: -4096 (S=1, imm9=0 -> 0xF8E0_0420 for ldrab x0, [x1, #-4096]).
    assert_eq!(cpu.step_insn(0xF8E0_0420, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.x()[0], 0x6666_6666_6666_6666);

    // Pre-index writeback forms (W=1): base register (Xn or SP) updated.
    assert_eq!(cpu.step_insn(0xF820_3C20, &mut mem, &mut sysregs), None); // ldraa x0, [x1, #24]!
    assert_eq!(cpu.x()[0], 0x4444_4444_4444_4444);
    assert_eq!(cpu.x()[1], base + 24);

    cpu.x_mut()[1] = base;
    assert_eq!(cpu.step_insn(0xF87F_DC20, &mut mem, &mut sysregs), None); // ldraa x0, [x1, #-24]!
    assert_eq!(cpu.x()[0], 0x5555_5555_5555_5555);
    assert_eq!(cpu.x()[1], base - 24);

    // SP base with writeback: ldrab x2, [sp, #16]!
    assert_eq!(cpu.step_insn(0xF8A0_2FE2, &mut mem, &mut sysregs), None);
    assert_eq!(cpu.x()[2], 0x2222_2222_2222_2222);
    assert_eq!(cpu.sp(), base + 16);

    // Faulting writeback load leaves both Rt and Rn untouched.
    cpu.x_mut()[0] = 0xAAAA;
    cpu.x_mut()[1] = 0xDEAD_0000;
    assert_eq!(
        cpu.step_insn(0xF820_3C20, &mut mem, &mut sysregs),
        Some(Exit::Fault {
            addr: 0xDEAD_0018,
            write: false,
            misaligned: false,
        })
    );
    assert_eq!(cpu.x()[0], 0xAAAA);
    assert_eq!(cpu.x()[1], 0xDEAD_0000);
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

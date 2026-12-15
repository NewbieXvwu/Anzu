// SPDX-License-Identifier: GPL-3.0-or-later
//! Arm ARM, Synchronization and semaphores: an exception return clears
//! the local monitor even if memory still holds the value LDXR observed.

use anzu_interp::{DefaultSysRegs, Dispatcher, Exit, HostMemory, Interpreter};
use std::sync::atomic::{AtomicU64, Ordering};

const LDXR: u32 = 0xc85f_7d42; // ldxr x2, [x10]
const STXR: u32 = 0xc803_7d42; // stxr w3, x2, [x10]

fn step(cpu: &mut Interpreter, mem: &mut HostMemory, insn: u32) -> Option<Exit> {
    cpu.step_insn(insn, mem, &mut DefaultSysRegs::default())
}

#[test]
fn exception_cancels_exclusive() {
    for trap in [0xd400_0001, 0xd420_0000, 0, 0xf940_0000] {
        // svc, brk, udf, ldr x0,[x0]
        let word = AtomicU64::new(7);
        let mut cpu = Interpreter::new(0, 0);
        cpu.x_mut()[10] = word.as_ptr() as u64;
        // SAFETY: only word is accessed; HostMemory rejects a null address.
        let mut mem = unsafe { HostMemory::new() };
        assert_eq!(step(&mut cpu, &mut mem, LDXR), None);
        assert!(step(&mut cpu, &mut mem, trap).is_some());
        cpu.x_mut()[2] = 9;
        assert_eq!(step(&mut cpu, &mut mem, STXR), None);
        assert_eq!(cpu.x()[3], 1, "trap {trap:#x}");
        assert_eq!(word.load(Ordering::Relaxed), 7);
    }
}

#[test]
fn fetch_fault_cancels_exclusive() {
    for pc in [0, 2] {
        let word = AtomicU64::new(7);
        let mut cpu = Interpreter::new(0, 0);
        cpu.x_mut()[10] = word.as_ptr() as u64;
        // SAFETY: null and unaligned PC are rejected before dereference.
        let mut mem = unsafe { HostMemory::new() };
        assert_eq!(step(&mut cpu, &mut mem, LDXR), None);
        cpu.set_pc(pc);
        assert!(matches!(
            cpu.step(&mut mem, &mut DefaultSysRegs::default()),
            Some(Exit::Fault { .. })
        ));
        assert_eq!(step(&mut cpu, &mut mem, STXR), None);
        assert_eq!(cpu.x()[3], 1);
    }
}

#[test]
fn cached_exception_cancels_exclusive() {
    let code = [LDXR, 0xd420_0000];
    let word = AtomicU64::new(7);
    let mut cpu = Interpreter::new(code.as_ptr() as u64, 0);
    cpu.x_mut()[10] = word.as_ptr() as u64;
    // SAFETY: BRK ends the block and [x10] points at word.
    let mut mem = unsafe { HostMemory::new() };
    assert_eq!(
        Dispatcher::new().run_until_translated(
            &mut cpu,
            &mut mem,
            &mut DefaultSysRegs::default(),
            |_| false,
            |_, _, _, _| unreachable!()
        ),
        Exit::Brk { imm: 0 }
    );
    assert_eq!(step(&mut cpu, &mut mem, STXR), None);
    assert_eq!(cpu.x()[3], 1);
}

#[test]
fn monitor_requires_same_address_and_width_and_no_clrex() {
    let words = [AtomicU64::new(7), AtomicU64::new(7)];
    // SAFETY: both addresses point to live aligned words, accessed serially.
    let mut mem = unsafe { HostMemory::new() };
    for case in 0..4 {
        let mut cpu = Interpreter::new(0, 0);
        cpu.x_mut()[10] = words[0].as_ptr() as u64;
        assert_eq!(step(&mut cpu, &mut mem, LDXR), None);
        if case == 0 {
            cpu.x_mut()[10] = words[1].as_ptr() as u64;
        }
        if case == 1 {
            assert_eq!(step(&mut cpu, &mut mem, 0xd503_3f5f), None);
        }
        let store = if case == 2 { STXR & !(1 << 30) } else { STXR };
        assert_eq!(step(&mut cpu, &mut mem, store), None);
        assert_eq!(cpu.x()[3], u64::from(case != 3));
    }
}

#[cfg(target_arch = "aarch64")]
#[test]
fn native_exclusives_race_interpreted_ldadd() {
    use std::sync::{
        Barrier,
        atomic::{AtomicU8, AtomicU16, AtomicU32},
    };
    // Keep each byte trial below wraparound; many independent starts
    // make loss visible without relying on a particular scheduling order.
    macro_rules! race {
        ($ty:ty, $load:literal, $store:literal, $scale:expr) => {{
            let word = <$ty>::new(0);
            let start = Barrier::new(2);
            let mut cpu = Interpreter::new(0, 0);
            cpu.x_mut()[10] = word.as_ptr() as u64;
            cpu.x_mut()[1] = 1;
            // SAFETY: LDADDAL touches only the aligned, live atomic word.
            let mut mem = unsafe { HostMemory::new() };
            for trial in 0..64 {
                word.store(0, Ordering::Relaxed);
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        start.wait();
                        for _ in 0..100 {
                            // SAFETY: same address and width as the guest atomic.
                            unsafe {
                                core::arch::asm!(
                                    "2:", $load, "add {val}, {val}, #1", $store,
                                    "cbnz {status:w}, 2b",
                                    ptr = in(reg) word.as_ptr(),
                                    val = out(reg) _, status = out(reg) _,
                                    options(nostack),
                                );
                            }
                        }
                    });
                    start.wait();
                    for _ in 0..100 {
                        let insn = 0x38e1_015f | ($scale << 30); // ldaddal x1, xzr, [x10]
                        assert_eq!(step(&mut cpu, &mut mem, insn), None);
                    }
                });
                assert_eq!(word.load(Ordering::Relaxed), 200, "trial {trial}");
            }
        }};
    }
    race!(
        AtomicU8,
        "ldxrb {val:w}, [{ptr}]",
        "stxrb {status:w}, {val:w}, [{ptr}]",
        0
    );
    race!(
        AtomicU16,
        "ldxrh {val:w}, [{ptr}]",
        "stxrh {status:w}, {val:w}, [{ptr}]",
        1
    );
    race!(
        AtomicU32,
        "ldxr {val:w}, [{ptr}]",
        "stxr {status:w}, {val:w}, [{ptr}]",
        2
    );
    race!(
        AtomicU64,
        "ldxr {val}, [{ptr}]",
        "stxr {status:w}, {val}, [{ptr}]",
        3
    );
}

#[test]
fn lse2_alignment_and_access_direction() {
    // FEAT_LSE2: an access spanning two aligned 16-byte granules faults.
    let mut words = [0u128; 2];
    let base = words.as_mut_ptr() as u64;
    // SAFETY: even a faulty implementation can only touch these two granules.
    let mut mem = unsafe { HostMemory::new() };
    for (op, write) in [
        (LDXR, false),
        (STXR, true),
        (0xc87f_8d42, false),
        (0xc826_9544, true), // LDAXP, STLXP
        (0xc8df_fd42, false),
        (0xc89f_fd41, true), // LDAR, STLR
        (0xf8bf_c142, false),
        (0xf8e1_8142, true), // LDAPR, SWPAL
        (0xc8e2_fd44, true),
        (0x4862_fd44, true), // CASAL, CASPAL
    ] {
        let mut cpu = Interpreter::new(0, 0);
        cpu.x_mut()[10] = base + 15;
        assert_eq!(
            step(&mut cpu, &mut mem, op),
            Some(Exit::Fault {
                addr: base + 15,
                write,
                misaligned: true
            }),
            "{op:#x}"
        );
        assert_eq!(cpu.pc(), 0);
        assert_eq!(words, [0; 2]);
    }
    for offset in [0, 1, 8] {
        let mut cpu = Interpreter::new(0, 0);
        cpu.x_mut()[10] = base + offset;
        cpu.x_mut()[1] = 42;
        assert_eq!(step(&mut cpu, &mut mem, 0xc89f_fd41), None);
        assert_eq!(step(&mut cpu, &mut mem, 0xc8df_fd42), None);
        assert_eq!(cpu.x()[2], 42);
    }
}

#[cfg(target_arch = "aarch64")]
#[path = "exclusives/mixed.rs"]
mod mixed;

// A native write can invalidate an exclusive reservation without changing
// the value returned by the final comparison. Use a joined writer so the
// entire write sequence is strictly between the two interpreter steps.
#[test]
fn native_store_controls() {
    check_interference(&[&[], &[8]]);
}

#[test]
#[ignore = "known monitor limitation (#239): run separately with --ignored"]
fn native_store_invalidates_interpreted_reservation() {
    check_interference(&[&[7], &[8, 7]]);
}

fn check_interference(sequences: &[&[u64]]) {
    let mut mismatches = Vec::new();
    for pair in [false, true] {
        for &stores in sequences {
            let mut cell = 7u128;
            let ptr = std::ptr::addr_of_mut!(cell) as u64;
            let mut cpu = Interpreter::new(0, 0);
            cpu.x_mut()[10] = ptr;
            // SAFETY: 16-byte aligned live storage. The worker is joined
            // before the interpreter accesses the object again.
            let mut mem = unsafe { HostMemory::new() };
            let (load, store, status) = if pair {
                (0xc87f_8d42, 0xc826_9544, 6) // ldaxp x2,x3 / stlxp w6,x4,x5
            } else {
                (LDXR, STXR, 3)
            };
            assert_eq!(step(&mut cpu, &mut mem, load), None);
            if !stores.is_empty() {
                std::thread::scope(|s| {
                    s.spawn(|| {
                        for &value in stores {
                            // SAFETY: aligned low half, no concurrent access.
                            unsafe { AtomicU64::from_ptr(ptr as *mut u64) }
                                .store(value, Ordering::SeqCst);
                        }
                    });
                });
            }
            cpu.x_mut()[if pair { 4 } else { 2 }] = 9;
            cpu.x_mut()[5] = 42;
            assert_eq!(step(&mut cpu, &mut mem, store), None);
            let wanted = if stores.is_empty() {
                if pair { (42u128 << 64) | 9 } else { 9 }
            } else {
                u128::from(*stores.last().unwrap())
            };
            if (cpu.x()[status], cell) != (u64::from(!stores.is_empty()), wanted) {
                mismatches.push((pair, stores, cpu.x()[status], cell));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "(pair, stores, status, result) {mismatches:?}"
    );
}

#[cfg(target_arch = "aarch64")]
#[test]
fn native_reservation_reference() {
    use std::arch::asm;
    // Use disjoint cache lines for the handshake. No function call between
    // the exclusive instructions. A native peer writes only the low half.
    #[repr(C, align(256))]
    struct Line(AtomicU64, AtomicU64);
    for pair in [false, true] {
        for aba in [false, true] {
            let words = Line(AtomicU64::new(7), AtomicU64::new(0));
            let phase = Line(AtomicU64::new(0), AtomicU64::new(0));
            let status: u32 = std::thread::scope(|scope| {
                scope.spawn(|| {
                    while phase.0.load(Ordering::Acquire) == 0 {
                        std::hint::spin_loop();
                    }
                    if aba {
                        words.0.store(8, Ordering::Relaxed);
                    }
                    words.0.store(7, Ordering::Relaxed);
                    phase.0.store(2, Ordering::Release);
                });
                macro_rules! trial {
                    ($load:literal,$store:literal) => {{
                        let result: u32;
                        // SAFETY: the aligned pair and phase live through join.
                        // x2,x3 hold the observed value. A failed store leaves
                        // the worker's final value in memory.
                        unsafe {
                            asm!($load, "mov x4, #1", "stlr x4, [x1]",
                                "2:", "ldar x4, [x1]", "cmp x4, #2", "b.ne 2b",
                                "mov x2, #9", $store,
                                in("x0") std::ptr::addr_of!(words), in("x1") phase.0.as_ptr(),
                                out("x2") _, out("x3") _, out("x4") _, out("x5") result,
                                options(nostack));
                        }
                        result
                    }};
                }
                if pair {
                    trial!("ldaxp x2,x3,[x0]", "stlxp w5,x2,x3,[x0]")
                } else {
                    trial!("ldaxr x2,[x0]", "stlxr w5,x2,[x0]")
                }
            });
            assert_eq!(status, 1, "native pair={pair}, aba={aba}");
            assert_eq!(words.0.load(Ordering::Relaxed), 7);
            assert_eq!(words.1.load(Ordering::Relaxed), 0);
        }
    }
}

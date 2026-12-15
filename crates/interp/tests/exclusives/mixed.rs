// SPDX-License-Identifier: GPL-3.0-or-later
//! Arm ARM, Synchronization and semaphores. Only the worker uses native
//! instructions. The other participant always goes through the decoder.
use super::*;
use std::arch::asm;
use std::sync::{
    Barrier,
    atomic::{AtomicU8, AtomicU16, AtomicU32},
};

fn run(cpu: &mut Interpreter, mem: &mut HostMemory, op: u32) {
    assert_eq!(step(cpu, mem, op), None, "{op:#x}");
}

#[test]
fn scalar_cas_exclusive_and_swap() {
    if !std::arch::is_aarch64_feature_detected!("lse") {
        return;
    }
    // For swaps each input is a unique ticket. The returned tickets plus
    // the last resident ticket must be a permutation, even at byte width.
    macro_rules! race {
        ($ty:ty, $size:expr, $cas:literal, $swp:literal) => {{
            let word = <$ty>::new(0);
            let start = Barrier::new(2);
            let mut cpu = Interpreter::new(0, 0);
            cpu.x_mut()[10] = word.as_ptr() as u64;
            // SAFETY: all operations use the exact width of the live atomic.
            let mut mem = unsafe { HostMemory::new() };
            for trial in 0..48 {
                word.store(0, Ordering::Relaxed);
                let mode = trial % 3;
                std::thread::scope(|scope| {
                    let worker = scope.spawn(|| {
                        let mut seen = [0u64; 100];
                        start.wait();
                        for (i, out) in seen.iter_mut().enumerate() {
                            let mut old = 0u64;
                            // SAFETY: LSE checked above. Both participants use
                            // the same aligned object and same access size.
                            unsafe {
                                if mode == 2 {
                                    asm!(".arch_extension lse", $swp,
                                        val=in(reg) i as u64 + 101, old=out(reg) old,
                                        ptr=in(reg) word.as_ptr(), options(nostack));
                                } else {
                                    loop {
                                        let next = old + 1;
                                        asm!(".arch_extension lse", $cas,
                                            old=inout(reg) old, val=in(reg) next,
                                            ptr=in(reg) word.as_ptr(), options(nostack));
                                        if old + 1 == next { break; }
                                    }
                                }
                            }
                            *out = old;
                        }
                        seen
                    });
                    let mut tickets = Vec::new();
                    start.wait();
                    for i in 1..=100 {
                        let scale = $size << 30;
                        match mode {
                            0 => loop {
                                let next = cpu.x()[2] + 1;
                                cpu.x_mut()[4] = next;
                                run(&mut cpu, &mut mem, 0x08e2_fd44 | scale); // CASAL
                                if cpu.x()[2] + 1 == next { break; }
                            },
                            1 => loop {
                                run(&mut cpu, &mut mem, 0x085f_7d42 | scale);
                                cpu.x_mut()[2] += 1;
                                run(&mut cpu, &mut mem, 0x0803_7d42 | scale);
                                if cpu.x()[3] == 0 { break; }
                            },
                            _ => {
                                cpu.x_mut()[1] = i;
                                run(&mut cpu, &mut mem, 0x38e1_8142 | scale); // SWPAL
                                tickets.push(cpu.x()[2]);
                            }
                        }
                    }
                    let native = worker.join().unwrap();
                    let last = u64::from(word.load(Ordering::Relaxed));
                    if mode == 2 {
                        tickets.extend(native);
                        tickets.push(last);
                        tickets.sort_unstable();
                        assert_eq!(tickets, (0..=200).collect::<Vec<_>>(), "trial {trial}");
                    } else {
                        assert_eq!(last, 200, "trial {trial}");
                    }
                });
            }
        }};
    }
    race!(
        AtomicU8,
        0,
        "casalb {old:w}, {val:w}, [{ptr}]",
        "swpalb {val:w}, {old:w}, [{ptr}]"
    );
    race!(
        AtomicU16,
        1,
        "casalh {old:w}, {val:w}, [{ptr}]",
        "swpalh {val:w}, {old:w}, [{ptr}]"
    );
    race!(
        AtomicU32,
        2,
        "casal {old:w}, {val:w}, [{ptr}]",
        "swpal {val:w}, {old:w}, [{ptr}]"
    );
    race!(
        AtomicU64,
        3,
        "casal {old}, {val}, [{ptr}]",
        "swpal {val}, {old}, [{ptr}]"
    );
}

#[repr(C, align(16))]
struct Pair(AtomicU64, AtomicU64);

#[test]
fn pair_exclusive_and_casp_never_tear() {
    const N: u64 = 20_000;
    for cas in [false, true] {
        let pair = Pair(AtomicU64::new(0), AtomicU64::new(!0));
        let ptr = std::ptr::addr_of!(pair) as u64;
        let start = Barrier::new(2);
        let mut cpu = Interpreter::new(0, 0);
        cpu.x_mut()[10] = ptr;
        // SAFETY: the two contiguous halves are used only as a single
        // aligned 128-bit object until the scoped thread has joined.
        let mut mem = unsafe { HostMemory::new() };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                for _ in 0..N {
                    // SAFETY: ptr stays live and 16-byte aligned. Only
                    // successful store-exclusive pairs count as updates.
                    unsafe {
                        asm!("2:", "ldaxp {lo}, {hi}, [{ptr}]",
                            "add {lo}, {lo}, #1", "mvn {hi}, {lo}",
                            "stlxp {status:w}, {lo}, {hi}, [{ptr}]", "cbnz {status:w}, 2b",
                            ptr=in(reg) ptr, lo=out(reg) _, hi=out(reg) _,
                            status=out(reg) _, options(nostack));
                    }
                }
            });
            start.wait();
            for i in 0..N {
                loop {
                    run(&mut cpu, &mut mem, 0xc87f_8d42); // LDAXP
                    let old = cpu.x()[2];
                    assert_eq!(cpu.x()[3], !old, "load {i}");
                    cpu.x_mut()[4] = old + 1;
                    cpu.x_mut()[5] = !(old + 1);
                    if cas {
                        run(&mut cpu, &mut mem, 0x4862_fd44); // CASPAL
                        assert_eq!(cpu.x()[3], !cpu.x()[2], "CASP {i}");
                        if cpu.x()[2] == old {
                            break;
                        }
                    } else {
                        run(&mut cpu, &mut mem, 0xc826_9544); // STLXP
                        if cpu.x()[6] == 0 {
                            break;
                        }
                    }
                }
            }
        });
        assert_eq!(pair.0.load(Ordering::Relaxed), 2 * N);
        assert_eq!(pair.1.load(Ordering::Relaxed), !(2 * N));
    }
}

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

#[derive(Clone, Copy, Debug)]
enum Litmus {
    Acquire,
    Rcpc,
    Release,
    LoadBarrier,
    StoreBarrier,
    StoreBuffering,
    LoadBuffering,
}

#[test]
fn mixed_ordering() {
    use Litmus::*;
    const N: usize = 2048;
    // x10 points at x, x11 at y, x1 contains one. Relaxed accesses
    // use LDXR and SWP so every conflicting Rust access is atomic.
    const LOAD_X: u32 = LDXR;
    const LOAD_Y: u32 = 0xc85f_7d63; // ldxr x3, [x11]
    const STORE_X: u32 = 0xf821_815f; // swp x1, xzr, [x10]
    const STORE_Y: u32 = 0xf821_817f;
    const ISH: u32 = 0xd503_3bbf;
    const ISHLD: u32 = 0xd503_39bf;
    const ISHST: u32 = 0xd503_3abf;
    for case in [
        Acquire,
        Rcpc,
        Release,
        LoadBarrier,
        StoreBarrier,
        StoreBuffering,
        LoadBuffering,
    ] {
        let code: &[u32] = match case {
            Acquire => &[0xc8df_fd42, LOAD_Y],  // LDAR flag then data
            Rcpc => &[0xf8bf_c142, LOAD_Y],     // LDAPR flag then data
            Release => &[STORE_Y, 0xc89f_fd41], // data then STLR flag
            LoadBarrier => &[LOAD_X, ISHLD, LOAD_Y],
            StoreBarrier => &[STORE_Y, ISHST, STORE_X],
            StoreBuffering => &[STORE_X, ISH, LOAD_Y],
            LoadBuffering => &[LOAD_X, ISHLD, STORE_Y],
        };
        let x = AtomicU64::new(0);
        let y = AtomicU64::new(0);
        let rendezvous = Barrier::new(2);
        let mut cpu = Interpreter::new(0, 0);
        cpu.x_mut()[10] = x.as_ptr() as u64;
        cpu.x_mut()[11] = y.as_ptr() as u64;
        cpu.x_mut()[1] = 1;
        // SAFETY: both words stay alive and are only accessed atomically.
        let mut mem = unsafe { HostMemory::new() };
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut results = Vec::with_capacity(N);
                for _ in 0..N {
                    rendezvous.wait();
                    let (mut a, mut b) = (0u64, 0u64);
                    // SAFETY: naturally aligned, live, shared 64-bit words.
                    // No runner synchronization between the two accesses.
                    unsafe {
                        match case {
                            Acquire | Rcpc | LoadBarrier => asm!(
                                "str {one}, [{y}]", "stlr {one}, [{x}]",
                                one=in(reg) 1u64, x=in(reg) x.as_ptr(), y=in(reg) y.as_ptr(),
                                options(nostack)),
                            Release | StoreBarrier => asm!(
                                "ldar {a}, [{x}]", "ldr {b}, [{y}]",
                                a=out(reg) a, b=out(reg) b, x=in(reg) x.as_ptr(), y=in(reg) y.as_ptr(),
                                options(nostack)),
                            StoreBuffering => asm!(
                                "str {one}, [{y}]", "dmb ish", "ldr {a}, [{x}]",
                                one=in(reg) 1u64, a=out(reg) a, x=in(reg) x.as_ptr(), y=in(reg) y.as_ptr(),
                                options(nostack)),
                            LoadBuffering => asm!(
                                "ldr {a}, [{y}]", "dmb ishld", "str {one}, [{x}]",
                                one=in(reg) 1u64, a=out(reg) a, x=in(reg) x.as_ptr(), y=in(reg) y.as_ptr(),
                                options(nostack)),
                        }
                    }
                    results.push((a,b));
                    rendezvous.wait();
                }
                results
            });
            let mut observed = Vec::with_capacity(N);
            for _ in 0..N {
                x.store(0, Ordering::Relaxed);
                y.store(0, Ordering::Relaxed);
                rendezvous.wait();
                // Defer assertions until both threads have left the barriers.
                let exit = code.iter().find_map(|&op| step(&mut cpu, &mut mem, op));
                observed.push((exit, cpu.x()[2], cpu.x()[3]));
                rendezvous.wait();
            }
            for (i, ((exit, a, b), native)) in
                observed.into_iter().zip(worker.join().unwrap()).enumerate()
            {
                assert_eq!(exit, None, "{case:?} trial {i}");
                let forbidden = match case {
                    Acquire | Rcpc | LoadBarrier => (a, b) == (1, 0),
                    Release | StoreBarrier => native == (1, 0),
                    StoreBuffering => (b, native.0) == (0, 0),
                    LoadBuffering => (a, native.0) == (1, 1),
                };
                assert!(
                    !forbidden,
                    "{case:?} trial {i}: guest ({a}, {b}), native {native:?}"
                );
            }
        });
    }
}

#[test]
fn pair_load_needs_only_read_permission() {
    static DATA: u128 = (7u128 << 64) | 3;
    let mut cpu = Interpreter::new(0, 0);
    cpu.x_mut()[10] = std::ptr::addr_of!(DATA) as u64;
    // SAFETY: LDAXP reads an aligned pair in read-only static storage.
    let mut mem = unsafe { HostMemory::new() };
    run(&mut cpu, &mut mem, 0xc87f_8d42);
    assert_eq!(&cpu.x()[2..4], &[3, 7]);
}

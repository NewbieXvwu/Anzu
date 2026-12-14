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

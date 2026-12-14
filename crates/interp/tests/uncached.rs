// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_interp::{DefaultSysRegs, Dispatcher, Exit, HostMemory, Interpreter};

// Instruction words assembled from tests/guest/interp_fallback.c.
const CODE: [u32; 26] = [
    0xa9bf7bf3, 0xaa0003f3, 0xd2801588, 0xd4000001, 0xd53bd041, 0x1e6f1000, 0x1e602800, 0x4f0004e1,
    0x4ea18421, 0x0e1c3c22, 0xd63f0260, 0xa8c17bf3, 0x11000400, 0xd65f03c0, 0x52800021, 0x889ffc01,
    0x88dffc01, 0x7100083f, 0x54ffffc1, 0xd65f03c0, 0xb9400000, 0xd65f03c0, 0x52800160, 0xd65f03c0,
    0x528002c0, 0xd65f03c0,
];

fn run(cpu: &mut Interpreter, code: &[u32], stop: u64) -> Exit {
    let mut steps = 0;
    // SAFETY: these fixtures only touch the live stack, phase word,
    // or null (explicitly rejected by HostMemory).
    let mut mem = unsafe { HostMemory::new() };
    Dispatcher::run_uncached(cpu, &mut mem, &mut DefaultSysRegs::default(), |cpu| {
        steps += 1;
        assert!(steps < 64);
        let pc = cpu.pc();
        if pc == stop {
            return Err(Exit::Translated { pc });
        }
        code.get((pc / 4) as usize)
            .copied()
            .ok_or(Exit::Translated { pc })
    })
}

#[test]
fn syscall_and_native_callback() {
    let mut stack = [0u128; 4];
    let sp = stack.as_mut_ptr() as u64 + 64;
    let mut cpu = Interpreter::new(0, sp);
    cpu.x_mut()[0] = 0x1000;
    cpu.x_mut()[19] = 77;
    cpu.x_mut()[30] = 0x2000;
    cpu.set_tpidr_el0(1234);
    cpu.set_nzcv(0x60000000);
    cpu.set_fpcr(1 << 22);
    cpu.set_fpsr(1);
    assert_eq!(run(&mut cpu, &CODE, u64::MAX), Exit::Svc { imm: 0 });
    assert_eq!((cpu.pc(), cpu.x()[8], cpu.sp()), (12, 172, sp - 16));
    let mut cpu = Interpreter::from_state(cpu.state());
    cpu.set_pc(16);
    cpu.x_mut()[0] = 99;
    assert_eq!(
        run(&mut cpu, &CODE, u64::MAX),
        Exit::Translated { pc: 0x1000 }
    );
    assert_eq!(&cpu.x()[..3], &[99, 1234, 14]);
    assert_eq!(cpu.v()[0], 3f64.to_bits() as u128);
    assert_eq!(
        (cpu.nzcv(), cpu.fpcr(), cpu.fpsr()),
        (0x60000000, 1 << 22, 1)
    );
    cpu.set_pc(cpu.x()[30]);
    cpu.x_mut()[0] = 41;
    assert_eq!(
        run(&mut cpu, &CODE, u64::MAX),
        Exit::Translated { pc: 0x2000 }
    );
    assert_eq!((cpu.x()[0], cpu.x()[19], cpu.sp()), (42, 77, sp));
}

#[test]
fn stop_resume_fault_and_replace() {
    let mut phase = 0u32;
    let mut cpu = Interpreter::new(56, 0);
    cpu.x_mut()[0] = (&raw mut phase) as u64;
    cpu.x_mut()[30] = 0x2000;
    assert_eq!(run(&mut cpu, &CODE, 64), Exit::Translated { pc: 64 });
    assert_eq!(phase, 1);
    phase = 2;
    let mut cpu = Interpreter::from_state(cpu.state());
    assert_eq!(
        run(&mut cpu, &CODE, u64::MAX),
        Exit::Translated { pc: 0x2000 }
    );
    assert_eq!(cpu.x()[1], phase as u64);
    cpu.set_pc(80);
    cpu.x_mut()[0] = 0;
    assert_eq!(
        run(&mut cpu, &CODE, u64::MAX),
        Exit::Fault {
            addr: 0,
            write: false,
            misaligned: false
        }
    );
    assert_eq!(cpu.pc(), 80);
    cpu.set_pc(84);
    assert_eq!(
        run(&mut cpu, &CODE, u64::MAX),
        Exit::Translated { pc: 0x2000 }
    );
    let mut code = CODE;
    for value in [11, 22, 11] {
        code[22] = CODE[if value == 11 { 22 } else { 24 }];
        cpu.set_pc(88);
        assert_eq!(
            run(&mut cpu, &code, u64::MAX),
            Exit::Translated { pc: 0x2000 }
        );
        assert_eq!(cpu.x()[0], value);
    }
}

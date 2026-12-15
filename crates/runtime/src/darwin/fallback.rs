// SPDX-License-Identifier: GPL-3.0-or-later
//! Execution of guest pages without signed code. No decoded blocks survive
//! a step: native writers need not notify us before changing instructions.

use super::{fault, files::guest, signal, task, vm};
use crate::mm::{Backing, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::signal::{Context, SigInfo, sig, siginfo};
use anzu_interp::{
    AtomicRmwOp, AtomicSize, CpuState, DefaultSysRegs, Dispatcher, Exit, HostMemory, Interpreter,
    MemOrder, Memory,
};
use std::sync::atomic::Ordering;

pub(super) fn interpreted(pc: u64) -> bool {
    vm::maps()
        .find(pc)
        .is_some_and(|(_, r)| !r.native && r.prot & PROT_EXEC != 0)
}

struct Guest;

impl Guest {
    // Check data access separately from instruction fetch. The runtime
    // can read execute-only pages for decoding, guest loads cannot.
    fn transfer(
        addr: u64,
        len: usize,
        allowed: u32,
        copy: impl FnOnce() -> usize,
    ) -> Result<(), u64> {
        let maps = vm::maps();
        let end = addr.checked_add(len as u64).ok_or(addr)?;
        let mut at = addr;
        while at < end {
            let (_, r) = maps.find(at).ok_or(at)?;
            if r.prot & allowed == 0 {
                return Err(at);
            }
            at = r.end;
        }
        let n = copy();
        if n == len {
            Ok(())
        } else {
            Err(addr + n as u64)
        }
    }

    // Keep map changes out until the native atomic completes. Reject
    // inaccessible pages before passing an address to HostMemory.
    fn atomic<T>(
        addr: u64,
        size: AtomicSize,
        write: bool,
        op: impl FnOnce(&mut HostMemory) -> Result<T, u64>,
    ) -> Result<T, u64> {
        let maps = vm::maps();
        let (_, r) = maps.find(addr).ok_or(addr)?;
        let len = size.bytes();
        if r.end - addr < len as u64
            || r.prot & (PROT_READ | PROT_WRITE) == 0
            || (write && r.prot & PROT_WRITE == 0)
            || guest::read(addr, &mut [0; 16][..len]) != len
            || (write && guest::io_len(addr, len as u64, true) != Ok(len))
        {
            return Err(addr);
        }
        // SAFETY: the guest range is mapped, accessible, and pinned by
        // the map lock. The decoder checks the 16-byte granule boundary.
        let mut host = unsafe { HostMemory::new() };
        op(&mut host)
    }
}

impl Memory for Guest {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), u64> {
        Self::transfer(addr, buf.len(), PROT_READ | PROT_WRITE, || {
            guest::read(addr, buf)
        })
    }
    fn write(&mut self, addr: u64, buf: &[u8]) -> Result<(), u64> {
        Self::transfer(addr, buf.len(), PROT_WRITE, || guest::write(addr, buf))
    }
    fn atomic_load(&self, a: u64, s: AtomicSize, o: MemOrder) -> Result<u128, u64> {
        Self::atomic(a, s, false, |h| h.atomic_load(a, s, o))
    }
    fn atomic_store(&mut self, a: u64, s: AtomicSize, v: u128, o: MemOrder) -> Result<(), u64> {
        Self::atomic(a, s, true, |h| h.atomic_store(a, s, v, o))
    }
    fn atomic_compare_exchange(
        &mut self,
        a: u64,
        s: AtomicSize,
        expected: u128,
        new: u128,
        o: MemOrder,
    ) -> Result<u128, u64> {
        Self::atomic(a, s, true, |h| {
            h.atomic_compare_exchange(a, s, expected, new, o)
        })
    }
    fn atomic_rmw(
        &mut self,
        a: u64,
        s: AtomicSize,
        op: AtomicRmwOp,
        v: u128,
        o: MemOrder,
    ) -> Result<u128, u64> {
        Self::atomic(a, s, true, |h| h.atomic_rmw(a, s, op, v, o))
    }
    fn fence(&self) {
        std::sync::atomic::fence(Ordering::SeqCst);
    }
}

fn context(cpu: &Interpreter) -> Context {
    let s = cpu.state();
    Context {
        x: s.x,
        sp: s.sp,
        pc: s.pc,
        v: s.v,
        fpsr: s.fpsr,
        fpcr: s.fpcr,
        pstate: s.nzcv.into(),
    }
}

fn memory_fault(addr: u64, access: fault::Access) -> SigInfo {
    let mapping = vm::maps()
        .find(addr)
        .map(|(_, r)| (r.prot, matches!(r.backing, Backing::File { .. })));
    fault::classify(addr, Some(access), mapping)
        .unwrap_or_else(|| siginfo(sig::SIGBUS, 2, [addr, 0, 0]))
}

pub(super) fn run(ctx: Context, tp: u64) -> ! {
    let mut cpu = Interpreter::from_state(CpuState {
        x: ctx.x,
        sp: ctx.sp,
        pc: ctx.pc,
        v: ctx.v,
        fpsr: ctx.fpsr,
        fpcr: ctx.fpcr,
        nzcv: ctx.pstate as u32,
        tpidr_el0: tp,
    });
    let mut regs = DefaultSysRegs::default();
    let mut fetching = false;
    let exit = Dispatcher::run_uncached(&mut cpu, &mut Guest, &mut regs, |cpu| {
        if task::this().zap.load(Ordering::SeqCst) {
            signal::exit_thread(0);
        }
        signal::park_here();
        if signal::deliverable_pending() {
            signal::set_tp_slot(cpu.tpidr_el0());
            signal::interpreted_signal(context(cpu), cpu.tpidr_el0(), None);
        }

        // Hold the map lock only for the lookup and fetch. In particular
        // guest signal handlers and system calls must be able to remap.
        let pc = cpu.pc();
        let maps = vm::maps();
        if let Some((_, r)) = maps.find(pc)
            && r.prot & PROT_EXEC != 0
            && pc & 3 == 0
        {
            if r.native {
                return Err(Exit::Translated { pc });
            }
            let mut word = [0; 4];
            if guest::read(pc, &mut word) == 4 {
                return Ok(u32::from_le_bytes(word));
            }
        }
        fetching = true;
        Err(Exit::Fault {
            addr: pc,
            misaligned: pc & 3 != 0,
            write: false,
        })
    });
    let ctx = context(&cpu);
    let tp = cpu.tpidr_el0();
    signal::set_tp_slot(tp);
    let info = match exit {
        Exit::Translated { .. } => signal::resume(ctx, tp),
        Exit::Svc { .. } => signal::interpreted_svc(ctx, tp),
        Exit::Fault {
            addr,
            misaligned: true,
            ..
        } => siginfo(sig::SIGBUS, 1, [addr, 0, 0]),
        Exit::Fault { addr, write, .. } => memory_fault(
            addr,
            if fetching {
                fault::Access::Fetch
            } else if write {
                fault::Access::Write
            } else {
                fault::Access::Read
            },
        ),
        Exit::Undefined { .. } => siginfo(sig::SIGILL, 1, [ctx.pc, 0, 0]),
        Exit::Brk { .. } => siginfo(sig::SIGTRAP, 1, [ctx.pc, 0, 0]),
    };
    signal::interpreted_signal(ctx, tp, Some(info));
    unreachable!("synchronous exceptions deliver a handler or end the task")
}

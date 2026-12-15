// SPDX-License-Identifier: GPL-3.0-or-later

//! Basic-block cache and dispatcher for switching between untranslated and
//! translated guest code.
//!
//! [`run_until_translated`] (and [`Dispatcher::run_until_translated`]) runs
//! untranslated AArch64 instructions from `cpu.pc()` out of a decoded
//! [`BlockCache`], querying `lookup(pc)` at entry, at every taken branch
//! target, and when sequential execution crosses a 16 KiB page boundary
//! (rather than on every sequential instruction). When `lookup(pc)` returns
//! `true`, the dispatcher returns [`Exit::Translated { pc }`](Exit::Translated)
//! with the full architectural register state ready for translated native code.
//!
//! When the runtime unmaps, remaps, or makes a guest code range writable, it
//! calls [`BlockCache::invalidate`] (or [`Dispatcher::invalidate`]) so any
//! cached block overlapping that range is evicted and re-decoded on next use.

use std::ops::Range;

use crate::interp::Step;
use crate::mem::Memory;
use crate::sysreg::SysRegHandler;
use crate::{Exit, Interpreter};

/// Number of direct-mapped slots in [`BlockCache`] (must be a power of two).
const CACHE_SLOTS: usize = 2048;
const CACHE_MASK: usize = CACHE_SLOTS - 1;

/// Maximum number of instructions grouped into a single cached basic block.
const MAX_BLOCK_INSNS: usize = 64;

/// Guest/host page size (16 KiB); blocks never cross a page boundary.
const PAGE_SIZE: u64 = 16 * 1024;

/// A single pre-decoded instruction inside a cached basic block.
#[derive(Clone, Copy, Debug)]
enum DecodedOp {
    /// Data processing (immediate): `op0 = 100x`.
    DpImm(u32),
    /// Loads and stores (including exclusives and LSE atomics): `op0 = x1x0`.
    LdSt(u32),
    /// Data processing (register): `op0 = x101`.
    DpReg(u32),
    /// Scalar FP, Advanced SIMD, and crypto: `op0 = x111`.
    SimdFp(u32),
    /// System instruction (`MRS`, `MSR`, hints, barriers, cache ops).
    Sys(u32),
    /// Unconditional PC-relative branch (`B`).
    B { target: u64 },
    /// Unconditional PC-relative branch with link (`BL`).
    Bl { target: u64, next: u64 },
    /// Conditional PC-relative branch (`B.cond`).
    BCond { cond: u8, target: u64 },
    /// Compare and branch on zero / non-zero (`CBZ` / `CBNZ`).
    Cbz {
        rt: u8,
        is_64: bool,
        nonzero: bool,
        target: u64,
    },
    /// Test bit and branch on zero / non-zero (`TBZ` / `TBNZ`).
    Tbz {
        rt: u8,
        bit: u8,
        nonzero: bool,
        target: u64,
    },
    /// Indirect branch (`BR Xn`).
    Br { rn: u8 },
    /// Indirect branch with link (`BLR Xn`).
    Blr { rn: u8, next: u64 },
    /// Return from subroutine (`RET Xn`).
    Ret { rn: u8 },
    /// Supervisor call (`SVC #imm`).
    Svc { imm: u16 },
    /// Software breakpoint (`BRK #imm`).
    Brk { imm: u16 },
    /// Unallocated / undefined instruction word.
    Illegal(u32),
}

/// A decoded straight-line sequence of guest instructions ending at a control
/// transfer, exception, page boundary, or [`MAX_BLOCK_INSNS`].
#[derive(Clone, Debug)]
struct Block {
    start: u64,
    end: u64,
    /// `true` when decoding stopped because sequential execution reached the
    /// end of the current 16 KiB page (not because of a branch, exit, or
    /// `MAX_BLOCK_INSNS` mid-page).
    ends_at_page_boundary: bool,
    ops: Box<[DecodedOp]>,
}

/// Outcome of executing a cached block's instruction loop.
enum BlockOutcome {
    /// Block completed by falling through to `cpu.pc()`; `check_lookup` is
    /// `true` when the block ended at a 16 KiB page boundary or an unexpected
    /// branch occurred.
    Continue { check_lookup: bool },
    /// Block ended with `SVC #imm`; invoke the syscall callback after dropping
    /// the borrow of the cached block.
    Syscall { imm: u16 },
    /// Block ended with a terminal [`Exit`].
    Exit(Exit),
}

/// Outcome of a single non-branch instruction inside a cached block.
enum NonBranchOutcome {
    Next,
    Branched,
    Exit(Exit),
}

/// Direct-mapped cache of decoded basic blocks keyed by guest start address.
///
/// The runtime must call [`BlockCache::invalidate`] whenever guest memory is
/// unmapped, remapped, or modified / made writable so stale decoded
/// instructions are evicted before re-execution. Invalidation triggered by
/// another guest thread (e.g. a sibling thread calling `munmap`/`mprotect`)
/// will need cross-thread coordination in the Darwin runtime wiring.
#[derive(Clone)]
pub struct BlockCache {
    slots: Box<[Option<Block>]>,
    len: usize,
}

impl Default for BlockCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockCache {
    /// Creates an empty block cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: vec![None; CACHE_SLOTS].into_boxed_slice(),
            len: 0,
        }
    }

    /// Number of cached blocks currently resident.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no blocks are currently cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Evicts every cached block.
    pub fn clear(&mut self) {
        if self.len == 0 {
            return;
        }
        for slot in &mut self.slots {
            *slot = None;
        }
        self.len = 0;
    }

    /// Evicts every cached block whose byte span `[start, end)` overlaps
    /// `range`.
    ///
    /// Call this whenever the guest or runtime unmaps, remaps, writes, or
    /// makes writable the address range `range`.
    pub fn invalidate(&mut self, range: Range<u64>) {
        if self.len == 0 || range.start >= range.end {
            return;
        }
        for slot in &mut self.slots {
            if let Some(block) = slot
                && block.start < range.end
                && block.end > range.start
            {
                *slot = None;
                self.len -= 1;
            }
        }
    }

    #[inline]
    fn slot_index(pc: u64) -> usize {
        ((pc >> 2) as usize) & CACHE_MASK
    }

    fn insert(&mut self, block: Block) -> usize {
        let idx = Self::slot_index(block.start);
        if self.slots[idx].is_none() {
            self.len += 1;
        }
        self.slots[idx] = Some(block);
        idx
    }
}

/// Dispatcher owning a [`BlockCache`] for running untranslated guest code
/// until execution reaches a translated address.
#[derive(Clone, Default)]
pub struct Dispatcher {
    cache: BlockCache,
}

impl Dispatcher {
    /// Dispatch without retaining decoded words across instruction boundaries.
    /// Use this for mutable guest code whose native writers cannot notify a
    /// block cache. The fetch callback can deliver a signal, return the next
    /// instruction, or stop at a translated address or a fetch fault.
    /// SVC exits before advancing PC so the runtime can use its native entry.
    pub fn run_uncached<M: Memory, S: SysRegHandler>(
        cpu: &mut Interpreter,
        mem: &mut M,
        sysregs: &mut S,
        mut fetch: impl FnMut(&Interpreter) -> Result<u32, Exit>,
    ) -> Exit {
        loop {
            let word = match fetch(cpu) {
                Ok(word) => word,
                Err(exit) => return exit,
            };
            if let Some(exit) = cpu.step_insn(word, mem, sysregs) {
                return exit;
            }
        }
    }

    /// Creates a new dispatcher with an empty block cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cache: BlockCache::new(),
        }
    }

    /// Shared access to the underlying [`BlockCache`].
    #[must_use]
    pub fn cache(&self) -> &BlockCache {
        &self.cache
    }

    /// Mutable access to the underlying [`BlockCache`].
    pub fn cache_mut(&mut self) -> &mut BlockCache {
        &mut self.cache
    }

    /// Evicts every cached block overlapping `range`.
    pub fn invalidate(&mut self, range: Range<u64>) {
        self.cache.invalidate(range);
    }

    /// Evicts every cached block.
    pub fn clear(&mut self) {
        self.cache.clear();
    }

    /// Runs `cpu` from its current `pc` until a branch target or page-boundary
    /// fall-through hits translated code (`lookup(pc) == true`) or a
    /// non-syscall exit occurs.
    ///
    /// See [`run_until_translated`] for full semantics.
    pub fn run_until_translated<M, S, L, F>(
        &mut self,
        cpu: &mut Interpreter,
        mem: &mut M,
        sysregs: &mut S,
        lookup: L,
        syscall: F,
    ) -> Exit
    where
        M: Memory,
        S: SysRegHandler,
        L: FnMut(u64) -> bool,
        F: FnMut(&mut Interpreter, &mut M, &mut BlockCache, u16),
    {
        run_until_translated(cpu, mem, sysregs, &mut self.cache, lookup, syscall)
    }
}

/// Interprets from `cpu.pc()` using `cache`, checking `lookup(pc)` at entry,
/// at every taken branch target, and when sequential execution crosses a
/// 16 KiB page boundary (never on every sequential instruction within a page).
/// Returns [`Exit::Translated { pc }`](Exit::Translated) as soon as `lookup`
/// reports that translated native code exists at `pc`.
///
/// System calls (`SVC #imm`) advance `cpu.pc()` past the `SVC`, clear the
/// local exclusive monitor, invoke `syscall(cpu, mem, cache, imm)` so the
/// runtime can handle memory-mapping syscalls and call [`BlockCache::invalidate`]
/// directly, and continue executing. If `syscall` redirects `cpu.pc()` to
/// another address (for example signal delivery or `rt_sigreturn`), `lookup`
/// is consulted on the new `pc`.
///
/// Faults, `BRK`, and undefined instructions return their corresponding
/// [`Exit`] values unchanged.
pub fn run_until_translated<M, S, L, F>(
    cpu: &mut Interpreter,
    mem: &mut M,
    sysregs: &mut S,
    cache: &mut BlockCache,
    mut lookup: L,
    mut syscall: F,
) -> Exit
where
    M: Memory,
    S: SysRegHandler,
    L: FnMut(u64) -> bool,
    F: FnMut(&mut Interpreter, &mut M, &mut BlockCache, u16),
{
    // Entering the interpreter behaves like an exception return: the local
    // exclusive monitor starts closed.
    cpu.inner.excl = None;

    if lookup(cpu.inner.pc) {
        return Exit::Translated { pc: cpu.inner.pc };
    }

    loop {
        let start_pc = cpu.inner.pc;
        if start_pc & 3 != 0 {
            cpu.clear_exclusive();
            return Exit::Fault {
                addr: start_pc,
                write: false,
                misaligned: true,
            };
        }

        let idx = BlockCache::slot_index(start_pc);
        let hit = matches!(&cache.slots[idx], Some(b) if b.start == start_pc);
        if !hit {
            let block = match decode_block(start_pc, mem) {
                Ok(b) => b,
                Err(exit) => {
                    cpu.clear_exclusive();
                    return exit;
                }
            };
            cache.insert(block);
        }

        let outcome = {
            let block = cache.slots[idx].as_ref().expect("block was just inserted");
            exec_block(cpu, mem, sysregs, block)
        };

        match outcome {
            BlockOutcome::Continue { check_lookup } => {
                if check_lookup && lookup(cpu.inner.pc) {
                    return Exit::Translated { pc: cpu.inner.pc };
                }
            }
            BlockOutcome::Syscall { imm } => {
                let next_pc = cpu.inner.pc.wrapping_add(4);
                cpu.inner.pc = next_pc;
                cpu.inner.excl = None;
                syscall(cpu, mem, cache, imm);
                if (cpu.inner.pc != next_pc || next_pc.is_multiple_of(PAGE_SIZE))
                    && lookup(cpu.inner.pc)
                {
                    return Exit::Translated { pc: cpu.inner.pc };
                }
            }
            BlockOutcome::Exit(exit) => {
                // Cached instructions can bypass step_insn on faults.
                cpu.clear_exclusive();
                return exit;
            }
        }
    }
}

#[inline]
fn exec_block<M: Memory, S: SysRegHandler>(
    cpu: &mut Interpreter,
    mem: &mut M,
    sysregs: &mut S,
    block: &Block,
) -> BlockOutcome {
    for &op in &block.ops {
        match op {
            DecodedOp::DpImm(insn) => {
                let step = cpu.inner.exec_dp_imm_op(insn);
                match finish_non_branch(cpu, insn, step) {
                    NonBranchOutcome::Next => {}
                    NonBranchOutcome::Branched => {
                        return BlockOutcome::Continue { check_lookup: true };
                    }
                    NonBranchOutcome::Exit(exit) => return BlockOutcome::Exit(exit),
                }
            }
            DecodedOp::LdSt(insn) => {
                let step = cpu.inner.exec_ldst_op(insn, mem);
                match finish_non_branch(cpu, insn, step) {
                    NonBranchOutcome::Next => {}
                    NonBranchOutcome::Branched => {
                        return BlockOutcome::Continue { check_lookup: true };
                    }
                    NonBranchOutcome::Exit(exit) => return BlockOutcome::Exit(exit),
                }
            }
            DecodedOp::DpReg(insn) => {
                let step = cpu.inner.exec_dp_reg_op(insn);
                match finish_non_branch(cpu, insn, step) {
                    NonBranchOutcome::Next => {}
                    NonBranchOutcome::Branched => {
                        return BlockOutcome::Continue { check_lookup: true };
                    }
                    NonBranchOutcome::Exit(exit) => return BlockOutcome::Exit(exit),
                }
            }
            DecodedOp::SimdFp(insn) => {
                let step = cpu.inner.exec_simd_fp_op(insn);
                match finish_non_branch(cpu, insn, step) {
                    NonBranchOutcome::Next => {}
                    NonBranchOutcome::Branched => {
                        return BlockOutcome::Continue { check_lookup: true };
                    }
                    NonBranchOutcome::Exit(exit) => return BlockOutcome::Exit(exit),
                }
            }
            DecodedOp::Sys(insn) => {
                let step = cpu.inner.exec_system_op(insn, mem, sysregs);
                match finish_non_branch(cpu, insn, step) {
                    NonBranchOutcome::Next => {}
                    NonBranchOutcome::Branched => {
                        return BlockOutcome::Continue { check_lookup: true };
                    }
                    NonBranchOutcome::Exit(exit) => return BlockOutcome::Exit(exit),
                }
            }
            DecodedOp::B { target } => {
                cpu.inner.pc = target;
                return BlockOutcome::Continue { check_lookup: true };
            }
            DecodedOp::Bl { target, next } => {
                cpu.inner.x[30] = next;
                cpu.inner.pc = target;
                return BlockOutcome::Continue { check_lookup: true };
            }
            DecodedOp::BCond { cond, target } => {
                if cpu.inner.cond_holds(u32::from(cond)) {
                    cpu.inner.pc = target;
                    return BlockOutcome::Continue { check_lookup: true };
                }
                cpu.inner.pc = cpu.inner.pc.wrapping_add(4);
                return BlockOutcome::Continue {
                    check_lookup: block.ends_at_page_boundary,
                };
            }
            DecodedOp::Cbz {
                rt,
                is_64,
                nonzero,
                target,
            } => {
                let v = cpu.inner.read_x(usize::from(rt));
                let v = if is_64 { v } else { v & 0xffff_ffff };
                if (v != 0) == nonzero {
                    cpu.inner.pc = target;
                    return BlockOutcome::Continue { check_lookup: true };
                }
                cpu.inner.pc = cpu.inner.pc.wrapping_add(4);
                return BlockOutcome::Continue {
                    check_lookup: block.ends_at_page_boundary,
                };
            }
            DecodedOp::Tbz {
                rt,
                bit,
                nonzero,
                target,
            } => {
                let set = (cpu.inner.read_x(usize::from(rt)) >> bit) & 1 == 1;
                if set == nonzero {
                    cpu.inner.pc = target;
                    return BlockOutcome::Continue { check_lookup: true };
                }
                cpu.inner.pc = cpu.inner.pc.wrapping_add(4);
                return BlockOutcome::Continue {
                    check_lookup: block.ends_at_page_boundary,
                };
            }
            DecodedOp::Br { rn } | DecodedOp::Ret { rn } => {
                let target = cpu.inner.read_x(usize::from(rn));
                cpu.inner.pc = target;
                return BlockOutcome::Continue { check_lookup: true };
            }
            DecodedOp::Blr { rn, next } => {
                let target = cpu.inner.read_x(usize::from(rn));
                cpu.inner.x[30] = next;
                cpu.inner.pc = target;
                return BlockOutcome::Continue { check_lookup: true };
            }
            DecodedOp::Svc { imm } => {
                return BlockOutcome::Syscall { imm };
            }
            DecodedOp::Brk { imm } => {
                return BlockOutcome::Exit(Exit::Brk { imm });
            }
            DecodedOp::Illegal(insn) => {
                return BlockOutcome::Exit(Exit::Undefined {
                    pc: cpu.inner.pc,
                    insn,
                });
            }
        }
    }

    BlockOutcome::Continue {
        check_lookup: block.ends_at_page_boundary,
    }
}

#[inline]
fn finish_non_branch(cpu: &mut Interpreter, insn: u32, step: Step) -> NonBranchOutcome {
    match step {
        Step::Next => {
            cpu.inner.pc = cpu.inner.pc.wrapping_add(4);
            NonBranchOutcome::Next
        }
        Step::Branched => NonBranchOutcome::Branched,
        Step::Syscall { imm } => NonBranchOutcome::Exit(Exit::Svc { imm }),
        Step::Breakpoint { imm } => NonBranchOutcome::Exit(Exit::Brk { imm }),
        Step::Illegal => NonBranchOutcome::Exit(Exit::Undefined {
            pc: cpu.inner.pc,
            insn,
        }),
        Step::Fault { addr, write } => NonBranchOutcome::Exit(Exit::Fault {
            addr,
            write,
            misaligned: false,
        }),
        Step::Misaligned { addr, write } => NonBranchOutcome::Exit(Exit::Fault {
            addr,
            write,
            misaligned: true,
        }),
    }
}

#[inline]
const fn sign_extend(val: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((val << shift) as i64) >> shift
}

/// Decodes one instruction word at `pc`, returning the [`DecodedOp`] and
/// whether this instruction terminates the basic block.
#[inline]
fn decode_op(pc: u64, instr: u32) -> (DecodedOp, bool) {
    match (instr >> 25) & 0xf {
        0b1000 | 0b1001 => (DecodedOp::DpImm(instr), false),
        0b0100 | 0b0110 | 0b1100 | 0b1110 => (DecodedOp::LdSt(instr), false),
        0b0101 | 0b1101 => (DecodedOp::DpReg(instr), false),
        0b0111 | 0b1111 => (DecodedOp::SimdFp(instr), false),
        0b1010 | 0b1011 => decode_branch_sys(pc, instr),
        _ => (DecodedOp::Illegal(instr), true),
    }
}

#[inline]
fn decode_branch_sys(pc: u64, instr: u32) -> (DecodedOp, bool) {
    match instr >> 29 {
        // B / BL
        0b000 | 0b100 => {
            let off = sign_extend(u64::from(instr & 0x03ff_ffff), 26) << 2;
            let target = pc.wrapping_add(off as u64);
            if instr >> 31 == 1 {
                (
                    DecodedOp::Bl {
                        target,
                        next: pc.wrapping_add(4),
                    },
                    true,
                )
            } else {
                (DecodedOp::B { target }, true)
            }
        }
        // CBZ/CBNZ (bit 25 = 0), TBZ/TBNZ (bit 25 = 1)
        0b001 | 0b101 => {
            let rt = (instr & 0x1f) as u8;
            let nonzero = (instr >> 24) & 1 == 1;
            if (instr >> 25) & 1 == 0 {
                let off = sign_extend(u64::from((instr >> 5) & 0x7ffff), 19) << 2;
                (
                    DecodedOp::Cbz {
                        rt,
                        is_64: instr >> 31 == 1,
                        nonzero,
                        target: pc.wrapping_add(off as u64),
                    },
                    true,
                )
            } else {
                let bit = (((instr >> 31) << 5) | ((instr >> 19) & 0x1f)) as u8;
                let off = sign_extend(u64::from((instr >> 5) & 0x3fff), 14) << 2;
                (
                    DecodedOp::Tbz {
                        rt,
                        bit,
                        nonzero,
                        target: pc.wrapping_add(off as u64),
                    },
                    true,
                )
            }
        }
        // B.cond (bit 4 = 0) and FEAT_HBC BC.cond (bit 4 = 1).
        0b010 => {
            if (instr >> 24) & 3 != 0 {
                (DecodedOp::Illegal(instr), true)
            } else {
                let off = sign_extend(u64::from((instr >> 5) & 0x7ffff), 19) << 2;
                (
                    DecodedOp::BCond {
                        cond: (instr & 0xf) as u8,
                        target: pc.wrapping_add(off as u64),
                    },
                    true,
                )
            }
        }
        0b110 => match (instr >> 24) & 3 {
            0b00 => {
                if instr & 0xFFE0_001F == 0xD400_0001 {
                    (
                        DecodedOp::Svc {
                            imm: ((instr >> 5) & 0xffff) as u16,
                        },
                        true,
                    )
                } else if instr & 0xFFE0_001F == 0xD420_0000 {
                    (
                        DecodedOp::Brk {
                            imm: ((instr >> 5) & 0xffff) as u16,
                        },
                        true,
                    )
                } else {
                    (DecodedOp::Illegal(instr), true)
                }
            }
            0b01 => {
                // ISB terminates the block as a synchronization boundary
                // without triggering a branch-target lookup.
                let is_isb = instr & 0xFFFF_F0FF == 0xD503_30DF;
                (DecodedOp::Sys(instr), is_isb)
            }
            _ => {
                if (instr >> 16) & 0x1f != 0x1f {
                    (DecodedOp::Illegal(instr), true)
                } else {
                    let opc = (instr >> 21) & 0xf;
                    let op3 = (instr >> 10) & 0x3f;
                    let rn = ((instr >> 5) & 0x1f) as u8;
                    let op4 = instr & 0x1f;
                    let next = pc.wrapping_add(4);
                    let op = match (opc, op3, op4) {
                        (0b0000, 0, 0)
                        | (0b0000, 0b000010 | 0b000011, 31)
                        | (0b1000, 0b000010 | 0b000011, _) => DecodedOp::Br { rn },
                        (0b0001, 0, 0)
                        | (0b0001, 0b000010 | 0b000011, 31)
                        | (0b1001, 0b000010 | 0b000011, _) => DecodedOp::Blr { rn, next },
                        (0b0010, 0, 0) => DecodedOp::Ret { rn },
                        (0b0010, 0b000010 | 0b000011, 31) if rn == 31 => DecodedOp::Ret { rn: 30 },
                        _ => DecodedOp::Illegal(instr),
                    };
                    (op, true)
                }
            }
        },
        _ => (DecodedOp::Illegal(instr), true),
    }
}

fn decode_block<M: Memory>(start: u64, mem: &mut M) -> Result<Block, Exit> {
    let page_end = (start & !(PAGE_SIZE - 1)).wrapping_add(PAGE_SIZE);
    let mut ops = Vec::with_capacity(16);
    let mut pc = start;
    let mut ends_at_page_boundary = false;

    for _ in 0..MAX_BLOCK_INSNS {
        let instr = match mem.read_u32(pc) {
            Ok(w) => w,
            Err(addr) => {
                if ops.is_empty() {
                    return Err(Exit::Fault {
                        addr,
                        write: false,
                        misaligned: false,
                    });
                }
                // Stop before an unmapped instruction so earlier instructions
                // in this block execute faithfully before any fetch fault.
                break;
            }
        };
        let (op, terminates) = decode_op(pc, instr);
        ops.push(op);
        pc = pc.wrapping_add(4);
        if pc == page_end {
            ends_at_page_boundary = true;
            break;
        }
        if terminates {
            break;
        }
    }

    Ok(Block {
        start,
        end: pc,
        ends_at_page_boundary,
        ops: ops.into_boxed_slice(),
    })
}

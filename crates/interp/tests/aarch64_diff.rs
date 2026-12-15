// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Karpelès Lab Inc.
//
// Ported and adapted for Anzu (`anzu-interp`) from KarpelesLab/nixvm
// `tests/aarch64_diff.rs` (commit 0d8142a7985750f0c95a5e6c56db06a7f640379f).

//! Differential test of `anzu-interp` against real arm64 macOS hardware.
//!
//! On an arm64 macOS host, each instruction word is executed twice from the
//! same random architectural state — once natively (JIT-assembled into a
//! `MAP_JIT` page, wrapped in a trampoline that loads every GPR, SP, NZCV,
//! FPCR, FPSR, optional DIT, and all 32 V registers from a context block, runs
//! the word, and stores everything back) and once by `anzu_interp::Interpreter`
//! over [`HostMemory`] (guarded to the scratch region so native faults match
//! interpreter faults cleanly). Every register, the flags, and all of scratch
//! memory must match bit for bit.
//!
//! On non-arm64-macOS hosts, the native differential test skips cleanly while
//! the word-list coverage test still verifies that every extension in
//! [`INTERP_FEATURES`] is covered and decodes without `Exit::Undefined`.
//!
//! Environment overrides:
//! - `ANZU_DIFF_WORDS`: path to a `<hex> <asm>` word list (default: bundled
//!   `tests/data/aarch64_diff_words.txt`)
//! - `ANZU_DIFF_ITERS`: random states per word (default: `16`)
//! - `ANZU_DIFF_SEED`: RNG seed (default: `0x9E37_79B9_7F4A_7C15`)
//! - `ANZU_DIFF_MISALIGN`: if set, randomly misaligns base registers

#![allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::cast_ptr_alignment
)]

use std::collections::BTreeMap;

use anzu_interp::{
    AtomicRmwOp, AtomicSize, CacheOp, CpuState, DefaultSysRegs, Exit, Features, HostMemory,
    INTERP_FEATURES, Interpreter, MemOrder, Memory,
};

struct ExtensionSpec {
    name: &'static str,
    feature: Option<Features>,
    /// Darwin `sysctlbyname` keys checked in order; empty means always present
    /// on arm64 macOS, otherwise any key returning non-zero enables the group.
    #[cfg_attr(
        not(all(target_os = "macos", target_arch = "aarch64")),
        allow(dead_code)
    )]
    sysctls: &'static [&'static str],
}

/// Ordered list of test groups: Armv8.0 base plus every extension in
/// [`INTERP_FEATURES`].
const EXTENSIONS: &[ExtensionSpec] = &[
    ExtensionSpec {
        name: "Armv8.0",
        feature: None,
        sysctls: &[],
    },
    ExtensionSpec {
        name: "FP",
        feature: Some(Features::FP),
        sysctls: &[],
    },
    ExtensionSpec {
        name: "ASIMD",
        feature: Some(Features::ASIMD),
        sysctls: &[],
    },
    ExtensionSpec {
        name: "AES",
        feature: Some(Features::AES),
        sysctls: &["hw.optional.arm.FEAT_AES"],
    },
    ExtensionSpec {
        name: "PMULL",
        feature: Some(Features::PMULL),
        sysctls: &["hw.optional.arm.FEAT_PMULL"],
    },
    ExtensionSpec {
        name: "SHA1",
        feature: Some(Features::SHA1),
        sysctls: &["hw.optional.arm.FEAT_SHA1"],
    },
    ExtensionSpec {
        name: "SHA2",
        feature: Some(Features::SHA2),
        sysctls: &["hw.optional.arm.FEAT_SHA256"],
    },
    ExtensionSpec {
        name: "CRC32",
        feature: Some(Features::CRC32),
        sysctls: &["hw.optional.arm.FEAT_CRC32", "hw.optional.armv8_crc32"],
    },
    ExtensionSpec {
        name: "LSE",
        feature: Some(Features::LSE),
        sysctls: &["hw.optional.arm.FEAT_LSE", "hw.optional.armv8_1_atomics"],
    },
    ExtensionSpec {
        name: "FPHP",
        feature: Some(Features::FPHP),
        sysctls: &["hw.optional.arm.FEAT_FP16"],
    },
    ExtensionSpec {
        name: "ASIMDHP",
        feature: Some(Features::ASIMDHP),
        sysctls: &["hw.optional.arm.FEAT_FP16"],
    },
    ExtensionSpec {
        name: "ASIMDRDM",
        feature: Some(Features::ASIMDRDM),
        sysctls: &["hw.optional.arm.FEAT_RDM"],
    },
    ExtensionSpec {
        name: "JSCVT",
        feature: Some(Features::JSCVT),
        sysctls: &["hw.optional.arm.FEAT_JSCVT"],
    },
    ExtensionSpec {
        name: "FCMA",
        feature: Some(Features::FCMA),
        sysctls: &["hw.optional.arm.FEAT_FCMA"],
    },
    ExtensionSpec {
        name: "LRCPC",
        feature: Some(Features::LRCPC),
        sysctls: &["hw.optional.arm.FEAT_LRCPC"],
    },
    ExtensionSpec {
        name: "DCPOP",
        feature: Some(Features::DCPOP),
        sysctls: &["hw.optional.arm.FEAT_DPB"],
    },
    ExtensionSpec {
        name: "SHA3",
        feature: Some(Features::SHA3),
        sysctls: &["hw.optional.arm.FEAT_SHA3"],
    },
    ExtensionSpec {
        name: "SHA512",
        feature: Some(Features::SHA512),
        sysctls: &["hw.optional.arm.FEAT_SHA512"],
    },
    ExtensionSpec {
        name: "ASIMDDP",
        feature: Some(Features::ASIMDDP),
        sysctls: &["hw.optional.arm.FEAT_DotProd"],
    },
    ExtensionSpec {
        name: "ASIMDFHM",
        feature: Some(Features::ASIMDFHM),
        sysctls: &["hw.optional.arm.FEAT_FHM"],
    },
    ExtensionSpec {
        name: "DIT",
        feature: Some(Features::DIT),
        sysctls: &["hw.optional.arm.FEAT_DIT"],
    },
    ExtensionSpec {
        name: "SSBS",
        feature: Some(Features::SSBS),
        sysctls: &["hw.optional.arm.FEAT_SSBS"],
    },
    ExtensionSpec {
        name: "USCAT",
        feature: Some(Features::USCAT),
        sysctls: &["hw.optional.arm.FEAT_LSE2"],
    },
    ExtensionSpec {
        name: "ILRCPC",
        feature: Some(Features::ILRCPC),
        sysctls: &["hw.optional.arm.FEAT_LRCPC2"],
    },
    ExtensionSpec {
        name: "FLAGM",
        feature: Some(Features::FLAGM),
        sysctls: &["hw.optional.arm.FEAT_FlagM"],
    },
    ExtensionSpec {
        name: "SB",
        feature: Some(Features::SB),
        sysctls: &["hw.optional.arm.FEAT_SB"],
    },
    ExtensionSpec {
        name: "DCPODP",
        feature: Some(Features::DCPODP),
        sysctls: &["hw.optional.arm.FEAT_DPB2"],
    },
    ExtensionSpec {
        name: "FLAGM2",
        feature: Some(Features::FLAGM2),
        sysctls: &["hw.optional.arm.FEAT_FlagM2"],
    },
    ExtensionSpec {
        name: "FRINT",
        feature: Some(Features::FRINT),
        sysctls: &["hw.optional.arm.FEAT_FRINTTS"],
    },
    ExtensionSpec {
        name: "I8MM",
        feature: Some(Features::I8MM),
        sysctls: &["hw.optional.arm.FEAT_I8MM"],
    },
    ExtensionSpec {
        name: "BF16",
        feature: Some(Features::BF16),
        sysctls: &["hw.optional.arm.FEAT_BF16"],
    },
    ExtensionSpec {
        name: "CSSC",
        feature: Some(Features::CSSC),
        sysctls: &["hw.optional.arm.FEAT_CSSC"],
    },
    ExtensionSpec {
        name: "HBC",
        feature: Some(Features::HBC),
        sysctls: &["hw.optional.arm.FEAT_HBC"],
    },
    ExtensionSpec {
        name: "WFXT",
        feature: Some(Features::WFXT),
        sysctls: &["hw.optional.arm.FEAT_WFxT"],
    },
    ExtensionSpec {
        name: "ECV",
        feature: Some(Features::ECV),
        sysctls: &["hw.optional.arm.FEAT_ECV"],
    },
    ExtensionSpec {
        name: "pauth",
        feature: None,
        sysctls: &["hw.optional.arm.FEAT_PAuth"],
    },
];

struct WordEntry {
    group: String,
    word: u32,
    asm: String,
}

fn infer_group(asm: &str) -> &'static str {
    let mn = asm.split_whitespace().next().unwrap_or("");
    let ops = asm.get(mn.len()..).unwrap_or("");
    if mn.starts_with("bf") {
        return "BF16";
    }
    if matches!(mn, "smmla" | "ummla" | "usmmla" | "usdot" | "sudot") {
        return "I8MM";
    }
    if matches!(mn, "sdot" | "udot") {
        return "ASIMDDP";
    }
    if matches!(mn, "sqrdmlah" | "sqrdmlsh") {
        return "ASIMDRDM";
    }
    if matches!(mn, "fcmla" | "fcadd") {
        return "FCMA";
    }
    if mn == "fjcvtzs" {
        return "JSCVT";
    }
    if matches!(mn, "fmlal" | "fmlal2" | "fmlsl" | "fmlsl2") {
        return "ASIMDFHM";
    }
    if mn.starts_with("sha512") {
        return "SHA512";
    }
    if matches!(mn, "eor3" | "bcax" | "rax1" | "xar") {
        return "SHA3";
    }
    if mn.starts_with("frint32") || mn.starts_with("frint64") {
        return "FRINT";
    }
    if matches!(mn, "cfinv" | "rmif" | "setf8" | "setf16") {
        return "FLAGM";
    }
    if matches!(mn, "axflag" | "xaflag") {
        return "FLAGM2";
    }
    if mn == "sb" {
        return "SB";
    }
    if mn.starts_with("ldapr") {
        return "LRCPC";
    }
    if mn.starts_with("ldapur") || mn.starts_with("stlur") {
        return "ILRCPC";
    }
    if matches!(mn, "aese" | "aesd" | "aesmc" | "aesimc") {
        return "AES";
    }
    if matches!(mn, "pmull" | "pmull2") {
        return "PMULL";
    }
    if mn.starts_with("sha1") {
        return "SHA1";
    }
    if mn.starts_with("sha256") {
        return "SHA2";
    }
    if mn.starts_with("crc32") {
        return "CRC32";
    }
    if mn.starts_with("cas")
        || mn.starts_with("swp")
        || mn.starts_with("ldadd")
        || mn.starts_with("ldclr")
        || mn.starts_with("ldeor")
        || mn.starts_with("ldset")
        || mn.starts_with("ldsmax")
        || mn.starts_with("ldsmin")
        || mn.starts_with("ldumax")
        || mn.starts_with("ldumin")
        || mn.starts_with("stadd")
        || mn.starts_with("stclr")
        || mn.starts_with("steor")
        || mn.starts_with("stset")
        || mn.starts_with("stsmax")
        || mn.starts_with("stsmin")
        || mn.starts_with("stumax")
        || mn.starts_with("stumin")
    {
        return "LSE";
    }
    if mn == "dc" {
        if ops.contains("cvadp") {
            return "DCPODP";
        }
        if ops.contains("cvap") {
            return "DCPOP";
        }
    }
    if matches!(mn, "msr" | "mrs") && ops.to_ascii_lowercase().contains("dit") {
        return "DIT";
    }
    if matches!(mn, "msr" | "mrs") && ops.to_ascii_lowercase().contains("ssbs") {
        return "SSBS";
    }
    if mn.starts_with('f') && (ops.contains(".4h") || ops.contains(".8h") || ops.contains(".h[")) {
        return "ASIMDHP";
    }
    if mn.starts_with('f')
        && (ops.contains(" h") || ops.contains(", h"))
        && !mn.contains("fcvt")
        && !mn.contains("fmov")
    {
        return "FPHP";
    }
    if ops.contains(".2d")
        || ops.contains(".4s")
        || ops.contains(".2s")
        || ops.contains(".8h")
        || ops.contains(".4h")
        || ops.contains(".16b")
        || ops.contains(".8b")
        || ops.contains(" v")
    {
        return "ASIMD";
    }
    if mn.starts_with('f') || mn.starts_with("scvtf") || mn.starts_with("ucvtf") {
        return "FP";
    }
    "Armv8.0"
}

fn load_words(text: &str) -> Vec<WordEntry> {
    let mut current_group: Option<String> = None;
    let mut entries = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Some(rest) = l.strip_prefix("# [")
            && let Some(name) = rest.strip_suffix(']')
        {
            current_group = Some(name.trim().to_string());
            continue;
        }
        if l.starts_with('#') {
            continue;
        }
        let (hex, asm) = l.split_once(' ').unwrap_or((l, "?"));
        let Some(word) = u32::from_str_radix(hex, 16).ok() else {
            continue;
        };
        let asm = asm.trim().to_string();
        let group = current_group
            .clone()
            .unwrap_or_else(|| infer_group(&asm).to_string());
        entries.push(WordEntry { group, word, asm });
    }
    entries
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    Plain,
    Mem,
    /// `DC CVAP` / `DC CVADP`: system op taking a valid virtual address in `Rt`.
    SysAddr,
    /// `B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`/`B`/`BL`, offset rewritten to +8.
    Branch,
    /// `BR`/`BLR`/`RET`: `Rn` set to the taken target.
    BranchReg,
    /// `MSR DIT, #imm` / `MRS Xt, DIT` / `MSR DIT, Xt`.
    Dit,
    /// `MSR SSBS, #imm` / `MSR SSBS, Xt`: the trampoline seeds the random
    /// `PSTATE.SSBS`, captures the result and restores the host thread's bit.
    Ssbs,
    /// `MRS Xt, CNTFRQ_EL0/CNTVCT_EL0/CNTVCTSS_EL0`: decoded by the coverage
    /// check only. The default handler's counter is deterministic and a live
    /// counter moves between the native and interpreted runs, so no value can
    /// match; `anzu-runtime`'s `interp` tests compare the host counter.
    Counter,
    Skip,
}

fn is_branch_reg(word: u32) -> bool {
    if word >> 25 != 0b1101011 || (word >> 16) & 0x1f != 0x1f {
        return false;
    }
    let opc = (word >> 21) & 0xf;
    let op3 = (word >> 10) & 0x3f;
    let rn = (word >> 5) & 0x1f;
    let op4 = word & 0x1f;
    matches!(
        (opc, op3, op4),
        (0b0000..=0b0010, 0, 0)
            | (0b0000 | 0b0001, 0b000010 | 0b000011, 31)
            | (0b1000 | 0b1001, 0b000010 | 0b000011, _)
    ) || (opc == 0b0010 && matches!(op3, 0b000010 | 0b000011) && rn == 31 && op4 == 31)
}

fn classify(word: u32) -> (Class, u32) {
    let op0 = (word >> 25) & 0xf;
    if op0 & 0b0101 == 0b0100 {
        return (Class::Mem, word);
    }
    if op0 & 0b1110 == 0b1010 {
        // Branches, exception generation, system.
        return match word >> 29 {
            0b000 | 0b100 => (Class::Branch, (word & 0xFC00_0000) | 2),
            0b001 | 0b101 if (word >> 25) & 1 == 0 => {
                (Class::Branch, (word & 0xFF00_001F) | (2 << 5))
            }
            0b001 | 0b101 => (Class::Branch, (word & 0xFFF8_001F) | (2 << 5)),
            0b010 if (word >> 24) & 3 == 0 => (Class::Branch, (word & 0xFF00_001F) | (2 << 5)),
            0b110 if is_branch_reg(word) => (Class::BranchReg, word),
            // Safe EL0 HINT instructions (NOP, YIELD, SEV, SEVL, DGH, XPACLRI,
            // PACI*/AUTI*, ESB, PSB, TSB, CSDB, CLRBHB, BTI*, CHKFEAT, and
            // unallocated hints). Exclude WFE/WFI which can stall or trap.
            0b110
                if word & 0xFFFF_F01F == 0xD503_201F
                    && !matches!(word, 0xD503_205F | 0xD503_207F) =>
            {
                (Class::Plain, word)
            }
            // MSR DIT, #0/#1 and MRS/MSR of DIT.
            0b110
                if matches!(word, 0xD503_405F | 0xD503_415F)
                    || matches!(word & 0xFFFF_FFE0, 0xD53B_42A0 | 0xD51B_42A0) =>
            {
                (Class::Dit, word)
            }
            // MSR SSBS, #0/#1 and MSR SSBS, Xt write PSTATE.SSBS. The
            // trampoline saves the host thread's bit, seeds the random
            // state's bit, reads the result back and restores the host's;
            // `diff_states` compares the captured bit with the interpreter's.
            // MRS Xt, SSBS stays skipped; the interpreter unit tests cover
            // its decode.
            0b110
                if matches!(word, 0xD503_403F | 0xD503_413F)
                    || word & 0xFFFF_FFE0 == 0xD51B_42C0 =>
            {
                (Class::Ssbs, word)
            }
            // DC CVAP (DPB) / DC CVADP (DPB2) with non-XZR address register.
            0b110
                if matches!(word & 0xFFFF_FFE0, 0xD50B_7C20 | 0xD50B_7D20)
                    && (word & 0x1f) != 31 =>
            {
                (Class::SysAddr, word)
            }
            0b110 if matches!(word & 0xFFFF_FFE0, 0xD53B_E000 | 0xD53B_E040 | 0xD53B_E0C0) => {
                (Class::Counter, word)
            }
            // WFET / WFIT (FEAT_WFxT): safe to run natively (wfet wakes on
            // timer/event; xzr times out immediately).
            0b110 if word & 0xFFFF_FFC0 == 0xD503_1000 => (Class::Plain, word),
            // System instructions safe to run natively: CFINV/XAFLAG/AXFLAG,
            // SB/DSB/DMB/ISB, and MRS/MSR of NZCV/FPSR plus MRS FPCR.
            0b110
                if matches!(word, 0xD500_401F | 0xD500_403F | 0xD500_405F | 0xD503_30FF)
                    || word & 0xFFFF_F0DF == 0xD503_309F =>
            {
                (Class::Plain, word)
            }
            0b110
                if matches!(
                    word & 0xFFFF_FFE0,
                    0xD53B_4200 | 0xD51B_4200 | 0xD53B_4420 | 0xD51B_4420 | 0xD53B_4400
                ) =>
            {
                (Class::Plain, word)
            }
            _ => (Class::Skip, word),
        };
    }
    (Class::Plain, word)
}

/// Constrained-unpredictable load/store forms (writeback with `Rn == Rt`,
/// `LDP` with `Rt == Rt2`, store-exclusive status overlapping data/address)
/// whose architectural result is UNKNOWN — skipped.
fn unpredictable(word: u32) -> bool {
    let op0 = (word >> 25) & 0xf;
    if op0 & 0b0101 != 0b0100 {
        return false;
    }
    let rt = word & 0x1f;
    let rn = (word >> 5) & 0x1f;
    let rt2 = (word >> 10) & 0x1f;
    let rs = (word >> 16) & 0x1f;
    let vector = (word >> 26) & 1 == 1;
    match (word >> 28) & 3 {
        0b10 => {
            let wback = (word >> 23) & 3 == 0b01 || (word >> 23) & 3 == 0b11;
            let load = (word >> 22) & 1 == 1;
            (load && rt == rt2) || (!vector && wback && rn != 31 && (rn == rt || rn == rt2))
        }
        0b11 if (word >> 24) & 1 == 0 && (word >> 21) & 1 == 0 => {
            let wback = (word >> 10) & 1 == 1;
            !vector && wback && rn != 31 && rn == rt
        }
        0b11 if word & 0xFF20_0400 == 0xF820_0400 => {
            let wback = (word >> 11) & 1 == 1;
            wback && rn != 31 && rn == rt
        }
        0b00 if !vector => {
            let o2 = (word >> 23) & 1;
            let load = (word >> 22) & 1 == 1;
            let o1 = (word >> 21) & 1;
            if o2 == 0 && !load && (o1 == 0 || (word >> 30) >= 2) {
                rs == rt || rs == rn || (o1 == 1 && rs == rt2)
            } else {
                o2 == 0 && o1 == 1 && load && (word >> 30) >= 2 && rt == rt2
            }
        }
        _ => false,
    }
}

/// Register-offset and post-index-register forms whose index register is also
/// the base: the address would be twice a host pointer — possibly mapped host
/// memory natively, and a store there would corrupt the test process.
fn wild_address(word: u32) -> bool {
    let op0 = (word >> 25) & 0xf;
    if op0 & 0b0101 != 0b0100 {
        return false;
    }
    let rn = (word >> 5) & 0x1f;
    let rm = (word >> 16) & 0x1f;
    let structure = (word >> 28) & 3 == 0 && (word >> 26) & 1 == 1;
    let regoff = (word >> 28) & 3 == 3
        && (word >> 24) & 1 == 0
        && (word >> 21) & 1 == 1
        && (word >> 10) & 3 == 2;
    (structure || regoff) && rm == rn
}

/// Bounds-checked wrapper around [`HostMemory`] so valid accesses run through
/// Anzu's real direct-host-memory and host-atomic paths while out-of-bounds
/// addresses return `Err(addr)` (matching native `SIGSEGV`) instead of faulting
/// inside the test harness.
struct GuardedHostMemory {
    host: HostMemory,
    data_start: u64,
    data_end: u64,
    code_start: u64,
    code_end: u64,
}

impl GuardedHostMemory {
    unsafe fn new(
        data_ptr: *mut u8,
        data_len: usize,
        code_ptr: *const u8,
        code_len: usize,
    ) -> Self {
        let data_start = data_ptr as u64;
        let code_start = code_ptr as u64;
        Self {
            // SAFETY: every address forwarded to `self.host` is bounds-checked
            // against `[data_start, data_end)` (R/W) or `[code_start, code_end)` (R).
            host: unsafe { HostMemory::new() },
            data_start,
            data_end: data_start + data_len as u64,
            code_start,
            code_end: code_start + code_len as u64,
        }
    }

    fn in_range(addr: u64, len: usize, start: u64, end: u64) -> bool {
        addr >= start && addr.checked_add(len as u64).is_some_and(|hi| hi <= end)
    }

    fn check_read(&self, addr: u64, len: usize) -> Result<(), u64> {
        if Self::in_range(addr, len, self.data_start, self.data_end)
            || (self.code_start != self.code_end
                && Self::in_range(addr, len, self.code_start, self.code_end))
        {
            Ok(())
        } else {
            Err(addr)
        }
    }

    fn check_write(&self, addr: u64, len: usize) -> Result<(), u64> {
        if Self::in_range(addr, len, self.data_start, self.data_end) {
            Ok(())
        } else {
            Err(addr)
        }
    }
}

impl Memory for GuardedHostMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), u64> {
        self.check_read(addr, buf.len())?;
        self.host.read(addr, buf)
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), u64> {
        self.check_write(addr, data.len())?;
        self.host.write(addr, data)
    }

    fn atomic_load(&self, addr: u64, size: AtomicSize, order: MemOrder) -> Result<u128, u64> {
        self.check_read(addr, size.bytes())?;
        self.host.atomic_load(addr, size, order)
    }

    fn atomic_store(
        &mut self,
        addr: u64,
        size: AtomicSize,
        value: u128,
        order: MemOrder,
    ) -> Result<(), u64> {
        self.check_write(addr, size.bytes())?;
        self.host.atomic_store(addr, size, value, order)
    }

    fn atomic_compare_exchange(
        &mut self,
        addr: u64,
        size: AtomicSize,
        expected: u128,
        new: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        self.check_write(addr, size.bytes())?;
        self.host
            .atomic_compare_exchange(addr, size, expected, new, order)
    }

    fn atomic_rmw(
        &mut self,
        addr: u64,
        size: AtomicSize,
        op: AtomicRmwOp,
        operand: u128,
        order: MemOrder,
    ) -> Result<u128, u64> {
        self.check_write(addr, size.bytes())?;
        self.host.atomic_rmw(addr, size, op, operand, order)
    }

    fn fence(&self) {
        self.host.fence();
    }

    fn cache_op(&self, addr: u64, op: CacheOp) -> Result<(), u64> {
        self.check_read(addr, 1)?;
        self.host.cache_op(addr, op)
    }
}

/// Host-neutral check: every extension exported by `INTERP_FEATURES` (plus
/// Armv8.0 base) appears in `EXTENSIONS` and has executable words in the
/// bundled word list that do not decode as `Exit::Undefined`.
#[test]
fn word_list_covers_every_exported_extension() {
    let mut covered = Features::NONE;
    for ext in EXTENSIONS {
        if let Some(f) = ext.feature {
            covered = covered.union(f);
        }
    }
    assert_eq!(
        covered, INTERP_FEATURES,
        "EXTENSIONS table must cover every bit of INTERP_FEATURES"
    );

    let words = load_words(include_str!("data/aarch64_diff_words.txt"));
    let mut by_group: BTreeMap<&str, Vec<&WordEntry>> = BTreeMap::new();
    for entry in &words {
        by_group
            .entry(entry.group.as_str())
            .or_default()
            .push(entry);
    }

    // 16 KiB aligned scratch buffer for smoke-stepping every curated word.
    #[repr(C, align(64))]
    struct Scratch([u8; 64 * 1024]);
    let mut scratch = Box::new(Scratch([0u8; 64 * 1024]));
    let base = scratch.0.as_mut_ptr() as u64;
    let mid = base + 32 * 1024;
    // SAFETY: `scratch` lives for the entire test and is 64-byte aligned.
    let mut mem = unsafe {
        GuardedHostMemory::new(scratch.0.as_mut_ptr(), scratch.0.len(), std::ptr::null(), 0)
    };
    let mut sysregs = DefaultSysRegs::default();

    for ext in EXTENSIONS {
        let group_words = by_group
            .get(ext.name)
            .unwrap_or_else(|| panic!("missing word group {} in word list", ext.name));
        assert!(
            !group_words.is_empty(),
            "extension group {} has no words",
            ext.name
        );
        let mut runnable = 0usize;
        for entry in group_words {
            let (class, word) = classify(entry.word);
            if class == Class::Skip || unpredictable(word) || wild_address(word) {
                continue;
            }
            let is_literal = class == Class::Mem && (word >> 28) & 3 == 1 && (word >> 24) & 1 == 0;
            if is_literal {
                runnable += 1;
                continue;
            }
            runnable += 1;
            let mut st = CpuState::default();
            st.x.fill(mid);
            st.sp = mid;
            st.pc = mid;
            if class == Class::Mem {
                let rm = ((word >> 16) & 0x1f) as usize;
                let rn = ((word >> 5) & 0x1f) as usize;
                if rm != 31 && rm != rn {
                    st.x[rm] = 16;
                }
            }
            let mut interp = Interpreter::from_state(st.clone());
            let exit = interp.step_insn(word, &mut mem, &mut sysregs);
            assert!(
                !matches!(exit, Some(Exit::Undefined { .. })),
                "curated word in group {} decoded as Undefined: {:08x} {} -> {exit:?}",
                ext.name,
                entry.word,
                entry.asm
            );
        }
        assert!(
            runnable > 0,
            "extension group {} has no runnable words after classification",
            ext.name
        );
    }
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn interpreter_matches_native_execution() {
    println!("skipped: differential test against host CPU requires arm64 macOS");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod darwin_diff {
    use super::*;
    use std::ffi::c_void;
    use std::fmt::Write as _;
    use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};

    // ---- host FFI -----------------------------------------------------------

    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const PROT_EXEC: i32 = 4;
    const MAP_PRIVATE: i32 = 0x0002;
    const MAP_ANON: i32 = 0x1000;
    const MAP_JIT: i32 = 0x0800;

    const SIGILL: i32 = 4;
    const SIGTRAP: i32 = 5;
    const SIGFPE: i32 = 8;
    const SIGBUS: i32 = 10;
    const SIGSEGV: i32 = 11;
    const SA_ONSTACK: i32 = 0x0001;
    const SA_SIGINFO: i32 = 0x0040;

    #[repr(C)]
    struct SigAction {
        handler: usize,
        mask: u32,
        flags: i32,
    }

    #[repr(C)]
    struct StackT {
        sp: *mut c_void,
        size: usize,
        flags: i32,
    }

    unsafe extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            off: i64,
        ) -> *mut c_void;
        fn pthread_jit_write_protect_np(enabled: i32);
        fn sys_icache_invalidate(start: *mut c_void, len: usize);
        fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
        fn sigaltstack(ss: *const StackT, old: *mut StackT) -> i32;
        fn sysctlbyname(
            name: *const std::ffi::c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> i32;
    }

    fn host_has_sysctl(name: &str) -> bool {
        let cname = std::ffi::CString::new(name).unwrap();
        let mut v: i32 = 0;
        let mut len = std::mem::size_of::<i32>();
        let rc = unsafe {
            sysctlbyname(
                cname.as_ptr(),
                (&raw mut v).cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        rc == 0 && v != 0
    }

    fn host_supports_group(group: &str) -> bool {
        let Some(spec) = EXTENSIONS.iter().find(|e| e.name == group) else {
            return true;
        };
        if spec.sysctls.is_empty() {
            return true;
        }
        spec.sysctls.iter().any(|k| host_has_sysctl(k))
    }

    static FAULT_SIG: AtomicI32 = AtomicI32::new(0);
    static FAULT_ADDR: AtomicU64 = AtomicU64::new(0);
    static RESUME_PC: AtomicU64 = AtomicU64::new(0);

    /// macOS arm64: `siginfo_t.si_addr` is at offset 24;
    /// `ucontext_t.uc_mcontext` at 48; `__darwin_mcontext64.__ss.__pc` at 272.
    extern "C" fn on_signal(sig: i32, info: *mut u8, uctx: *mut u8) {
        unsafe {
            let addr = *(info.add(24).cast::<u64>());
            FAULT_SIG.store(sig, Ordering::SeqCst);
            FAULT_ADDR.store(addr, Ordering::SeqCst);
            let mctx = *(uctx.add(48).cast::<*mut u8>());
            let pc = mctx.add(272).cast::<u64>();
            let resume = RESUME_PC.load(Ordering::SeqCst);
            if *pc != resume - 4 {
                eprintln!("fault (signal {sig}) at {:#x} outside the test slot", *pc);
                std::process::abort();
            }
            *pc = resume;
        }
    }

    // ---- context block shared with the trampoline ---------------------------

    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct Ctx {
        x: [u64; 32],
        sp: u64,
        nzcv: u64,
        fpcr: u64,
        fpsr: u64,
        host_sp: u64,
        taken: u64,
        dit: u64,
        /// Initial `PSTATE.SSBS` for other words; post-word readback for
        /// [`Class::Ssbs`].
        ssbs: u64,
        /// Host thread's `PSTATE.SSBS` saved before an [`Class::Ssbs`] word.
        ssbs_host: u64,
        /// Keeps `v` 16-byte aligned.
        _pad: u64,
        v: [u128; 32],
    }

    const OFF_X: u32 = 0;
    const OFF_SP: u32 = 256;
    const OFF_NZCV: u32 = 264;
    const OFF_FPCR: u32 = 272;
    const OFF_FPSR: u32 = 280;
    const OFF_HOSTSP: u32 = 288;
    const OFF_TAKEN: u32 = 296;
    const OFF_DIT: u32 = 304;
    const OFF_SSBS: u32 = 312;
    const OFF_SSBS_HOST: u32 = 320;
    const OFF_V: u32 = 336;

    // ---- tiny assembler for the trampoline ----------------------------------

    fn stp_x(a: u32, b: u32, n: u32, off: u32) -> u32 {
        0xA900_0000 | (((off / 8) & 0x7f) << 15) | (b << 10) | (n << 5) | a
    }
    fn ldp_x(a: u32, b: u32, n: u32, off: u32) -> u32 {
        0xA940_0000 | (((off / 8) & 0x7f) << 15) | (b << 10) | (n << 5) | a
    }
    fn stp_d(a: u32, b: u32, n: u32, off: u32) -> u32 {
        0x6D00_0000 | (((off / 8) & 0x7f) << 15) | (b << 10) | (n << 5) | a
    }
    fn ldp_d(a: u32, b: u32, n: u32, off: u32) -> u32 {
        0x6D40_0000 | (((off / 8) & 0x7f) << 15) | (b << 10) | (n << 5) | a
    }
    fn stp_q(a: u32, b: u32, n: u32, off: u32) -> u32 {
        0xAD00_0000 | (((off / 16) & 0x7f) << 15) | (b << 10) | (n << 5) | a
    }
    fn ldp_q(a: u32, b: u32, n: u32, off: u32) -> u32 {
        0xAD40_0000 | (((off / 16) & 0x7f) << 15) | (b << 10) | (n << 5) | a
    }
    fn str_x(t: u32, n: u32, off: u32) -> u32 {
        0xF900_0000 | ((off / 8) << 10) | (n << 5) | t
    }
    fn ldr_x(t: u32, n: u32, off: u32) -> u32 {
        0xF940_0000 | ((off / 8) << 10) | (n << 5) | t
    }
    fn mov_x(d: u32, s: u32) -> u32 {
        0xAA00_03E0 | (s << 16) | d
    }
    fn mov_from_sp(d: u32) -> u32 {
        0x9100_03E0 | d
    }
    fn mov_to_sp(s: u32) -> u32 {
        0x9100_001F | (s << 5)
    }

    const MSR_NZCV: u32 = 0xD51B_4200;
    const MRS_NZCV: u32 = 0xD53B_4200;
    const MSR_DIT_REG: u32 = 0xD51B_42A0;
    const MRS_DIT_REG: u32 = 0xD53B_42A0;
    const MSR_DIT_ZERO: u32 = 0xD503_405F;
    const MSR_SSBS_REG: u32 = 0xD51B_42C0;
    const MRS_SSBS_REG: u32 = 0xD53B_42C0;
    const MSR_FPCR: u32 = 0xD51B_4400;
    const MSR_FPSR: u32 = 0xD51B_4420;
    const MRS_FPSR: u32 = 0xD53B_4420;
    const RET: u32 = 0xD65F_03C0;

    /// The native executor: a `MAP_JIT` code page plus the scratch data region
    /// (immediately after it, so PC-relative literal loads can reach data).
    struct Native {
        code: *mut u32,
        code_len: usize,
        data: *mut u8,
    }

    const CODE_LEN: usize = 16 * 1024;
    const DATA_LEN: usize = 128 * 1024;
    const DATA_BASE_OFF: u64 = 8 * 1024;

    impl Native {
        fn new() -> Self {
            unsafe {
                let code = mmap(
                    std::ptr::null_mut(),
                    CODE_LEN,
                    PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANON | MAP_JIT,
                    -1,
                    0,
                );
                assert!(code as isize != -1, "mmap(MAP_JIT) failed");
                let hint = code.cast::<u8>().add(CODE_LEN).cast::<c_void>();
                let data = mmap(
                    hint,
                    DATA_LEN,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON,
                    -1,
                    0,
                );
                assert!(data as isize != -1, "mmap(data) failed");
                let alt = mmap(
                    std::ptr::null_mut(),
                    256 * 1024,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANON,
                    -1,
                    0,
                );
                let ss = StackT {
                    sp: alt,
                    size: 256 * 1024,
                    flags: 0,
                };
                assert_eq!(sigaltstack(&raw const ss, std::ptr::null_mut()), 0);
                let act = SigAction {
                    handler: on_signal as *const () as usize,
                    mask: 0,
                    flags: SA_SIGINFO | SA_ONSTACK,
                };
                for sig in [SIGILL, SIGSEGV, SIGBUS, SIGTRAP, SIGFPE] {
                    assert_eq!(sigaction(sig, &raw const act, std::ptr::null_mut()), 0);
                }
                Self {
                    code: code.cast(),
                    code_len: CODE_LEN,
                    data: data.cast(),
                }
            }
        }

        fn code_addr(&self) -> u64 {
            self.code as u64
        }
        fn data_addr(&self) -> u64 {
            self.data as u64
        }
        fn adjacent(&self) -> bool {
            self.data_addr() == self.code_addr() + self.code_len as u64
        }

        fn run(&self, code: &[u32], slot: usize, ctx: &mut Ctx) -> (i32, u64) {
            assert!(code.len() * 4 <= self.code_len);
            unsafe {
                pthread_jit_write_protect_np(0);
                std::ptr::copy_nonoverlapping(code.as_ptr(), self.code, code.len());
                pthread_jit_write_protect_np(1);
                sys_icache_invalidate(self.code.cast(), code.len() * 4);
                FAULT_SIG.store(0, Ordering::SeqCst);
                RESUME_PC.store(self.code_addr() + (slot as u64 + 1) * 4, Ordering::SeqCst);
                let f: extern "C" fn(*mut Ctx) = std::mem::transmute(self.code);
                f(ctx);
            }
            (
                FAULT_SIG.load(Ordering::SeqCst),
                FAULT_ADDR.load(Ordering::SeqCst),
            )
        }
    }

    fn build(
        word: u32,
        r: u32,
        t: u32,
        branchy: bool,
        save_dit: bool,
        save_ssbs: bool,
    ) -> (Vec<u32>, usize) {
        let mut c = vec![
            0xD102_C3FF, // sub sp, sp, #176
            stp_x(19, 20, 31, 0),
            stp_x(21, 22, 31, 16),
            stp_x(23, 24, 31, 32),
            stp_x(25, 26, 31, 48),
            stp_x(27, 28, 31, 64),
            stp_x(29, 30, 31, 80),
            stp_d(8, 9, 31, 96),
            stp_d(10, 11, 31, 112),
            stp_d(12, 13, 31, 128),
            stp_d(14, 15, 31, 144),
            str_x(18, 31, 160),
        ];
        if r != 0 {
            c.push(mov_x(r, 0));
        }
        c.push(mov_from_sp(t));
        c.push(str_x(t, r, OFF_HOSTSP));
        for i in (0..32).step_by(2) {
            c.push(ldp_q(i, i + 1, r, OFF_V + 16 * i));
        }
        c.push(ldr_x(t, r, OFF_FPCR));
        c.push(MSR_FPCR | t);
        c.push(ldr_x(t, r, OFF_FPSR));
        c.push(MSR_FPSR | t);
        if save_dit {
            c.push(ldr_x(t, r, OFF_DIT));
            c.push(MSR_DIT_REG | t);
        }
        if save_ssbs {
            // Save the host thread's bit, seed the random initial one and
            // restore the host's after the word. Apple's arm64 platforms
            // enable `HAS_ARM_FEAT_SSBS2`; XNU's SSBS test and context switch
            // use the `SSBS` register forms whenever `hw.optional.arm.FEAT_SSBS`
            // is set.
            c.push(MRS_SSBS_REG | t);
            c.push(str_x(t, r, OFF_SSBS_HOST));
            c.push(ldr_x(t, r, OFF_SSBS));
            c.push(MSR_SSBS_REG | t);
        }
        c.push(ldr_x(t, r, OFF_NZCV));
        c.push(MSR_NZCV | t);
        c.push(ldr_x(t, r, OFF_SP));
        c.push(mov_to_sp(t));
        for i in 0..31 {
            if i != r {
                c.push(ldr_x(i, r, OFF_X + 8 * i));
            }
        }
        let slot = c.len();
        c.push(word);
        let epilogue = |c: &mut Vec<u32>, taken: u32| {
            for i in 0..31 {
                if i != r {
                    c.push(str_x(i, r, OFF_X + 8 * i));
                }
            }
            c.push(mov_from_sp(t));
            c.push(str_x(t, r, OFF_SP));
            c.push(MRS_NZCV | t);
            c.push(str_x(t, r, OFF_NZCV));
            c.push(MRS_FPSR | t);
            c.push(str_x(t, r, OFF_FPSR));
            if save_dit {
                c.push(MRS_DIT_REG | t);
                c.push(str_x(t, r, OFF_DIT));
                c.push(MSR_DIT_ZERO);
            }
            if save_ssbs {
                // Capture what the word left in PSTATE.SSBS, then put the
                // host thread's saved bit back.
                c.push(MRS_SSBS_REG | t);
                c.push(str_x(t, r, OFF_SSBS));
                c.push(ldr_x(t, r, OFF_SSBS_HOST));
                c.push(MSR_SSBS_REG | t);
            }
            c.push(0xD280_0000 | (taken << 5) | t); // movz xt, #taken
            c.push(str_x(t, r, OFF_TAKEN));
            for i in (0..32).step_by(2) {
                c.push(stp_q(i, i + 1, r, OFF_V + 16 * i));
            }
            c.push(ldr_x(t, r, OFF_HOSTSP));
            c.push(mov_to_sp(t));
            c.push(MSR_FPCR | 31);
            c.push(MSR_FPSR | 31);
            c.push(ldr_x(18, 31, 160));
            c.push(ldp_x(19, 20, 31, 0));
            c.push(ldp_x(21, 22, 31, 16));
            c.push(ldp_x(23, 24, 31, 32));
            c.push(ldp_x(25, 26, 31, 48));
            c.push(ldp_x(27, 28, 31, 64));
            c.push(ldp_x(29, 30, 31, 80));
            c.push(ldp_d(8, 9, 31, 96));
            c.push(ldp_d(10, 11, 31, 112));
            c.push(ldp_d(12, 13, 31, 128));
            c.push(ldp_d(14, 15, 31, 144));
            c.push(0x9102_C3FF); // add sp, sp, #176
            c.push(RET);
        };
        if branchy {
            let b_at = c.len();
            c.push(0);
            epilogue(&mut c, 1);
            let not_taken = c.len();
            c[b_at] = 0x1400_0000 | ((not_taken - b_at) as u32 & 0x03ff_ffff);
            epilogue(&mut c, 0);
        } else {
            epilogue(&mut c, 0);
        }
        (c, slot)
    }

    /// The SSBS trampoline must save and restore the host thread's bit and
    /// seed the word's initial value. Checking the emitted instructions also
    /// covers hosts where the SSBS group is skipped natively.
    #[test]
    fn ssbs_trampoline_saves_restores_and_is_gated() {
        let (r, t) = (4, 5);
        let is_ssbs = |insn: u32| {
            insn & 0xFFFF_FFE0 == MSR_SSBS_REG
                || insn & 0xFFFF_FFE0 == MRS_SSBS_REG
                || matches!(insn, 0xD503_403F | 0xD503_413F)
        };
        // The four MSR SSBS forms: #0, #1, X1 and X8.
        for word in [0xD503_403F, 0xD503_413F, 0xD51B_42C1, 0xD51B_42C8] {
            let (code, slot) = build(word, r, t, false, false, true);
            assert_eq!(code[slot], word);
            let save = [
                MRS_SSBS_REG | t,
                str_x(t, r, OFF_SSBS_HOST),
                ldr_x(t, r, OFF_SSBS),
                MSR_SSBS_REG | t,
            ];
            code[..slot]
                .windows(4)
                .position(|w| w == save.as_slice())
                .expect("pre-word SSBS save/seed sequence");
            let restore = [
                MRS_SSBS_REG | t,
                str_x(t, r, OFF_SSBS),
                ldr_x(t, r, OFF_SSBS_HOST),
                MSR_SSBS_REG | t,
            ];
            (slot + 1..=code.len() - 4)
                .find(|&i| code[i..i + 4] == restore)
                .expect("post-word SSBS capture/restore sequence");
        }

        // Without the flag, an SSBS word has no preamble or epilogue access.
        let (bare, slot) = build(0xD51B_42C1, r, t, false, false, false);
        assert_eq!(bare[slot], 0xD51B_42C1);
        assert_eq!(bare.iter().filter(|&&insn| is_ssbs(insn)).count(), 1);

        // A word outside Class::Ssbs must not touch PSTATE.SSBS; run the DIT
        // path with only its own save/restore enabled.
        let (dit, dit_slot) = build(0xD503_405F, r, t, false, true, false);
        assert_eq!(dit[dit_slot], 0xD503_405F);
        for (i, &insn) in dit.iter().enumerate() {
            assert!(
                !is_ssbs(insn),
                "DIT trampoline accesses SSBS at {i}: {insn:#010x}"
            );
        }
    }

    // ---- random state -------------------------------------------------------

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
        fn chance(&mut self, pct: u64) -> bool {
            self.below(100) < pct
        }
        fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
            xs[self.below(xs.len() as u64) as usize]
        }
    }

    const F32_SPECIAL: &[u32] = &[
        0x0000_0000,
        0x8000_0000,
        0x3F80_0000,
        0xBF80_0000,
        0x7F80_0000,
        0xFF80_0000,
        0x7FC0_0000,
        0xFFC0_0000,
        0x7FC1_2345,
        0x7F80_0001,
        0xFFA0_0000,
        0x7FBF_FFFF,
        0x0000_0001,
        0x007F_FFFF,
        0x8040_0000,
        0x0080_0000,
        0x8080_0000,
        0x7F7F_FFFF,
        0xFF7F_FFFF,
        0x3F00_0000,
        0x3FC0_0000,
        0x4B80_0001,
        0x4040_0000,
        0x4F00_0000,
        0x4F80_0000,
        0x5F00_0000,
        0x5F80_0000,
        0xCF00_0000,
        0xDF00_0000,
        0x3EAA_AAAB,
        0x0080_0001,
        0x00FF_FFFF,
        0x3F7F_FFFF,
        0x4EFF_FFFF,
        0x2000_0000,
        0x1F80_0000,
        0x7E80_0000,
        0x0040_0000,
    ];
    const F64_SPECIAL: &[u64] = &[
        0x0000_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x3FF0_0000_0000_0000,
        0xBFF0_0000_0000_0000,
        0x7FF0_0000_0000_0000,
        0xFFF0_0000_0000_0000,
        0x7FF8_0000_0000_0000,
        0xFFF8_0000_0000_0000,
        0x7FF8_0000_1234_5678,
        0x7FF0_0000_0000_0001,
        0xFFF4_0000_0000_0000,
        0x0000_0000_0000_0001,
        0x000F_FFFF_FFFF_FFFF,
        0x8008_0000_0000_0000,
        0x0010_0000_0000_0000,
        0x7FEF_FFFF_FFFF_FFFF,
        0x3FE0_0000_0000_0000,
        0x3FF8_0000_0000_0000,
        0x4340_0000_0000_0001,
        0x41E0_0000_0000_0000,
        0x41F0_0000_0000_0000,
        0x43E0_0000_0000_0000,
        0x43F0_0000_0000_0000,
        0xC1E0_0000_0000_0000,
        0xC3E0_0000_0000_0000,
        0x3FD5_5555_5555_5555,
        0x380F_FFFF_FFFF_FFFF,
        0x3810_0000_0000_0000,
        0x47EF_FFFF_E000_0000,
        0x47EF_FFFF_F000_0000,
        0x36A0_0000_0000_0000,
        0x3E70_0000_0000_0000,
        0x40F0_0000_0000_0000,
    ];
    const F16_SPECIAL: &[u16] = &[
        0x0000, 0x8000, 0x3C00, 0xBC00, 0x7C00, 0xFC00, 0x7E00, 0x7D00, 0xFE01, 0x0001, 0x03FF,
        0x0400, 0x7BFF, 0x3800, 0x3E00, 0x7FFF,
    ];
    const I_SPECIAL: &[u64] = &[
        0,
        1,
        2,
        u64::MAX,
        0x7FFF_FFFF,
        0x8000_0000,
        0xFFFF_FFFF,
        0x1_0000_0000,
        0x7FFF_FFFF_FFFF_FFFF,
        0x8000_0000_0000_0000,
        0x8000_0000_0000_0001,
        0xFFFF_FFFF_8000_0000,
        0x7F,
        0x80,
        0xFF,
        0x7FFF,
        0x8000,
        0xFFFF,
        0xFFFF_FFFF_FFFF_FF80,
        63,
        64,
        32,
        31,
    ];

    fn rand_gpr(rng: &mut Rng) -> u64 {
        match rng.below(10) {
            0..=3 => rng.next(),
            4 | 5 => rng.below(256),
            6 => rng.below(256).wrapping_neg(),
            7 | 8 => rng.pick(I_SPECIAL),
            _ => rng.next() & 0xffff_ffff,
        }
    }

    fn rand_half(rng: &mut Rng) -> u64 {
        match rng.below(9) {
            0 | 1 => rng.next(),
            2 => (0..2).fold(0u64, |a, i| {
                a | (u64::from(rng.pick(F32_SPECIAL)) << (32 * i))
            }),
            3 => rng.pick(F64_SPECIAL),
            4 => (0..4).fold(0u64, |a, i| {
                a | (u64::from(rng.pick(F16_SPECIAL)) << (16 * i))
            }),
            5 => {
                let f = |rng: &mut Rng| {
                    let e = 0x3F00_0000 + ((rng.below(64) as u32) << 23);
                    u64::from(e | (rng.next() as u32 & 0x807F_FFFF))
                };
                f(rng) | (f(rng) << 32)
            }
            6 => {
                let e = (0x3F0u64 + rng.below(32)) << 52;
                e | (rng.next() & 0x800F_FFFF_FFFF_FFFF)
            }
            7 => (0..8).fold(0u64, |a, i| a | ((rng.pick(I_SPECIAL) & 0xff) << (8 * i))),
            _ => (0..4).fold(0u64, |a, i| {
                a | ((rng.pick(I_SPECIAL) & 0xffff) << (16 * i))
            }),
        }
    }

    fn rand_state(rng: &mut Rng, pc: u64) -> (CpuState, bool) {
        let mut s = CpuState::default();
        for x in &mut s.x {
            *x = rand_gpr(rng);
        }
        s.sp = rand_gpr(rng);
        for v in &mut s.v {
            *v = u128::from(rand_half(rng)) | (u128::from(rand_half(rng)) << 64);
        }
        s.nzcv = (rng.below(16) as u32) << 28;
        // PSTATE.SSBS travels in bit 12. The SSBS class seeds the native
        // thread with it, so MSR SSBS writes and the readback are compared
        // from the same starting bit as the interpreter.
        s.pstate = u32::from(rng.chance(50)) << 12;
        let rmode = if rng.chance(50) {
            0
        } else {
            rng.below(4) as u32
        };
        let mut fpcr = rmode << 22;
        if rng.chance(20) {
            fpcr |= 1 << 24; // FZ
        }
        if rng.chance(20) {
            fpcr |= 1 << 25; // DN
        }
        if rng.chance(20) {
            fpcr |= 1 << 26; // AHP
        }
        if rng.chance(20) {
            fpcr |= 1 << 19; // FZ16
        }
        s.fpcr = fpcr;
        s.fpsr = match rng.below(4) {
            0 | 1 => 0,
            2 => 0x10,
            _ => (rng.next() as u32) & 0x0800_009F,
        };
        s.pc = pc;
        let dit = rng.chance(50);
        (s, dit)
    }

    fn used_regs(word: u32) -> u32 {
        let mut used = 0u32;
        for lsb in [0, 5, 10, 16] {
            let r = (word >> lsb) & 0x1f;
            used |= 1 << r;
            used |= 1 << ((r + 1) & 0x1f);
        }
        if word & 0xFFFF_F01F == 0xD503_201F {
            // Implicit operands for XPACLRI/PACI*SP/AUTI*SP/PACIA1716/CHKFEAT.
            used |= (1 << 16) | (1 << 17) | (1 << 30);
        }
        used
    }

    #[derive(Default)]
    struct GroupStats {
        checked: u64,
        skipped: u64,
        mismatches: u64,
    }

    struct Report {
        by_group: BTreeMap<String, GroupStats>,
        by_mnemonic: BTreeMap<String, (u64, Vec<String>)>,
        cases: u64,
        words: u64,
        skipped: u64,
        pacga_samples: Vec<String>,
    }

    impl Report {
        fn new() -> Self {
            let mut by_group = BTreeMap::new();
            for ext in EXTENSIONS {
                by_group.insert(ext.name.to_string(), GroupStats::default());
            }
            Self {
                by_group,
                by_mnemonic: BTreeMap::new(),
                cases: 0,
                words: 0,
                skipped: 0,
                pacga_samples: Vec::new(),
            }
        }

        fn add_mismatch(&mut self, group: &str, mnemonic: &str, msg: String) {
            self.by_group
                .entry(group.to_string())
                .or_default()
                .mismatches += 1;
            let e = self
                .by_mnemonic
                .entry(mnemonic.to_string())
                .or_insert((0, Vec::new()));
            e.0 += 1;
            if e.1.len() < 3 {
                e.1.push(msg);
            }
        }
    }

    /// `FJCVTZS` of a nonzero subnormal flushed by `FPCR.FZ`: the current Arm
    /// ARM's `FPToFixedJS` reports it inexact (`Z = 0`, as the interpreter and
    /// an M4 do), but earlier silicon (the M1 GitHub's macOS runners use) sets
    /// `Z = 1`, as the original pseudocode did. Only `Z` may differ.
    fn fjcvtzs_flushed_z(word: u32, input: &CpuState) -> bool {
        let d = input.v[((word >> 5) & 0x1f) as usize] as u64;
        word & 0xffff_fc00 == 0x1e7e_0000
            && input.fpcr & (1 << 24) != 0
            && d & 0x7ff0_0000_0000_0000 == 0
            && d & 0x000f_ffff_ffff_ffff != 0
    }

    #[allow(clippy::too_many_arguments)]
    fn diff_states(
        word: u32,
        asm: &str,
        input: &CpuState,
        nat: &CpuState,
        emu: &CpuState,
        r: u32,
        check_dit: bool,
        nat_dit: bool,
        emu_dit: bool,
    ) -> Option<String> {
        let mut out = String::new();
        // PACGA has no SCTLR_EL1 enable bit: on Apple Silicon (FEAT_PACIMP)
        // the host computes a key-dependent 32-bit MAC into Xd[63:32] and
        // zeroes Xd[31:0], which a software interpreter without APGAKey_EL1
        // cannot reproduce. Verify Xd[31:0] == 0 and every other register.
        let pacga_rd = if word & 0xFFE0_FC00 == 0x9AC0_3000 {
            Some((word & 0x1f) as usize)
        } else {
            None
        };
        // XPACI/XPACD/XPACLRI of a pointer with bit 55 set strips against the
        // host kernel's upper-half TCR_EL1 settings, which differ between
        // Apple chips (TBI1/MTX1 on M5) and are never a Linux user address.
        let xpac_rd = if word & 0xFFFF_FBE0 == 0xDAC1_43E0 {
            Some((word & 0x1f) as usize)
        } else if word == 0xD503_20FF {
            Some(30)
        } else {
            None
        };
        for i in 0..31 {
            if i as u32 == r || i == 18 {
                continue;
            }
            if xpac_rd == Some(i) && (input.x[i] >> 55) & 1 == 1 {
                continue;
            }
            if pacga_rd == Some(i) {
                if (nat.x[i] & 0xffff_ffff) != 0 || (emu.x[i] & 0xffff_ffff) != 0 {
                    let _ = writeln!(
                        out,
                        "  x{i} (pacga low32): in={:#x} native={:#x} interp={:#x}",
                        input.x[i], nat.x[i], emu.x[i]
                    );
                }
                continue;
            }
            if nat.x[i] != emu.x[i] {
                let _ = writeln!(
                    out,
                    "  x{i}: in={:#x} native={:#x} interp={:#x}",
                    input.x[i], nat.x[i], emu.x[i]
                );
            }
        }
        if nat.sp != emu.sp {
            let _ = writeln!(
                out,
                "  sp: in={:#x} native={:#x} interp={:#x}",
                input.sp, nat.sp, emu.sp
            );
        }
        if nat.nzcv != emu.nzcv && !fjcvtzs_flushed_z(word, input) {
            let _ = writeln!(
                out,
                "  nzcv: in={:x} native={:x} interp={:x}",
                input.nzcv >> 28,
                nat.nzcv >> 28,
                emu.nzcv >> 28
            );
        }
        // `CpuState::pstate` carries PSTATE.SSBS in bit 12.
        if nat.pstate != emu.pstate {
            let _ = writeln!(
                out,
                "  pstate.SSBS: in={:#x} native={:#x} interp={:#x}",
                input.pstate, nat.pstate, emu.pstate
            );
        }
        if check_dit && nat_dit != emu_dit {
            let _ = writeln!(out, "  dit: native={nat_dit} interp={emu_dit}");
        }
        if nat.fpsr != emu.fpsr {
            let _ = writeln!(
                out,
                "  fpsr: in={:#x} native={:#x} interp={:#x} (fpcr={:#x})",
                input.fpsr, nat.fpsr, emu.fpsr, input.fpcr
            );
        }
        for i in 0..32 {
            if nat.v[i] != emu.v[i] {
                let _ = writeln!(
                    out,
                    "  v{i}: in={:#034x} native={:#034x} interp={:#034x}",
                    input.v[i], nat.v[i], emu.v[i]
                );
            }
        }
        if out.is_empty() {
            None
        } else {
            let (rn, rm) = (
                ((word >> 5) & 0x1f) as usize,
                ((word >> 16) & 0x1f) as usize,
            );
            let _ = writeln!(
                out,
                "  (inputs: v{rn}={:#034x} v{rm}={:#034x} x{rn}={:#x} x{rm}={:#x} fpcr={:#x})",
                input.v[rn],
                input.v[rm],
                input.x[rn.min(30)],
                input.x[rm.min(30)],
                input.fpcr
            );
            Some(format!("{word:08x} {asm}\n{out}"))
        }
    }

    fn run_words(words: &[WordEntry], iters: u64, seed: u64) -> Report {
        let native = Native::new();
        let mut rng = Rng(seed | 1);
        let code_base = native.code_addr();
        let data_base = native.data_addr();
        let mut mem = unsafe {
            GuardedHostMemory::new(
                native.data,
                DATA_LEN,
                if native.adjacent() {
                    native.code.cast()
                } else {
                    std::ptr::null()
                },
                if native.adjacent() { CODE_LEN } else { 0 },
            )
        };
        let mut sysregs = DefaultSysRegs::default();
        let mut report = Report::new();
        let mut data = vec![0u8; DATA_LEN];
        let mut native_after = vec![0u8; DATA_LEN];
        let mut host_groups: BTreeMap<String, bool> = BTreeMap::new();
        let misalign = std::env::var_os("ANZU_DIFF_MISALIGN").is_some();

        for entry in words {
            let group = entry.group.as_str();
            let asm = entry.asm.as_str();
            let mnemonic = asm.split_whitespace().next().unwrap_or("?").to_string();

            let supported = *host_groups
                .entry(entry.group.clone())
                .or_insert_with(|| host_supports_group(group));
            if !supported {
                report.skipped += 1;
                report
                    .by_group
                    .entry(entry.group.clone())
                    .or_default()
                    .skipped += 1;
                continue;
            }

            let (class, word) = classify(entry.word);
            if matches!(class, Class::Skip | Class::Counter)
                || unpredictable(word)
                || wild_address(word)
            {
                report.skipped += 1;
                report
                    .by_group
                    .entry(entry.group.clone())
                    .or_default()
                    .skipped += 1;
                continue;
            }

            let is_literal = class == Class::Mem && (word >> 28) & 3 == 1 && (word >> 24) & 1 == 0;
            if is_literal && !native.adjacent() {
                report.skipped += 1;
                report
                    .by_group
                    .entry(entry.group.clone())
                    .or_default()
                    .skipped += 1;
                continue;
            }

            let mut used = used_regs(word);
            if class == Class::Branch || class == Class::BranchReg {
                used |= 1 << 30;
            }
            let free: Vec<u32> = (0..31)
                .filter(|&i| used & (1 << i) == 0 && i != 18)
                .collect();
            if free.len() < 2 {
                report.skipped += 1;
                report
                    .by_group
                    .entry(entry.group.clone())
                    .or_default()
                    .skipped += 1;
                continue;
            }
            let r = free[rng.below(free.len() as u64) as usize];
            let t = *free.iter().find(|&&x| x != r).unwrap();
            let branchy = class == Class::Branch || class == Class::BranchReg;
            let save_dit = class == Class::Dit;
            let save_ssbs = class == Class::Ssbs;
            let (mut code, slot) = build(word, r, t, branchy, save_dit, save_ssbs);
            let slot_addr = code_base + slot as u64 * 4;
            if is_literal {
                let target = data_base + DATA_BASE_OFF + 16 * rng.below(64);
                let off = (target - slot_addr) / 4;
                code[slot] = (word & 0xFF00_001F) | (((off as u32) & 0x7ffff) << 5);
            }
            let word = code[slot];

            report.words += 1;
            report
                .by_group
                .entry(entry.group.clone())
                .or_default()
                .checked += 1;

            for _ in 0..iters {
                let (mut st, init_dit) = rand_state(&mut rng, slot_addr);
                if class == Class::Mem {
                    let rn = ((word >> 5) & 0x1f) as usize;
                    let mut base = data_base + DATA_BASE_OFF + 16 * rng.below(64);
                    if group == "USCAT" {
                        // Exercise FEAT_LSE2 unaligned single-copy atomicity
                        // inside a 16-byte aligned granule (never crossing it).
                        let size_bytes = 1u64 << (word >> 30);
                        let max_off = 16 - size_bytes;
                        let off = loop {
                            let cand = 1 + rng.below(max_off);
                            if !cand.is_multiple_of(size_bytes) {
                                break cand;
                            }
                        };
                        base += off;
                    } else if misalign && rng.chance(50) {
                        base += rng.below(16);
                    }
                    if rn == 31 {
                        st.sp = base;
                    } else {
                        st.x[rn] = base;
                    }
                    let rm = ((word >> 16) & 0x1f) as usize;
                    let structure = (word >> 28) & 3 == 0 && (word >> 26) & 1 == 1;
                    let regoff = (word >> 28) & 3 == 3
                        && (word >> 24) & 1 == 0
                        && (word >> 21) & 1 == 1
                        && (word >> 10) & 3 == 2;
                    if (structure || regoff) && rm != 31 && rm != rn {
                        st.x[rm] = rng.below(512);
                    }
                } else if class == Class::SysAddr {
                    let rt = (word & 0x1f) as usize;
                    st.x[rt] = data_base + DATA_BASE_OFF + 64 * rng.below(16);
                    st.sp &= !0xf;
                } else {
                    st.sp &= !0xf;
                }
                if class == Class::BranchReg {
                    let reg = if matches!(word, 0xD65F_0BFF | 0xD65F_0FFF) {
                        30
                    } else {
                        ((word >> 5) & 0x1f) as usize
                    };
                    if reg < 31 {
                        st.x[reg] = slot_addr + 8;
                    }
                }

                for chunk in data.chunks_mut(8) {
                    let v = rng.next().to_le_bytes();
                    chunk.copy_from_slice(&v[..chunk.len()]);
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(data.as_ptr(), native.data, DATA_LEN);
                }

                // Native run.
                let mut ctx = Ctx {
                    x: [0; 32],
                    sp: st.sp,
                    nzcv: u64::from(st.nzcv),
                    fpcr: u64::from(st.fpcr),
                    fpsr: u64::from(st.fpsr),
                    host_sp: 0,
                    taken: 0,
                    dit: u64::from(init_dit) << 24,
                    ssbs: u64::from(st.pstate),
                    ssbs_host: 0,
                    _pad: 0,
                    v: st.v,
                };
                ctx.x[..31].copy_from_slice(&st.x);
                ctx.x[r as usize] = 0;
                let (sig, fault_addr) = native.run(&code, slot, &mut ctx);
                unsafe {
                    std::ptr::copy_nonoverlapping(native.data, native_after.as_mut_ptr(), DATA_LEN);
                    // Restore initial scratch memory for the interpreter's
                    // direct HostMemory execution.
                    std::ptr::copy_nonoverlapping(data.as_ptr(), native.data, DATA_LEN);
                }

                // Interpreter run.
                let mut interp = Interpreter::from_state(st.clone());
                if save_dit {
                    interp.set_dit(init_dit);
                }
                let exit = interp.step_insn(word, &mut mem, &mut sysregs);
                let emu = interp.state();
                report.cases += 1;

                if sig != 0 {
                    // Darwin traps WFET/WFIT at EL0 (SIGILL); Linux sets
                    // SCTLR_EL1.nTWE/nTWI, so they run there, as in the
                    // interpreter.
                    let wfxt = word & 0xFFFF_FFC0 == 0xD503_1000;
                    let ok = match sig {
                        SIGILL if wfxt => exit.is_none(),
                        SIGILL => matches!(exit, Some(Exit::Undefined { .. })),
                        SIGSEGV | SIGBUS => matches!(exit, Some(Exit::Fault { .. })),
                        SIGTRAP => matches!(exit, Some(Exit::Brk { .. })),
                        _ => false,
                    };
                    if !ok {
                        report.add_mismatch(
                            group,
                            &mnemonic,
                            format!(
                                "{word:08x} {asm}: native signal {sig} (addr {fault_addr:#x}), interp {exit:?}"
                            ),
                        );
                    }
                    continue;
                }

                let pc_ok = if branchy {
                    exit.is_none()
                        && ((ctx.taken == 1 && emu.pc == slot_addr + 8)
                            || (ctx.taken == 0 && emu.pc == slot_addr + 4))
                } else {
                    exit.is_none() && emu.pc == slot_addr + 4
                };
                if !pc_ok {
                    report.add_mismatch(
                        group,
                        &mnemonic,
                        format!(
                            "{word:08x} {asm}: native ok (taken={}), interp exit={exit:?} pc={:#x} (slot {slot_addr:#x})",
                            ctx.taken, emu.pc
                        ),
                    );
                    continue;
                }

                let mut nat = st.clone();
                nat.x.copy_from_slice(&ctx.x[..31]);
                nat.x[r as usize] = emu.x[r as usize];
                nat.sp = ctx.sp;
                nat.nzcv = (ctx.nzcv as u32) & 0xF000_0000;
                nat.fpsr = ctx.fpsr as u32;
                // `ctx.ssbs` is the post-word `MRS Xt, SSBS` readback captured
                // before the trampoline restored the host's bit for
                // `Class::Ssbs`, and the initial `st.pstate` bit otherwise.
                nat.pstate = (ctx.ssbs as u32) & 0x1000;
                nat.v = ctx.v;
                let nat_dit = ((ctx.dit >> 24) & 1) != 0;
                if word & 0xFFE0_FC00 == 0x9AC0_3000 && report.pacga_samples.len() < 4 {
                    let rd = (word & 0x1f) as usize;
                    let rn = ((word >> 5) & 0x1f) as usize;
                    let rm = ((word >> 16) & 0x1f) as usize;
                    let xn = if rn == 31 { 0 } else { st.x[rn] };
                    let xm = if rm == 31 { st.sp } else { st.x[rm] };
                    let out_v = if rd == 31 { 0 } else { nat.x[rd] };
                    report.pacga_samples.push(format!(
                        "{word:08x} {asm}: xn={xn:#x} xm={xm:#x} -> native={out_v:#018x}"
                    ));
                }
                if let Some(msg) = diff_states(
                    word,
                    asm,
                    &st,
                    &nat,
                    &emu,
                    r,
                    save_dit,
                    nat_dit,
                    interp.dit(),
                ) {
                    report.add_mismatch(group, &mnemonic, msg);
                    continue;
                }

                let emu_mem = unsafe { std::slice::from_raw_parts(native.data, DATA_LEN) };
                if native_after.as_slice() != emu_mem {
                    let first = native_after
                        .iter()
                        .zip(emu_mem)
                        .position(|(a, b)| a != b)
                        .unwrap();
                    report.add_mismatch(
                        group,
                        &mnemonic,
                        format!(
                            "{word:08x} {asm}: memory differs at {:#x} (native {:#04x}, interp {:#04x})",
                            data_base + first as u64,
                            native_after[first],
                            emu_mem[first]
                        ),
                    );
                }
            }
        }
        report
    }

    #[test]
    fn interpreter_matches_native_execution() {
        let words = match std::env::var("ANZU_DIFF_WORDS") {
            Ok(path) => load_words(&std::fs::read_to_string(path).unwrap()),
            Err(_) => load_words(include_str!("data/aarch64_diff_words.txt")),
        };
        let iters = std::env::var("ANZU_DIFF_ITERS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(16);
        let seed = std::env::var("ANZU_DIFF_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0x9E37_79B9_7F4A_7C15);

        let report = run_words(&words, iters, seed);

        println!();
        println!(
            "{:<14} {:>8} {:>8} {:>10}",
            "Extension", "Checked", "Skipped", "Mismatches"
        );
        println!("{:-<14} {:-<8} {:-<8} {:-<10}", "", "", "", "");
        let mut total_mismatches = 0u64;
        for ext in EXTENSIONS {
            let stats = report.by_group.get(ext.name).cloned().unwrap_or_default();
            total_mismatches += stats.mismatches;
            println!(
                "{:<14} {:>8} {:>8} {:>10}",
                ext.name, stats.checked, stats.skipped, stats.mismatches
            );
        }
        println!("{:-<14} {:-<8} {:-<8} {:-<10}", "", "", "", "");
        println!(
            "{:<14} {:>8} {:>8} {:>10}",
            "TOTAL", report.words, report.skipped, total_mismatches
        );
        println!(
            "({} total test cases across {} words, {} skipped)",
            report.cases, report.words, report.skipped
        );
        if !report.pacga_samples.is_empty() {
            println!("PACGA host observations:");
            for sample in &report.pacga_samples {
                println!("  {sample}");
            }
        }

        for (mn, (n, examples)) in &report.by_mnemonic {
            eprintln!("== {mn}: {n} mismatches");
            for e in examples {
                eprintln!("{e}");
            }
        }
        assert_eq!(
            total_mismatches,
            0,
            "interpreter differs from native execution ({total_mismatches} mismatches across {} mnemonics)",
            report.by_mnemonic.len()
        );
    }

    impl Clone for GroupStats {
        fn clone(&self) -> Self {
            Self {
                checked: self.checked,
                skipped: self.skipped,
                mismatches: self.mismatches,
            }
        }
    }
}

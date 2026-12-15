// SPDX-License-Identifier: GPL-3.0-or-later
//! Translates an Android arm64 ELF file into an Anzu image: the file's load
//! segments at their own relative addresses, with every `svc` and every
//! `tpidr_el0` access replaced by a branch to a stub or an equivalent
//! instruction (see `docs/loader.md`). Host-neutral.

pub mod a64;

mod fips;

use std::collections::HashSet;

use anzu_elf::insn;
use anzu_image::{GUEST_OFFSET, Info, PAGE, Segment, TpMode, prot, slot};
use object::elf;
use object::read::elf::{ElfFile64, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSection, SectionFlags, SectionKind};

/// Why a file could not be translated.
#[derive(Debug)]
pub enum Error {
    Parse(object::Error),
    /// Not an arm64 executable or shared object, or one this translator
    /// cannot lay out.
    Unsupported(String),
    /// A rewritten instruction cannot reach its stub.
    OutOfRange(u64),
    /// A `tpidr_el0` access survived rewriting (a bug, or code outside the
    /// scanned ranges).
    TpidrEl0Left(u64),
    /// A disallowed system-register access survived rewriting.
    SysregLeft(u64),
    Image(anzu_image::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Parse(e) => write!(f, "not a readable ELF file: {e}"),
            Error::Unsupported(m) => f.write_str(m),
            Error::OutOfRange(a) => write!(f, "instruction at {a:#x} cannot reach its stub"),
            Error::TpidrEl0Left(a) => {
                write!(
                    f,
                    "a tpidr_el0 access at image address {a:#x} survived rewriting"
                )
            }
            Error::SysregLeft(a) => {
                write!(
                    f,
                    "a disallowed system-register access at image address {a:#x} survived rewriting"
                )
            }
            Error::Image(e) => write!(f, "cannot write the image: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<object::Error> for Error {
    fn from(e: object::Error) -> Self {
        Error::Parse(e)
    }
}

/// What a translation did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub svc: u64,
    pub tpidr_reads: u64,
    pub tpidr_writes: u64,
    pub sysreg_reads: u64,
    pub sysreg_writes: u64,
    pub stub_bytes: u64,
    /// Whether a BoringSSL FIPS module's expected hash was replaced.
    pub fips_hash: bool,
}

/// A translated image, the ELF file the guest sees in its place, and what
/// the translation did.
pub struct Translation {
    pub image: Vec<u8>,
    pub elf: Vec<u8>,
    pub info: Info,
    pub stats: Stats,
    pub scan: Scan,
}

fn page_down(v: u64) -> u64 {
    v & !(PAGE - 1)
}

fn page_up(v: u64) -> u64 {
    v.div_ceil(PAGE) * PAGE
}

struct Load {
    vaddr: u64,
    offset: u64,
    filesz: u64,
    memsz: u64,
    flags: u32,
}

/// The guest segments being rewritten, addressed by ELF address.
struct Guest {
    elf_base: u64,
    segments: Vec<(Load, Vec<u8>)>,
}

impl Guest {
    fn image_addr(&self, v: u64) -> u64 {
        v - self.elf_base + GUEST_OFFSET
    }

    fn word_mut(&mut self, v: u64) -> Option<&mut [u8]> {
        self.segments.iter_mut().find_map(|(l, data)| {
            let start = page_down(l.vaddr);
            let at = v.checked_sub(start)? as usize;
            (v + 4 <= l.vaddr + l.filesz).then(|| &mut data[at..at + 4])
        })
    }

    fn word(&mut self, v: u64) -> Option<u32> {
        self.word_mut(v)
            .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
    }

    fn set_word(&mut self, v: u64, insn: u32) {
        self.word_mut(v)
            .expect("rewritten word lies in a segment")
            .copy_from_slice(&insn.to_le_bytes());
    }
}

/// A contiguous part of the emitted word stream. Only the first island also
/// holds the program headers and needs the base + e_phoff correspondence.
struct Island {
    first: usize,
    addr: u64,
}

fn stub_len(kind: Rewrite, mode: TpMode) -> u64 {
    match kind {
        Rewrite::Svc => 24,
        Rewrite::TpidrRead(rt) if mode == TpMode::Stub && rt != a64::XZR => 28,
        Rewrite::TpidrWrite(_) if mode == TpMode::Stub => 28,
        Rewrite::SlotRead { rt, .. } if rt != a64::XZR => 12,
        _ => 0,
    }
}

fn place(
    guest: &Guest,
    sites: &[(u64, Rewrite)],
    mode: TpMode,
    earliest: u64,
    tail: u64,
    size: u64,
) -> Result<Vec<Island>, Error> {
    let mut free = Vec::new();
    for pair in guest.segments.windows(2) {
        let prev = &pair[0].0;
        free.push((page_up(prev.vaddr + prev.memsz), page_down(pair[1].0.vaddr)));
    }
    free.push((tail, u64::MAX));
    let mut islands = Vec::new();
    let mut bytes = 0;
    let mut pc = tail;
    let mut start = 0;
    // A site can reach a stub from -128 MiB up to +128 MiB - 4.
    // The return at pc + len - 4 must also reach site + 4, so the upper
    // bound tightens to +128 MiB - len + 8. Intersect these bounds to
    // place a whole run at once, regardless of the size of the holes.
    while start < sites.len() {
        let mut lo = if islands.is_empty() { earliest } else { pc };
        let mut hi = u64::MAX;
        let mut len = 0;
        let mut best = None;
        for (i, &(site, word)) in sites.iter().enumerate().skip(start) {
            let n = stub_len(word, mode);
            if n == 0 {
                continue;
            }
            lo = lo.max(site.saturating_sub((1 << 27) + len));
            hi = hi.min(site.saturating_add(1 << 27).saturating_sub(n - 8 + len));
            let needed = if islands.is_empty() {
                size + PAGE
            } else {
                page_up(len + n)
            };
            let Some(addr) = free.iter().find_map(|&(a, b)| {
                let addr = page_up(a.max(lo));
                (addr <= hi && b.saturating_sub(addr) >= needed).then_some(addr)
            }) else {
                break;
            };
            len += n;
            best = Some((i + 1, addr));
        }
        if len == 0 && sites[start..].iter().all(|&(_, w)| stub_len(w, mode) == 0) {
            break;
        }
        let Some((next, mut addr)) = best else {
            return Err(Error::OutOfRange(guest.image_addr(sites[start].0)));
        };
        if islands.is_empty()
            && tail <= hi
            && sites[next..].iter().all(|&(_, w)| stub_len(w, mode) == 0)
        {
            addr = tail;
        }
        pc = addr
            + if islands.is_empty() {
                size + PAGE
            } else {
                page_up(len)
            };
        islands.push(Island {
            first: (bytes / 4) as usize,
            addr,
        });
        bytes += len;
        start = next;
    }
    if islands.is_empty() {
        islands.push(Island {
            first: 0,
            addr: tail,
        });
    }
    Ok(islands)
}

/// Builds the stub segment.
struct Stubs {
    islands: Vec<Island>,
    slots: u64,
    words: Vec<u32>,
}

impl Stubs {
    fn pc(&self) -> u64 {
        let i = self
            .islands
            .partition_point(|b| b.first <= self.words.len())
            - 1;
        let b = &self.islands[i];
        b.addr + 4 * (self.words.len() - b.first) as u64
    }

    fn push(&mut self, w: u32) {
        self.words.push(w);
    }

    /// Loads the slot at `offset` into `rd`.
    fn load_slot(&mut self, rd: u32, offset: u64) {
        let pc = self.pc();
        self.push(a64::adrp(rd, pc, self.slots + offset).expect("slots are near the stubs"));
        self.push(a64::ldr_imm(rd, rd, (self.slots + offset) & 0xfff));
    }

    /// Ends a stub with a branch back to `site + 4` (image addresses).
    fn back(&mut self, site: u64) -> Result<(), Error> {
        let pc = self.pc();
        self.push(a64::b(pc, site + 4).ok_or(Error::OutOfRange(site))?);
        Ok(())
    }

    /// `svc`: call the runtime's system-call entry with `x16` and `x30`
    /// saved; the entry saves everything else.
    fn svc(&mut self, site: u64) -> Result<u64, Error> {
        let start = self.pc();
        self.push(a64::push_pair(16, 30));
        self.load_slot(16, slot::SYSCALL_ENTRY);
        self.push(a64::blr(16));
        self.push(a64::pop_pair(16, 30));
        self.back(site)?;
        Ok(start)
    }

    /// `mrs xN, tpidr_el0` on the stub path: read the guest thread pointer
    /// from the TSD slot. `rt` is not the zero register.
    fn tp_read(&mut self, site: u64, rt: u32) -> Result<u64, Error> {
        let start = self.pc();
        let scratch = if rt == 16 { 17 } else { 16 };
        self.push(a64::push(scratch));
        self.load_slot(scratch, slot::TP_TSD_OFFSET);
        self.push(a64::mrs_tpidrro_el0(rt));
        self.push(a64::ldr_reg(rt, rt, scratch));
        self.push(a64::pop(scratch));
        self.back(site)?;
        Ok(start)
    }

    /// `msr tpidr_el0, xN` on the stub path: write the TSD slot.
    fn tp_write(&mut self, site: u64, rt: u32) -> Result<u64, Error> {
        let start = self.pc();
        let mut free = [16u32, 17, 15, 14].into_iter().filter(|&r| r != rt);
        let (off, tsd) = (free.next().unwrap(), free.next().unwrap());
        self.push(a64::push_pair(off, tsd));
        self.load_slot(off, slot::TP_TSD_OFFSET);
        self.push(a64::mrs_tpidrro_el0(tsd));
        self.push(a64::str_reg(rt, tsd, off));
        self.push(a64::pop_pair(off, tsd));
        self.back(site)?;
        Ok(start)
    }

    /// `mrs xN, <CTR_EL0 | MIDR_EL1 | ... | ID_AA64*>`: load the slot filled
    /// by the runtime into `rt` and branch back. `rt` is not the zero register.
    fn sysreg_read(&mut self, site: u64, rt: u32, offset: u64) -> Result<u64, Error> {
        let start = self.pc();
        self.load_slot(rt, offset);
        self.back(site)?;
        Ok(start)
    }
}

/// Slot byte offset in `__ANZU_DATA` for a system register read whose value
/// comes from the runtime's CPU model.
const fn sysreg_slot(reg: insn::SysReg) -> Option<u64> {
    Some(match reg {
        insn::CTR_EL0 => slot::CTR_EL0,
        insn::MIDR_EL1 => slot::MIDR_EL1,
        insn::MPIDR_EL1 => slot::MPIDR_EL1,
        insn::REVIDR_EL1 => slot::REVIDR_EL1,
        insn::ID_AA64PFR0_EL1 => slot::ID_AA64PFR0_EL1,
        insn::ID_AA64PFR1_EL1 => slot::ID_AA64PFR1_EL1,
        insn::ID_AA64PFR2_EL1 => slot::ID_AA64PFR2_EL1,
        insn::ID_AA64ZFR0_EL1 => slot::ID_AA64ZFR0_EL1,
        insn::ID_AA64SMFR0_EL1 => slot::ID_AA64SMFR0_EL1,
        insn::ID_AA64DFR0_EL1 => slot::ID_AA64DFR0_EL1,
        insn::ID_AA64DFR1_EL1 => slot::ID_AA64DFR1_EL1,
        insn::ID_AA64ISAR0_EL1 => slot::ID_AA64ISAR0_EL1,
        insn::ID_AA64ISAR1_EL1 => slot::ID_AA64ISAR1_EL1,
        insn::ID_AA64ISAR2_EL1 => slot::ID_AA64ISAR2_EL1,
        insn::ID_AA64MMFR0_EL1 => slot::ID_AA64MMFR0_EL1,
        insn::ID_AA64MMFR1_EL1 => slot::ID_AA64MMFR1_EL1,
        insn::ID_AA64MMFR2_EL1 => slot::ID_AA64MMFR2_EL1,
        _ => return None,
    })
}

#[derive(Clone, Copy)]
enum Rewrite {
    Svc,
    TpidrRead(u32),
    TpidrWrite(u32),
    /// `mrs Xt, <CTR_EL0 | MIDR_EL1 | MPIDR_EL1 | REVIDR_EL1 | ID_AA64*>`.
    SlotRead {
        rt: u32,
        offset: u64,
    },
    /// `mrs Xt, <TPIDR2_EL0 | SVCR | TCO | unimplemented ID_AA64*>`.
    ZeroRead(u32),
    /// `msr <TPIDR2_EL0 | SVCR | TCO>, Xt` or `smstart`/`smstop`/`msr tco, #imm`.
    Nop,
}

fn classify(w: u32) -> Option<Rewrite> {
    if insn::svc(w).is_some() {
        return Some(Rewrite::Svc);
    }
    if let Some((reg, rt)) = insn::mrs(w) {
        let rt = u32::from(rt);
        if reg == insn::TPIDR_EL0 {
            return Some(Rewrite::TpidrRead(rt));
        }
        if let Some(offset) = sysreg_slot(reg) {
            return Some(Rewrite::SlotRead { rt, offset });
        }
        if matches!(reg, insn::TPIDR2_EL0 | insn::SVCR | insn::TCO) || reg.is_id_aa64() {
            return Some(Rewrite::ZeroRead(rt));
        }
        return None;
    }
    if let Some((reg, rt)) = insn::msr(w) {
        let rt = u32::from(rt);
        if reg == insn::TPIDR_EL0 {
            return Some(Rewrite::TpidrWrite(rt));
        }
        if matches!(reg, insn::TPIDR2_EL0 | insn::SVCR | insn::TCO) {
            return Some(Rewrite::Nop);
        }
        return None;
    }
    if insn::msr_pstate_imm(w).is_some() {
        return Some(Rewrite::Nop);
    }
    None
}

/// Size of an ELF64 program header.
const PHENT: usize = 56;

struct Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

impl Phdr {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.p_type.to_le_bytes());
        out.extend_from_slice(&self.p_flags.to_le_bytes());
        for v in [
            self.p_offset,
            self.p_vaddr,
            self.p_vaddr, // p_paddr
            self.p_filesz,
            self.p_memsz,
            self.p_align,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

fn vm_prot(flags: u32) -> u32 {
    let mut p = 0;
    if flags & elf::PF_R.0 != 0 {
        p |= prot::READ;
    }
    if flags & elf::PF_W.0 != 0 {
        p |= prot::WRITE;
    }
    if flags & elf::PF_X.0 != 0 {
        p |= prot::EXECUTE;
    }
    p
}

/// Counts only words that would otherwise have been rewritten.
#[derive(Default)]
pub struct Scan {
    pub metadata: u64,
    pub mapped_data: u64,
    pub literal: u64,
    pub unknown: u64,
    pub max_distance: u64,
    pub first_distance: Option<u64>,
}

fn candidate(w: u32) -> bool {
    classify(w).is_some()
}

/// Decode integer, sign-extending and SIMD literal loads. PRFM has no data.
fn literal(pc: u64, w: u32) -> Option<(u64, u64)> {
    if w & 0x3b00_0000 != 0x1800_0000 {
        return None;
    }
    let size = match (w >> 30, w & (1 << 26) != 0) {
        (0, _) | (2, false) => 4,
        (1, _) => 8,
        (2, true) => 16,
        _ => return None,
    };
    let offset = ((w << 8) as i32 >> 11) as i64;
    Some((pc.wrapping_add_signed(offset), size))
}

/// Split scan ranges before both the rewrite pass and its postcondition.
fn instructions(
    file: &ElfFile64<Endianness>,
    guest: &mut Guest,
    ranges: Vec<(u64, u64)>,
    scan: &mut Scan,
) -> Vec<(u64, u64)> {
    use object::ObjectSymbol;
    use std::collections::{BTreeMap, BTreeSet};

    let mut maps = BTreeMap::new();
    for sym in file.symbols() {
        let (Some(index), Ok(name)) = (sym.section_index(), sym.name()) else {
            continue;
        };
        let code = match name.split('.').next() {
            Some("$x") => true,
            Some("$d") => false,
            _ => continue,
        };
        if let Ok(section) = file.section_by_index(index) {
            maps.entry(section.address())
                .or_insert_with(BTreeMap::new)
                .insert(sym.address(), code);
        }
    }
    let mut out = Vec::new();
    for (start, size) in ranges {
        let end = start + size;
        let mut spans = Vec::new();
        let mut cursor = start;
        if let Some(map) = maps.get(&start) {
            let mut state = None;
            for (&at, &code) in map.range(start..end) {
                spans.push((cursor, at, state));
                state = Some(code);
                cursor = at;
            }
            spans.push((cursor, end, state));
        } else {
            // Stripped executable sections default to code. A literal
            // reference covers every word of the operand, even backwards.
            let mut data = BTreeSet::new();
            for pc in (start..end).step_by(4) {
                if let Some((addr, len)) = guest.word(pc).and_then(|w| literal(pc, w))
                    && addr >= start
                    && addr < end
                {
                    data.extend((addr..addr.saturating_add(len).min(end)).step_by(4));
                }
            }
            for addr in data {
                spans.push((cursor, addr, Some(true)));
                cursor = (addr + 4).min(end);
                spans.push((addr, cursor, Some(false)));
            }
            spans.push((cursor, end, Some(true)));
        }
        for (lo, hi, state) in spans {
            let lo = lo.next_multiple_of(4);
            if lo >= hi {
                continue;
            }
            if state == Some(true) {
                out.push((lo, hi - lo));
            } else {
                let count = (lo..hi)
                    .step_by(4)
                    .filter(|&v| guest.word(v).is_some_and(candidate))
                    .count() as u64;
                if state.is_none() {
                    scan.unknown += count;
                } else if maps.contains_key(&start) {
                    scan.mapped_data += count;
                } else {
                    scan.literal += count;
                }
            }
        }
    }
    out
}

/// Translates the ELF file in `data`.
pub fn translate(data: &[u8], tp_mode: TpMode) -> Result<Translation, Error> {
    let file = ElfFile64::<Endianness>::parse(data)?;
    let header = file.elf_header();
    let endian = file.endian();
    if header.e_machine(endian) != elf::EM_AARCH64 || !file.is_little_endian() {
        return Err(Error::Unsupported(
            "not a little-endian arm64 ELF file".into(),
        ));
    }
    let elf_type = header.e_type(endian);
    if elf_type != elf::ET_EXEC && elf_type != elf::ET_DYN {
        return Err(Error::Unsupported(
            "not an executable or shared object".into(),
        ));
    }

    if usize::from(header.e_phentsize(endian)) != PHENT {
        return Err(Error::Unsupported("unexpected program header size".into()));
    }
    let mut loads = Vec::new();
    let mut phdr_entry = None;
    for ph in file.elf_program_headers() {
        match ph.p_type(endian) {
            elf::PT_LOAD => loads.push(Load {
                vaddr: ph.p_vaddr(endian),
                offset: ph.p_offset(endian),
                filesz: ph.p_filesz(endian),
                memsz: ph.p_memsz(endian),
                flags: ph.p_flags(endian).0,
            }),
            elf::PT_PHDR => phdr_entry = Some(ph.p_vaddr(endian)),
            _ => {}
        }
    }
    if loads.is_empty() {
        return Err(Error::Unsupported("no load segments".into()));
    }
    loads.sort_by_key(|l| l.vaddr);
    let mut prev_end = 0;
    for l in &loads {
        if l.vaddr % PAGE != l.offset % PAGE {
            return Err(Error::Unsupported(format!(
                "load segment at {:#x} does not fit a {PAGE}-byte page",
                l.vaddr
            )));
        }
        if page_down(l.vaddr) < prev_end || l.filesz > l.memsz {
            return Err(Error::Unsupported(format!(
                "load segment at {:#x} shares a page with the one before it",
                l.vaddr
            )));
        }
        prev_end = page_up(l.vaddr + l.memsz);
    }
    let elf_base = page_down(loads[0].vaddr);
    let loads_first_offset = loads[0].offset;
    if page_down(loads_first_offset) > elf_base {
        return Err(Error::Unsupported(
            "the first load segment's file offset exceeds its address".into(),
        ));
    }
    let elf_end = prev_end;
    // Code to scan: sections marked executable, or whole executable segments
    // when the file has no section headers.
    let mut code: Vec<(u64, u64)> = Vec::new();
    for section in file.sections() {
        if let SectionFlags::Elf { sh_flags, .. } = section.flags()
            && sh_flags.contains(elf::SHF_EXECINSTR)
            && section.kind() != SectionKind::UninitializedData
            && section.address() != 0
        {
            code.push((section.address(), section.size()));
        }
    }
    let mut scan = Scan::default();
    if code.is_empty() {
        // With no section table, an RX load can also contain the ELF
        // header, program headers and non-code segments. Subtract their
        // file ranges before decoding even the literal references.
        let phoff = header.e_phoff(endian);
        let mut reserved = vec![
            (0, 64),
            (
                phoff,
                phoff + u64::from(header.e_phnum(endian)) * PHENT as u64,
            ),
        ];
        for ph in file.elf_program_headers() {
            if matches!(
                ph.p_type(endian),
                elf::PT_DYNAMIC
                    | elf::PT_INTERP
                    | elf::PT_NOTE
                    | elf::PT_TLS
                    | elf::PT_GNU_PROPERTY
                    | elf::PT_GNU_EH_FRAME
            ) {
                let off = ph.p_offset(endian);
                reserved.push((off, off.saturating_add(ph.p_filesz(endian))));
            }
        }
        reserved.sort_unstable();
        for l in loads.iter().filter(|l| l.flags & elf::PF_X.0 != 0) {
            let end = l.offset + l.filesz;
            let mut at = l.offset;
            for &(lo, hi) in &reserved {
                if hi <= at || lo >= end || lo == hi {
                    continue;
                }
                if lo > at {
                    code.push((l.vaddr + (at - l.offset), lo - at));
                }
                let start = lo.max(at).next_multiple_of(4);
                at = hi.min(end);
                for pos in (start..at).step_by(4) {
                    if let Some(bytes) = data.get(pos as usize..pos as usize + 4) {
                        scan.metadata +=
                            u64::from(candidate(u32::from_le_bytes(bytes.try_into().unwrap())));
                    }
                }
            }
            if at < end {
                code.push((l.vaddr + (at - l.offset), end - at));
            }
        }
    }

    let fips_module = {
        let text = file.section_by_name(".text");
        let rodata = file.section_by_name(".rodata");
        match (text, rodata) {
            (Some(t), Some(r)) => {
                let read = |v: u64, n: u64| -> Option<&[u8]> {
                    let l = loads
                        .iter()
                        .find(|l| l.vaddr <= v && v + n <= l.vaddr + l.filesz)?;
                    let at = (l.offset + v - l.vaddr) as usize;
                    data.get(at..at + n as usize)
                };
                let code = read(t.address(), t.size()).unwrap_or_default();
                fips::find(
                    data,
                    (t.address(), code),
                    (r.address(), r.address() + r.size()),
                    read,
                )
            }
            _ => None,
        }
    };

    let mut guest = Guest {
        elf_base,
        segments: Vec::new(),
    };
    for l in loads {
        // A PT_LOAD with p_filesz == 0 is pure BSS: it has no file bytes, so
        // its p_offset may lie past EOF and the segment needs only zero fill
        // (Linux load_elf_binary maps only p_filesz bytes and zeroes the rest).
        if l.filesz == 0 {
            guest.segments.push((l, Vec::new()));
            continue;
        }
        let start = page_down(l.offset) as usize;
        let end = (l.offset + l.filesz) as usize;
        let bytes = data
            .get(start..end)
            .ok_or_else(|| {
                Error::Unsupported("a load segment extends past the end of the file".into())
            })?
            .to_vec();
        guest.segments.push((l, bytes));
    }

    let code = instructions(&file, &mut guest, code, &mut scan);

    // Generate stubs in two passes: count first, so the slots' address is
    // known before any `adrp` is encoded.
    let mut sites = Vec::new();
    for &(start, size) in &code {
        let mut v = start;
        while v + 4 <= start + size {
            if let Some(w) = guest.word(v)
                && let Some(kind) = classify(w)
            {
                sites.push((v, kind));
            }
            v += 4;
        }
    }
    // The stub segment: the stubs (7 instructions at most each), then the
    // guest ELF's program header table, which gains two load segments and,
    // if it had none, a PT_PHDR.
    let old_phnum = header.e_phnum(endian) as usize;
    let old_phoff = header.e_phoff(endian) as usize;
    let has_pt_phdr = phdr_entry.is_some();
    sites.sort_unstable_by_key(|s| s.0);
    let delta = elf_base - page_down(loads_first_offset);
    let file_tail = page_up(data.len() as u64);
    let earliest = file_tail + delta;
    let tail = earliest.max(elf_end);
    let ph_rel = (sites.len() as u64 * 28).next_multiple_of(8);
    let inline_base_count = old_phnum + 1 + usize::from(!has_pt_phdr);
    let mut stub_size = page_up(ph_rel + ((inline_base_count + 1) * PHENT) as u64);
    let inline_result = loop {
        match place(&guest, &sites, tp_mode, earliest, tail, stub_size) {
            Ok(islands) => {
                let needed = page_up(ph_rel + ((inline_base_count + islands.len()) * PHENT) as u64);
                if needed <= stub_size {
                    break Ok(islands);
                }
                stub_size = needed;
            }
            Err(err) => break Err(err),
        }
    };
    let (split_phdr, mut islands, base_count) = match inline_result {
        Ok(islands) => (false, islands, inline_base_count),
        Err(Error::OutOfRange(_)) => {
            // Trailing non-loaded data (such as debug info) pushed `earliest`
            // past branch range. Place stubs + slots at `elf_end`/gaps in
            // memory, write them after `file_tail` in the file, and place the
            // relocated program headers in a dedicated `__ANZU_PHDR` PT_LOAD at
            // the end of the file so `base + e_phoff` still resolves to them.
            stub_size = page_up((sites.len() as u64 * 28).max(4));
            let islands = place(&guest, &sites, tp_mode, elf_base, elf_end, stub_size)?;
            (true, islands, inline_base_count + 1)
        }
        Err(err) => return Err(err),
    };
    let phnum = base_count + islands.len();
    let ph_size = (phnum * PHENT) as u64;
    let stubs_vaddr = islands[0].addr;
    let stubs_off = if split_phdr {
        file_tail
    } else {
        stubs_vaddr - delta
    };
    let stubs_base = guest.image_addr(stubs_vaddr);
    for island in &mut islands {
        island.addr = guest.image_addr(island.addr);
    }
    for island in islands.iter().skip(1) {
        if a64::adrp(16, island.addr + ph_rel, stubs_base + stub_size).is_none() {
            return Err(Error::Unsupported(
                "stub island cannot address runtime slots".into(),
            ));
        }
    }
    let mut stubs = Stubs {
        islands,
        slots: stubs_base + stub_size,
        words: Vec::new(),
    };
    let mut stats = Stats::default();
    let mut sme_tp_sites = HashSet::new();
    for &(v, kind) in &sites {
        let site = guest.image_addr(v);
        let target = match kind {
            Rewrite::Svc => {
                stats.svc += 1;
                Some(stubs.svc(site)?)
            }
            Rewrite::TpidrRead(rt) => {
                stats.tpidr_reads += 1;
                match tp_mode {
                    TpMode::Sme => {
                        guest.set_word(v, a64::mrs_tpidr2_el0(rt));
                        sme_tp_sites.insert(v);
                        None
                    }
                    TpMode::Stub if rt == a64::XZR => {
                        guest.set_word(v, a64::NOP);
                        None
                    }
                    TpMode::Stub => Some(stubs.tp_read(site, rt)?),
                }
            }
            Rewrite::TpidrWrite(rt) => {
                stats.tpidr_writes += 1;
                match tp_mode {
                    TpMode::Sme => {
                        guest.set_word(v, a64::msr_tpidr2_el0(rt));
                        sme_tp_sites.insert(v);
                        None
                    }
                    TpMode::Stub => Some(stubs.tp_write(site, rt)?),
                }
            }
            Rewrite::SlotRead { rt, offset } => {
                stats.sysreg_reads += 1;
                if rt == a64::XZR {
                    guest.set_word(v, a64::NOP);
                    None
                } else {
                    Some(stubs.sysreg_read(site, rt, offset)?)
                }
            }
            Rewrite::ZeroRead(rt) => {
                stats.sysreg_reads += 1;
                let replacement = if rt == a64::XZR {
                    a64::NOP
                } else {
                    a64::movz_zero(rt)
                };
                guest.set_word(v, replacement);
                None
            }
            Rewrite::Nop => {
                stats.sysreg_writes += 1;
                guest.set_word(v, a64::NOP);
                None
            }
        };
        if let Some(target) = target {
            scan.max_distance = scan.max_distance.max(site.abs_diff(target));
            scan.first_distance.get_or_insert(site.abs_diff(stubs_base));
            guest.set_word(v, a64::b(site, target).ok_or(Error::OutOfRange(site))?);
        }
    }
    stats.stub_bytes = 4 * stubs.words.len() as u64;
    // The check: no instruction the image will execute accesses tpidr_el0 or
    // any rewritten system register (except tpidr2_el0 at sites just rewritten
    // from tpidr_el0 in `--tp sme` mode).
    let is_disallowed_sysreg = |w: u32| {
        matches!(
            classify(w),
            Some(Rewrite::SlotRead { .. } | Rewrite::ZeroRead(_) | Rewrite::Nop)
        )
    };
    for &(start, size) in &code {
        let mut v = start;
        while v + 4 <= start + size {
            if let Some(w) = guest.word(v) {
                if a64::is_tpidr_el0_access(w) {
                    return Err(Error::TpidrEl0Left(guest.image_addr(v)));
                }
                if is_disallowed_sysreg(w) && !sme_tp_sites.contains(&v) {
                    return Err(Error::SysregLeft(guest.image_addr(v)));
                }
            }
            v += 4;
        }
    }
    for (i, &w) in stubs.words.iter().enumerate() {
        if a64::is_tpidr_el0_access(w) {
            return Err(Error::TpidrEl0Left(stubs_base + 4 * i as u64));
        }
        if is_disallowed_sysreg(w) {
            return Err(Error::SysregLeft(stubs_base + 4 * i as u64));
        }
    }
    // The guest ELF is the original file with code rewritten, then the stub
    // segment and the slot segment, each on its own file page. Its header
    // points at the moved program header table, in the image too.
    let slots_off = stubs_off + stub_size;
    let slots_vaddr = stubs_vaddr + stub_size;
    let first_end = stubs.islands.get(1).map_or(stubs.words.len(), |b| b.first);
    let mut stub_bytes: Vec<u8> = stubs.words[..first_end]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let first_stub_filesz = if split_phdr {
        stub_bytes.len() as u64
    } else {
        ph_rel + ph_size
    };

    let mut extra_islands = Vec::new();
    let mut off = slots_off + PAGE;
    let mut image_end = elf_end.max(slots_vaddr + PAGE);
    for (i, island) in stubs.islands.iter().enumerate().skip(1) {
        let end = stubs
            .islands
            .get(i + 1)
            .map_or(stubs.words.len(), |next| next.first);
        let island_data: Vec<u8> = stubs.words[island.first..end]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let len = island_data.len() as u64;
        let vaddr = island.addr - GUEST_OFFSET + elf_base;
        extra_islands.push((i, off, vaddr, island.addr, island_data));
        image_end = image_end.max(vaddr + page_up(len));
        off += page_up(len);
    }

    let (phdr_off, phdr_vaddr) = if split_phdr {
        let mut occupied: Vec<(u64, u64)> = guest
            .segments
            .iter()
            .map(|(l, _)| (page_down(l.vaddr), page_up(l.vaddr + l.memsz)))
            .collect();
        occupied.push((stubs_vaddr, slots_vaddr + PAGE));
        for &(_, _, vaddr, _, ref island_data) in &extra_islands {
            occupied.push((vaddr, vaddr + page_up(island_data.len() as u64)));
        }
        let ph_span = page_up(ph_size);
        let mut candidate_off = off;
        loop {
            let candidate_vaddr = candidate_off + delta;
            if let Some(&(_, end)) = occupied
                .iter()
                .find(|&&(a, b)| candidate_vaddr < b && candidate_vaddr + ph_span > a)
            {
                candidate_off = page_up(end - delta);
            } else {
                break (candidate_off, candidate_vaddr);
            }
        }
    } else {
        (stubs_off + ph_rel, stubs_vaddr + ph_rel)
    };
    if split_phdr {
        image_end = image_end.max(phdr_vaddr + page_up(ph_size));
    }

    let phdr_vmaddr = guest.image_addr(phdr_vaddr);
    let mut guest_loads = guest.segments;
    if let Some(m) = fips_module {
        let read = |v: u64, n: u64| -> Option<&[u8]> {
            let (l, bytes) = guest_loads
                .iter()
                .find(|(l, _)| l.vaddr <= v && v + n <= l.vaddr + l.filesz)?;
            let at = (v - page_down(l.vaddr)) as usize;
            bytes.get(at..at + n as usize)
        };
        let h = read(m.text.0, m.text.1 - m.text.0)
            .zip(read(m.rodata.0, m.rodata.1 - m.rodata.0))
            .map(|(t, r)| fips::hmac(t, r))
            .expect("the module was found in these segments");
        let (l, bytes) = guest_loads
            .iter_mut()
            .find(|(l, _)| l.vaddr <= m.hash && m.hash + 32 <= l.vaddr + l.filesz)
            .expect("the hash was found in a segment");
        let at = (m.hash - page_down(l.vaddr)) as usize;
        bytes[at..at + 32].copy_from_slice(&h);
        stats.fips_hash = true;
    }
    for (l, bytes) in &mut guest_loads {
        if page_down(l.offset) == 0 && bytes.len() >= 64 {
            // e_phoff (offset 32) and e_phnum (offset 56).
            bytes[32..40].copy_from_slice(&phdr_off.to_le_bytes());
            bytes[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
        }
    }
    let mut segments = Vec::new();
    for (i, (l, bytes)) in guest_loads.iter().enumerate() {
        let vmaddr = page_down(l.vaddr) - elf_base + GUEST_OFFSET;
        segments.push(Segment {
            name: format!("__ELF{i}"),
            vmaddr,
            vmsize: page_up(l.vaddr + l.memsz) - page_down(l.vaddr),
            prot: vm_prot(l.flags),
            data: bytes.clone(),
        });
    }
    let mut elf_out = data.to_vec();
    for (l, bytes) in &guest_loads {
        // Pure BSS loads have no file bytes; skip them so the original file
        // length is kept until the stubs are appended at `stubs_off`.
        if bytes.is_empty() {
            continue;
        }
        let start = page_down(l.offset) as usize;
        elf_out[start..start + bytes.len()].copy_from_slice(bytes);
    }
    let raw_phdr = |i: usize| &data[old_phoff + i * PHENT..old_phoff + (i + 1) * PHENT];
    let new_phdr_entry = Phdr {
        p_type: elf::PT_PHDR.0,
        p_flags: elf::PF_R.0,
        p_offset: phdr_off,
        p_vaddr: phdr_vaddr,
        p_filesz: ph_size,
        p_memsz: ph_size,
        p_align: 8,
    };
    let mut table: Vec<u8> = Vec::with_capacity(ph_size as usize);
    if !has_pt_phdr {
        new_phdr_entry.write(&mut table);
    }
    let mut added = vec![
        Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: (elf::PF_R | elf::PF_X).0,
            p_offset: stubs_off,
            p_vaddr: stubs_vaddr,
            p_filesz: first_stub_filesz,
            p_memsz: first_stub_filesz,
            p_align: PAGE,
        },
        Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: (elf::PF_R | elf::PF_W).0,
            p_offset: slots_off,
            p_vaddr: slots_vaddr,
            p_filesz: slot::SIZE,
            p_memsz: slot::SIZE,
            p_align: PAGE,
        },
    ];
    for (i, island_off, vaddr, island_vmaddr, island_data) in extra_islands {
        let len = island_data.len() as u64;
        added.push(Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: (elf::PF_R | elf::PF_X).0,
            p_offset: island_off,
            p_vaddr: vaddr,
            p_filesz: len,
            p_memsz: len,
            p_align: PAGE,
        });
        segments.push(Segment {
            name: format!("__ANZU_B{i}"),
            vmaddr: island_vmaddr,
            vmsize: page_up(len),
            prot: prot::READ | prot::EXECUTE,
            data: island_data,
        });
    }
    if split_phdr {
        added.push(Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: elf::PF_R.0,
            p_offset: phdr_off,
            p_vaddr: phdr_vaddr,
            p_filesz: ph_size,
            p_memsz: ph_size,
            p_align: PAGE,
        });
    }
    added.sort_by_key(|h| h.p_vaddr);
    let last = file
        .elf_program_headers()
        .iter()
        .rposition(|ph| ph.p_type(endian) == elf::PT_LOAD)
        .unwrap();
    let mut added = added.into_iter().peekable();
    for (i, ph) in file.elf_program_headers().iter().enumerate() {
        if ph.p_type(endian) == elf::PT_LOAD {
            while added.peek().is_some_and(|h| h.p_vaddr < ph.p_vaddr(endian)) {
                added.next().unwrap().write(&mut table);
            }
        }
        if ph.p_type(endian) == elf::PT_PHDR {
            new_phdr_entry.write(&mut table);
        } else {
            table.extend_from_slice(raw_phdr(i));
        }
        if i == last {
            for ph in added.by_ref() {
                ph.write(&mut table);
            }
        }
    }
    debug_assert_eq!(table.len() as u64, ph_size);
    if !split_phdr {
        stub_bytes.resize(ph_rel as usize, 0);
        stub_bytes.extend_from_slice(&table);
    }
    elf_out.resize(stubs_off as usize, 0);
    elf_out.extend_from_slice(&stub_bytes);
    elf_out.resize((slots_off + slot::SIZE) as usize, 0);
    for seg in &segments[guest_loads.len()..] {
        elf_out.resize(page_up(elf_out.len() as u64) as usize, 0);
        elf_out.extend_from_slice(&seg.data);
    }
    if split_phdr {
        elf_out.resize(phdr_off as usize, 0);
        elf_out.extend_from_slice(&table);
        segments.push(Segment {
            name: "__ANZU_PHDR".into(),
            vmaddr: phdr_vmaddr,
            vmsize: page_up(ph_size),
            prot: prot::READ,
            data: table,
        });
    }
    // e_phoff (offset 32) and e_phnum (offset 56) of the ELF header.
    elf_out[32..40].copy_from_slice(&phdr_off.to_le_bytes());
    elf_out[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    segments.push(Segment {
        name: "__ANZU_STUBS".into(),
        vmaddr: stubs_base,
        vmsize: stub_size,
        prot: prot::READ | prot::EXECUTE,
        data: stub_bytes,
    });
    segments.push(Segment {
        name: "__ANZU_DATA".into(),
        vmaddr: stubs.slots,
        vmsize: PAGE,
        prot: prot::READ | prot::WRITE,
        data: vec![0; slot::SIZE as usize],
    });
    segments.sort_by_key(|s| s.vmaddr);
    let info = Info {
        tp_mode,
        elf_type: elf_type.0,
        elf_base,
        elf_end: image_end,
        entry: header.e_entry(endian),
        phdr: phdr_vaddr,
        phnum: phnum as u16,
        phent: PHENT as u16,
        slots: stubs.slots,
    };
    let image = anzu_image::write(&info, &segments).map_err(Error::Image)?;
    Ok(Translation {
        image,
        elf: elf_out,
        info,
        stats,
        scan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x60_0000_0000;
    const CODE_AT: u64 = 0x100;

    /// A static ET_EXEC with one RX segment and no section headers; its
    /// code starts at file offset `CODE_AT`.
    fn exec_with_code(code: &[u32]) -> Vec<u8> {
        let mut f = vec![0u8; CODE_AT as usize];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        let put = |f: &mut Vec<u8>, at: usize, v: &[u8]| f[at..at + v.len()].copy_from_slice(v);
        put(&mut f, 16, &elf::ET_EXEC.0.to_le_bytes());
        put(&mut f, 18, &elf::EM_AARCH64.0.to_le_bytes());
        put(&mut f, 20, &1u32.to_le_bytes());
        put(&mut f, 24, &(BASE + CODE_AT).to_le_bytes());
        put(&mut f, 32, &0x40u64.to_le_bytes());
        put(&mut f, 52, &0x40u16.to_le_bytes());
        put(&mut f, 54, &0x38u16.to_le_bytes());
        put(&mut f, 56, &1u16.to_le_bytes());
        let total = CODE_AT + 4 * code.len() as u64;
        put(&mut f, 0x40, &elf::PT_LOAD.0.to_le_bytes());
        put(&mut f, 0x44, &(elf::PF_R | elf::PF_X).0.to_le_bytes());
        put(&mut f, 0x50, &BASE.to_le_bytes());
        put(&mut f, 0x58, &BASE.to_le_bytes());
        put(&mut f, 0x60, &total.to_le_bytes());
        put(&mut f, 0x68, &total.to_le_bytes());
        put(&mut f, 0x70, &PAGE.to_le_bytes());
        for w in code {
            f.extend_from_slice(&w.to_le_bytes());
        }
        f
    }

    const CODE: [u32; 5] = [
        0xd280_0bc8, // mov x8, #94
        0xd400_0001, // svc #0
        0xd53b_d043, // mrs x3, tpidr_el0
        0xd51b_d050, // msr tpidr_el0, x16
        0xd53b_d05f, // mrs xzr, tpidr_el0
    ];

    fn words_at(image: &[u8], fileoff: u64, n: usize) -> Vec<u32> {
        image[fileoff as usize..]
            .as_chunks::<4>()
            .0
            .iter()
            .take(n)
            .map(|&w| u32::from_le_bytes(w))
            .collect()
    }

    /// Follows a `b` at image address `pc`.
    fn branch_target(pc: u64, insn: u32) -> u64 {
        assert_eq!(insn & 0xfc00_0000, 0x1400_0000, "{insn:#x} is not a b");
        let imm = ((insn & 0x03ff_ffff) << 6) as i32 >> 4;
        pc.wrapping_add(imm as i64 as u64)
    }

    #[test]
    fn stub_mode() {
        let t = translate(&exec_with_code(&CODE), TpMode::Stub).unwrap();
        assert_eq!(
            t.stats,
            Stats {
                svc: 1,
                tpidr_reads: 2,
                tpidr_writes: 1,
                sysreg_reads: 0,
                sysreg_writes: 0,
                stub_bytes: 4 * (6 + 7 + 7),
                fips_hash: false,
            }
        );
        let image = anzu_image::read(&t.image).unwrap();
        assert_eq!(image.info, t.info);
        assert_eq!(t.info.entry, BASE + CODE_AT);
        // The program header table moved behind the stubs.
        assert_eq!(
            t.info.phdr,
            t.info.slots - PAGE - GUEST_OFFSET + t.info.elf_base + 4 * 28
        );
        assert_eq!(t.info.phnum, 4);
        let text = &image.segments[0];
        let stubs = image
            .segments
            .iter()
            .find(|s| s.name == "__ANZU_STUBS")
            .unwrap();
        let code = words_at(&t.image, text.fileoff + CODE_AT, 5);
        assert_eq!(code[0], CODE[0]);
        assert_eq!(code[4], a64::NOP);
        let site = |i: u64| text.vmaddr + CODE_AT + 4 * i;
        // svc: branches to the first stub, which returns past the svc.
        assert_eq!(branch_target(site(1), code[1]), stubs.vmaddr);
        let s = words_at(&t.image, stubs.fileoff, 20);
        assert_eq!(s[0], a64::push_pair(16, 30));
        assert_eq!(s[3], a64::blr(16));
        assert_eq!(branch_target(stubs.vmaddr + 20, s[5]), site(2));
        // mrs x3: the second stub reads the TSD slot into x3.
        assert_eq!(branch_target(site(2), code[2]), stubs.vmaddr + 24);
        assert_eq!(s[6], a64::push(16));
        assert_eq!(s[9], a64::mrs_tpidrro_el0(3));
        assert_eq!(s[10], a64::ldr_reg(3, 3, 16));
        assert_eq!(branch_target(stubs.vmaddr + 48, s[12]), site(3));
        // msr x16: scratch registers avoid x16.
        assert_eq!(s[13], a64::push_pair(17, 15));
        assert_eq!(s[16], a64::mrs_tpidrro_el0(15));
        assert_eq!(s[17], a64::str_reg(16, 15, 17));
        // The slot loads point at __ANZU_DATA.
        assert_eq!(t.info.slots, stubs.vmaddr + PAGE);
        assert!(code.iter().chain(&s).all(|&w| !a64::is_tpidr_el0_access(w)));
    }

    /// The guest ELF loads like the original plus the stub and slot
    /// segments, with the same bytes as the image.
    #[test]
    fn guest_elf() {
        let t = translate(&exec_with_code(&CODE), TpMode::Stub).unwrap();
        let image = anzu_image::read(&t.image).unwrap();
        let file = object::read::elf::ElfFile64::<object::LittleEndian>::parse(&*t.elf).unwrap();
        let e = object::LittleEndian;
        let phdrs = file.elf_program_headers();
        let kinds: Vec<u32> = phdrs.iter().map(|p| p.p_type(e).0).collect();
        assert_eq!(
            kinds,
            [
                elf::PT_PHDR.0,
                elf::PT_LOAD.0,
                elf::PT_LOAD.0,
                elf::PT_LOAD.0
            ]
        );
        assert_eq!(phdrs[0].p_vaddr(e), t.info.phdr);
        // The image reads the same table back.
        let from_image = image.program_headers(&t.image).unwrap();
        assert_eq!(from_image.len(), phdrs.len());
        for (a, b) in from_image.iter().zip(phdrs) {
            assert_eq!(
                (a.p_type, a.p_offset, a.p_vaddr),
                (b.p_type(e).0, b.p_offset(e), b.p_vaddr(e))
            );
        }
        assert_eq!(phdrs[0].p_offset(e), file.elf_header().e_phoff(e));
        for (ph, seg) in phdrs[1..].iter().zip(&image.segments) {
            let off = ph.p_offset(e) as usize;
            let data = &t.image[seg.fileoff as usize..(seg.fileoff + seg.filesize) as usize];
            let len = (ph.p_filesz(e) as usize).min(data.len());
            let base = page_down(ph.p_vaddr(e)) - t.info.elf_base + GUEST_OFFSET;
            assert_eq!(base, seg.vmaddr, "{}", seg.name);
            let skew = (ph.p_vaddr(e) - page_down(ph.p_vaddr(e))) as usize;
            assert_eq!(
                &t.elf[off..off + len],
                &data[skew..skew + len],
                "{}",
                seg.name
            );
        }
        assert_eq!(phdrs[2].p_offset(e) + BASE, phdrs[2].p_vaddr(e));
        assert_eq!(phdrs[3].p_vaddr(e) + PAGE, t.info.elf_end);
        assert_eq!(
            phdrs[3].p_vaddr(e) - t.info.elf_base + GUEST_OFFSET,
            t.info.slots
        );
    }

    #[test]
    fn literal_pool_survives_without_mapping_symbols() {
        let code = [
            0x5800_0040, // ldr x0, .+8
            0xd65f_03c0, // ret
            CODE[1],     // low half looks like svc
            CODE[2],     // high half looks like mrs
        ];
        let t = translate(&exec_with_code(&code), TpMode::Stub).unwrap();
        assert_eq!(t.scan.literal, 2);
        assert_eq!(words_at(&t.elf, CODE_AT, code.len()), code);
        let image = anzu_image::read(&t.image).unwrap();
        let start = image.segments[0].fileoff + CODE_AT;
        assert_eq!(words_at(&t.image, start, code.len()), code);
    }

    #[test]
    fn mapping_symbols_bound_data_and_unknown_prefix() {
        let mut f = exec_with_code(&[CODE[1], CODE[1], CODE[2], CODE[1]]);
        f.resize(0x300, 0);
        let mut put = |off: usize, value: u64| {
            f[off..off + 8].copy_from_slice(&value.to_le_bytes());
        };
        put(40, 0x200);
        put(0x248, 6); // SHF_ALLOC | SHF_EXECINSTR
        put(0x250, BASE + CODE_AT);
        put(0x258, CODE_AT);
        put(0x260, 16);
        put(0x298, 0x120);
        put(0x2a0, 72);
        put(0x2b8, 24);
        put(0x2d8, 0x180);
        put(0x2e0, 9);
        put(0x140, BASE + CODE_AT + 4);
        put(0x158, BASE + CODE_AT + 12);
        f[58] = 64;
        f[60] = 4;
        f[62] = 3;
        f[0x244] = 1; // PROGBITS
        f[0x284] = 2; // SYMTAB
        f[0x2a8] = 3;
        f[0x2ac] = 3;
        f[0x2c4] = 3; // STRTAB
        f[0x138] = 1;
        f[0x13e] = 1;
        f[0x150] = 6;
        f[0x156] = 1;
        f[0x180..0x189].copy_from_slice(b"\0$d.1\0$x\0");
        let t = translate(&f, TpMode::Stub).unwrap();
        assert_eq!((t.scan.mapped_data, t.scan.unknown), (2, 1));
        assert_eq!(t.stats.svc, 1);
        assert_eq!(t.stats.tpidr_reads, 0);
        assert_eq!(words_at(&t.elf, CODE_AT, 3), [CODE[1], CODE[1], CODE[2]]);
        branch_target(BASE + CODE_AT + 12, words_at(&t.elf, CODE_AT + 12, 1)[0]);
    }

    #[test]
    fn stubs_fit_in_a_gap_before_a_distant_load() {
        let mut f = exec_with_code(&CODE);
        f[56] = 2;
        let mut extra = Vec::new();
        Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: elf::PF_R.0 | elf::PF_W.0,
            p_offset: PAGE,
            p_vaddr: BASE + (1 << 28),
            p_filesz: 8,
            p_memsz: PAGE,
            p_align: PAGE,
        }
        .write(&mut extra);
        f[120..176].copy_from_slice(&extra);
        f.resize(PAGE as usize + 8, 0);
        let t = translate(&f, TpMode::Stub).unwrap();
        let image = anzu_image::read(&t.image).unwrap();
        let site = GUEST_OFFSET + CODE_AT + 4;
        let dest = branch_target(site, words_at(&t.elf, CODE_AT + 4, 1)[0]);
        let stub = image.segments.iter().find(|s| s.vmaddr == dest).unwrap();
        assert_eq!(stub.name, "__ANZU_STUBS");
        let back = words_at(&t.image, stub.fileoff + 20, 1)[0];
        assert_eq!(branch_target(dest + 20, back), site + 4);
        assert_eq!(t.info.elf_end, BASE + (1 << 28) + PAGE);
        let headers = image.program_headers(&t.image).unwrap();
        let loads: Vec<_> = headers
            .iter()
            .filter(|h| h.p_type == elf::PT_LOAD.0)
            .collect();
        assert!(loads.windows(2).all(|p| p[0].p_vaddr < p[1].p_vaddr));
        assert_eq!(loads[1].p_vaddr, dest - GUEST_OFFSET + BASE);
    }

    #[test]
    fn dynamic_pointers_and_auxiliary_headers_survive() {
        let mut f = exec_with_code(&[]);
        f.resize(0x800, 0);
        f[56] = 5;
        f[0x60..0x68].copy_from_slice(&0x800u64.to_le_bytes());
        f[0x68..0x70].copy_from_slice(&0x800u64.to_le_bytes());
        let site = BASE + 0x200;
        f[24..32].copy_from_slice(&site.to_le_bytes());
        f[0x200..0x204].copy_from_slice(&CODE[1].to_le_bytes());
        let mut aux = Vec::new();
        for (kind, offset, size) in [
            (elf::PT_DYNAMIC, 0x300, 0xc0),
            (elf::PT_TLS, 0x600, 8),
            (elf::PT_GNU_RELRO, 0x500, 0x100),
            (elf::PT_GNU_PROPERTY, 0x700, 32),
        ] {
            Phdr {
                p_type: kind.0,
                p_flags: elf::PF_R.0,
                p_offset: offset,
                p_vaddr: BASE + offset,
                p_filesz: size,
                p_memsz: size,
                p_align: 8,
            }
            .write(&mut aux);
        }
        f[120..120 + aux.len()].copy_from_slice(&aux);
        // GNU_PROPERTY_AARCH64_FEATURE_1_AND with both BTI and PAC.
        f[0x700..0x720].copy_from_slice(
            b"\x04\0\0\0\x10\0\0\0\x05\0\0\0GNU\0\0\0\0\xc0\x04\0\0\0\x03\0\0\0\0\0\0\0",
        );
        let mut put = |off: usize, n: u64| f[off..off + 8].copy_from_slice(&n.to_le_bytes());
        for (i, (tag, value)) in [
            (elf::DT_TEXTREL, 0),
            (elf::DT_RELA, BASE + 0x400),
            (elf::DT_RELASZ, 48),
            (elf::DT_RELAENT, 24),
            (elf::DT_JMPREL, BASE + 0x430),
            (elf::DT_PLTRELSZ, 24),
            (elf::DT_PLTREL, elf::DT_RELA.0 as u64),
            (elf::DT_SYMTAB, BASE + 0x480),
            (elf::DT_SYMENT, 24),
            (elf::DT_INIT_ARRAY, BASE + 0x500),
            (elf::DT_INIT_ARRAYSZ, 8),
        ]
        .into_iter()
        .enumerate()
        {
            put(0x300 + 16 * i, tag.0 as u64);
            put(0x308 + 16 * i, value);
        }
        put(0x400, BASE + 0x220); // text relocation into a pointer in RX
        put(0x408, elf::R_AARCH64_RELATIVE.0 as u64);
        put(0x410, site + 1);
        put(0x418, BASE + 0x508);
        put(0x420, elf::R_AARCH64_IRELATIVE.0 as u64);
        put(0x428, site);
        put(0x430, BASE + 0x510);
        put(0x438, (1 << 32) | elf::R_AARCH64_JUMP_SLOT.0 as u64);
        put(0x4a0, site); // symbol 1 st_value
        put(0x500, site);
        put(0x600, 0x1234);
        let t = translate(&f, TpMode::Stub).unwrap();
        let image = anzu_image::read(&t.image).unwrap();
        let headers = image.program_headers(&t.image).unwrap();
        let mapped = image
            .bytes_at(&t.image, t.info.phdr, headers.len() as u64 * 56)
            .unwrap();
        assert_eq!(&mapped[4 * PHENT..], aux);
        assert_eq!(
            &t.elf[(t.info.phdr - BASE) as usize..][..mapped.len()],
            mapped
        );
        for ph in headers.iter().filter(|h| h.p_type == elf::PT_LOAD.0) {
            assert_eq!(ph.p_offset % PAGE, ph.p_vaddr % PAGE);
        }
        assert!(
            image
                .segments
                .iter()
                .all(|s| (s.vmaddr | s.fileoff | s.vmsize) % PAGE == 0)
        );
        assert_eq!(&t.elf[0x204..0x800], &f[0x204..]);
        assert_eq!(
            image.bytes_at(&t.image, site + 4, 0x5fc).unwrap(),
            &f[0x204..]
        );
        assert_eq!(
            branch_target(site, words_at(&t.elf, 0x200, 1)[0]),
            BASE + PAGE
        );
    }

    #[test]
    fn fips_skips_decoy_bounds_before_the_real_pair() {
        let mut f = exec_with_code(&[]);
        f.resize(0x16000, 0);
        f[40..48].copy_from_slice(&0x15000u64.to_le_bytes());
        f[58] = 64;
        f[60] = 4;
        f[62] = 3;
        for off in [0x60, 0x68] {
            f[off..off + 8].copy_from_slice(&0x15000u64.to_le_bytes());
        }
        for (at, name, flags, offset, size) in [
            (0x15040, 1, 6u64, 0x1000u64, 0x11000u64),
            (0x15080, 7, 2, 0x12000, 0x3000),
            (0x150c0, 0, 0, 0x15100, 15),
        ] {
            f[at] = name;
            f[at + 4] = if name == 0 { 3 } else { 1 };
            f[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
            f[at + 16..at + 24].copy_from_slice(&(BASE + offset).to_le_bytes());
            f[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
            f[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        }
        f[0x15100..0x1510f].copy_from_slice(b"\0.text\0.rodata\0");
        f[0x12000..0x12013].copy_from_slice(b"FIPS integrity test");
        // The first text start and first data start are decoys.
        for (i, offset) in [0x1000, 0x2000, 0x12000, 0x13000, 0x14000, 0x14800]
            .into_iter()
            .enumerate()
        {
            let at = 0x1000 + i * 8;
            let page = a64::adrp(0, BASE + at as u64, BASE + offset).unwrap();
            let add = 0x9100_0000 | ((offset as u32 & 0xfff) << 10);
            f[at..at + 4].copy_from_slice(&page.to_le_bytes());
            f[at + 4..at + 8].copy_from_slice(&add.to_le_bytes());
        }
        f[0x2000..0x2004].copy_from_slice(&CODE[1].to_le_bytes());
        let digest = |b: &[u8]| fips::hmac(&b[0x2000..0x12000], &b[0x13000..0x14000]);
        let original = digest(&f);
        f[0x14800..0x14820].copy_from_slice(&original);
        let t = translate(&f, TpMode::Stub).unwrap();
        assert!(t.stats.fips_hash);
        assert_ne!(digest(&t.elf), original);
        assert_eq!(t.elf[0x14800..0x14820], digest(&t.elf));
        assert_eq!(&t.elf[0x12000..0x14800], &f[0x12000..0x14800]);
        let image = anzu_image::read(&t.image).unwrap();
        assert_eq!(
            image.bytes_at(&t.image, BASE + 0x14800, 32).unwrap(),
            digest(&t.elf)
        );
    }

    #[test]
    fn sectionless_scan_keeps_header_words_out_of_code() {
        let mut f = exec_with_code(&CODE);
        // p_paddr is metadata even when the first load is executable.
        f[0x58..0x5c].copy_from_slice(&CODE[1].to_le_bytes());
        let t = translate(&f, TpMode::Stub).unwrap();
        assert_eq!(t.stats.svc, 1);
        assert_eq!(t.scan.metadata, 1);
        assert_eq!(&t.elf[0x58..0x60], &f[0x58..0x60]);
    }

    #[test]
    fn widely_separated_code_needs_independent_stub_ranges() {
        let mut f = exec_with_code(&CODE);
        let far = BASE + (1 << 29);
        f[56] = 2;
        let mut extra = Vec::new();
        Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: elf::PF_R.0 | elf::PF_X.0,
            p_offset: PAGE,
            p_vaddr: far,
            p_filesz: 4,
            p_memsz: PAGE,
            p_align: PAGE,
        }
        .write(&mut extra);
        f[120..176].copy_from_slice(&extra);
        f.resize(PAGE as usize, 0);
        f.extend_from_slice(&CODE[1].to_le_bytes());
        let t = translate(&f, TpMode::Stub).unwrap();
        let image = anzu_image::read(&t.image).unwrap();
        let headers = image.program_headers(&t.image).unwrap();
        for (site, off) in [(BASE + CODE_AT + 4, CODE_AT + 4), (far, PAGE)] {
            let target = branch_target(site, words_at(&t.elf, off, 1)[0]);
            let stub = image.bytes_at(&t.image, target, 24).unwrap();
            let ph = headers
                .iter()
                .find(|p| p.p_type == elf::PT_LOAD.0 && p.p_vaddr == target)
                .unwrap();
            assert_eq!(stub, &t.elf[ph.p_offset as usize..][..24]);
            assert_eq!(
                branch_target(target + 20, words_at(stub, 20, 1)[0]),
                site + 4
            );
        }
        assert!(t.elf.len() < 10 * PAGE as usize);
    }

    #[test]
    fn sme_mode() {
        let t = translate(&exec_with_code(&CODE), TpMode::Sme).unwrap();
        let image = anzu_image::read(&t.image).unwrap();
        let code = words_at(&t.image, image.segments[0].fileoff + CODE_AT, 5);
        assert_eq!(code[2], a64::mrs_tpidr2_el0(3));
        assert_eq!(code[3], a64::msr_tpidr2_el0(16));
        assert_eq!(code[4], a64::mrs_tpidr2_el0(31));
        assert_eq!(t.stats.stub_bytes, 4 * 6);
    }

    #[test]
    fn rejects_4k_layout() {
        let mut elf = exec_with_code(&CODE);
        elf[0x70..0x78].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[0x50..0x58].copy_from_slice(&(BASE + 0x1000).to_le_bytes());
        assert!(matches!(
            translate(&elf, TpMode::Stub),
            Err(Error::Unsupported(_))
        ));
    }

    /// Rewrites CTR_EL0, MIDR/MPIDR/REVIDR, ID_AA64*, TPIDR2_EL0, SVCR, TCO,
    /// smstart/smstop and msr TCO,#imm in both `--tp stub` and `--tp sme`
    /// modes, including `xzr` targets, while leaving allowed registers alone.
    #[test]
    fn rewrites_sysregs_in_both_tp_modes() {
        const SYSREG_CODE: [u32; 22] = [
            0xd53b_0020, //  0: mrs x0, ctr_el0
            0xd53b_003f, //  1: mrs xzr, ctr_el0
            0xd538_0001, //  2: mrs x1, midr_el1
            0xd538_00a2, //  3: mrs x2, mpidr_el1
            0xd538_00c3, //  4: mrs x3, revidr_el1
            0xd538_0404, //  5: mrs x4, id_aa64pfr0_el1
            0xd538_04a5, //  6: mrs x5, id_aa64smfr0_el1
            0xd538_0606, //  7: mrs x6, id_aa64isar0_el1
            0xd538_0747, //  8: mrs x7, id_aa64mmfr2_el1
            0xd538_077f, //  9: mrs xzr, id_aa64mmfr3_el1 (unimplemented ID_AA64*)
            0xd538_0768, // 10: mrs x8, id_aa64mmfr3_el1 (unimplemented ID_AA64*)
            0xd53b_d0a9, // 11: mrs x9, tpidr2_el0
            0xd53b_d0bf, // 12: mrs xzr, tpidr2_el0
            0xd51b_d0aa, // 13: msr tpidr2_el0, x10
            0xd53b_424b, // 14: mrs x11, svcr
            0xd51b_424c, // 15: msr svcr, x12
            0xd53b_42ed, // 16: mrs x13, tco
            0xd51b_42ee, // 17: msr tco, x14
            0xd503_437f, // 18: smstart sm
            0xd503_467f, // 19: smstop
            0xd503_409f, // 20: msr tco, #0
            0xd53b_e040, // 21: mrs x0, cntvct_el0 (left untouched)
        ];

        for mode in [TpMode::Stub, TpMode::Sme] {
            let t = translate(&exec_with_code(&SYSREG_CODE), mode).unwrap();
            assert_eq!(t.stats.sysreg_reads, 15);
            assert_eq!(t.stats.sysreg_writes, 6);
            assert_eq!(t.stats.stub_bytes, 8 * 12);

            let image = anzu_image::read(&t.image).unwrap();
            let text = &image.segments[0];
            let stubs = image
                .segments
                .iter()
                .find(|s| s.name == "__ANZU_STUBS")
                .unwrap();
            let out = words_at(&t.image, text.fileoff + CODE_AT, SYSREG_CODE.len());
            let stub_words = words_at(&t.image, stubs.fileoff, (t.stats.stub_bytes / 4) as usize);
            let site = |i: u64| text.vmaddr + CODE_AT + 4 * i;

            let expected_slots: [(usize, u32, u64); 8] = [
                (0, 0, slot::CTR_EL0),
                (2, 1, slot::MIDR_EL1),
                (3, 2, slot::MPIDR_EL1),
                (4, 3, slot::REVIDR_EL1),
                (5, 4, slot::ID_AA64PFR0_EL1),
                (6, 5, slot::ID_AA64SMFR0_EL1),
                (7, 6, slot::ID_AA64ISAR0_EL1),
                (8, 7, slot::ID_AA64MMFR2_EL1),
            ];
            for (stub_idx, &(code_idx, rt, slot_off)) in expected_slots.iter().enumerate() {
                let stub_addr = stubs.vmaddr + (stub_idx as u64) * 12;
                assert_eq!(
                    branch_target(site(code_idx as u64), out[code_idx]),
                    stub_addr
                );
                let w = &stub_words[stub_idx * 3..stub_idx * 3 + 3];
                assert_eq!(
                    w[0],
                    a64::adrp(rt, stub_addr, t.info.slots + slot_off).unwrap()
                );
                assert_eq!(
                    w[1],
                    a64::ldr_imm(rt, rt, (t.info.slots + slot_off) & 0xfff)
                );
                assert_eq!(
                    branch_target(stub_addr + 8, w[2]),
                    site(code_idx as u64 + 1)
                );
            }

            // xzr reads become NOP in place.
            assert_eq!(out[1], a64::NOP);
            assert_eq!(out[9], a64::NOP);
            assert_eq!(out[12], a64::NOP);
            // Unimplemented ID_AA64*, TPIDR2_EL0, SVCR, TCO reads become `mov Xt, #0`.
            assert_eq!(out[10], a64::movz_zero(8));
            assert_eq!(out[11], a64::movz_zero(9));
            assert_eq!(out[14], a64::movz_zero(11));
            assert_eq!(out[16], a64::movz_zero(13));
            // Writes and immediate PSTATE ops become NOP.
            for idx in [13, 15, 17, 18, 19, 20] {
                assert_eq!(out[idx], a64::NOP, "index {idx} in mode {mode:?}");
            }
            // Allowed system register read stays untouched.
            assert_eq!(out[21], SYSREG_CODE[21]);
        }
    }

    /// In `--tp sme` mode, guest `tpidr_el0` becomes `tpidr2_el0` while the
    /// guest's own `tpidr2_el0` accesses are still zeroed/nopped out.
    #[test]
    fn sme_mode_separates_tpidr_el0_from_guest_tpidr2_el0() {
        const MIXED: [u32; 4] = [
            0xd53b_d041, // mrs x1, tpidr_el0   -> mrs x1, tpidr2_el0
            0xd51b_d042, // msr tpidr_el0, x2   -> msr tpidr2_el0, x2
            0xd53b_d0a3, // mrs x3, tpidr2_el0  -> mov x3, #0
            0xd51b_d0a4, // msr tpidr2_el0, x4  -> nop
        ];
        let t = translate(&exec_with_code(&MIXED), TpMode::Sme).unwrap();
        let image = anzu_image::read(&t.image).unwrap();
        let out = words_at(&t.image, image.segments[0].fileoff + CODE_AT, 4);
        assert_eq!(out[0], a64::mrs_tpidr2_el0(1));
        assert_eq!(out[1], a64::msr_tpidr2_el0(2));
        assert_eq!(out[2], a64::movz_zero(3));
        assert_eq!(out[3], a64::NOP);
    }

    #[test]
    fn large_trailing_non_loaded_data_keeps_stubs_reachable_and_phdrs_mapped() {
        // 132 MiB of trailing non-loaded data (like unstripped DWARF sections)
        // pushes the end of the file past branch range.
        let mut f = exec_with_code(&CODE);
        let trailing_start = f.len();
        let total_len = (132usize << 20) + 0x1234;
        f.resize(total_len, 0);
        f[trailing_start..trailing_start + 8].copy_from_slice(b"DWARF000");
        f[total_len - 8..total_len].copy_from_slice(b"DWARFEND");

        let t = translate(&f, TpMode::Stub).unwrap();
        let image = anzu_image::read(&t.image).unwrap();
        assert_eq!(image.info, t.info);

        // Every rewritten branch in the code segment reaches a stub within 128 MiB,
        // and each stub returns right past the rewritten instruction.
        let text = &image.segments[0];
        let stubs = image
            .segments
            .iter()
            .find(|s| s.name == "__ANZU_STUBS")
            .unwrap();
        let code = words_at(&t.image, text.fileoff + CODE_AT, CODE.len());
        let site = |i: u64| text.vmaddr + CODE_AT + 4 * i;
        let svc_target = branch_target(site(1), code[1]);
        assert!(svc_target >= stubs.vmaddr && svc_target < stubs.vmaddr + stubs.vmsize);
        let read_target = branch_target(site(2), code[2]);
        assert!(read_target >= stubs.vmaddr && read_target < stubs.vmaddr + stubs.vmsize);
        let write_target = branch_target(site(3), code[3]);
        assert!(write_target >= stubs.vmaddr && write_target < stubs.vmaddr + stubs.vmsize);
        assert_eq!(code[4], a64::NOP);

        let stub_words = words_at(&t.image, stubs.fileoff, 20);
        assert_eq!(branch_target(stubs.vmaddr + 20, stub_words[5]), site(2));
        assert_eq!(branch_target(stubs.vmaddr + 48, stub_words[12]), site(3));
        assert_eq!(branch_target(stubs.vmaddr + 76, stub_words[19]), site(4));

        // The trailing non-loaded data survives untouched, and the guest ELF +
        // image agree 1-to-1 on every PT_LOAD and on `base + e_phoff`.
        assert_eq!(&t.elf[trailing_start..trailing_start + 8], b"DWARF000");
        assert_eq!(&t.elf[total_len - 8..total_len], b"DWARFEND");

        let file = object::read::elf::ElfFile64::<object::LittleEndian>::parse(&*t.elf).unwrap();
        let e = object::LittleEndian;
        let phdrs = file.elf_program_headers();
        assert_eq!(phdrs[0].p_type(e).0, elf::PT_PHDR.0);
        assert_eq!(phdrs[0].p_offset(e), file.elf_header().e_phoff(e));
        assert_eq!(phdrs[0].p_vaddr(e), BASE + file.elf_header().e_phoff(e));
        assert_eq!(phdrs[0].p_vaddr(e), t.info.phdr);
        let from_image = image.program_headers(&t.image).unwrap();
        assert_eq!(from_image.len(), phdrs.len());
        let loads: Vec<_> = phdrs
            .iter()
            .filter(|h| h.p_type(e).0 == elf::PT_LOAD.0)
            .collect();
        assert_eq!(loads.len(), image.segments.len());
        assert!(loads.windows(2).all(|w| w[0].p_vaddr(e) < w[1].p_vaddr(e)));
        for (ph, seg) in loads.iter().zip(&image.segments) {
            assert_eq!(ph.p_offset(e) % PAGE, ph.p_vaddr(e) % PAGE);
            assert_eq!(
                page_down(ph.p_vaddr(e)) - t.info.elf_base + GUEST_OFFSET,
                seg.vmaddr
            );
            let off = ph.p_offset(e) as usize;
            let seg_bytes = &t.image[seg.fileoff as usize..(seg.fileoff + seg.filesize) as usize];
            let len = (ph.p_filesz(e) as usize).min(seg_bytes.len());
            assert_eq!(&t.elf[off..off + len], &seg_bytes[..len], "{}", seg.name);
        }
    }

    /// A pure BSS load (`p_filesz == 0`) at an aligned offset past EOF needs
    /// only zero fill: translation succeeds, the image reserves a zero-filled
    /// page, and the original file is preserved before the stubs are appended.
    #[test]
    fn audit_bss() {
        let mut f = exec_with_code(&CODE);
        let original_len = f.len();
        f[56] = 2;
        let mut h = Vec::new();
        Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: elf::PF_R.0 | elf::PF_W.0,
            p_offset: 2 * PAGE,
            p_vaddr: BASE + 2 * PAGE,
            p_filesz: 0,
            p_memsz: PAGE,
            p_align: PAGE,
        }
        .write(&mut h);
        f[120..176].copy_from_slice(&h);

        let t = translate(&f, TpMode::Stub).unwrap();
        let e = object::LittleEndian;
        let file = object::read::elf::ElfFile64::<object::LittleEndian>::parse(&*t.elf).unwrap();
        let phdrs = file.elf_program_headers();
        let loads: Vec<_> = phdrs
            .iter()
            .filter(|h| h.p_type(e).0 == elf::PT_LOAD.0)
            .collect();
        assert_eq!(loads.len(), 4);

        // The guest ELF keeps the pure BSS load unchanged.
        let bss = loads
            .iter()
            .find(|h| h.p_vaddr(e) == BASE + 2 * PAGE)
            .unwrap();
        assert_eq!(bss.p_offset(e), 2 * PAGE);
        assert_eq!(bss.p_flags(e).0, elf::PF_R.0 | elf::PF_W.0);
        assert_eq!(bss.p_filesz(e), 0);
        assert_eq!(bss.p_memsz(e), PAGE);

        // The image gives it a full RW page with no file bytes, so the
        // runtime maps it as zero fill.
        let image = anzu_image::read(&t.image).unwrap();
        let seg = image
            .segments
            .iter()
            .find(|s| s.vmaddr == GUEST_OFFSET + 2 * PAGE)
            .unwrap();
        assert_eq!(seg.name, "__ELF1");
        assert_eq!(seg.vmsize, PAGE);
        assert_eq!(seg.filesize, 0);
        assert_eq!(seg.prot, prot::READ | prot::WRITE);
        assert!(
            image
                .bytes_at(&t.image, GUEST_OFFSET + 2 * PAGE, PAGE)
                .is_none()
        );

        // Stubs and slots are appended after the original file's page: the
        // original bytes are kept at the start and the rest up to the stub
        // page is zero padding.
        let stubs = loads
            .iter()
            .find(|h| h.p_vaddr(e) == BASE + 3 * PAGE)
            .unwrap();
        let slots = loads
            .iter()
            .find(|h| h.p_vaddr(e) == BASE + 4 * PAGE)
            .unwrap();
        assert_eq!(stubs.p_offset(e), 3 * PAGE);
        assert_eq!(slots.p_offset(e), 4 * PAGE);
        assert_eq!(t.elf.len(), (4 * PAGE + slot::SIZE) as usize);
        // Four rewrite sites put the relocated header table at 4 * 28.
        let phdr_off = 3 * PAGE + 4 * 28;
        assert_eq!(&t.elf[32..40], &phdr_off.to_le_bytes());
        assert_eq!(t.info.phdr, BASE + phdr_off);
        assert_eq!(&t.elf[56..58], &5u16.to_le_bytes());
        let mut want = f.clone();
        want[32..40].copy_from_slice(&phdr_off.to_le_bytes());
        want[56..58].copy_from_slice(&5u16.to_le_bytes());
        assert_eq!(&t.elf[..CODE_AT as usize], &want[..CODE_AT as usize]);
        let text = image.segments.iter().find(|s| s.name == "__ELF0").unwrap();
        assert_eq!(
            words_at(&t.elf, CODE_AT, 5),
            words_at(&t.image, text.fileoff + CODE_AT, 5)
        );
        assert!(
            t.elf[original_len..3 * PAGE as usize]
                .iter()
                .all(|&b| b == 0)
        );
    }

    /// A nonempty load that extends past EOF is still rejected; only
    /// `p_filesz == 0` (pure BSS) may lie past the end of the file.
    #[test]
    fn rejects_truncated_nonempty_load() {
        let mut f = exec_with_code(&CODE);
        f[56] = 2;
        let mut h = Vec::new();
        Phdr {
            p_type: elf::PT_LOAD.0,
            p_flags: elf::PF_R.0 | elf::PF_W.0,
            p_offset: 2 * PAGE,
            p_vaddr: BASE + 2 * PAGE,
            p_filesz: 8,
            p_memsz: PAGE,
            p_align: PAGE,
        }
        .write(&mut h);
        f[120..176].copy_from_slice(&h);
        assert!(matches!(
            translate(&f, TpMode::Stub),
            Err(Error::Unsupported(msg)) if msg.contains("past the end of the file")
        ));
    }
}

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

/// Builds the stub segment.
struct Stubs {
    base: u64,
    slots: u64,
    words: Vec<u32>,
}

impl Stubs {
    fn pc(&self) -> u64 {
        self.base + 4 * self.words.len() as u64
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
    if code.is_empty() {
        code = loads
            .iter()
            .filter(|l| l.flags & elf::PF_X.0 != 0)
            .map(|l| (l.vaddr, l.filesz))
            .collect();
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

    // The stub segment goes after the last load segment and after the end
    // of the file, at the address its file offset implies: memory and file
    // offsets then agree for it as they do for the first segment, which
    // code that finds its program headers at `base + e_phoff` relies on.
    let delta = elf_base - page_down(loads_first_offset);
    let stubs_off = page_up((data.len() as u64).max(elf_end - delta));
    let stubs_vaddr = stubs_off + delta;
    let stubs_base = guest.image_addr(stubs_vaddr);
    let mut stubs = Stubs {
        base: stubs_base,
        slots: 0, // set once the stub segment's size is known
        words: Vec::new(),
    };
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
    let phnum = old_phnum + 2 + usize::from(!has_pt_phdr);
    let ph_rel = (sites.len() as u64 * 28).next_multiple_of(8);
    let ph_size = (phnum * PHENT) as u64;
    let stub_size = page_up(ph_rel + ph_size);
    stubs.slots = stubs_base + stub_size;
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
    let slots_off = page_up(stubs_off + ph_rel + ph_size);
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
            bytes[32..40].copy_from_slice(&(stubs_off + ph_rel).to_le_bytes());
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
        let start = page_down(l.offset) as usize;
        elf_out[start..start + bytes.len()].copy_from_slice(bytes);
    }
    let slots_vaddr = stubs_vaddr + stub_size;
    let raw_phdr = |i: usize| &data[old_phoff + i * PHENT..old_phoff + (i + 1) * PHENT];
    let new_phdr_entry = Phdr {
        p_type: elf::PT_PHDR.0,
        p_flags: elf::PF_R.0,
        p_offset: stubs_off + ph_rel,
        p_vaddr: stubs_vaddr + ph_rel,
        p_filesz: ph_size,
        p_memsz: ph_size,
        p_align: 8,
    };
    let mut table: Vec<u8> = Vec::with_capacity(ph_size as usize);
    if !has_pt_phdr {
        new_phdr_entry.write(&mut table);
    }
    let last_load = (0..old_phnum)
        .rfind(|&i| u32::from_le_bytes(raw_phdr(i)[..4].try_into().unwrap()) == elf::PT_LOAD.0)
        .expect("a load segment");
    for i in 0..old_phnum {
        let raw = raw_phdr(i);
        if u32::from_le_bytes(raw[..4].try_into().unwrap()) == elf::PT_PHDR.0 {
            new_phdr_entry.write(&mut table);
        } else {
            table.extend_from_slice(raw);
        }
        if i == last_load {
            Phdr {
                p_type: elf::PT_LOAD.0,
                p_flags: elf::PF_R.0 | elf::PF_X.0,
                p_offset: stubs_off,
                p_vaddr: stubs_vaddr,
                p_filesz: ph_rel + ph_size,
                p_memsz: ph_rel + ph_size,
                p_align: PAGE,
            }
            .write(&mut table);
            Phdr {
                p_type: elf::PT_LOAD.0,
                p_flags: elf::PF_R.0 | elf::PF_W.0,
                p_offset: slots_off,
                p_vaddr: slots_vaddr,
                p_filesz: slot::SIZE,
                p_memsz: slot::SIZE,
                p_align: PAGE,
            }
            .write(&mut table);
        }
    }
    debug_assert_eq!(table.len() as u64, ph_size);
    let mut stub_bytes: Vec<u8> = stubs.words.iter().flat_map(|w| w.to_le_bytes()).collect();
    stub_bytes.resize(ph_rel as usize, 0);
    stub_bytes.extend_from_slice(&table);
    elf_out.resize(stubs_off as usize, 0);
    elf_out.extend_from_slice(&stub_bytes);
    elf_out.resize((slots_off + slot::SIZE) as usize, 0);
    // e_phoff (offset 32) and e_phnum (offset 56) of the ELF header.
    elf_out[32..40].copy_from_slice(&(stubs_off + ph_rel).to_le_bytes());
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

    let info = Info {
        tp_mode,
        elf_type: elf_type.0,
        elf_base,
        elf_end: slots_vaddr + PAGE,
        entry: header.e_entry(endian),
        phdr: stubs_vaddr + ph_rel,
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
}

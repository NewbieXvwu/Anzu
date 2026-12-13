// SPDX-License-Identifier: GPL-3.0-or-later
//! Translates an Android arm64 ELF file into an Anzu image: the file's load
//! segments at their own relative addresses, with every `svc` and every
//! `tpidr_el0` access replaced by a branch to a stub or an equivalent
//! instruction (see `docs/loader.md`). Host-neutral.

pub mod a64;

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
    pub stub_bytes: u64,
}

/// A translated image and what the translation did.
pub struct Translation {
    pub image: Vec<u8>,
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

    let mut loads = Vec::new();
    let mut phdr = None;
    for ph in file.elf_program_headers() {
        match ph.p_type(endian) {
            elf::PT_LOAD => loads.push(Load {
                vaddr: ph.p_vaddr(endian),
                offset: ph.p_offset(endian),
                filesz: ph.p_filesz(endian),
                memsz: ph.p_memsz(endian),
                flags: ph.p_flags(endian).0,
            }),
            elf::PT_PHDR => phdr = Some(ph.p_vaddr(endian)),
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
    let elf_end = prev_end;
    let phoff = header.e_phoff(endian);
    let phdr = phdr.or_else(|| {
        loads
            .iter()
            .find(|l| (l.offset..l.offset + l.filesz).contains(&phoff))
            .map(|l| l.vaddr + (phoff - l.offset))
    });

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

    let stubs_base = guest.image_addr(elf_end);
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
                && (insn::svc(w).is_some()
                    || insn::mrs_tpidr_el0(w).is_some()
                    || insn::msr_tpidr_el0(w).is_some())
            {
                sites.push((v, w));
            }
            v += 4;
        }
    }
    // The longest stub is 7 instructions.
    let stub_size = page_up((sites.len() as u64 * 28).max(4));
    stubs.slots = stubs_base + stub_size;

    let mut stats = Stats::default();
    for &(v, w) in &sites {
        let site = guest.image_addr(v);
        let target = if insn::svc(w).is_some() {
            stats.svc += 1;
            Some(stubs.svc(site)?)
        } else if let Some(rt) = insn::mrs_tpidr_el0(w) {
            stats.tpidr_reads += 1;
            let rt = u32::from(rt);
            match tp_mode {
                TpMode::Sme => {
                    guest.set_word(v, a64::mrs_tpidr2_el0(rt));
                    None
                }
                TpMode::Stub if rt == a64::XZR => {
                    guest.set_word(v, a64::NOP);
                    None
                }
                TpMode::Stub => Some(stubs.tp_read(site, rt)?),
            }
        } else if let Some(rt) = insn::msr_tpidr_el0(w) {
            stats.tpidr_writes += 1;
            let rt = u32::from(rt);
            match tp_mode {
                TpMode::Sme => {
                    guest.set_word(v, a64::msr_tpidr2_el0(rt));
                    None
                }
                TpMode::Stub => Some(stubs.tp_write(site, rt)?),
            }
        } else {
            unreachable!()
        };
        if let Some(target) = target {
            guest.set_word(v, a64::b(site, target).ok_or(Error::OutOfRange(site))?);
        }
    }
    stats.stub_bytes = 4 * stubs.words.len() as u64;

    // The check: no instruction the image will execute reads or writes
    // tpidr_el0.
    for &(start, size) in &code {
        let mut v = start;
        while v + 4 <= start + size {
            if guest.word(v).is_some_and(a64::is_tpidr_el0_access) {
                return Err(Error::TpidrEl0Left(guest.image_addr(v)));
            }
            v += 4;
        }
    }
    if let Some(i) = stubs
        .words
        .iter()
        .position(|&w| a64::is_tpidr_el0_access(w))
    {
        return Err(Error::TpidrEl0Left(stubs_base + 4 * i as u64));
    }

    let mut segments = Vec::new();
    for (i, (l, bytes)) in guest.segments.into_iter().enumerate() {
        let vmaddr = page_down(l.vaddr) - elf_base + GUEST_OFFSET;
        segments.push(Segment {
            name: format!("__ELF{i}"),
            vmaddr,
            vmsize: page_up(l.vaddr + l.memsz) - page_down(l.vaddr),
            prot: vm_prot(l.flags),
            data: bytes,
        });
    }
    segments.push(Segment {
        name: "__ANZU_STUBS".into(),
        vmaddr: stubs_base,
        vmsize: stub_size,
        prot: prot::READ | prot::EXECUTE,
        data: stubs.words.iter().flat_map(|w| w.to_le_bytes()).collect(),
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
        elf_end,
        entry: header.e_entry(endian),
        phdr: phdr.unwrap_or(0),
        phnum: header.e_phnum(endian),
        phent: header.e_phentsize(endian),
        slots: stubs.slots,
    };
    let image = anzu_image::write(&info, &segments).map_err(Error::Image)?;
    Ok(Translation { image, info, stats })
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
                stub_bytes: 4 * (6 + 7 + 7)
            }
        );
        let image = anzu_image::read(&t.image).unwrap();
        assert_eq!(image.info, t.info);
        assert_eq!(t.info.entry, BASE + CODE_AT);
        assert_eq!(t.info.phdr, BASE + 0x40);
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
}

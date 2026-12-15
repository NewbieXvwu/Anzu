// SPDX-License-Identifier: GPL-3.0-or-later
//! The image format between Anzu's translator and its runtime: an arm64
//! `MH_BUNDLE` whose segments hold a translated ELF file at its own relative
//! addresses (see `docs/loader.md`).
//!
//! [`write`] lays out and serialises an image; [`read`] finds what the
//! runtime needs to map one. Host-neutral.

use object::Endianness;
use object::macho;
use object::macho::MachHeader64;
use object::read::macho::{LoadCommandVariant, MachHeader, Section as _, Segment as _};

/// The page size of guest and host alike.
pub const PAGE: u64 = 0x4000;

/// The image address of the ELF file's lowest page.
pub const GUEST_OFFSET: u64 = PAGE;

/// Name of the section in `__TEXT` that holds the [`Info`] record.
pub const INFO_SECTION: &str = "__anzu_info";

/// Byte offsets of the slots at the start of the `__ANZU_DATA` segment,
/// which the runtime fills before guest code runs.
pub mod slot {
    /// Address of the runtime's system-call entry; `svc` stubs call it.
    pub const SYSCALL_ENTRY: u64 = 0;
    /// Byte offset, from `TPIDRRO_EL0`, of the TSD slot that holds the
    /// guest thread pointer; `tpidr_el0` stubs use it.
    pub const TP_TSD_OFFSET: u64 = 8;
    /// Emulated `CTR_EL0` value.
    pub const CTR_EL0: u64 = 16;
    /// Emulated `MIDR_EL1` value.
    pub const MIDR_EL1: u64 = 24;
    /// Emulated `MPIDR_EL1` value.
    pub const MPIDR_EL1: u64 = 32;
    /// Emulated `REVIDR_EL1` value.
    pub const REVIDR_EL1: u64 = 40;
    /// Emulated `ID_AA64PFR0_EL1` value.
    pub const ID_AA64PFR0_EL1: u64 = 48;
    /// Emulated `ID_AA64PFR1_EL1` value.
    pub const ID_AA64PFR1_EL1: u64 = 56;
    /// Emulated `ID_AA64PFR2_EL1` value.
    pub const ID_AA64PFR2_EL1: u64 = 64;
    /// Emulated `ID_AA64ZFR0_EL1` value.
    pub const ID_AA64ZFR0_EL1: u64 = 72;
    /// Emulated `ID_AA64SMFR0_EL1` value.
    pub const ID_AA64SMFR0_EL1: u64 = 80;
    /// Emulated `ID_AA64DFR0_EL1` value.
    pub const ID_AA64DFR0_EL1: u64 = 88;
    /// Emulated `ID_AA64DFR1_EL1` value.
    pub const ID_AA64DFR1_EL1: u64 = 96;
    /// Emulated `ID_AA64ISAR0_EL1` value.
    pub const ID_AA64ISAR0_EL1: u64 = 104;
    /// Emulated `ID_AA64ISAR1_EL1` value.
    pub const ID_AA64ISAR1_EL1: u64 = 112;
    /// Emulated `ID_AA64ISAR2_EL1` value.
    pub const ID_AA64ISAR2_EL1: u64 = 120;
    /// Emulated `ID_AA64MMFR0_EL1` value.
    pub const ID_AA64MMFR0_EL1: u64 = 128;
    /// Emulated `ID_AA64MMFR1_EL1` value.
    pub const ID_AA64MMFR1_EL1: u64 = 136;
    /// Emulated `ID_AA64MMFR2_EL1` value.
    pub const ID_AA64MMFR2_EL1: u64 = 144;
    /// Number of 64-bit slots.
    pub const COUNT: usize = 19;
    /// Bytes the slots take.
    pub const SIZE: u64 = (COUNT as u64) * 8;
}

/// How `tpidr_el0` accesses were rewritten ([thread pointer] design).
///
/// [thread pointer]: https://github.com/ProjectAnzu/Anzu/blob/main/docs/thread-pointer.md
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TpMode {
    /// Branches to stubs that keep the guest thread pointer in a TSD slot.
    Stub,
    /// The same access to `tpidr2_el0`; needs SME.
    Sme,
}

impl TpMode {
    fn to_u32(self) -> u32 {
        match self {
            TpMode::Stub => 0,
            TpMode::Sme => 1,
        }
    }

    fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(TpMode::Stub),
            1 => Some(TpMode::Sme),
            _ => None,
        }
    }
}

/// What the runtime needs to know about the translated ELF file. Addresses
/// marked "ELF" are the file's own virtual addresses; the image address of
/// ELF address `v` is `v - elf_base + GUEST_OFFSET`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    pub tp_mode: TpMode,
    /// `ET_EXEC` (2) or `ET_DYN` (3).
    pub elf_type: u16,
    /// ELF address of the lowest load page.
    pub elf_base: u64,
    /// One past the highest ELF address any load segment covers, rounded
    /// up to a page.
    pub elf_end: u64,
    /// ELF entry point.
    pub entry: u64,
    /// ELF address of the program headers in memory, or 0.
    pub phdr: u64,
    pub phnum: u16,
    pub phent: u16,
    /// Image address of the slots.
    pub slots: u64,
}

const INFO_MAGIC: &[u8; 8] = b"ANZUIMG\0";
const INFO_VERSION: u32 = 2;
const INFO_SIZE: usize = 72;

impl Info {
    fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(INFO_SIZE);
        b.extend_from_slice(INFO_MAGIC);
        b.extend_from_slice(&INFO_VERSION.to_le_bytes());
        b.extend_from_slice(&self.tp_mode.to_u32().to_le_bytes());
        b.extend_from_slice(&self.elf_type.to_le_bytes());
        b.extend_from_slice(&self.phnum.to_le_bytes());
        b.extend_from_slice(&self.phent.to_le_bytes());
        b.extend_from_slice(&[0; 2]);
        for v in [
            self.elf_base,
            self.elf_end,
            self.entry,
            self.phdr,
            self.slots,
        ] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.resize(INFO_SIZE, 0);
        b
    }

    fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() < INFO_SIZE || &b[..8] != INFO_MAGIC {
            return Err(Error::Format("no Anzu info record"));
        }
        let u16_at = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
        let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
        if u32_at(8) != INFO_VERSION {
            return Err(Error::Format("unsupported Anzu image version"));
        }
        Ok(Info {
            tp_mode: TpMode::from_u32(u32_at(12)).ok_or(Error::Format("unknown tp mode"))?,
            elf_type: u16_at(16),
            phnum: u16_at(18),
            phent: u16_at(20),
            elf_base: u64_at(24),
            elf_end: u64_at(32),
            entry: u64_at(40),
            phdr: u64_at(48),
            slots: u64_at(56),
        })
    }

    /// Image address of ELF address `v`.
    pub fn image_addr(&self, v: u64) -> u64 {
        v - self.elf_base + GUEST_OFFSET
    }
}

/// `VM_PROT_*` bits, as Mach-O segments and `mmap` use them.
pub mod prot {
    pub const READ: u32 = 1;
    pub const WRITE: u32 = 2;
    pub const EXECUTE: u32 = 4;
}

/// A segment to write. `data` may be shorter than `vmsize`; the rest of the
/// segment is zero.
#[derive(Clone, Debug)]
pub struct Segment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub prot: u32,
    pub data: Vec<u8>,
}

/// Why an image could not be written or read.
#[derive(Debug)]
pub enum Error {
    Format(&'static str),
    Parse(object::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format(m) => f.write_str(m),
            Error::Parse(e) => write!(f, "not a readable Mach-O file: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<object::Error> for Error {
    fn from(e: object::Error) -> Self {
        Error::Parse(e)
    }
}

fn page_up(v: u64) -> u64 {
    v.div_ceil(PAGE) * PAGE
}

fn name16(name: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n[..name.len()].copy_from_slice(name.as_bytes());
    n
}

struct Out(Vec<u8>);

impl Out {
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
}

#[allow(clippy::too_many_arguments)]
fn segment_command(
    o: &mut Out,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    prot: u32,
    sections: &[(&str, u64, u64, u32)],
) {
    o.u32(macho::LC_SEGMENT_64.0);
    o.u32(72 + 80 * sections.len() as u32);
    o.bytes(&name16(name));
    o.u64(vmaddr);
    o.u64(vmsize);
    o.u64(fileoff);
    o.u64(filesize);
    o.u32(prot); // maxprot
    o.u32(prot); // initprot
    o.u32(sections.len() as u32);
    o.u32(0);
    for &(sect, addr, size, offset) in sections {
        o.bytes(&name16(sect));
        o.bytes(&name16(name));
        o.u64(addr);
        o.u64(size);
        o.u32(offset);
        o.u32(3); // 2^3 alignment
        o.u32(0);
        o.u32(0);
        o.u32(0); // S_REGULAR
        o.u32(0);
        o.u32(0);
        o.u32(0);
    }
}

/// Serialises an image. `segments` are in address order, start at or above
/// [`GUEST_OFFSET`] and are page-aligned. The file is unsigned; `codesign`
/// adds the signature to `__LINKEDIT`.
pub fn write(info: &Info, segments: &[Segment]) -> Result<Vec<u8>, Error> {
    let mut prev_end = GUEST_OFFSET;
    for s in segments {
        if s.vmaddr % PAGE != 0 || s.vmaddr < prev_end || s.name.len() > 16 {
            return Err(Error::Format("segments overlap, are unaligned or misnamed"));
        }
        if s.data.len() as u64 > s.vmsize {
            return Err(Error::Format("segment data exceeds its size"));
        }
        prev_end = s.vmaddr + page_up(s.vmsize);
    }

    // Load commands: __TEXT (one section), each segment, __LINKEDIT,
    // LC_SYMTAB, LC_DYSYMTAB, LC_BUILD_VERSION, LC_UUID.
    let ncmds = segments.len() as u32 + 6;
    let sizeofcmds = (72 + 80) + 72 * (segments.len() as u32 + 1) + 24 + 80 + 24 + 24;
    // The record sits at the end of the header page: codesign inserts
    // LC_CODE_SIGNATURE into the free space right after the load commands.
    let info_off = GUEST_OFFSET - INFO_SIZE as u64;
    if 32 + sizeofcmds as u64 + 256 > info_off {
        return Err(Error::Format("too many segments"));
    }

    // File layout: each segment's data at its own page-aligned offset.
    let mut fileoff = GUEST_OFFSET;
    let mut placed = Vec::new();
    for s in segments {
        let filesize = page_up(s.data.len() as u64);
        placed.push((fileoff, filesize));
        fileoff += filesize;
    }
    let linkedit_off = fileoff;
    // An empty symbol table: the string table holds just " \0" as ld64
    // writes it.
    let strsize = 8u64;
    let linkedit_vm = prev_end;

    let mut o = Out(Vec::with_capacity(GUEST_OFFSET as usize));
    o.u32(macho::MH_MAGIC_64);
    o.u32(macho::CPU_TYPE_ARM64.0);
    o.u32(macho::CPU_SUBTYPE_ARM64_ALL.0);
    o.u32(macho::MH_BUNDLE.0);
    o.u32(ncmds);
    o.u32(sizeofcmds);
    o.u32(macho::MH_NOUNDEFS.0);
    o.u32(0);
    segment_command(
        &mut o,
        "__TEXT",
        0,
        GUEST_OFFSET,
        0,
        GUEST_OFFSET,
        prot::READ,
        &[(INFO_SECTION, info_off, INFO_SIZE as u64, info_off as u32)],
    );
    for (s, &(off, size)) in segments.iter().zip(&placed) {
        segment_command(
            &mut o,
            &s.name,
            s.vmaddr,
            page_up(s.vmsize),
            if size == 0 { 0 } else { off },
            size,
            s.prot,
            &[],
        );
    }
    segment_command(
        &mut o,
        "__LINKEDIT",
        linkedit_vm,
        PAGE,
        linkedit_off,
        strsize,
        prot::READ,
        &[],
    );
    o.u32(macho::LC_SYMTAB.0);
    o.u32(24);
    o.u32(linkedit_off as u32); // symoff
    o.u32(0); // nsyms
    o.u32(linkedit_off as u32); // stroff
    o.u32(strsize as u32);
    o.u32(macho::LC_DYSYMTAB.0);
    o.u32(80);
    o.bytes(&[0; 72]);
    o.u32(macho::LC_BUILD_VERSION.0);
    o.u32(24);
    o.u32(macho::PLATFORM_MACOS.0);
    o.u32(14 << 16); // minos 14.0
    o.u32(14 << 16); // sdk 14.0
    o.u32(0); // ntools
    o.u32(macho::LC_UUID.0);
    o.u32(24);
    o.bytes(&uuid(info, segments));
    debug_assert_eq!(o.0.len(), 32 + sizeofcmds as usize);

    let mut file = o.0;
    file.resize(info_off as usize, 0);
    file.extend_from_slice(&info.to_bytes());
    file.resize(GUEST_OFFSET as usize, 0);
    for (s, &(off, size)) in segments.iter().zip(&placed) {
        debug_assert_eq!(file.len() as u64, off);
        file.extend_from_slice(&s.data);
        file.resize((off + size) as usize, 0);
    }
    file.extend_from_slice(b" \0\0\0\0\0\0\0");
    Ok(file)
}

/// A content-derived UUID, so the same input always gives the same image.
fn uuid(info: &Info, segments: &[Segment]) -> [u8; 16] {
    // FNV-1a over the inputs, twice with different seeds.
    let mut h = [0xcbf2_9ce4_8422_2325u64, 0x6c62_272e_07bb_0142u64];
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            for x in &mut h {
                *x = (*x ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
            }
        }
    };
    feed(&info.to_bytes());
    for s in segments {
        feed(s.name.as_bytes());
        feed(&s.vmaddr.to_le_bytes());
        feed(&s.data);
    }
    let mut u = [0u8; 16];
    u[..8].copy_from_slice(&h[0].to_le_bytes());
    u[8..].copy_from_slice(&h[1].to_le_bytes());
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    u
}

/// A segment of an image as the runtime maps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedSegment {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub prot: u32,
}

/// What [`read`] finds in an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub info: Info,
    /// The guest, stub and data segments, without `__TEXT` and `__LINKEDIT`.
    pub segments: Vec<MappedSegment>,
    /// File offset and size of the embedded code signature, if any.
    pub code_signature: Option<(u32, u32)>,
}

/// A program header of the ELF file the image stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

/// `PT_LOAD` and `PT_INTERP`.
pub const PT_LOAD: u32 = 1;
pub const PT_INTERP: u32 = 3;

impl Image {
    /// The file bytes `data` holds for ELF addresses `v..v + len`, if one
    /// segment's file contents cover them.
    pub fn bytes_at<'a>(&self, data: &'a [u8], v: u64, len: u64) -> Option<&'a [u8]> {
        let a = v.checked_sub(self.info.elf_base)? + GUEST_OFFSET;
        let s = self
            .segments
            .iter()
            .find(|s| s.vmaddr <= a && a + len <= s.vmaddr + s.filesize)?;
        let start = (s.fileoff + a - s.vmaddr) as usize;
        data.get(start..start + len as usize)
    }

    /// The ELF file's program headers, read from where the image maps them.
    pub fn program_headers(&self, data: &[u8]) -> Option<Vec<ProgramHeader>> {
        let i = &self.info;
        if i.phdr == 0 || i.phent != 56 {
            return None;
        }
        let table = self.bytes_at(data, i.phdr, u64::from(i.phnum) * 56)?;
        let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u64_at = |b: &[u8], o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Some(
            table
                .as_chunks::<56>()
                .0
                .iter()
                .map(|b| ProgramHeader {
                    p_type: u32_at(b, 0),
                    p_flags: u32_at(b, 4),
                    p_offset: u64_at(b, 8),
                    p_vaddr: u64_at(b, 16),
                    p_filesz: u64_at(b, 32),
                    p_memsz: u64_at(b, 40),
                })
                .collect(),
        )
    }

    /// The program interpreter (`PT_INTERP`), if the program names one.
    pub fn interpreter(&self, data: &[u8]) -> Option<String> {
        let ph = self
            .program_headers(data)?
            .into_iter()
            .find(|p| p.p_type == PT_INTERP)?;
        let b = self.bytes_at(data, ph.p_vaddr, ph.p_filesz)?;
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        Some(String::from_utf8_lossy(&b[..end]).into_owned())
    }
}

/// Reads an image's layout from its file contents (the header page is
/// enough when no signature is needed).
pub fn read(data: &[u8]) -> Result<Image, Error> {
    let header = MachHeader64::<Endianness>::parse(data, 0)?;
    let endian = header.endian()?;
    if header.cputype(endian) != macho::CPU_TYPE_ARM64
        || header.filetype(endian) != macho::MH_BUNDLE
    {
        return Err(Error::Format("not an arm64 Anzu bundle"));
    }
    let mut info = None;
    let mut segments = Vec::new();
    let mut code_signature = None;
    let mut commands = header.load_commands(endian, data, 0)?;
    while let Some(cmd) = commands.next()? {
        match cmd.variant()? {
            LoadCommandVariant::Segment64(seg, section_data) => {
                let name = String::from_utf8_lossy(seg.name()).into_owned();
                if name == "__TEXT" {
                    for s in seg.sections(endian, section_data)? {
                        if s.name() == INFO_SECTION.as_bytes() {
                            let off = s.offset.get(endian) as usize;
                            let bytes = data
                                .get(off..off + INFO_SIZE)
                                .ok_or(Error::Format("info record past end of file"))?;
                            info = Some(Info::from_bytes(bytes)?);
                        }
                    }
                } else if name != "__LINKEDIT" {
                    segments.push(MappedSegment {
                        name,
                        vmaddr: seg.vmaddr.get(endian),
                        vmsize: seg.vmsize.get(endian),
                        fileoff: seg.fileoff.get(endian),
                        filesize: seg.filesize.get(endian),
                        prot: seg.initprot.get(endian).0,
                    });
                }
            }
            LoadCommandVariant::LinkeditData(l)
                if l.cmd.get(endian) == macho::LC_CODE_SIGNATURE =>
            {
                code_signature = Some((l.dataoff.get(endian), l.datasize.get(endian)));
            }
            _ => {}
        }
    }
    Ok(Image {
        info: info.ok_or(Error::Format("no Anzu info record"))?,
        segments,
        code_signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_info() -> Info {
        Info {
            tp_mode: TpMode::Stub,
            elf_type: 2,
            elf_base: 0x60_0000_0000,
            elf_end: 0x60_0000_8000,
            entry: 0x60_0000_4010,
            phdr: 0x60_0000_0040,
            phnum: 4,
            phent: 56,
            slots: 0x10000,
        }
    }

    #[test]
    fn round_trips() {
        let info = sample_info();
        let segs = vec![
            Segment {
                name: "__ELF0".into(),
                vmaddr: 0x4000,
                vmsize: 0x4000,
                prot: prot::READ | prot::EXECUTE,
                data: vec![0xaa; 100],
            },
            Segment {
                name: "__ELF1".into(),
                vmaddr: 0x8000,
                vmsize: 0x5000,
                prot: prot::READ | prot::WRITE,
                data: vec![0xbb; 0x4001],
            },
            Segment {
                name: "__ANZU_DATA".into(),
                vmaddr: 0x10000,
                vmsize: 0x4000,
                prot: prot::READ | prot::WRITE,
                data: vec![],
            },
        ];
        let file = write(&info, &segs).unwrap();
        assert_eq!(file.len() as u64 % 8, 0);
        let image = read(&file).unwrap();
        assert_eq!(image.info, info);
        assert_eq!(image.code_signature, None);

        // codesign writes LC_CODE_SIGNATURE right after the load commands.
        let mut signed = file.clone();
        let end = 32 + u32::from_le_bytes(signed[20..24].try_into().unwrap()) as usize;
        signed[end..end + 16].fill(0x5a);
        assert_eq!(read(&signed).unwrap().info, info);
        let names: Vec<_> = image.segments.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["__ELF0", "__ELF1", "__ANZU_DATA"]);
        let s1 = &image.segments[1];
        assert_eq!((s1.vmaddr, s1.vmsize), (0x8000, 0x8000));
        assert_eq!((s1.fileoff, s1.filesize), (0x8000, 0x8000));
        assert_eq!(file[s1.fileoff as usize], 0xbb);
        assert_eq!(file[(s1.fileoff + 0x4001) as usize], 0);
        assert_eq!(image.segments[2].filesize, 0);
        // object's own reader accepts the file too.
        let parsed = object::read::File::parse(&*file).unwrap();
        assert_eq!(
            object::Object::architecture(&parsed),
            object::Architecture::Aarch64
        );
    }

    #[test]
    fn rejects_overlap() {
        let seg = |vmaddr| Segment {
            name: "__X".into(),
            vmaddr,
            vmsize: 0x8000,
            prot: prot::READ,
            data: vec![],
        };
        assert!(write(&sample_info(), &[seg(0x4000), seg(0x8000)]).is_err());
    }
}

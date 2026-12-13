// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads Android arm64 ELF files and finds what the loader has to rewrite
//! before the code can run as a signed Mach-O image on an Apple host:
//! `svc` sites, `tpidr_el0` accesses and uses of `x18`. It also checks that
//! the load segments fit a 16 KiB page, so guest addresses can equal host
//! addresses.

pub mod insn;

use object::elf;
use object::read::elf::{Dyn, ElfFile64, FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSection, SectionFlags, SectionKind};

/// Why a file could not be inspected.
#[derive(Debug)]
pub enum Error {
    /// Not an ELF file, or a malformed one.
    Parse(object::Error),
    /// An ELF file for another machine or class.
    NotArm64,
    /// A load segment extends past the end of the file.
    Truncated,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Parse(e) => write!(f, "not a readable ELF file: {e}"),
            Error::NotArm64 => f.write_str("not a 64-bit little-endian arm64 ELF file"),
            Error::Truncated => f.write_str("a load segment extends past the end of the file"),
        }
    }
}

impl std::error::Error for Error {}

impl From<object::Error> for Error {
    fn from(e: object::Error) -> Self {
        Error::Parse(e)
    }
}

/// One `PT_LOAD` program header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadSegment {
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub align: u64,
    /// `PF_R | PF_W | PF_X` bits.
    pub flags: u32,
}

impl LoadSegment {
    pub fn executable(&self) -> bool {
        self.flags & elf::PF_X.0 != 0
    }

    pub fn writable(&self) -> bool {
        self.flags & elf::PF_W.0 != 0
    }

    /// Whether a loader using `page`-sized pages can map this segment
    /// straight from the file at its own address.
    pub fn fits_page(&self, page: u64) -> bool {
        self.align >= page && self.vaddr % page == self.offset % page
    }
}

/// How the program gets linked when it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Linkage {
    /// `ET_EXEC` with no interpreter.
    Static,
    /// `ET_DYN` with no interpreter that is meant to run, such as `linker64`.
    StaticPie,
    /// An executable that names its dynamic linker.
    Dynamic { interpreter: String },
    /// A shared library.
    SharedObject,
    /// A relocatable object (`ET_REL`), such as a kernel module.
    Relocatable,
}

/// A `svc` instruction and, when the code in front of it says, the syscall
/// it makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyscallSite {
    pub vaddr: u64,
    pub imm: u16,
    pub number: Option<u32>,
}

/// What a scan of executable segments found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeScan {
    pub instructions: u64,
    pub syscalls: Vec<SyscallSite>,
    pub tpidr_el0_reads: u64,
    pub tpidr_el0_writes: u64,
    /// ShadowCallStack prologues and epilogues, which keep return
    /// addresses in memory that `x18` points to.
    pub scs_sites: u64,
}

/// Everything [`inspect`] learns about one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfReport {
    pub linkage: Linkage,
    pub loads: Vec<LoadSegment>,
    pub has_tls: bool,
    pub code: CodeScan,
}

impl ElfReport {
    /// The smallest `p_align` among the load segments.
    pub fn min_load_align(&self) -> Option<u64> {
        self.loads.iter().map(|s| s.align).min()
    }

    /// Whether every load segment fits a `page`-sized page.
    pub fn fits_page(&self, page: u64) -> bool {
        self.loads.iter().all(|s| s.fits_page(page))
    }

    /// Whether any load segment is both writable and executable.
    pub fn has_wx_segment(&self) -> bool {
        self.loads.iter().any(|s| s.writable() && s.executable())
    }
}

/// How far back from a `svc` to look for the instruction that sets `x8`.
const SYSCALL_LOOKBACK: usize = 16;

/// Inspects an arm64 ELF file held in memory.
pub fn inspect(data: &[u8]) -> Result<ElfReport, Error> {
    let file = ElfFile64::<Endianness>::parse(data)?;
    let header = file.elf_header();
    let endian = file.endian();
    if header.e_machine(endian) != elf::EM_AARCH64 || !file.is_little_endian() {
        return Err(Error::NotArm64);
    }

    let mut interpreter = None;
    let mut has_dynamic = false;
    let mut pie = false;
    let mut has_tls = false;
    let mut loads = Vec::new();
    let mut exec_segments = Vec::new();
    for ph in file.elf_program_headers() {
        match ph.p_type(endian) {
            elf::PT_LOAD => {
                let seg = LoadSegment {
                    offset: ph.p_offset(endian),
                    vaddr: ph.p_vaddr(endian),
                    filesz: ph.p_filesz(endian),
                    memsz: ph.p_memsz(endian),
                    align: ph.p_align(endian),
                    flags: ph.p_flags(endian).0,
                };
                if seg.executable() {
                    exec_segments.push(ph.data(endian, data).map_err(|()| Error::Truncated)?);
                }
                loads.push(seg);
            }
            elf::PT_INTERP => {
                let path = ph.interpreter(endian, data)?.unwrap_or_default();
                interpreter = Some(String::from_utf8_lossy(path).into_owned());
            }
            elf::PT_DYNAMIC => {
                has_dynamic = true;
                if let Some(entries) = ph.dynamic(endian, data)? {
                    pie |= entries.iter().any(|d| {
                        d.d_tag(endian) == elf::DT_FLAGS_1 && d.d_val(endian) & elf::DF_1_PIE.0 != 0
                    });
                }
            }
            elf::PT_TLS => has_tls = true,
            _ => {}
        }
    }

    // Scan code sections when the file has section headers: an executable
    // segment can also hold read-only data, which only adds noise.
    let mut code = CodeScan::default();
    let mut scanned_sections = false;
    for section in file.sections() {
        if let SectionFlags::Elf { sh_flags, .. } = section.flags()
            && sh_flags.contains(elf::SHF_EXECINSTR)
            && section.kind() != SectionKind::UninitializedData
        {
            scan_code_into(section.data()?, section.address(), &mut code);
            scanned_sections = true;
        }
    }
    if !scanned_sections {
        for (bytes, seg) in exec_segments
            .iter()
            .zip(loads.iter().filter(|s| s.executable()))
        {
            scan_code_into(bytes, seg.vaddr, &mut code);
        }
    }

    let linkage = match (header.e_type(endian), interpreter) {
        (elf::ET_REL, _) => Linkage::Relocatable,
        (_, Some(interpreter)) => Linkage::Dynamic { interpreter },
        (elf::ET_EXEC, None) => Linkage::Static,
        // A static PIE is ET_DYN like a library. lld marks one with
        // DF_1_PIE; bionic's linker64 lacks the flag but has an entry point,
        // which Android's libraries do not.
        (_, None) if has_dynamic && !pie && header.e_entry(endian) == 0 => Linkage::SharedObject,
        (_, None) => Linkage::StaticPie,
    };

    Ok(ElfReport {
        linkage,
        loads,
        has_tls,
        code,
    })
}

/// Scans `code`, mapped at `vaddr`, for the instructions [`CodeScan`] counts.
pub fn scan_code(code: &[u8], vaddr: u64) -> CodeScan {
    let mut scan = CodeScan::default();
    scan_code_into(code, vaddr, &mut scan);
    scan
}

fn scan_code_into(code: &[u8], vaddr: u64, scan: &mut CodeScan) {
    let words: Vec<u32> = code
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&w| u32::from_le_bytes(w))
        .collect();
    scan.instructions += words.len() as u64;
    for (i, &w) in words.iter().enumerate() {
        if let Some(imm) = insn::svc(w) {
            scan.syscalls.push(SyscallSite {
                vaddr: vaddr + 4 * i as u64,
                imm,
                number: syscall_number_before(&words[..i]),
            });
        } else if insn::mrs_tpidr_el0(w).is_some() {
            scan.tpidr_el0_reads += 1;
        } else if insn::msr_tpidr_el0(w).is_some() {
            scan.tpidr_el0_writes += 1;
        }
        if w == insn::SCS_PUSH || w == insn::SCS_POP {
            scan.scs_sites += 1;
        }
    }
}

fn syscall_number_before(prior: &[u32]) -> Option<u32> {
    for &w in prior.iter().rev().take(SYSCALL_LOOKBACK) {
        if let Some(n) = insn::movz_x8(w) {
            return Some(n.into());
        }
        if insn::may_write_x8(w) {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(ws: &[u32]) -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn recovers_syscall_numbers() {
        let code = words(&[
            0xd280_0bc8, // mov x8, #94 (exit_group)
            0xd503_201f, // nop
            0xd400_0001, // svc #0
            0xaa00_03e8, // mov x8, x0
            0xd400_0001, // svc #0: number unknown
            0xd53b_d040, // mrs x0, tpidr_el0
            insn::SCS_PUSH,
        ]);
        let scan = scan_code(&code, 0x1000);
        assert_eq!(scan.instructions, 7);
        assert_eq!(
            scan.syscalls,
            vec![
                SyscallSite {
                    vaddr: 0x1008,
                    imm: 0,
                    number: Some(94)
                },
                SyscallSite {
                    vaddr: 0x1010,
                    imm: 0,
                    number: None
                },
            ]
        );
        assert_eq!(scan.tpidr_el0_reads, 1);
        assert_eq!(scan.scs_sites, 1);
    }

    /// A minimal static ET_EXEC with one RX segment, built by hand.
    fn tiny_static_exec(align: u64, code: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 0x78];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2; // ELFCLASS64
        f[5] = 1; // little-endian
        f[6] = 1; // EV_CURRENT
        let put16 =
            |f: &mut Vec<u8>, at: usize, v: u16| f[at..at + 2].copy_from_slice(&v.to_le_bytes());
        let put32 =
            |f: &mut Vec<u8>, at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let put64 =
            |f: &mut Vec<u8>, at: usize, v: u64| f[at..at + 8].copy_from_slice(&v.to_le_bytes());
        put16(&mut f, 16, elf::ET_EXEC.0);
        put16(&mut f, 18, elf::EM_AARCH64.0);
        put32(&mut f, 20, 1);
        put64(&mut f, 24, 0x40_0078); // e_entry
        put64(&mut f, 32, 0x40); // e_phoff
        put16(&mut f, 52, 0x40); // e_ehsize
        put16(&mut f, 54, 0x38); // e_phentsize
        put16(&mut f, 56, 1); // e_phnum
        let total = (f.len() + code.len()) as u64;
        put32(&mut f, 0x40, elf::PT_LOAD.0);
        put32(&mut f, 0x44, (elf::PF_R | elf::PF_X).0);
        put64(&mut f, 0x48, 0); // p_offset
        put64(&mut f, 0x50, 0x40_0000); // p_vaddr
        put64(&mut f, 0x58, 0x40_0000); // p_paddr
        put64(&mut f, 0x60, total); // p_filesz
        put64(&mut f, 0x68, total); // p_memsz
        put64(&mut f, 0x70, align);
        f.extend_from_slice(code);
        f
    }

    #[test]
    fn inspects_a_static_executable() {
        let code = words(&[0xd280_0bc8, 0xd400_0001]);
        let report = inspect(&tiny_static_exec(0x4000, &code)).unwrap();
        assert_eq!(report.linkage, Linkage::Static);
        assert_eq!(report.min_load_align(), Some(0x4000));
        assert!(report.fits_page(0x4000));
        assert!(!report.has_wx_segment());
        // The scan covers the whole RX segment, headers included; only the
        // svc at the end is a syscall.
        assert_eq!(report.code.syscalls.len(), 1);
        assert_eq!(report.code.syscalls[0].number, Some(94));
    }

    #[test]
    fn rejects_4k_alignment_for_16k_pages() {
        let report = inspect(&tiny_static_exec(0x1000, &[])).unwrap();
        assert!(report.fits_page(0x1000));
        assert!(!report.fits_page(0x4000));
    }

    #[test]
    fn rejects_non_elf() {
        assert!(matches!(inspect(b"not an elf"), Err(Error::Parse(_))));
    }
}

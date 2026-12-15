// SPDX-License-Identifier: GPL-3.0-or-later
//! File mappings for translated libraries.

use anzu_image::{MappedSegment, PAGE, ProgramHeader, prot};

/// An image segment that supplies a guest file mapping, and where the mapped
/// bytes start in the image.
pub(crate) struct Mapping<'a> {
    /// The image segment that holds the mapped bytes.
    pub(crate) seg: &'a MappedSegment,
    /// Image address of the first mapped byte.
    pub(crate) vmaddr: u64,
    /// Image file offset of the first mapped byte.
    pub(crate) fileoff: u64,
}

/// The image mapping that replaces a guest mapping of `len` bytes at guest
/// file offset `off`, if a translated segment supplies it.
///
/// As in mmap(2), a mapping covers whole file pages, so it is replaced only
/// when the whole mapping lies in the segment's file range; the image has no
/// bytes past it.
pub(crate) fn replacement(
    loads: &[(ProgramHeader, MappedSegment)],
    off: u64,
    len: u64,
    executable: bool,
) -> Option<Mapping<'_>> {
    // As in mmap(2), a data view must see the file bytes even if
    // the same file page also backs an executable PT_LOAD. Mach-O
    // code segments may have zero padding instead of the next load.
    loads.iter().find_map(|(ph, seg)| {
        let matches = if executable {
            seg.prot & prot::EXECUTE != 0
        } else {
            seg.name == "__ANZU_DATA"
        };
        if !matches {
            return None;
        }
        // The guest file range the load covers, as an image segment holds
        // it: from the first file page to the end of its image bytes.
        let start = ph.p_offset & !(PAGE - 1);
        let end = start.checked_add(seg.filesize)?;
        if off < start || off >= end || off.checked_add(len).is_none_or(|e| e > end) {
            return None;
        }
        let shift = off - start;
        Some(Mapping {
            seg,
            vmaddr: seg.vmaddr.checked_add(shift)?,
            fileoff: seg.fileoff.checked_add(shift)?,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(off: u64, name: &str, prot: u32) -> (ProgramHeader, MappedSegment) {
        (
            ProgramHeader {
                p_type: anzu_image::PT_LOAD,
                p_flags: 0,
                p_offset: off,
                p_vaddr: off,
                p_filesz: 16,
                p_memsz: 16,
            },
            MappedSegment {
                name: name.into(),
                vmaddr: 0,
                vmsize: PAGE,
                fileoff: PAGE,
                filesize: PAGE,
                prot,
            },
        )
    }

    /// A two-page load whose first file page starts at `off`.
    fn two_page(off: u64, name: &str, prot: u32) -> (ProgramHeader, MappedSegment) {
        let mut load = load(off, name, prot);
        load.0.p_filesz = 2 * PAGE;
        load.0.p_memsz = 2 * PAGE;
        load.1.filesize = 2 * PAGE;
        load.1.vmsize = 2 * PAGE;
        load
    }

    #[test]
    fn shared_file_page_keeps_dynamic_data_and_selects_signed_code() {
        // libopenjdkjvm.so: RX and both RW loads start on file page 1.
        let rx = load(0x43c0, "__ELF1", prot::READ | prot::EXECUTE);
        let rw = load(0x7ab0, "__ELF2", prot::READ | prot::WRITE);
        let bss = load(0x7fe0, "__ELF3", prot::READ | prot::WRITE);
        for loads in [[rx.clone(), rw.clone(), bss.clone()], [rw, bss, rx]] {
            assert!(replacement(&loads, PAGE, PAGE, false).is_none());
            let m = replacement(&loads, PAGE, PAGE, true).unwrap();
            assert_eq!(m.seg.name, "__ELF1");
            assert_eq!(m.fileoff, m.seg.fileoff);
            assert_eq!(m.vmaddr, m.seg.vmaddr);
        }
    }

    #[test]
    fn slot_page_is_only_for_data() {
        let loads = [load(PAGE, "__ANZU_DATA", prot::READ | prot::WRITE)];
        let m = replacement(&loads, PAGE, PAGE, false).unwrap();
        assert_eq!(m.seg.name, "__ANZU_DATA");
        assert_eq!(m.fileoff, m.seg.fileoff);
        assert_eq!(m.vmaddr, m.seg.vmaddr);
        assert!(replacement(&loads, PAGE, PAGE, true).is_none());
        assert!(replacement(&loads, 0, PAGE, false).is_none());
    }

    #[test]
    fn audit_interior() {
        let loads = [two_page(PAGE, "__ELF1", prot::READ | prot::EXECUTE)];

        // First and second pages of the two-page RX load.
        let first = replacement(&loads, PAGE, PAGE, true).unwrap();
        assert_eq!(first.seg.name, "__ELF1");
        assert_eq!(first.fileoff, first.seg.fileoff);
        assert_eq!(first.vmaddr, first.seg.vmaddr);
        let second = replacement(&loads, 2 * PAGE, PAGE, true).unwrap();
        assert_eq!(second.seg.name, "__ELF1");
        assert_eq!(second.fileoff, second.seg.fileoff + PAGE);
        assert_eq!(second.vmaddr, second.seg.vmaddr + PAGE);

        // An offset at the end of the load is past its file range.
        assert!(replacement(&loads, 3 * PAGE, PAGE, true).is_none());
        // A mapping that reaches past the load's last page is not replaced:
        // the image has no bytes for the page after it.
        assert!(replacement(&loads, 2 * PAGE, 2 * PAGE, true).is_none());
        assert!(replacement(&loads, PAGE, 3 * PAGE, true).is_none());
        // A data view of the same pages does not select the signed code.
        assert!(replacement(&loads, PAGE, PAGE, false).is_none());
        assert!(replacement(&loads, 2 * PAGE, PAGE, false).is_none());
    }

    #[test]
    fn data_segment_interior_offsets_advance() {
        let loads = [two_page(PAGE, "__ANZU_DATA", prot::READ | prot::WRITE)];
        let second = replacement(&loads, 2 * PAGE, PAGE, false).unwrap();
        assert_eq!(second.seg.name, "__ANZU_DATA");
        assert_eq!(second.fileoff, second.seg.fileoff + PAGE);
        assert_eq!(second.vmaddr, second.seg.vmaddr + PAGE);
        assert!(replacement(&loads, 2 * PAGE, 2 * PAGE, false).is_none());
        assert!(replacement(&loads, 2 * PAGE, PAGE, true).is_none());
    }
}

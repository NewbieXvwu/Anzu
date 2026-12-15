// SPDX-License-Identifier: GPL-3.0-or-later
//! File mappings for translated libraries.

use anzu_image::{MappedSegment, PAGE, ProgramHeader, prot};

pub(crate) fn replacement(
    loads: &[(ProgramHeader, MappedSegment)],
    off: u64,
    executable: bool,
) -> Option<&MappedSegment> {
    // As in mmap(2), a data view must see the file bytes even if
    // the same file page also backs an executable PT_LOAD. Mach-O
    // code segments may have zero padding instead of the next load.
    loads.iter().find_map(|(ph, seg)| {
        let matches = if executable {
            seg.prot & prot::EXECUTE != 0
        } else {
            seg.name == "__ANZU_DATA"
        };
        (matches && ph.p_offset & !(PAGE - 1) == off).then_some(seg)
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

    #[test]
    fn shared_file_page_keeps_dynamic_data_and_selects_signed_code() {
        // libopenjdkjvm.so: RX and both RW loads start on file page 1.
        let rx = load(0x43c0, "__ELF1", prot::READ | prot::EXECUTE);
        let rw = load(0x7ab0, "__ELF2", prot::READ | prot::WRITE);
        let bss = load(0x7fe0, "__ELF3", prot::READ | prot::WRITE);
        for loads in [[rx.clone(), rw.clone(), bss.clone()], [rw, bss, rx]] {
            assert_eq!(replacement(&loads, PAGE, false), None);
            assert_eq!(replacement(&loads, PAGE, true).unwrap().name, "__ELF1");
        }
    }

    #[test]
    fn slot_page_is_only_for_data() {
        let loads = [load(PAGE, "__ANZU_DATA", prot::READ | prot::WRITE)];
        assert!(replacement(&loads, PAGE, false).is_some());
        assert!(replacement(&loads, PAGE, true).is_none());
        assert!(replacement(&loads, 0, false).is_none());
    }
}

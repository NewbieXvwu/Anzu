// SPDX-License-Identifier: GPL-3.0-or-later
//! File mappings for translated libraries.

use anzu_image::{MappedSegment, PAGE, ProgramHeader, prot};

pub(crate) fn replacement(
    loads: &[(ProgramHeader, MappedSegment)],
    off: u64,
    executable: bool,
    shared: bool,
) -> Option<&MappedSegment> {
    // As in mmap(2), a data view must see the file bytes even if
    // the same file page also backs an executable PT_LOAD. Mach-O
    // code segments may have zero padding instead of the next load.
    // The slot segment is the runtime's private page, not file data:
    // only a private non-executable view gets the loader's slots. A
    // shared view, writable or not, is an ordinary file mapping.
    loads.iter().find_map(|(ph, seg)| {
        let matches = if executable {
            seg.prot & prot::EXECUTE != 0
        } else {
            !shared && seg.name == "__ANZU_DATA"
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
            for shared in [true, false] {
                assert_eq!(replacement(&loads, PAGE, false, shared), None);
                assert_eq!(
                    replacement(&loads, PAGE, true, shared).unwrap().name,
                    "__ELF1"
                );
            }
        }
    }

    #[test]
    fn slot_page_is_only_a_private_data_view() {
        let loads = [load(PAGE, "__ANZU_DATA", prot::READ | prot::WRITE)];
        assert!(replacement(&loads, PAGE, false, false).is_some());
        // A shared view is a file mapping: it must not get slot setup,
        // which adds write access and writes into the shared backing.
        assert!(replacement(&loads, PAGE, false, true).is_none());
        assert!(replacement(&loads, PAGE, true, false).is_none());
        assert!(replacement(&loads, PAGE, true, true).is_none());
        assert!(replacement(&loads, 0, false, false).is_none());
    }
}

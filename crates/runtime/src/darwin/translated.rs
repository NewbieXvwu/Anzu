// SPDX-License-Identifier: GPL-3.0-or-later
//! Translated libraries: when the guest maps the code of a file that was
//! translated ahead of time, the runtime maps the signed image's code in its
//! place, and fills the slots of the file's slot segment.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anzu_image::{Image, MappedSegment, PAGE, PT_LOAD, ProgramHeader, prot, slot};

/// The output directory of `anzu translate --tree`.
static DIR: OnceLock<PathBuf> = OnceLock::new();
/// What every slot segment holds: syscall entry, TSD offset, and emulated
/// system-register values (`CTR_EL0`, `MIDR_EL1`, `ID_AA64*`).
static SLOTS: OnceLock<[u64; slot::COUNT]> = OnceLock::new();
/// Translated files by guest path; `None` for files with no image.
static LIBS: Mutex<Option<HashMap<String, Option<Arc<Lib>>>>> = Mutex::new(None);

/// An image whose code signature is registered.
pub struct Opened {
    pub file: File,
    pub data: Vec<u8>,
    pub image: Image,
}

/// `fcntl` command that registers a code signature embedded in the file.
const F_ADDFILESIGS_RETURN: libc::c_int = 97;

/// `fsignatures_t` from `<sys/fcntl.h>`.
#[repr(C)]
struct FSignatures {
    fs_file_start: libc::off_t,
    fs_blob_start: *mut libc::c_void,
    fs_blob_size: libc::size_t,
}

/// Opens the image at `path` and registers its code signature, so its code
/// segments can be mapped executable.
pub fn open(path: &Path) -> Result<Opened, String> {
    let shown = path.display();
    let file = File::open(path).map_err(|e| format!("{shown}: {e}"))?;
    let data = std::fs::read(path).map_err(|e| format!("{shown}: {e}"))?;
    let image = anzu_image::read(&data).map_err(|e| format!("{shown}: {e}"))?;
    let (sig_off, sig_size) = image
        .code_signature
        .ok_or_else(|| format!("{shown}: not signed (run codesign -s - on it)"))?;
    let mut sigs = FSignatures {
        fs_file_start: 0,
        fs_blob_start: sig_off as usize as *mut libc::c_void,
        fs_blob_size: sig_size as usize,
    };
    // SAFETY: sigs is a valid fsignatures_t for this descriptor.
    if unsafe { libc::fcntl(file.as_raw_fd(), F_ADDFILESIGS_RETURN, &mut sigs) } == -1 {
        return Err(format!(
            "{shown}: registering the code signature: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Opened { file, data, image })
}

/// Turns translated libraries on: their images live in `dir/image`.
/// Whether a translated tree is in use.
pub(super) fn is_set() -> bool {
    DIR.get().is_some()
}

pub fn set_dir(dir: &Path) {
    let _ = DIR.set(dir.to_owned());
}

/// Sets what every slot segment gets.
pub fn set_slots(slots: [u64; slot::COUNT]) {
    let _ = SLOTS.set(slots);
}

/// The TSD key that holds the guest thread pointer on the stub path.
pub fn tp_key() -> libc::pthread_key_t {
    (SLOTS.get().expect("slot values set")[1] / 8) as libc::pthread_key_t
}

/// The image translated from the file at guest path `guest`, if any.
pub fn image_path(guest: &str) -> Option<PathBuf> {
    let mut p = DIR
        .get()?
        .join("image")
        .join(guest.trim_start_matches('/'))
        .into_os_string();
    p.push(".anzu");
    let p = PathBuf::from(p);
    p.is_file().then_some(p)
}

/// Writes the slot values at host address `at`.
///
/// # Safety
/// `at` must point at a writable slot area.
pub unsafe fn fill_slots(at: u64) {
    let slots = SLOTS.get().expect("slot values set");
    // SAFETY: the caller vouches for the slot area of `slot::SIZE` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(slots.as_ptr(), at as *mut u64, slots.len());
    }
}

struct Lib {
    opened: Opened,
    /// Each load segment of the guest ELF with the image segment that
    /// holds its bytes.
    loads: Vec<(ProgramHeader, MappedSegment)>,
}

fn lib(guest: &str) -> Option<Arc<Lib>> {
    let mut g = LIBS.lock().unwrap();
    let libs = g.get_or_insert_with(HashMap::new);
    if let Some(l) = libs.get(guest) {
        return l.clone();
    }
    let l = image_path(guest).and_then(|p| match open(&p) {
        Ok(opened) => {
            let phdrs = opened.image.program_headers(&opened.data)?;
            let loads = phdrs
                .into_iter()
                .filter(|p| p.p_type == PT_LOAD)
                .zip(opened.image.segments.iter().cloned())
                .collect();
            Some(Arc::new(Lib { opened, loads }))
        }
        Err(e) => {
            eprintln!("anzu: {e}");
            None
        }
    });
    libs.insert(guest.to_owned(), l.clone());
    l
}

/// Maps `file` at `off` the way a translated file is mapped, if it is a
/// translated file and the mapping at `off` lies in one of its code or slot
/// segments. `prot` and `flags` are Darwin values. Returns the result as
/// `mmap` would.
pub(super) fn mmap(
    file: &super::files::File,
    addr: u64,
    len: u64,
    prot_: i32,
    flags: i32,
    off: u64,
) -> Option<i64> {
    DIR.get()?;
    let guest = file.path.as_deref()?;
    let fd = file.fd();
    let lib = lib(guest)?;
    let mapping = crate::segment::replacement(&lib.loads, off, len, prot_ & libc::PROT_EXEC != 0)?;
    let seg = mapping.seg;
    if seg.prot & prot::EXECUTE != 0 {
        // SAFETY: the guest owns its address space, as for any mmap.
        let p = unsafe {
            libc::mmap(
                addr as *mut libc::c_void,
                len as usize,
                prot_,
                flags & !libc::MAP_SHARED | libc::MAP_PRIVATE,
                lib.opened.file.as_raw_fd(),
                mapping.fileoff as libc::off_t,
            )
        };
        return Some(if p == libc::MAP_FAILED {
            super::syscall::errno()
        } else {
            p as i64
        });
    }
    debug_assert_eq!(seg.name, "__ANZU_DATA");
    // The slot segment: map it, then fill in the slots.
    // SAFETY: as above, then the slots are written into the fresh mapping
    // with write access granted for the moment.
    unsafe {
        let p = libc::mmap(
            addr as *mut libc::c_void,
            len as usize,
            prot_ | libc::PROT_WRITE,
            flags,
            fd,
            off as libc::off_t,
        );
        if p == libc::MAP_FAILED {
            return Some(super::syscall::errno());
        }
        // Fill the slots only when this mapping covers them: the guest file
        // offset of the slots follows from the mapping's image address.
        let mapped = len.div_ceil(PAGE) * PAGE;
        if let Some(delta) = lib.opened.image.info.slots.checked_sub(mapping.vmaddr)
            && delta <= mapped
            && slot::SIZE <= mapped - delta
        {
            fill_slots(p as u64 + delta);
        }
        if prot_ & libc::PROT_WRITE == 0 {
            libc::mprotect(p, len as usize, prot_);
        }
        Some(p as i64)
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use anzu_image::{GUEST_OFFSET, Info, PAGE, Segment, TpMode, prot};

    use super::super::files::File;
    use super::{mmap, set_dir};

    const GUEST: &str = "/system/lib64/libtest.so";

    /// A two-page RX load: the first page starts with its program headers,
    /// the second page is all 0xbb. Mapping the second page must return the
    /// signed image's second page, not its first page.
    #[test]
    fn maps_second_page_of_two_page_rx_load() {
        let dir = std::env::temp_dir().join(format!("anzu-translated-{}", std::process::id()));
        let path = dir.join("image/system/lib64/libtest.so.anzu");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let elf_base: u64 = 0x60_0000_0000;
        let mut page_one = vec![0xaa; PAGE as usize];
        // One PT_LOAD: p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz.
        let mut phdr = [0u8; 56];
        phdr[0..4].copy_from_slice(&1u32.to_le_bytes());
        phdr[8..16].copy_from_slice(&0u64.to_le_bytes());
        phdr[16..24].copy_from_slice(&elf_base.to_le_bytes());
        phdr[32..40].copy_from_slice(&(2 * PAGE).to_le_bytes());
        phdr[40..48].copy_from_slice(&(2 * PAGE).to_le_bytes());
        page_one[..56].copy_from_slice(&phdr);
        let info = Info {
            tp_mode: TpMode::Stub,
            elf_type: 3,
            elf_base,
            elf_end: elf_base + 2 * PAGE,
            entry: elf_base,
            phdr: elf_base,
            phnum: 1,
            phent: 56,
            slots: 0,
        };
        let segments = [Segment {
            name: "__ELF0".into(),
            vmaddr: GUEST_OFFSET,
            vmsize: 2 * PAGE,
            prot: prot::READ | prot::EXECUTE,
            data: [page_one, vec![0xbb; PAGE as usize]].concat(),
        }];
        let image = anzu_image::write(&info, &segments).unwrap();
        std::fs::write(&path, image).unwrap();
        let status = std::process::Command::new("codesign")
            .args(["-s", "-", "-f"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success(), "codesign failed");
        set_dir(&dir);
        let file = File::new(
            OwnedFd::from(std::fs::File::open(&path).unwrap()),
            Some(GUEST.to_owned()),
        );

        for (off, expected) in [(0, 0xaa), (PAGE, 0xbb)] {
            let p = mmap(
                &file,
                0,
                PAGE,
                libc::PROT_READ | libc::PROT_EXEC,
                libc::MAP_PRIVATE,
                off,
            )
            .expect("mapped");
            assert_ne!(p, -1);
            // SAFETY: the fresh mapping holds PAGE bytes.
            let bytes = unsafe { std::slice::from_raw_parts(p as *const u8, PAGE as usize) };
            if off == 0 {
                assert_eq!(bytes[56], expected);
            } else {
                assert!(bytes.iter().all(|&b| b == expected));
            }
            assert_eq!(bytes[PAGE as usize - 1], expected);
            // SAFETY: unmaps the mapping made above.
            unsafe { libc::munmap(p as *mut libc::c_void, PAGE as usize) };
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

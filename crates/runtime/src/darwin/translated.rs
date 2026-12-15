// SPDX-License-Identifier: GPL-3.0-or-later
//! Translated libraries: when the guest maps the code of a file that was
//! translated ahead of time, the runtime maps the signed image's code in its
//! place, and fills the slots of the file's slot segment.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anzu_image::{Image, MappedSegment, PT_LOAD, ProgramHeader, prot, slot};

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
/// translated file and `off` starts one of its code or slot segments.
/// `prot` and `flags` are Darwin values. Returns the result as `mmap` would.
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
    let lib = lib(guest)?;
    map(file.fd(), &lib, addr, len, prot_, flags, off)
}

/// The mapping half of [`mmap`], for one translated file: `lib` is its
/// image and `fd` its guest descriptor. `prot` and `flags` are Darwin values.
fn map(
    fd: libc::c_int,
    lib: &Lib,
    addr: u64,
    len: u64,
    prot_: i32,
    flags: i32,
    off: u64,
) -> Option<i64> {
    let shared = flags & libc::MAP_SHARED != 0;
    let seg = crate::segment::replacement(&lib.loads, off, prot_ & libc::PROT_EXEC != 0, shared)?;
    if seg.prot & prot::EXECUTE != 0 {
        // SAFETY: the guest owns its address space, as for any mmap.
        let p = unsafe {
            libc::mmap(
                addr as *mut libc::c_void,
                len as usize,
                prot_,
                flags & !libc::MAP_SHARED | libc::MAP_PRIVATE,
                lib.opened.file.as_raw_fd(),
                seg.fileoff as libc::off_t,
            )
        };
        return Some(if p == libc::MAP_FAILED {
            super::syscall::errno()
        } else {
            p as i64
        });
    }
    debug_assert_eq!(seg.name, "__ANZU_DATA");
    // The slot segment: the loader's private page. Map it writable just
    // long enough to fill the slots, then restore the guest's protection.
    // A failed restore unmaps the view and is the mmap call's error, as
    // when the host refuses the protection of any other mapping.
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
        let slots = p as u64 + lib.opened.image.info.slots - seg.vmaddr;
        fill_slots(slots);
        if prot_ & libc::PROT_WRITE == 0
            && let Err(errno) = restore_protection(p, len as usize, prot_)
        {
            libc::munmap(p, len as usize);
            return Some(errno);
        }
        Some(p as i64)
    }
}

/// Restores the guest's protection on the slot view mapped at `p`. Returns
/// the Linux errno when the host refuses it.
fn restore_protection(p: *mut libc::c_void, len: usize, prot_: i32) -> Result<(), i64> {
    #[cfg(test)]
    if let Some(errno) = tests::take_protect_failure() {
        return Err(errno);
    }
    // SAFETY: p and len describe the mapping made just above.
    if unsafe { libc::mprotect(p, len, prot_) } == 0 {
        Ok(())
    } else {
        Err(super::syscall::errno())
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs::OpenOptions;
    use std::sync::Once;

    use anzu_image::{Info, PAGE, PT_LOAD, Segment, TpMode};

    use super::*;

    /// File offset of the slot page in the guest ELF used by the tests.
    const SLOT_OFF: u64 = 0x8000;
    /// Image address of the slot page; the translator gives `__ANZU_DATA`
    /// the same address.
    const SLOT_VADDR: u64 = 0x8000;

    thread_local! {
        /// A one-shot failure for the next slot protection restore.
        static PROTECT_FAILURE: Cell<Option<i64>> = const { Cell::new(None) };
    }

    pub(super) fn take_protect_failure() -> Option<i64> {
        PROTECT_FAILURE.with(|f| f.take())
    }

    fn fail_next_protect(errno: i64) {
        PROTECT_FAILURE.with(|f| f.set(Some(errno)));
    }

    /// Sets the slot values once and returns what they are.
    fn expected_slots() -> [u64; slot::COUNT] {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let mut slots = [0u64; slot::COUNT];
            for (i, s) in slots.iter_mut().enumerate() {
                *s = 0x1000_0000 + i as u64;
            }
            set_slots(slots);
        });
        *SLOTS.get().expect("slot values set")
    }

    /// A translated file with one slot segment, and a guest file whose
    /// bytes at the slot page are `0xa5`.
    fn test_lib() -> (tempfile::TempDir, Lib, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let info = Info {
            tp_mode: TpMode::Stub,
            elf_type: 2,
            elf_base: 0,
            elf_end: SLOT_OFF,
            entry: 0,
            phdr: 0,
            phnum: 0,
            phent: 0,
            slots: SLOT_VADDR,
        };
        let segments = [
            Segment {
                name: "__ELF0".into(),
                vmaddr: 0x4000,
                vmsize: PAGE,
                prot: prot::READ | prot::EXECUTE,
                data: vec![0x11; 0x20],
            },
            Segment {
                name: "__ANZU_DATA".into(),
                vmaddr: SLOT_VADDR,
                vmsize: PAGE,
                prot: prot::READ | prot::WRITE,
                data: vec![0; slot::SIZE as usize],
            },
        ];
        let bytes = anzu_image::write(&info, &segments).unwrap();
        let image_path = dir.path().join("test.anzu");
        std::fs::write(&image_path, &bytes).unwrap();
        let image = anzu_image::read(&bytes).unwrap();
        let slot = image
            .segments
            .iter()
            .find(|s| s.name == "__ANZU_DATA")
            .unwrap()
            .clone();
        let loads = vec![(
            ProgramHeader {
                p_type: PT_LOAD,
                p_flags: 0,
                p_offset: SLOT_OFF,
                p_vaddr: SLOT_VADDR,
                p_filesz: slot::SIZE,
                p_memsz: slot::SIZE,
            },
            slot,
        )];
        let opened = Opened {
            file: File::open(&image_path).unwrap(),
            data: bytes,
            image,
        };
        let lib = Lib { opened, loads };
        let guest = dir.path().join("guest");
        std::fs::write(&guest, vec![0xa5u8; (SLOT_OFF + 2 * PAGE) as usize]).unwrap();
        (dir, lib, guest)
    }

    #[test]
    fn shared_slot_views_are_ordinary_file_mappings() {
        let (_dir, lib, guest) = test_lib();
        let ro = File::open(&guest).unwrap();
        let rw = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&guest)
            .unwrap();
        let before = std::fs::read(&guest).unwrap();
        for fd in [ro.as_raw_fd(), rw.as_raw_fd()] {
            for flags in [libc::MAP_SHARED, libc::MAP_SHARED | libc::MAP_PRIVATE] {
                assert_eq!(
                    map(fd, &lib, 0, PAGE, libc::PROT_READ, flags, SLOT_OFF),
                    None
                );
                assert_eq!(
                    map(
                        fd,
                        &lib,
                        0,
                        PAGE,
                        libc::PROT_READ | libc::PROT_WRITE,
                        flags,
                        SLOT_OFF
                    ),
                    None
                );
            }
        }
        // The view is declined before any mmap: the syscall layer then maps
        // the guest descriptor, so neither descriptor nor file changes here.
        assert_eq!(std::fs::read(&guest).unwrap(), before);
    }

    #[test]
    fn private_slot_views_get_the_slots_and_keep_the_file() {
        let (_dir, lib, guest) = test_lib();
        let slots = expected_slots();
        let ro = File::open(&guest).unwrap();
        let rw = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&guest)
            .unwrap();
        let before = std::fs::read(&guest).unwrap();
        for fd in [ro.as_raw_fd(), rw.as_raw_fd()] {
            let p = map(
                fd,
                &lib,
                0,
                PAGE,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                SLOT_OFF,
            )
            .expect("read-only slot view maps");
            let at = unsafe { std::slice::from_raw_parts(p as *const u64, slot::COUNT) };
            assert_eq!(at, &slots[..]);
            let w = map(
                fd,
                &lib,
                0,
                PAGE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE,
                SLOT_OFF,
            )
            .expect("writable slot view maps");
            let wm = unsafe { std::slice::from_raw_parts_mut(w as *mut u64, slot::COUNT) };
            assert_eq!(wm, &slots[..]);
            wm[0] = 0xdead_beef;
            assert_eq!(
                unsafe { libc::munmap(p as *mut libc::c_void, PAGE as usize) },
                0
            );
            assert_eq!(
                unsafe { libc::munmap(w as *mut libc::c_void, PAGE as usize) },
                0
            );
        }
        assert_eq!(std::fs::read(&guest).unwrap(), before);
    }

    #[test]
    fn failed_protect_restore_unmaps_the_slot_view() {
        let (_dir, lib, guest) = test_lib();
        let _ = expected_slots();
        let rw = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&guest)
            .unwrap();
        // Reserve a page at a known address; MAP_FIXED lets the slot view
        // replace the reservation, so no other mapping can take the address
        // first while the tests run in parallel.
        let hint = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                PAGE as usize,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(hint, libc::MAP_FAILED);
        let errno = -i64::from(libc::ENOMEM);
        fail_next_protect(errno);
        let r = map(
            rw.as_raw_fd(),
            &lib,
            hint as u64,
            PAGE,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_FIXED,
            SLOT_OFF,
        );
        assert_eq!(r, Some(errno));
        // Nothing is left at the address: mprotect reports an unmapped range.
        let m = unsafe { libc::mprotect(hint, PAGE as usize, libc::PROT_READ) };
        assert_eq!(m, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOMEM)
        );
    }
}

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
/// Runtime-global parts of every slot segment: `[SYSCALL_ENTRY, TP_TSD_OFFSET]`.
/// System-register slots vary per process with the active [`crate::cpu::CpuModel`].
static BASE_SLOTS: OnceLock<[u64; 2]> = OnceLock::new();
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

/// Sets the host-process-wide runtime slots (`SYSCALL_ENTRY` and `TP_TSD_OFFSET`).
pub fn set_base_slots(entry_fn: u64, tp_tsd_offset: u64) {
    let _ = BASE_SLOTS.set([entry_fn, tp_tsd_offset]);
}

/// The TSD key that holds the guest thread pointer on the stub path.
pub fn tp_key() -> libc::pthread_key_t {
    (BASE_SLOTS.get().expect("base slot values set")[1] / 8) as libc::pthread_key_t
}

/// Builds the full slot array from the runtime base slots and `regs`.
fn slots_for(regs: &crate::cpu::SysRegs) -> [u64; slot::COUNT] {
    let &[entry_fn, tp_tsd_offset] = BASE_SLOTS.get().expect("base slot values set");
    let mut slots = crate::cpu::sysreg_slots(regs);
    slots[(slot::SYSCALL_ENTRY / 8) as usize] = entry_fn;
    slots[(slot::TP_TSD_OFFSET / 8) as usize] = tp_tsd_offset;
    slots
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

/// Writes the slot values for `regs` at host address `at`.
///
/// # Safety
/// `at` must point at a writable slot area of `slot::SIZE` bytes.
pub unsafe fn fill_slots(at: u64, regs: &crate::cpu::SysRegs) {
    let slots = slots_for(regs);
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
    let fd = file.fd();
    let lib = lib(guest)?;
    let seg = crate::segment::replacement(&lib.loads, off, prot_ & libc::PROT_EXEC != 0)?;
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
        let slots = p as u64 + lib.opened.image.info.slots - seg.vmaddr;
        let cpu = super::cpu();
        fill_slots(slots, cpu.regs());
        if prot_ & libc::PROT_WRITE == 0 {
            libc::mprotect(p, len as usize, prot_);
        }
        Some(p as i64)
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! The Darwin backend: map a signed Anzu image, build the stack and enter
//! the program.

mod entry;
mod fs;
mod syscall;
mod vm;

use std::ffi::CString;
use std::os::fd::AsRawFd;
use std::path::Path;

use anzu_abi::auxv::*;
use anzu_image::{GUEST_OFFSET, Image, PAGE, TpMode, slot};

use crate::vfs::Root;

pub use syscall::set_strace;

/// `fcntl` command that registers a code signature embedded in the file.
const F_ADDFILESIGS_RETURN: libc::c_int = 97;

/// `fsignatures_t` from `<sys/fcntl.h>`.
#[repr(C)]
struct FSignatures {
    fs_file_start: libc::off_t,
    fs_blob_start: *mut libc::c_void,
    fs_blob_size: libc::size_t,
}

const STACK_SIZE: usize = 8 << 20;

fn os_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let name = CString::new(name).ok()?;
    let mut v = [0u8; 8];
    let mut len = v.len();
    // SAFETY: v holds len bytes.
    let r = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            v.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    match (r, len) {
        (0, 4) => Some(u32::from_le_bytes(v[..4].try_into().unwrap()).into()),
        (0, 8) => Some(u64::from_le_bytes(v)),
        _ => None,
    }
}

/// Whether this host can run `--tp sme` images: SME is reported and a read
/// of `TPIDR2_EL0` does not trap (tried in a child, so a trap costs nothing).
pub fn sme_usable() -> bool {
    if sysctl_u64("hw.optional.arm.FEAT_SME") != Some(1)
        || sysctl_u64("hw.optional.arm.sme_max_svl_b").unwrap_or(0) == 0
    {
        return false;
    }
    // SAFETY: the child only reads a register and exits.
    unsafe {
        match libc::fork() {
            0 => {
                let _v: u64;
                std::arch::asm!("mrs {}, S3_3_C13_C0_5", out(reg) _v);
                libc::_exit(0);
            }
            -1 => false,
            pid => {
                let mut status = 0;
                libc::waitpid(pid, &mut status, 0) == pid
                    && libc::WIFEXITED(status)
                    && libc::WEXITSTATUS(status) == 0
            }
        }
    }
}

/// A mapped image.
struct Loaded {
    image: Image,
    /// Host address of image address 0.
    slide: u64,
}

impl Loaded {
    /// Host address of ELF address `v`.
    fn host(&self, v: u64) -> u64 {
        self.slide + self.image.info.image_addr(v)
    }
}

fn map_image(path: &str) -> Result<Loaded, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let image = anzu_image::read(&data).map_err(|e| format!("{path}: {e}"))?;
    let (sig_off, sig_size) = image
        .code_signature
        .ok_or_else(|| format!("{path}: not signed (run codesign -s - on it)"))?;
    let mut sigs = FSignatures {
        fs_file_start: 0,
        fs_blob_start: sig_off as usize as *mut libc::c_void,
        fs_blob_size: sig_size as usize,
    };
    // SAFETY: sigs is a valid fsignatures_t for this descriptor.
    if unsafe { libc::fcntl(file.as_raw_fd(), F_ADDFILESIGS_RETURN, &mut sigs) } == -1 {
        return Err(os_error("registering the code signature"));
    }

    let span_end = image
        .segments
        .iter()
        .map(|s| s.vmaddr + s.vmsize)
        .max()
        .unwrap_or(GUEST_OFFSET);
    let span = (span_end - GUEST_OFFSET) as usize;
    let info = &image.info;
    // An ET_EXEC goes at its link addresses, anything else where the host
    // has room. Darwin's mmap treats an address as a loose hint, so a fixed
    // range is claimed with vm_allocate, which fails rather than replace.
    let base = if info.elf_type == 2 {
        let want = info.elf_base;
        let mut at: mach2::vm_types::mach_vm_address_t = want;
        // SAFETY: VM_FLAGS_FIXED without VM_FLAGS_OVERWRITE never touches an
        // existing mapping.
        let kr = unsafe {
            mach2::vm::mach_vm_allocate(
                mach2::traps::mach_task_self(),
                &mut at,
                span as u64,
                mach2::vm_statistics::VM_FLAGS_FIXED,
            )
        };
        if kr != 0 {
            return Err(format!(
                "the program needs {want:#x}..{:#x}, which the host is using \
                 (kern_return {kr}); host mappings:\n{}",
                want + span as u64,
                host_regions()
            ));
        }
        let p = at as *mut libc::c_void;
        // SAFETY: the range was just allocated; gaps between segments stay
        // inaccessible, as with the mmap reservation below.
        unsafe { libc::mprotect(p, span, libc::PROT_NONE) };
        p
    } else {
        // SAFETY: a fresh reservation, mapped over below.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                span,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(os_error("reserving the guest address range"));
        }
        p
    };
    let slide = base as u64 - GUEST_OFFSET;
    for s in &image.segments {
        let at = slide + s.vmaddr;
        let prot = s.prot as libc::c_int;
        if s.filesize > 0 {
            // SAFETY: at lies in the reservation.
            let p = unsafe {
                libc::mmap(
                    at as *mut libc::c_void,
                    s.filesize as usize,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_FIXED,
                    file.as_raw_fd(),
                    s.fileoff as libc::off_t,
                )
            };
            if p == libc::MAP_FAILED {
                return Err(os_error(&format!("mapping {}", s.name)));
            }
        }
        if s.vmsize > s.filesize {
            // SAFETY: as above.
            let p = unsafe {
                libc::mmap(
                    (at + s.filesize) as *mut libc::c_void,
                    (s.vmsize - s.filesize) as usize,
                    prot,
                    libc::MAP_PRIVATE | libc::MAP_FIXED | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                return Err(os_error(&format!("mapping {}'s zero fill", s.name)));
            }
        }
    }
    Ok(Loaded { image, slide })
}

/// The hardware capabilities to report: what every Apple arm64 CPU has,
/// minus anything Darwin traps (`CPUID`) or the guest would need the
/// kernel's help with.
fn hwcap() -> u64 {
    let mut caps = HWCAP_FP
        | HWCAP_ASIMD
        | HWCAP_AES
        | HWCAP_PMULL
        | HWCAP_SHA1
        | HWCAP_SHA2
        | HWCAP_CRC32
        | HWCAP_ATOMICS
        | HWCAP_FPHP
        | HWCAP_ASIMDHP
        | HWCAP_ASIMDRDM
        | HWCAP_JSCVT
        | HWCAP_FCMA
        | HWCAP_LRCPC
        | HWCAP_DCPOP
        | HWCAP_SHA3
        | HWCAP_ASIMDDP
        | HWCAP_SHA512
        | HWCAP_ASIMDFHM;
    let optional = [
        ("hw.optional.arm.FEAT_DIT", HWCAP_DIT),
        ("hw.optional.arm.FEAT_LSE2", HWCAP_USCAT),
        ("hw.optional.arm.FEAT_LRCPC2", HWCAP_ILRCPC),
        ("hw.optional.arm.FEAT_FlagM", HWCAP_FLAGM),
        ("hw.optional.arm.FEAT_SSBS", HWCAP_SSBS),
        ("hw.optional.arm.FEAT_SB", HWCAP_SB),
    ];
    for (name, bit) in optional {
        if sysctl_u64(name) == Some(1) {
            caps |= bit;
        }
    }
    caps
}

/// The host's mappings, one line each, for diagnosing address clashes.
fn host_regions() -> String {
    use mach2::vm_region::{
        VM_REGION_BASIC_INFO_64, VM_REGION_BASIC_INFO_COUNT_64, vm_region_basic_info_64,
    };
    let mut out = String::new();
    let mut addr: u64 = 0;
    loop {
        let mut size: u64 = 0;
        // SAFETY: a plain-data struct the kernel fills in.
        let mut info: vm_region_basic_info_64 = unsafe { std::mem::zeroed() };
        let mut count = VM_REGION_BASIC_INFO_COUNT_64;
        let mut object = 0;
        // SAFETY: every out-pointer is valid for the call.
        let kr = unsafe {
            mach2::vm::mach_vm_region(
                mach2::traps::mach_task_self(),
                &mut addr,
                &mut size,
                VM_REGION_BASIC_INFO_64,
                (&mut info as *mut vm_region_basic_info_64).cast(),
                &mut count,
                &mut object,
            )
        };
        if kr != 0 {
            break;
        }
        out.push_str(&format!(
            "  {addr:#014x}-{:#014x} prot {}/{}\n",
            addr + size,
            info.protection,
            info.max_protection
        ));
        addr += size;
    }
    out
}

/// Loads the image at `path` and runs it with `args` (the first is the
/// program's own name) and `env`, with `root` as the guest's `/` (the
/// host's own `/` when `None`). Returns only on failure.
pub fn run(
    path: &str,
    args: &[String],
    env: &[String],
    root: Option<&Path>,
) -> Result<std::convert::Infallible, String> {
    let exe = match args.first() {
        Some(a) if a.starts_with('/') => a.clone(),
        Some(a) => format!("/{a}"),
        None => String::from("/"),
    };
    fs::init(Root::new(root.unwrap_or(Path::new("/")), None), exe);
    let loaded = map_image(path)?;
    let info = loaded.image.info.clone();
    let sme = match info.tp_mode {
        TpMode::Sme if !sme_usable() => {
            return Err(format!(
                "{path} was translated with --tp sme, and this host has no usable SME"
            ));
        }
        TpMode::Sme => true,
        TpMode::Stub => false,
    };

    // The TSD slot that holds the guest thread pointer on the stub path.
    let mut key: libc::pthread_key_t = 0;
    // SAFETY: plain pthread calls.
    unsafe {
        if libc::pthread_key_create(&mut key, None) != 0 {
            return Err("no TSD key left for the thread pointer".into());
        }
        libc::pthread_setspecific(key, std::ptr::null());
    }

    let slots = loaded.slide + info.slots;
    let entry_fn = if sme {
        entry::anzu_syscall_entry_sme as *const () as u64
    } else {
        entry::anzu_syscall_entry as *const () as u64
    };
    // SAFETY: the slots lie in the writable __ANZU_DATA segment just mapped.
    unsafe {
        *((slots + slot::SYSCALL_ENTRY) as *mut u64) = entry_fn;
        *((slots + slot::TP_TSD_OFFSET) as *mut u64) = 8 * key as u64;
    }

    // SAFETY: a fresh anonymous mapping for the guest stack.
    let stack = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            STACK_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if stack == libc::MAP_FAILED {
        return Err(os_error("allocating the guest stack"));
    }
    let top = stack as u64 + STACK_SIZE as u64;

    let mut random = [0u8; 16];
    // SAFETY: random holds 16 bytes.
    unsafe { libc::arc4random_buf(random.as_mut_ptr().cast(), random.len()) };
    // SAFETY: plain id calls.
    let (uid, euid, gid, egid) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    let mut aux = vec![
        (AT_HWCAP, hwcap()),
        (AT_PAGESZ, PAGE),
        (AT_CLKTCK, 100),
        (AT_PHENT, info.phent.into()),
        (AT_PHNUM, info.phnum.into()),
        (AT_BASE, 0),
        (AT_FLAGS, 0),
        (AT_ENTRY, loaded.host(info.entry)),
        (AT_UID, uid.into()),
        (AT_EUID, euid.into()),
        (AT_GID, gid.into()),
        (AT_EGID, egid.into()),
        (AT_SECURE, 0),
        (AT_HWCAP2, 0),
        (AT_MINSIGSTKSZ, 5120),
    ];
    if info.phdr != 0 {
        aux.insert(0, (AT_PHDR, loaded.host(info.phdr)));
    }
    let args: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    let env: Vec<&[u8]> = env.iter().map(|e| e.as_bytes()).collect();
    let st = crate::stack::build(top, &args, &env, &aux, random, b"aarch64");
    // SAFETY: [sp, top) lies in the stack mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(st.bytes.as_ptr(), st.sp as *mut u8, st.bytes.len());
    }

    let entry = loaded.host(info.entry);
    // SAFETY: entry is the translated program's entry point, mapped above.
    unsafe { entry::anzu_enter(entry, st.sp, 0, sme.into()) }
}

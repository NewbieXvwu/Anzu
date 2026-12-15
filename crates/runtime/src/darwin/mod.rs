// SPDX-License-Identifier: GPL-3.0-or-later
//! The Darwin backend: map a signed Anzu image, build the stack and enter
//! the program.

mod binder;
mod entry;
mod events;
mod fault;
mod files;
mod fork;
mod fs;
mod futex;
mod ids;
mod process;
mod props;
mod propsock;
mod sched;
mod signal;
mod syscall;
mod task;
mod translated;
mod uffd;
mod vm;

use std::ffi::CString;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anzu_abi::auxv::*;
use anzu_image::{GUEST_OFFSET, Image, PAGE, TpMode, slot};

use crate::cpu::{CpuModel, DARWIN_FEATURE_SYSCTLS, Features, HostCpu};
use crate::profile::{Profile, ProfilePolicy, ProfileTable};
use crate::vfs::Root;

pub use syscall::set_strace;
pub use task::set_check_invariants;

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
    /// The program interpreter the ELF file names, if any.
    interp: Option<String>,
}

impl Loaded {
    /// Host address of ELF address `v`.
    fn host(&self, v: u64) -> u64 {
        self.slide + self.image.info.image_addr(v)
    }

    /// What the guest's addresses differ from the ELF file's by.
    fn bias(&self) -> u64 {
        self.host(self.image.info.elf_base) - self.image.info.elf_base
    }
}

/// Maps the translated image at `path`, shown to the guest as `shown`.
fn map_image(path: &Path, shown: &str) -> Result<Loaded, String> {
    let translated::Opened { file, data, image } = translated::open(path)?;
    let interp = image.interpreter(&data);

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
    let mut maps = vm::maps();
    maps.map(base as u64, span as u64, vm::anon(0, false, None));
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
            maps.map(
                at,
                vm::pages(s.filesize),
                vm::file(prot as u64, false, shown, file.as_raw_fd(), s.fileoff),
            );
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
            let filled = vm::pages(s.filesize);
            if vm::pages(s.vmsize) > filled {
                maps.map(
                    at + filled,
                    vm::pages(s.vmsize) - filled,
                    vm::anon(prot as u64, false, None),
                );
            }
        }
    }
    // SAFETY: the slots lie in the writable __ANZU_DATA segment just mapped.
    unsafe { translated::fill_slots(slide + image.info.slots) };
    Ok(Loaded {
        image,
        slide,
        interp,
    })
}

static HOST_CPU: OnceLock<HostCpu> = OnceLock::new();
static PROFILE_POLICY: OnceLock<ProfilePolicy> = OnceLock::new();

/// Host CPU capabilities probed once from Darwin `sysctl`s.
fn host_cpu() -> HostCpu {
    *HOST_CPU.get_or_init(|| {
        let mut features = Features::FP;
        for &(name, flag) in DARWIN_FEATURE_SYSCTLS {
            if sysctl_u64(name) == Some(1) {
                features.insert(flag);
            }
        }
        if sysctl_u64("hw.optional.armv8_1_atomics") == Some(1) {
            features.insert(Features::FEAT_LSE);
        }
        if sysctl_u64("hw.optional.armv8_crc32") == Some(1) {
            features.insert(Features::FEAT_CRC32);
        }
        if sysctl_u64("hw.optional.neon") == Some(1) {
            features.insert(Features::ASIMD);
        }
        let line = sysctl_u64("hw.cachelinesize").unwrap_or(64) as u32;
        let cpus = sysctl_u64("hw.logicalcpu")
            .or_else(|| sysctl_u64("hw.ncpu"))
            .unwrap_or(1) as u32;
        let cpu_family = sysctl_u64("hw.cpufamily").unwrap_or(0) as u32;
        HostCpu {
            features,
            icache_line: line,
            dcache_line: line,
            cpus,
            cpu_family,
        }
    })
}

/// Slot table values for rewritten `CTR_EL0` and ID-register reads, taken
/// directly from `regs` so `AT_HWCAP`, `/proc/cpuinfo` and `mrs` reads
/// all describe the same CPU.
fn build_slots(
    entry_fn: u64,
    tp_tsd_offset: u64,
    regs: &crate::cpu::SysRegs,
) -> [u64; slot::COUNT] {
    let mut slots = crate::cpu::sysreg_slots(regs);
    slots[(slot::SYSCALL_ENTRY / 8) as usize] = entry_fn;
    slots[(slot::TP_TSD_OFFSET / 8) as usize] = tp_tsd_offset;
    slots
}

fn profile_policy() -> &'static ProfilePolicy {
    PROFILE_POLICY.get_or_init(|| ProfilePolicy::from_host(host_cpu(), ProfileTable::new(), None))
}

/// Active guest CPU model for the current process (kept across threads and
/// `fork`, re-selected on `execve`).
pub(crate) fn cpu() -> Arc<CpuModel> {
    if let Some(model) = task::process().cpu.lock().unwrap().as_ref() {
        return Arc::clone(model);
    }
    Arc::new(CpuModel::from_host(host_cpu()))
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

/// How to run a program.
#[derive(Default)]
pub struct Options<'a> {
    /// The guest's `/`; the host's own `/` when `None`.
    pub root: Option<&'a Path>,
    /// The output of `anzu translate --tree` for that root. With it, the
    /// program path is a guest path and the files it loads come from there.
    pub translated: Option<&'a Path>,
    /// The guest's working directory (`/` when `None`).
    pub cwd: Option<String>,
    /// The guest's credentials; when `None`, the host's real ids, with
    /// every capability for root.
    pub creds: Option<crate::cred::Creds>,
    /// Run-wide CPU feature profile override (`--cpu-profile`), overriding any
    /// profile table.
    pub cpu_profile: Option<Profile>,
    /// Per-app/per-process CPU feature profile table (`--cpu-profiles`).
    pub cpu_profiles: Option<ProfileTable>,
    /// Optional Android package name for initial profile selection.
    pub package: Option<String>,
}

/// Loads the image at `path` and runs it with `args` (the first is the
/// program's own name) and `env`. Returns only on failure.
pub fn run(
    path: &str,
    args: &[String],
    env: &[String],
    opts: &Options,
) -> Result<std::convert::Infallible, String> {
    if std::env::var_os("ANZU_CHECK_INVARIANTS").is_some_and(|v| v == "1") {
        set_check_invariants(true);
    }
    let translated = opts.translated;
    let root_dir = opts.root.unwrap_or(Path::new("/"));
    let root = Root::new(root_dir, translated.map(|t| t.join("elf")));
    let exe = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    fs::init(root, exe, opts.cwd.clone().unwrap_or_else(|| "/".into()));
    if opts.root.is_some() {
        props::init(root_dir)?;
    }
    files::init()?;
    ids::init(opts.creds.clone());
    if let Some(t) = translated {
        translated::set_dir(t);
    }

    // The TSD slot that holds the guest thread pointer on the stub path.
    let mut key: libc::pthread_key_t = 0;
    // SAFETY: plain pthread calls.
    unsafe {
        if libc::pthread_key_create(&mut key, None) != 0 {
            return Err("no TSD key left for the thread pointer".into());
        }
        libc::pthread_setspecific(key, std::ptr::null());
    }
    // Every image of one run has the same thread-pointer mode; the program
    // decides it.
    let sme = match image_header(path)?.info.tp_mode {
        TpMode::Sme if !sme_usable() => {
            return Err(format!(
                "{path} was translated with --tp sme, and this host has no usable SME"
            ));
        }
        TpMode::Sme => true,
        TpMode::Stub => false,
    };
    let entry_fn = if sme {
        entry::anzu_syscall_entry_sme as *const () as u64
    } else {
        entry::anzu_syscall_entry as *const () as u64
    };
    translated::set_slots(build_slots(
        entry_fn,
        8 * key as u64,
        CpuModel::from_host(host_cpu()).regs(),
    ));
    let _ = PROFILE_POLICY.set(ProfilePolicy::from_host(
        host_cpu(),
        opts.cpu_profiles.clone().unwrap_or_default(),
        opts.cpu_profile.clone(),
    ));
    task::init()?;
    futex::init()?;
    signal::init(sme)?;
    start_inner(path, args, env, opts.package.as_deref())
}

/// The translated image of guest path `guest`, or with no translated tree
/// the image file `guest` itself.
fn image_of(guest: &str) -> Result<PathBuf, String> {
    if !translated::is_set() {
        return Ok(PathBuf::from(guest));
    }
    let r = fs::resolve(guest).map_err(|e| format!("{guest}: guest errno {e}"))?;
    translated::image_path(&r.guest).ok_or_else(|| format!("{}: not translated", r.guest))
}

fn image_header(path: &str) -> Result<anzu_image::Image, String> {
    let program = image_of(path)?;
    anzu_image::read(&std::fs::read(&program).map_err(|e| format!("{path}: {e}"))?)
        .map_err(|e| format!("{path}: {e}"))
}

/// Whether `execve` can start `path`: its image and its interpreter's are
/// there and use this run's thread-pointer mode. What `start` could still
/// fail on after this is a host failure. The error is the guest errno, as
/// Linux gives it, and what went wrong.
pub(super) fn can_start(path: &str) -> Result<(), (i64, String)> {
    let noexec = |e: String| (anzu_abi::errno::ENOEXEC, e);
    let sme = image_header(path).map_err(noexec)?.info.tp_mode == TpMode::Sme;
    if sme != signal::sme() {
        return Err(noexec(format!(
            "{path} uses another --tp mode than this run"
        )));
    }
    let translated::Opened { data, image, .. } =
        translated::open(&image_of(path).map_err(noexec)?).map_err(noexec)?;
    if let Some(i) = image.interpreter(&data) {
        // A missing interpreter is ENOENT, as on Linux.
        if let Err(e) = process::executable(&i) {
            return Err((e, format!("{i}: guest errno {e}")));
        }
        let isme = image_header(&i).map_err(noexec)?.info.tp_mode == TpMode::Sme;
        if isme != sme {
            return Err(noexec(format!("{i} uses another --tp mode than {path}")));
        }
    }
    Ok(())
}

/// Maps the program at guest path `path` and its interpreter, builds its
/// stack and enters it. Returns only on failure.
pub(super) fn start(
    path: &str,
    args: &[impl AsRef<[u8]>],
    env: &[impl AsRef<[u8]>],
) -> Result<std::convert::Infallible, String> {
    start_inner(path, args, env, None)
}

fn start_inner(
    path: &str,
    args: &[impl AsRef<[u8]>],
    env: &[impl AsRef<[u8]>],
    package: Option<&str>,
) -> Result<std::convert::Infallible, String> {
    let program = image_of(path)?;
    let sme = signal::sme();
    let loaded = map_image(&program, path)?;
    let info = loaded.image.info.clone();
    let interp = match &loaded.interp {
        Some(i) if translated::is_set() => Some(map_image(&image_of(i)?, i)?),
        Some(i) => return Err(format!("{path} needs {i}: run it with --translated")),
        None => None,
    };
    if let Some(i) = &interp
        && i.image.info.tp_mode != info.tp_mode
    {
        return Err("the program and its interpreter use different --tp modes".into());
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
    vm::maps().map(
        stack as u64,
        STACK_SIZE as u64,
        vm::anon(
            (libc::PROT_READ | libc::PROT_WRITE) as u64,
            false,
            Some("[stack]"),
        ),
    );
    let top = stack as u64 + STACK_SIZE as u64;

    let mut random = [0u8; 16];
    // SAFETY: random holds 16 bytes.
    unsafe { libc::arc4random_buf(random.as_mut_ptr().cast(), random.len()) };
    let (uid, euid, gid, egid) = ids::with(|c| (c.uid, c.euid, c.gid, c.egid));
    let argv0 = args
        .first()
        .and_then(|a| std::str::from_utf8(a.as_ref()).ok());
    let model = Arc::new(if package.is_some() {
        profile_policy().cpu_for_start(package, argv0, path)
    } else {
        profile_policy().cpu_for_exec(argv0, path)
    });
    *task::process().cpu.lock().unwrap() = Some(Arc::clone(&model));
    let cpu = model;
    let mut aux = vec![
        (AT_HWCAP, cpu.hwcap()),
        (AT_PAGESZ, PAGE),
        (AT_CLKTCK, 100),
        (AT_PHENT, info.phent.into()),
        (AT_PHNUM, info.phnum.into()),
        (AT_BASE, interp.as_ref().map_or(0, Loaded::bias)),
        (AT_FLAGS, 0),
        (AT_ENTRY, loaded.host(info.entry)),
        (AT_UID, uid.into()),
        (AT_EUID, euid.into()),
        (AT_GID, gid.into()),
        (AT_EGID, egid.into()),
        (AT_SECURE, 0),
        (AT_HWCAP2, cpu.hwcap2()),
        (AT_MINSIGSTKSZ, 5120),
    ];
    if info.phdr != 0 {
        aux.insert(0, (AT_PHDR, loaded.host(info.phdr)));
    }
    let args: Vec<&[u8]> = args.iter().map(AsRef::as_ref).collect();
    let env: Vec<&[u8]> = env.iter().map(AsRef::as_ref).collect();
    let st = crate::stack::build(top, &args, &env, &aux, random, b"aarch64");
    *task::process().exec.lock().unwrap() = task::Exec {
        cmdline: args
            .iter()
            .flat_map(|a| a.iter().copied().chain([0]))
            .collect(),
        start_stack: st.sp,
    };
    // SAFETY: [sp, top) lies in the stack mapping.
    unsafe {
        std::ptr::copy_nonoverlapping(st.bytes.as_ptr(), st.sp as *mut u8, st.bytes.len());
    }

    let entry = match &interp {
        Some(i) => i.host(i.image.info.entry),
        None => loaded.host(info.entry),
    };
    if !sme {
        // A new program starts with no thread pointer, as on Linux; after
        // an `execve` the slot still holds the old program's.
        // SAFETY: a plain TSD store.
        unsafe { libc::pthread_setspecific(translated::tp_key(), std::ptr::null()) };
    }
    task::assert_in_host("program entry");
    // SAFETY: entry is the translated entry point, mapped above.
    unsafe { entry::anzu_enter(entry, st.sp, 0, sme.into()) }
}

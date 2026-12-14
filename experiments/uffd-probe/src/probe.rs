// SPDX-License-Identifier: GPL-3.0-or-later
//! The measurements. Every installed page is 16 KiB, Android 17's and
//! Apple's page size, also on a 4 KiB Linux kernel, so the numbers compare.

use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

pub const PAGE: usize = 16 << 10;
/// Pages in the region the fault tests touch: 64 MiB.
const PAGES: usize = 4096;
const PATTERN: u8 = 0x5a;

/// How the fault handler installs a page.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    /// `mprotect` the page readable and writable, contents unchanged.
    Mprotect = 1,
    /// Copy the contents in through a second, writable view of the region,
    /// then `mprotect` the page (Darwin's stand-in for `UFFDIO_COPY`).
    #[cfg(target_vendor = "apple")]
    Alias = 2,
    /// Copy the contents into a staging page and remap that page over the
    /// faulting one (Darwin).
    #[cfg(target_vendor = "apple")]
    Remap = 3,
    /// `UFFDIO_COPY` from the signal handler (Linux).
    #[cfg(target_os = "linux")]
    Uffd = 4,
}

pub static BASE: AtomicUsize = AtomicUsize::new(0);
pub static LEN: AtomicUsize = AtomicUsize::new(0);
pub static MODE: AtomicU8 = AtomicU8::new(0);
/// The writable view of the region for [`Mode::Alias`].
pub static ALIAS: AtomicUsize = AtomicUsize::new(0);
/// A page of [`PATTERN`] bytes, the contents every install copies.
pub static SRC: AtomicUsize = AtomicUsize::new(0);
/// The staging page for [`Mode::Remap`] (single-threaded tests only).
#[cfg(target_vendor = "apple")]
pub static STAGING: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_os = "linux")]
pub static UFFD: AtomicI32 = AtomicI32::new(-1);
pub static FAULTS: AtomicU64 = AtomicU64::new(0);
pub static FAILED: AtomicU64 = AtomicU64::new(0);
static SIGNO: AtomicI32 = AtomicI32::new(0);
static CODE: AtomicI32 = AtomicI32::new(0);

#[cfg(target_vendor = "apple")]
#[path = "darwin.rs"]
mod host;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod host;

fn fault_addr(info: *const libc::siginfo_t) -> usize {
    // SAFETY: the kernel passes a valid siginfo for SA_SIGINFO handlers.
    #[cfg(target_os = "linux")]
    let a = unsafe { (*info).si_addr() } as usize;
    // SAFETY: as above.
    #[cfg(target_vendor = "apple")]
    let a = unsafe { (*info).si_addr } as usize;
    a
}

extern "C" fn on_fault(sig: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    let addr = fault_addr(info);
    let base = BASE.load(Ordering::Relaxed);
    if addr < base || addr >= base + LEN.load(Ordering::Relaxed) {
        // Not ours: fault again with the default action.
        // SAFETY: resets one signal's action.
        unsafe { libc::signal(sig, libc::SIG_DFL) };
        return;
    }
    let _ = SIGNO.compare_exchange(0, sig, Ordering::Relaxed, Ordering::Relaxed);
    // SAFETY: as in fault_addr.
    let _ = CODE.compare_exchange(
        0,
        unsafe { (*info).si_code },
        Ordering::Relaxed,
        Ordering::Relaxed,
    );
    let page = addr & !(PAGE - 1);
    let src = SRC.load(Ordering::Relaxed) as *const u8;
    let ok = match MODE.load(Ordering::Relaxed) {
        1 => protect_rw(page),
        2 => {
            let alias = ALIAS.load(Ordering::Relaxed) + (page - base);
            // SAFETY: the alias view covers the region and is writable.
            unsafe { ptr::copy_nonoverlapping(src, alias as *mut u8, PAGE) };
            protect_rw(page)
        }
        _ => host::install(page, src),
    };
    FAULTS.fetch_add(1, Ordering::Relaxed);
    if !ok {
        FAILED.fetch_add(1, Ordering::Relaxed);
        // Give up on the page so the access does not fault forever.
        // SAFETY: resets one signal's action.
        unsafe { libc::signal(sig, libc::SIG_DFL) };
    }
}

pub fn protect_rw(page: usize) -> bool {
    // SAFETY: a page of the probe's own region.
    unsafe { libc::mprotect(page as *mut _, PAGE, libc::PROT_READ | libc::PROT_WRITE) == 0 }
}

pub fn map(len: usize, prot: i32) -> usize {
    // SAFETY: a fresh anonymous mapping.
    let p = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED, "mmap failed");
    p as usize
}

pub fn unmap(p: usize, len: usize) {
    // SAFETY: a mapping the probe made.
    unsafe { libc::munmap(p as *mut _, len) };
}

fn install_handlers() {
    for s in [libc::SIGBUS, libc::SIGSEGV] {
        // SAFETY: installs the probe's handler.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_fault as *const () as libc::sighandler_t;
            sa.sa_flags = libc::SA_SIGINFO;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(s, &sa, ptr::null_mut());
        }
    }
}

/// Points the handler at `base..base + len` and resets the counters.
pub fn arm(base: usize, len: usize, mode: Mode) {
    BASE.store(base, Ordering::SeqCst);
    LEN.store(len, Ordering::SeqCst);
    MODE.store(mode as u8, Ordering::SeqCst);
    FAULTS.store(0, Ordering::SeqCst);
    FAILED.store(0, Ordering::SeqCst);
}

pub fn disarm() {
    LEN.store(0, Ordering::SeqCst);
}

/// Touches every page of `base..base + PAGES * PAGE` from `threads`
/// threads (thread `t` takes the pages `i` with `i % threads == t`) and
/// returns the mean wall time per page in nanoseconds, and whether every
/// page then holds `want` (or `None` to skip the check).
pub fn touch_all(base: usize, threads: usize, want: Option<u8>) -> (f64, bool) {
    let start = Instant::now();
    std::thread::scope(|s| {
        for t in 0..threads {
            s.spawn(move || {
                let mut i = t;
                while i < PAGES {
                    // SAFETY: a page of the region; the handler installs it.
                    unsafe { ptr::read_volatile((base + i * PAGE) as *const u8) };
                    i += threads;
                }
            });
        }
    });
    let ns = start.elapsed().as_nanos() as f64 / PAGES as f64;
    let ok = want.is_none_or(|w| {
        (0..PAGES).all(|i| {
            // SAFETY: installed above.
            let p = unsafe { std::slice::from_raw_parts((base + i * PAGE) as *const u8, PAGE) };
            p[0] == w && p[PAGE - 1] == w
        })
    });
    (ns, ok)
}

pub struct Report(Vec<(String, String)>);

impl Report {
    pub fn add(&mut self, what: impl Into<String>, value: impl Into<String>) {
        self.0.push((what.into(), value.into()));
    }

    pub fn ns(&mut self, what: impl Into<String>, ns: f64, ok: bool) {
        let check = if ok { "" } else { " (contents wrong)" };
        let failed = FAILED.load(Ordering::Relaxed);
        let failed = if failed > 0 {
            format!(", {failed} installs failed")
        } else {
            String::new()
        };
        self.add(what, format!("{:.2} µs{check}{failed}", ns / 1000.0));
    }
}

/// Faults with `mprotect` alone, the floor every Darwin design pays.
fn mprotect_faults(r: &mut Report, threads: usize) {
    let len = PAGES * PAGE;
    let base = map(len, libc::PROT_NONE);
    arm(base, len, Mode::Mprotect);
    let (ns, ok) = touch_all(base, threads, Some(0));
    disarm();
    r.ns(
        format!("fault + mprotect, {threads} thread(s), per page"),
        ns,
        ok,
    );
    unmap(base, len);
}

/// `mprotect` of one page at a time with no fault, in order.
fn mprotect_only(r: &mut Report) {
    let len = PAGES * PAGE;
    let base = map(len, libc::PROT_NONE);
    let start = Instant::now();
    for i in 0..PAGES {
        protect_rw(base + i * PAGE);
    }
    r.ns(
        "mprotect alone, per page",
        start.elapsed().as_nanos() as f64 / PAGES as f64,
        true,
    );
    unmap(base, len);
}

pub fn run() {
    let src = map(PAGE, libc::PROT_READ | libc::PROT_WRITE);
    // SAFETY: the page just mapped.
    unsafe { ptr::write_bytes(src as *mut u8, PATTERN, PAGE) };
    SRC.store(src, Ordering::SeqCst);
    install_handlers();

    let mut r = Report(Vec::new());
    r.add("host", host::describe());
    mprotect_only(&mut r);
    for t in [1, 4] {
        mprotect_faults(&mut r, t);
    }
    host::tests(&mut r);
    r.add(
        "fault signal",
        format!(
            "{} (si_code {})",
            SIGNO.load(Ordering::Relaxed),
            CODE.load(Ordering::Relaxed)
        ),
    );

    println!("| Measurement | Result |");
    println!("|---|---|");
    for (what, value) in r.0 {
        println!("| {what} | {value} |");
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! The probe itself. Every trial writes a marked value to the register, does
//! one thing that may or may not enter the kernel, and reads the register
//! back.
//!
//! On Linux the C library and Rust keep their own TLS pointer in `TPIDR_EL0`,
//! so a trial saves and restores the original value around itself, and the
//! code inside a trial calls nothing that reads TLS (raw `syscall()` instead
//! of the libc wrappers, no allocation). Darwin keeps its TLS in
//! `TPIDRRO_EL0` and uses `TPIDR_EL0` only for the CPU number, so on macOS a
//! trial may call into libSystem freely.

use std::arch::asm;
use std::ffi::{CStr, c_int, c_void};
#[cfg(target_os = "macos")]
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Barrier};

/// Top byte of every value the probe writes.
const MARKER: u64 = 0xA5 << 56;
const MARKER_MASK: u64 = 0xff << 56;
const THREAD_SHIFT: u32 = 40;
const ITER_SHIFT: u32 = 20;
/// Bits 0..20 carry the CPU data that XNU writes (CPU number in 0..12,
/// cluster in 12..20, per libsyscall's `os/tsd.h`). The probe's own values
/// leave them zero, which reads as CPU 0, cluster 0: always a valid CPU for
/// any Darwin code that looks.
const CPU_DATA_MASK: u64 = (1 << ITER_SHIFT) - 1;

fn pattern(thread: usize, iter: usize) -> u64 {
    MARKER | ((thread as u64 & 0xffff) << THREAD_SHIFT) | ((iter as u64 & 0xf_ffff) << ITER_SHIFT)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reg {
    Tpidr,
    Tpidr2,
}

impl Reg {
    fn name(self) -> &'static str {
        match self {
            Reg::Tpidr => "TPIDR_EL0",
            Reg::Tpidr2 => "TPIDR2_EL0",
        }
    }

    #[inline(always)]
    fn read(self) -> u64 {
        let v: u64;
        // SAFETY: reading a software thread ID register has no side effects.
        // TPIDR2_EL0 is spelled by its encoding so no SME target feature is
        // needed; it is only read where the CPU reports SME.
        unsafe {
            match self {
                Reg::Tpidr => {
                    asm!("mrs {}, tpidr_el0", out(reg) v, options(nostack, preserves_flags))
                }
                Reg::Tpidr2 => {
                    asm!("mrs {}, s3_3_c13_c0_5", out(reg) v, options(nostack, preserves_flags))
                }
            }
        }
        v
    }

    #[inline(always)]
    fn write(self, v: u64) {
        // SAFETY: on Darwin nothing but the CPU-number helpers reads these
        // registers; on Linux every caller restores the original TPIDR_EL0
        // before code that uses TLS runs (see the module comment).
        unsafe {
            match self {
                Reg::Tpidr => {
                    asm!("msr tpidr_el0, {}", in(reg) v, options(nostack, preserves_flags))
                }
                Reg::Tpidr2 => {
                    asm!("msr s3_3_c13_c0_5, {}", in(reg) v, options(nostack, preserves_flags))
                }
            }
        }
    }
}

#[inline(always)]
fn ticks() -> u64 {
    let v: u64;
    // SAFETY: the generic timer's virtual count is readable at EL0 on both
    // kernels, and reading it changes nothing.
    unsafe { asm!("isb", "mrs {}, cntvct_el0", out(reg) v, options(nostack, preserves_flags)) };
    v
}

fn tick_freq() -> u64 {
    let v: u64;
    // SAFETY: as above.
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

/// One trial: write `v`, run `f`, read the register back, restore.
#[inline(always)]
fn trial(reg: Reg, v: u64, f: impl FnOnce()) -> u64 {
    let saved = reg.read();
    reg.write(v);
    f();
    let r = reg.read();
    reg.write(saved);
    r
}

// ---------------------------------------------------------------------------
// Classification

#[derive(Clone, Copy)]
enum Class {
    /// Read back exactly what was written.
    Kept,
    /// Bits 20..64 kept, the CPU-data field changed.
    CpuFieldChanged,
    /// Another value the probe wrote, from another thread.
    Foreign,
    /// Anything else: the kernel put its own value there.
    Replaced,
}

struct Tally {
    counts: [AtomicU64; 4],
    sample: AtomicU64,
    cpus: AtomicU64,
    clusters: AtomicU64,
}

impl Tally {
    const fn new() -> Self {
        Tally {
            counts: [const { AtomicU64::new(0) }; 4],
            sample: AtomicU64::new(u64::MAX),
            cpus: AtomicU64::new(0),
            clusters: AtomicU64::new(0),
        }
    }

    fn record(&self, written: u64, read: u64) -> Class {
        let class = if read == written {
            Class::Kept
        } else if read & !CPU_DATA_MASK == written & !CPU_DATA_MASK {
            Class::CpuFieldChanged
        } else if read & MARKER_MASK == MARKER {
            Class::Foreign
        } else {
            Class::Replaced
        };
        self.counts[class as usize].fetch_add(1, Relaxed);
        if matches!(class, Class::CpuFieldChanged | Class::Replaced) {
            let _ = self
                .sample
                .compare_exchange(u64::MAX, read, Relaxed, Relaxed);
            let cpu = read & 0xfff;
            let cluster = (read >> 12) & 0xff;
            if cpu < 64 {
                self.cpus.fetch_or(1 << cpu, Relaxed);
            }
            if cluster < 64 {
                self.clusters.fetch_or(1 << cluster, Relaxed);
            }
        }
        class
    }

    fn total(&self) -> u64 {
        self.counts.iter().map(|c| c.load(Relaxed)).sum()
    }

    fn get(&self, c: Class) -> u64 {
        self.counts[c as usize].load(Relaxed)
    }

    fn sample_text(&self) -> String {
        match self.sample.load(Relaxed) {
            u64::MAX => "-".into(),
            s => format!("`{s:#x}`"),
        }
    }

    fn cpu_text(&self) -> String {
        if self.sample.load(Relaxed) == u64::MAX {
            return "-".into();
        }
        format!(
            "cpus {} / clusters {}",
            bits(self.cpus.load(Relaxed)),
            bits(self.clusters.load(Relaxed))
        )
    }
}

fn bits(mask: u64) -> String {
    let v: Vec<String> = (0..64)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| i.to_string())
        .collect();
    format!("{{{}}}", v.join(","))
}

fn pct(n: u64, total: u64) -> String {
    if total == 0 {
        "-".into()
    } else {
        format!("{:.1}%", n as f64 * 100.0 / total as f64)
    }
}

// ---------------------------------------------------------------------------
// Operations run inside a trial

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Immediate,
    Spin,
    Getppid,
    Yield,
    Sleep,
    PageFault,
    #[cfg(target_os = "macos")]
    QosSwitch,
    #[cfg(target_os = "macos")]
    Malloc,
    #[cfg(target_os = "macos")]
    Mutex,
    #[cfg(target_os = "macos")]
    UnfairLock,
    #[cfg(target_os = "macos")]
    Dispatch,
    #[cfg(target_os = "macos")]
    Sgemm,
}

#[cfg(target_os = "macos")]
const OPS: &[Op] = &[
    Op::Immediate,
    Op::Spin,
    Op::Getppid,
    Op::Yield,
    Op::Sleep,
    Op::PageFault,
    Op::QosSwitch,
    Op::Malloc,
    Op::Mutex,
    Op::UnfairLock,
    Op::Dispatch,
    Op::Sgemm,
];
#[cfg(target_os = "linux")]
const OPS: &[Op] = &[
    Op::Immediate,
    Op::Spin,
    Op::Getppid,
    Op::Yield,
    Op::Sleep,
    Op::PageFault,
];

const MAX_OPS: usize = 12;

impl Op {
    fn name(self) -> &'static str {
        match self {
            Op::Immediate => "write, read",
            Op::Spin => "spin 5 ms, no syscall",
            Op::Getppid => "getppid()",
            Op::Yield => "sched_yield()",
            Op::Sleep => "nanosleep 200 us",
            Op::PageFault => "first touch of a page",
            #[cfg(target_os = "macos")]
            Op::QosSwitch => "QoS change (P/E cores)",
            #[cfg(target_os = "macos")]
            Op::Malloc => "malloc + free",
            #[cfg(target_os = "macos")]
            Op::Mutex => "pthread_mutex, uncontended",
            #[cfg(target_os = "macos")]
            Op::UnfairLock => "os_unfair_lock",
            #[cfg(target_os = "macos")]
            Op::Dispatch => "dispatch_sync_f, serial queue",
            #[cfg(target_os = "macos")]
            Op::Sgemm => "cblas_sgemm 64x64 (Accelerate)",
        }
    }

    /// Whether the operation enters the kernel every time.
    fn enters_kernel(self) -> &'static str {
        match self {
            Op::Immediate => "no",
            Op::Spin => "only for interrupts",
            Op::Getppid | Op::Yield | Op::Sleep | Op::PageFault => "yes",
            #[cfg(target_os = "macos")]
            Op::QosSwitch => "yes",
            #[cfg(target_os = "macos")]
            Op::Malloc | Op::Mutex | Op::UnfairLock | Op::Dispatch | Op::Sgemm => "normally no",
        }
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn dispatch_queue_create(label: *const std::ffi::c_char, attr: *mut c_void) -> *mut c_void;
    fn dispatch_sync_f(queue: *mut c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
    fn dispatch_release(object: *mut c_void);
}

// Accelerate's BLAS. On CPUs with SME it may use the matrix unit, and code
// that does follows the SME ABI's lazy-save protocol on TPIDR2_EL0.
#[cfg(target_os = "macos")]
#[link(name = "Accelerate", kind = "framework")]
unsafe extern "C" {
    #[allow(clippy::too_many_arguments)]
    fn cblas_sgemm(
        order: c_int,
        trans_a: c_int,
        trans_b: c_int,
        m: c_int,
        n: c_int,
        k: c_int,
        alpha: f32,
        a: *const f32,
        lda: c_int,
        b: *const f32,
        ldb: c_int,
        beta: f32,
        c: *mut f32,
        ldc: c_int,
    );
}

/// C = A * B for square row-major matrices.
#[cfg(target_os = "macos")]
fn sgemm(n: usize, a: &[f32], b: &[f32], c: &mut [f32]) {
    const ROW_MAJOR: c_int = 101;
    const NO_TRANS: c_int = 111;
    let n = n as c_int;
    // SAFETY: the slices hold n * n elements each.
    unsafe {
        cblas_sgemm(
            ROW_MAJOR,
            NO_TRANS,
            NO_TRANS,
            n,
            n,
            n,
            1.0,
            a.as_ptr(),
            n,
            b.as_ptr(),
            n,
            0.0,
            c.as_mut_ptr(),
            n,
        )
    };
}

#[cfg(target_os = "macos")]
extern "C" fn dispatch_work(ctx: *mut c_void) {
    // SAFETY: the context is the caller's live counter.
    unsafe { *(ctx as *mut u64) += 1 };
}

static SPIN_CHANGED: AtomicU64 = AtomicU64::new(0);
static SPIN_MIN: AtomicU64 = AtomicU64::new(u64::MAX);
static SPIN_MAX: AtomicU64 = AtomicU64::new(0);
static SPIN_SUM: AtomicU64 = AtomicU64::new(0);

/// Per-thread state an operation needs, prepared outside any trial.
struct Ctx {
    reg: Reg,
    spin_cap: u64,
    pages: *mut u8,
    page_size: usize,
    next_page: usize,
    n_pages: usize,
    #[cfg(target_os = "macos")]
    mutex: Box<libc::pthread_mutex_t>,
    #[cfg(target_os = "macos")]
    unfair: Box<libc::os_unfair_lock>,
    #[cfg(target_os = "macos")]
    queue: *mut c_void,
    #[cfg(target_os = "macos")]
    counter: u64,
    #[cfg(target_os = "macos")]
    background: bool,
    #[cfg(target_os = "macos")]
    matrices: [Vec<f32>; 3],
}

impl Ctx {
    fn new(reg: Reg, n_pages: usize) -> Ctx {
        let page_size = page_size();
        // SAFETY: a fresh anonymous private mapping.
        let pages = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size * n_pages,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(pages, libc::MAP_FAILED, "mmap failed");
        Ctx {
            reg,
            spin_cap: tick_freq() / 200,
            pages: pages as *mut u8,
            page_size,
            next_page: 0,
            n_pages,
            #[cfg(target_os = "macos")]
            mutex: Box::new(libc::PTHREAD_MUTEX_INITIALIZER),
            #[cfg(target_os = "macos")]
            unfair: Box::new(libc::OS_UNFAIR_LOCK_INIT),
            #[cfg(target_os = "macos")]
            // SAFETY: a plain serial queue with a static label.
            queue: unsafe { dispatch_queue_create(c"anzu.tpidr-probe".as_ptr(), std::ptr::null_mut()) },
            #[cfg(target_os = "macos")]
            counter: 0,
            #[cfg(target_os = "macos")]
            background: false,
            #[cfg(target_os = "macos")]
            matrices: [vec![1.0; 64 * 64], vec![2.0; 64 * 64], vec![0.0; 64 * 64]],
        }
    }

    /// Runs `op` once. Called inside a trial (with the probe's value in the
    /// register) and once outside, to bind lazy symbols before any trial.
    #[inline(always)]
    fn run(&mut self, op: Op, written: u64) {
        match op {
            Op::Immediate => {}
            Op::Spin => {
                let start = ticks();
                loop {
                    let now = ticks();
                    if self.reg.read() != written {
                        let t = now - start;
                        SPIN_CHANGED.fetch_add(1, Relaxed);
                        SPIN_MIN.fetch_min(t, Relaxed);
                        SPIN_MAX.fetch_max(t, Relaxed);
                        SPIN_SUM.fetch_add(t, Relaxed);
                        break;
                    }
                    if now - start > self.spin_cap {
                        break;
                    }
                }
            }
            Op::Getppid => {
                sys::getppid();
            }
            Op::Yield => sys::sched_yield(),
            Op::Sleep => sys::sleep_ns(200_000),
            Op::PageFault => {
                if self.next_page < self.n_pages {
                    // SAFETY: inside the mapping made in `new`; each page is
                    // touched once.
                    unsafe {
                        self.pages
                            .add(self.next_page * self.page_size)
                            .write_volatile(1)
                    };
                    self.next_page += 1;
                }
            }
            #[cfg(target_os = "macos")]
            Op::QosSwitch => {
                self.background = !self.background;
                let class = if self.background {
                    libc::qos_class_t::QOS_CLASS_BACKGROUND
                } else {
                    libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE
                };
                // SAFETY: changes only this thread's QoS.
                unsafe { libc::pthread_set_qos_class_self_np(class, 0) };
            }
            #[cfg(target_os = "macos")]
            Op::Malloc => {
                // SAFETY: allocate, touch and free a small block.
                unsafe {
                    let p = libc::malloc(48) as *mut u8;
                    p.write_volatile(1);
                    libc::free(p as *mut c_void);
                }
            }
            #[cfg(target_os = "macos")]
            Op::Mutex => {
                // SAFETY: a mutex owned by this thread, never contended.
                unsafe {
                    libc::pthread_mutex_lock(&mut *self.mutex);
                    libc::pthread_mutex_unlock(&mut *self.mutex);
                }
            }
            #[cfg(target_os = "macos")]
            Op::UnfairLock => {
                // SAFETY: a lock owned by this thread, never contended.
                unsafe {
                    libc::os_unfair_lock_lock(&mut *self.unfair);
                    libc::os_unfair_lock_unlock(&mut *self.unfair);
                }
            }
            #[cfg(target_os = "macos")]
            Op::Dispatch => {
                // SAFETY: the queue lives as long as `self`; the work only
                // increments the counter passed to it.
                unsafe {
                    dispatch_sync_f(
                        self.queue,
                        &mut self.counter as *mut u64 as *mut c_void,
                        dispatch_work,
                    )
                };
            }
            #[cfg(target_os = "macos")]
            Op::Sgemm => {
                let [a, b, c] = &mut self.matrices;
                sgemm(64, a, b, c);
            }
        }
    }
}

impl Drop for Ctx {
    fn drop(&mut self) {
        // SAFETY: undoes `new`.
        unsafe {
            libc::munmap(self.pages as *mut c_void, self.page_size * self.n_pages);
            #[cfg(target_os = "macos")]
            {
                dispatch_release(self.queue);
                libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_DEFAULT, 0);
            }
        }
    }
}

fn page_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// System calls that touch no TLS on success, so they are safe inside a
/// trial on Linux.
mod sys {
    #[cfg(target_os = "linux")]
    pub fn getppid() -> i64 {
        // SAFETY: getppid has no arguments and cannot fail.
        unsafe { libc::syscall(libc::SYS_getppid) }
    }
    #[cfg(target_os = "macos")]
    pub fn getppid() -> i64 {
        // SAFETY: as above.
        unsafe { libc::getppid() as i64 }
    }

    #[cfg(target_os = "linux")]
    pub fn sched_yield() {
        // SAFETY: no arguments.
        unsafe { libc::syscall(libc::SYS_sched_yield) };
    }
    #[cfg(target_os = "macos")]
    pub fn sched_yield() {
        // SAFETY: no arguments.
        unsafe { libc::sched_yield() };
    }

    pub fn sleep_ns(ns: i64) {
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: ns as _,
        };
        // SAFETY: a valid timespec on the stack, no remainder wanted.
        #[cfg(target_os = "linux")]
        unsafe {
            libc::syscall(
                libc::SYS_nanosleep,
                &ts as *const libc::timespec,
                std::ptr::null_mut::<libc::timespec>(),
            )
        };
        #[cfg(target_os = "macos")]
        unsafe {
            libc::nanosleep(&ts, std::ptr::null_mut())
        };
    }

    #[cfg(target_os = "linux")]
    pub fn mprotect(addr: *mut libc::c_void, len: usize, prot: libc::c_int) {
        // SAFETY: the callers pass a mapping they own.
        unsafe { libc::syscall(libc::SYS_mprotect, addr, len, prot) };
    }
    #[cfg(target_os = "macos")]
    pub fn mprotect(addr: *mut libc::c_void, len: usize, prot: libc::c_int) {
        // SAFETY: as above.
        unsafe { libc::mprotect(addr, len, prot) };
    }
}

// ---------------------------------------------------------------------------
// The threaded matrix

static TALLIES: [Tally; MAX_OPS] = [const { Tally::new() }; MAX_OPS];

fn run_matrix(reg: Reg, ops: &'static [Op], threads: usize, iters: usize) {
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut ctx = Ctx::new(reg, iters + 1);
                // Bind every lazy symbol and fault in the code once, outside
                // any trial (glibc's lazy binder reads TLS).
                for &op in ops.iter().filter(|&&op| op != Op::Spin) {
                    let current = reg.read();
                    ctx.run(op, current);
                }
                barrier.wait();
                for i in 0..iters {
                    for (k, &op) in ops.iter().enumerate() {
                        let v = pattern(t, i * ops.len() + k);
                        let r = trial(reg, v, || ctx.run(op, v));
                        TALLIES[k].record(v, r);
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("worker panicked");
    }
}

fn print_matrix(reg: Reg, ops: &[Op], threads: usize, iters: usize) -> bool {
    println!();
    println!(
        "### {} across operations ({threads} threads, {iters} trials each)",
        reg.name()
    );
    println!();
    println!(
        "| operation | enters kernel | kept | CPU field changed | other thread's value | replaced | first replaced value | decoded |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- | --- |");
    let mut all_kept = true;
    for (k, &op) in ops.iter().enumerate() {
        let t = &TALLIES[k];
        let n = t.total();
        let kept = t.get(Class::Kept);
        all_kept &= kept == n;
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            op.name(),
            op.enters_kernel(),
            pct(kept, n),
            pct(t.get(Class::CpuFieldChanged), n),
            pct(t.get(Class::Foreign), n),
            pct(t.get(Class::Replaced), n),
            t.sample_text(),
            t.cpu_text(),
        );
    }
    let changed = SPIN_CHANGED.load(Relaxed);
    if changed > 0 {
        let us = |t: u64| t as f64 * 1e6 / tick_freq() as f64;
        println!();
        println!(
            "Spin: the value changed in {changed} trials, after {:.0} us at least, {:.0} us on average, {:.0} us at most.",
            us(SPIN_MIN.load(Relaxed)),
            us(SPIN_SUM.load(Relaxed)) / changed as f64,
            us(SPIN_MAX.load(Relaxed)),
        );
    }
    all_kept
}

fn foreign_seen() -> bool {
    TALLIES.iter().any(|t| t.get(Class::Foreign) > 0)
}

// ---------------------------------------------------------------------------
// Signals

static SIG_REG: AtomicUsize = AtomicUsize::new(0);
static SIG_SEEN: AtomicU64 = AtomicU64::new(0);
static SIG_WRITE: AtomicU64 = AtomicU64::new(0);
static FAULT_PAGE: AtomicUsize = AtomicUsize::new(0);
static FAULT_LEN: AtomicUsize = AtomicUsize::new(0);

fn sig_reg() -> Reg {
    if SIG_REG.load(Relaxed) == 0 {
        Reg::Tpidr
    } else {
        Reg::Tpidr2
    }
}

extern "C" fn on_signal(_sig: c_int, _info: *mut libc::siginfo_t, _uc: *mut c_void) {
    let reg = sig_reg();
    SIG_SEEN.store(reg.read(), Relaxed);
    let w = SIG_WRITE.load(Relaxed);
    if w != 0 {
        reg.write(w);
    }
    let page = FAULT_PAGE.swap(0, Relaxed);
    if page != 0 {
        sys::mprotect(
            page as *mut c_void,
            FAULT_LEN.load(Relaxed),
            libc::PROT_READ | libc::PROT_WRITE,
        );
    }
}

fn install(sig: c_int) {
    // SAFETY: installs a handler that only touches atomics, the register and
    // mprotect.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(sig, &sa, std::ptr::null_mut());
    }
}

/// The signal tests leave their handlers installed for the rest of the run,
/// and a forked child inherits them. A child that faults for real would then
/// re-enter the handler on the faulting instruction for ever instead of
/// dying: the parent waits and gets no result. Restore the default action in
/// a child the probe expects may crash; the signal tests install their own
/// handlers again where they need them.
#[cfg(target_os = "macos")]
fn reset_fault_handlers() {
    // SAFETY: installs the default action for two signals; no handler runs.
    unsafe {
        libc::signal(libc::SIGSEGV, libc::SIG_DFL);
        libc::signal(libc::SIGBUS, libc::SIG_DFL);
    }
}

#[derive(Default)]
struct SigResult {
    n: u64,
    handler_saw_value: u64,
    kept_after: u64,
    /// With the handler writing its own value: what the thread read after
    /// the handler returned.
    after_write_kept: u64,
    after_write_handlers: u64,
    after_write_other: u64,
}

#[derive(Clone, Copy)]
enum SigKind {
    /// pthread_kill (macOS) or tgkill (Linux) to the thread itself.
    SelfSignal,
    /// A store to a PROT_NONE page; the handler makes it writable again.
    Fault,
}

fn signal_test(reg: Reg, kind: SigKind, n: u64) -> SigResult {
    SIG_REG.store(if reg == Reg::Tpidr { 0 } else { 1 }, Relaxed);
    install(libc::SIGUSR1);
    install(libc::SIGSEGV);
    install(libc::SIGBUS);
    let ps = page_size();
    // SAFETY: a fresh private mapping, unmapped at the end.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            ps,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    assert_ne!(page, libc::MAP_FAILED);

    #[cfg(target_os = "linux")]
    // SAFETY: plain syscalls.
    let (pid, tid) = unsafe {
        (
            libc::syscall(libc::SYS_getpid),
            libc::syscall(libc::SYS_gettid),
        )
    };
    #[cfg(target_os = "macos")]
    // SAFETY: pthread_self has no preconditions.
    let me = unsafe { libc::pthread_self() };

    let mut raise = || match kind {
        SigKind::SelfSignal => {
            #[cfg(target_os = "linux")]
            // SAFETY: signals this thread, whose handler is installed.
            unsafe {
                libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGUSR1)
            };
            #[cfg(target_os = "macos")]
            // SAFETY: as above.
            unsafe {
                libc::pthread_kill(me, libc::SIGUSR1)
            };
        }
        SigKind::Fault => {
            sys::mprotect(page, ps, libc::PROT_NONE);
            FAULT_PAGE.store(page as usize, Relaxed);
            FAULT_LEN.store(ps, Relaxed);
            // SAFETY: faults once; the handler makes the page writable and
            // the store is retried.
            unsafe { (page as *mut u8).write_volatile(1) };
        }
    };
    // Warm up outside any trial.
    raise();

    let mut res = SigResult {
        n,
        ..Default::default()
    };
    for i in 0..n as usize {
        let v = pattern(0xfffe, i);
        SIG_WRITE.store(0, Relaxed);
        SIG_SEEN.store(0, Relaxed);
        #[allow(clippy::needless_borrows_for_generic_args)] // `raise` is reused
        let r = trial(reg, v, &mut raise);
        res.handler_saw_value += (SIG_SEEN.load(Relaxed) == v) as u64;
        res.kept_after += (r == v) as u64;

        let w = pattern(0xfffd, i);
        SIG_WRITE.store(w, Relaxed);
        #[allow(clippy::needless_borrows_for_generic_args)] // `raise` is reused
        let r = trial(reg, v, &mut raise);
        SIG_WRITE.store(0, Relaxed);
        if r == v {
            res.after_write_kept += 1;
        } else if r == w {
            res.after_write_handlers += 1;
        } else {
            res.after_write_other += 1;
        }
    }
    // SAFETY: the mapping made above.
    unsafe { libc::munmap(page, ps) };
    res
}

fn print_signals(reg: Reg, n: u64) {
    println!();
    println!("### {} and signals ({n} trials each)", reg.name());
    println!();
    println!(
        "| signal | handler saw the thread's value | kept after return | handler wrote: kept / handler's / other |"
    );
    println!("| --- | --- | --- | --- |");
    for (name, kind) in [
        ("to itself", SigKind::SelfSignal),
        ("store to a PROT_NONE page", SigKind::Fault),
    ] {
        let r = signal_test(reg, kind, n);
        println!(
            "| {name} | {} | {} | {} / {} / {} |",
            pct(r.handler_saw_value, r.n),
            pct(r.kept_after, r.n),
            pct(r.after_write_kept, r.n),
            pct(r.after_write_handlers, r.n),
            pct(r.after_write_other, r.n),
        );
    }
}

// ---------------------------------------------------------------------------
// Process and thread creation (macOS: Linux's libc owns TPIDR_EL0 there)

#[cfg(target_os = "macos")]
fn creation_tests(reg: Reg, n: usize) {
    let tally_thread = Tally::new();
    let tally_parent = Tally::new();
    for i in 0..n {
        let v = pattern(0xfffc, i);
        reg.write(v);
        let child = std::thread::spawn(move || reg.read()).join().unwrap();
        let parent = reg.read();
        tally_thread.record(v, child);
        tally_parent.record(v, parent);
    }

    let tally_fork = Tally::new();
    for i in 0..n {
        let v = pattern(0xfffb, i);
        if let Some(r) = in_child(|| {
            reg.write(v);
            // SAFETY: the child only reads a register and writes to a pipe.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                return Some(reg.read());
            }
            None
        }) {
            tally_fork.record(v, r);
        }
    }

    println!();
    println!(
        "### {} at thread and process creation ({n} trials each)",
        reg.name()
    );
    println!();
    println!("| case | kept | replaced | first replaced value | decoded |");
    println!("| --- | --- | --- | --- | --- |");
    for (name, t) in [
        ("new thread starts with the creator's value", &tally_thread),
        (
            "creator keeps its value across pthread_create",
            &tally_parent,
        ),
        ("fork child starts with the parent's value", &tally_fork),
    ] {
        let n = t.total();
        println!(
            "| {name} | {} | {} | {} | {} |",
            pct(t.get(Class::Kept), n),
            pct(n - t.get(Class::Kept), n),
            t.sample_text(),
            t.cpu_text()
        );
    }
}

/// Runs `f` in a forked child that reports one u64 back over a pipe. `f`
/// forks itself (so the value can be set just before) and returns `Some`
/// only in the child.
#[cfg(target_os = "macos")]
fn in_child(f: impl FnOnce() -> Option<u64>) -> Option<u64> {
    let mut fds = [0; 2];
    // SAFETY: pipe into a local array.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    std::io::stdout().flush().ok();
    match f() {
        Some(r) => {
            // SAFETY: in the child: write the result and leave without
            // running any destructor.
            unsafe {
                libc::write(fds[1], &r as *const u64 as *const c_void, 8);
                libc::_exit(0);
            }
        }
        None => {
            let mut r = 0u64;
            // SAFETY: read the child's report, then reap it.
            unsafe {
                libc::close(fds[1]);
                let got = libc::read(fds[0], &mut r as *mut u64 as *mut c_void, 8);
                libc::close(fds[0]);
                let mut status = 0;
                libc::wait(&mut status);
                (got == 8).then_some(r)
            }
        }
    }
}

/// Runs `f` in a forked child; returns how the child ended.
#[cfg(target_os = "macos")]
fn isolated(f: impl FnOnce()) -> String {
    std::io::stdout().flush().ok();
    // SAFETY: the parent is single-threaded here; the child runs `f` and
    // exits without returning.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        reset_fault_handlers();
        f();
        std::io::stdout().flush().ok();
        // SAFETY: leave the child.
        unsafe { libc::_exit(0) };
    }
    let mut status = 0;
    // SAFETY: reap that child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    if libc::WIFEXITED(status) {
        format!("exited with {}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        // SAFETY: strsignal returns a static string.
        let name = unsafe { CStr::from_ptr(libc::strsignal(sig)) }
            .to_string_lossy()
            .into_owned();
        format!("killed by signal {sig} ({name})")
    } else {
        format!("ended with status {status:#x}")
    }
}

// ---------------------------------------------------------------------------
// Environment

#[cfg(target_os = "macos")]
fn sysctl_str(name: &str) -> Option<String> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buf = [0u8; 512];
    let mut len = buf.len();
    // SAFETY: a buffer and its length.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(
        CStr::from_bytes_until_nul(&buf[..len])
            .ok()?
            .to_string_lossy()
            .trim()
            .to_string(),
    )
}

#[cfg(target_os = "macos")]
fn sysctl_int(name: &str) -> Option<i64> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buf = [0u8; 8];
    let mut len = buf.len();
    // SAFETY: a buffer and its length.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(match len {
        4 => i32::from_ne_bytes(buf[..4].try_into().ok()?) as i64,
        8 => i64::from_ne_bytes(buf),
        _ => return None,
    })
}

fn uname() -> String {
    // SAFETY: uname fills a zeroed struct.
    unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        libc::uname(&mut u);
        let f = |s: &[libc::c_char]| CStr::from_ptr(s.as_ptr()).to_string_lossy().into_owned();
        format!("{} {} {}", f(&u.sysname), f(&u.release), f(&u.version))
    }
}

fn print_environment() -> bool {
    println!("## tpidr-probe");
    println!();
    println!("- kernel: `{}`", uname());
    #[cfg(target_os = "macos")]
    {
        for name in [
            "kern.osproductversion",
            "kern.osversion",
            "hw.model",
            "machdep.cpu.brand_string",
        ] {
            println!(
                "- {name}: `{}`",
                sysctl_str(name).unwrap_or_else(|| "?".into())
            );
        }
        for name in [
            "hw.ncpu",
            "hw.nperflevels",
            "kern.hv_vmm_present",
            "hw.optional.arm.FEAT_SME",
        ] {
            let v = sysctl_int(name)
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".into());
            println!("- {name}: `{v}`");
        }
    }
    println!("- page size: {}, timer: {} Hz", page_size(), tick_freq());

    let v = pattern(0xffff, 1);
    let r = trial(Reg::Tpidr, v, || {});
    println!(
        "- TPIDR_EL0 writable from user space: {}",
        if r == v { "yes" } else { "NO" }
    );
    r == v
}

/// The matrix for TPIDR2_EL0 leaves out Accelerate: under the SME ABI a
/// non-zero TPIDR2_EL0 names a lazy-save block, which `sme_abi_tests` looks
/// at on its own.
#[cfg(target_os = "macos")]
const TPIDR2_OPS: &[Op] = &[
    Op::Immediate,
    Op::Spin,
    Op::Getppid,
    Op::Yield,
    Op::Sleep,
    Op::PageFault,
    Op::QosSwitch,
    Op::Malloc,
    Op::Mutex,
    Op::UnfairLock,
    Op::Dispatch,
];

/// What Accelerate does when TPIDR2_EL0 holds zero, as the SME ABI expects
/// outside code that uses ZA, and when it holds a guest value. Each case runs
/// in its own child, since a guest value can make the ABI's save routine
/// abort.
#[cfg(target_os = "macos")]
fn sme_abi_tests() {
    println!();
    println!("### TPIDR2_EL0 and Accelerate (cblas_sgemm 512x512, one child each)");
    println!();
    println!("| TPIDR2_EL0 before the call | after the call | child |");
    println!("| --- | --- | --- |");
    for value in [0, pattern(0xfffa, 1)] {
        print!("| `{value:#x}` | ");
        let end = isolated(|| {
            let n = 512;
            let (a, b) = (vec![1.0f32; n * n], vec![2.0f32; n * n]);
            let mut c = vec![0.0f32; n * n];
            Reg::Tpidr2.write(value);
            sgemm(n, &a, &b, &mut c);
            let r = Reg::Tpidr2.read();
            Reg::Tpidr2.write(0);
            print!("`{r:#x}` | ");
        });
        if !end.starts_with("exited with 0") {
            print!("- | ");
        }
        println!("{end} |");
    }
}

#[cfg(target_os = "macos")]
fn has_sme() -> bool {
    sysctl_int("hw.optional.arm.FEAT_SME") == Some(1)
}

// ---------------------------------------------------------------------------

fn arg(name: &str, default: usize) -> usize {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub fn main() -> i32 {
    let iters = arg("--iters", 300);
    let ncpu = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let threads = arg("--threads", 2 * ncpu);

    if !print_environment() {
        return 2;
    }

    print_signals(Reg::Tpidr, iters as u64);

    #[cfg(target_os = "macos")]
    {
        creation_tests(Reg::Tpidr, 32);

        // Darwin's own code reads the CPU field (`_os_cpu_number()`); a guest
        // value there is a CPU number that does not exist.
        let end = isolated(|| {
            for i in 0..200_000usize {
                Reg::Tpidr.write(MARKER | CPU_DATA_MASK);
                // SAFETY: allocate, touch and free blocks of varied size.
                unsafe {
                    let p = libc::malloc(16 + i % 1024) as *mut u8;
                    p.write_volatile(1);
                    libc::free(p as *mut c_void);
                }
            }
        });
        println!();
        println!(
            "malloc/free 200 000 times with CPU 4095 / cluster 255 in TPIDR_EL0: child {end}."
        );

        if has_sme() {
            let end = isolated(|| {
                let v = pattern(0xffff, 2);
                let r = trial(Reg::Tpidr2, v, || {});
                println!();
                println!(
                    "TPIDR2_EL0 writable from user space: {}",
                    if r == v { "yes" } else { "NO" }
                );
                print_signals(Reg::Tpidr2, iters as u64);
                creation_tests(Reg::Tpidr2, 32);
                run_matrix(Reg::Tpidr2, TPIDR2_OPS, threads, iters);
                print_matrix(Reg::Tpidr2, TPIDR2_OPS, threads, iters);
                sme_abi_tests();
            });
            println!();
            println!("TPIDR2_EL0 probe: child {end}.");
        } else {
            println!();
            println!("No SME on this CPU: TPIDR2_EL0 not probed.");
        }
    }

    run_matrix(Reg::Tpidr, OPS, threads, iters);
    let all_kept = print_matrix(Reg::Tpidr, OPS, threads, iters);

    println!();
    if all_kept {
        println!(
            "**Verdict: the kernel kept every value written to TPIDR_EL0, in every operation.**"
        );
    } else {
        println!(
            "**Verdict: the kernel did not keep TPIDR_EL0; see the operations above where less than 100% was kept.**"
        );
    }

    // On Linux the probe is the positive control: the kernel keeps TPIDR_EL0
    // per thread there, so anything else means the probe is wrong.
    let control_failed = cfg!(target_os = "linux") && (!all_kept || foreign_seen());
    if control_failed {
        println!("Control failed: Linux should keep TPIDR_EL0 per thread.");
    }
    i32::from(control_failed)
}

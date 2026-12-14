// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux, the control: userfaultfd's SIGBUS mode as ART uses it.

use std::sync::atomic::Ordering;
use std::time::Instant;

use super::{Mode, PAGE, PAGES, PATTERN, Report, UFFD, arm, disarm, map, touch_all, unmap};

// linux/userfaultfd.h (_IOWR(0xAA, nr, struct)).
const UFFD_API: u64 = 0xaa;
const UFFD_USER_MODE_ONLY: i32 = 1;
const UFFD_FEATURE_SIGBUS: u64 = 1 << 7;
const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;
const UFFDIO_API: u64 = 0xc018_aa3f;
const UFFDIO_REGISTER: u64 = 0xc020_aa00;
const UFFDIO_COPY: u64 = 0xc028_aa03;
const UFFDIO_ZEROPAGE: u64 = 0xc020_aa04;
const MREMAP_DONTUNMAP: i32 = 4;

#[repr(C)]
struct Api {
    api: u64,
    features: u64,
    ioctls: u64,
}

#[repr(C)]
struct Register {
    start: u64,
    len: u64,
    mode: u64,
    ioctls: u64,
}

#[repr(C)]
struct Copy {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64,
    copy: i64,
}

#[repr(C)]
struct Zeropage {
    start: u64,
    len: u64,
    mode: u64,
    zeropage: i64,
}

fn errno() -> String {
    std::io::Error::last_os_error().to_string()
}

pub fn describe() -> String {
    // SAFETY: plain uname.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut u) };
    let s = |f: &[libc::c_char]| {
        // SAFETY: uname's fields are NUL-terminated.
        unsafe { std::ffi::CStr::from_ptr(f.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    // SAFETY: plain sysconf.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    format!(
        "{} {} {}, {} KiB pages",
        s(&u.sysname),
        s(&u.release),
        s(&u.machine),
        page / 1024
    )
}

fn copy(dst: usize, src: usize, len: usize) -> bool {
    let mut c = Copy {
        dst: dst as u64,
        src: src as u64,
        len: len as u64,
        mode: 0,
        copy: 0,
    };
    // SAFETY: a userfaultfd ioctl on the probe's own pages.
    unsafe { libc::ioctl(UFFD.load(Ordering::Relaxed), UFFDIO_COPY, &mut c) == 0 }
}

/// [`Mode::Uffd`]: `UFFDIO_COPY` the pattern page into `page`.
pub fn install(page: usize, src: *const u8) -> bool {
    copy(page, src as usize, PAGE)
}

fn open_uffd() -> Result<i32, String> {
    // SAFETY: plain syscalls.
    unsafe {
        let mut fd = libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | UFFD_USER_MODE_ONLY);
        if fd < 0 {
            fd = libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC);
        }
        if fd < 0 {
            return Err(format!("userfaultfd: {}", errno()));
        }
        let fd = fd as i32;
        let mut api = Api {
            api: UFFD_API,
            features: UFFD_FEATURE_SIGBUS,
            ioctls: 0,
        };
        if libc::ioctl(fd, UFFDIO_API, &mut api) != 0 {
            return Err(format!("UFFDIO_API with SIGBUS: {}", errno()));
        }
        Ok(fd)
    }
}

/// A fresh region of `len` bytes registered for missing faults.
fn registered(len: usize) -> Result<usize, String> {
    let base = map(len, libc::PROT_READ | libc::PROT_WRITE);
    let mut reg = Register {
        start: base as u64,
        len: len as u64,
        mode: UFFDIO_REGISTER_MODE_MISSING,
        ioctls: 0,
    };
    // SAFETY: registers the probe's own region.
    if unsafe { libc::ioctl(UFFD.load(Ordering::Relaxed), UFFDIO_REGISTER, &mut reg) } != 0 {
        return Err(format!("UFFDIO_REGISTER: {}", errno()));
    }
    Ok(base)
}

pub fn tests(r: &mut Report) {
    let len = PAGES * PAGE;
    let src = super::SRC.load(Ordering::Relaxed);
    match open_uffd() {
        Ok(fd) => UFFD.store(fd, Ordering::SeqCst),
        Err(e) => {
            r.add("userfaultfd", e);
            return;
        }
    }
    for threads in [1, 4] {
        let base = match registered(len) {
            Ok(b) => b,
            Err(e) => {
                r.add("userfaultfd", e);
                return;
            }
        };
        arm(base, len, Mode::Uffd);
        let (ns, ok) = touch_all(base, threads, Some(PATTERN));
        disarm();
        r.ns(
            format!("SIGBUS + UFFDIO_COPY, {threads} thread(s), per page"),
            ns,
            ok,
        );
        unmap(base, len);
    }
    for batch in [1, 16] {
        let base = registered(len).expect("register");
        let start = Instant::now();
        let mut i = 0;
        while i < PAGES {
            let from = if batch == 1 { src } else { batch_src(batch) };
            copy(base + i * PAGE, from, batch * PAGE);
            i += batch;
        }
        r.ns(
            format!("UFFDIO_COPY, no fault, {batch} page(s) per call, per page"),
            start.elapsed().as_nanos() as f64 / PAGES as f64,
            true,
        );
        unmap(base, len);
    }
    {
        let base = registered(len).expect("register");
        let start = Instant::now();
        for i in 0..PAGES {
            let mut z = Zeropage {
                start: (base + i * PAGE) as u64,
                len: PAGE as u64,
                mode: 0,
                zeropage: 0,
            };
            // SAFETY: a registered page of the probe's region.
            unsafe { libc::ioctl(UFFD.load(Ordering::Relaxed), UFFDIO_ZEROPAGE, &mut z) };
        }
        r.ns(
            "UFFDIO_ZEROPAGE, no fault, per page",
            start.elapsed().as_nanos() as f64 / PAGES as f64,
            true,
        );
        unmap(base, len);
    }
    {
        let base = map(len, libc::PROT_READ | libc::PROT_WRITE);
        for i in 0..PAGES {
            // SAFETY: the mapping just made.
            unsafe { std::ptr::write_volatile((base + i * PAGE) as *mut u8, 1) };
        }
        let start = Instant::now();
        // SAFETY: moves the probe's own mapping.
        let p = unsafe {
            libc::mremap(
                base as *mut _,
                len,
                len,
                libc::MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            )
        };
        let us = start.elapsed().as_nanos() as f64 / 1000.0;
        r.add(
            "mremap MREMAP_DONTUNMAP, 64 MiB populated",
            if p == libc::MAP_FAILED {
                format!("failed: {}", errno())
            } else {
                format!("{us:.1} µs")
            },
        );
        if p != libc::MAP_FAILED {
            unmap(p as usize, len);
        }
        unmap(base, len);
    }
}

/// A source of `batch` pattern pages, made once per size.
fn batch_src(batch: usize) -> usize {
    use std::sync::OnceLock;
    static SRC16: OnceLock<usize> = OnceLock::new();
    *SRC16.get_or_init(|| {
        let p = map(batch * PAGE, libc::PROT_READ | libc::PROT_WRITE);
        // SAFETY: the mapping just made.
        unsafe { std::ptr::write_bytes(p as *mut u8, PATTERN, batch * PAGE) };
        p
    })
}

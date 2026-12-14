// SPDX-License-Identifier: GPL-3.0-or-later
//! Darwin: the pieces a userfaultfd emulation would be built from.

use std::ptr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use mach2::kern_return::KERN_SUCCESS;
use mach2::traps::mach_task_self;
use mach2::vm_inherit::VM_INHERIT_NONE;
use mach2::vm_region::{VM_REGION_BASIC_INFO_64, vm_region_basic_info_64};
use mach2::vm_statistics::{VM_FLAGS_ANYWHERE, VM_FLAGS_FIXED, VM_FLAGS_OVERWRITE};

use super::{
    ALIAS, Mode, PAGE, PAGES, PATTERN, Report, STAGING, arm, disarm, map, protect_rw, touch_all,
    unmap,
};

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
    format!("{} {} {}", s(&u.sysname), s(&u.release), s(&u.machine))
}

/// Maps `len` bytes at `src` a second time, sharing the same memory, and
/// makes the new view readable and writable.
fn alias_of(src: usize, len: usize) -> Option<usize> {
    let mut at = 0;
    let (mut cur, mut max) = (0, 0);
    // SAFETY: remaps the probe's own region; copy = false shares it.
    let kr = unsafe {
        mach2::vm::mach_vm_remap(
            mach_task_self(),
            &mut at,
            len as u64,
            0,
            VM_FLAGS_ANYWHERE,
            mach_task_self(),
            src as u64,
            0,
            &mut cur,
            &mut max,
            VM_INHERIT_NONE,
        )
    };
    if kr != KERN_SUCCESS {
        return None;
    }
    // SAFETY: the view just made.
    let r = unsafe { libc::mprotect(at as *mut _, len, libc::PROT_READ | libc::PROT_WRITE) };
    (r == 0).then_some(at as usize)
}

/// Moves the memory of `src..src + len` to `dst` (same length), as
/// `mach_vm_remap` with copy = false does. With `dst == 0`, anywhere.
fn move_to(src: usize, len: usize, dst: usize) -> Option<usize> {
    let mut at = dst as u64;
    let (mut cur, mut max) = (0, 0);
    let flags = if dst == 0 {
        VM_FLAGS_ANYWHERE
    } else {
        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE
    };
    // SAFETY: both ranges are the probe's own.
    let kr = unsafe {
        mach2::vm::mach_vm_remap(
            mach_task_self(),
            &mut at,
            len as u64,
            0,
            flags,
            mach_task_self(),
            src as u64,
            0,
            &mut cur,
            &mut max,
            VM_INHERIT_NONE,
        )
    };
    (kr == KERN_SUCCESS).then_some(at as usize)
}

/// [`Mode::Remap`]: fills the staging page, moves it over `page`, and maps
/// a fresh staging page.
pub fn install(page: usize, src: *const u8) -> bool {
    let staging = STAGING.load(Ordering::Relaxed);
    // SAFETY: the staging page is the probe's own and writable.
    unsafe { ptr::copy_nonoverlapping(src, staging as *mut u8, PAGE) };
    if move_to(staging, PAGE, page).is_none() {
        return false;
    }
    // SAFETY: replaces the staging page, whose memory now backs `page`.
    let p = unsafe {
        libc::mmap(
            staging as *mut _,
            PAGE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
            -1,
            0,
        )
    };
    p as usize == staging
}

/// Counts the VM map entries Darwin keeps for `base..base + len`.
fn regions(base: usize, len: usize) -> usize {
    let mut n = 0;
    let mut addr = base as u64;
    while addr < (base + len) as u64 {
        let mut size = 0;
        let mut info = vm_region_basic_info_64::default();
        let mut count = vm_region_basic_info_64::count();
        let mut obj = 0;
        // SAFETY: queries the probe's own address space.
        let kr = unsafe {
            mach2::vm::mach_vm_region(
                mach_task_self(),
                &mut addr,
                &mut size,
                VM_REGION_BASIC_INFO_64,
                (&mut info as *mut vm_region_basic_info_64).cast(),
                &mut count,
                &mut obj,
            )
        };
        if kr != KERN_SUCCESS || addr >= (base + len) as u64 {
            break;
        }
        n += 1;
        addr += size;
    }
    n
}

fn per_page(start: Instant, pages: usize) -> f64 {
    start.elapsed().as_nanos() as f64 / pages as f64
}

/// A permutation of `0..n` (multiplicative, n a power of two).
fn shuffled(n: usize) -> impl Iterator<Item = usize> {
    (0..n).map(move |i| i.wrapping_mul(2_654_435_761) % n)
}

pub fn tests(r: &mut Report) {
    let len = PAGES * PAGE;
    let src = super::SRC.load(Ordering::Relaxed) as *const u8;

    // Fault, copy through a shared writable view, mprotect.
    for threads in [1, 4] {
        let base = map(len, libc::PROT_NONE);
        let Some(alias) = alias_of(base, len) else {
            r.add("alias view", "mach_vm_remap failed");
            return;
        };
        ALIAS.store(alias, Ordering::SeqCst);
        arm(base, len, Mode::Alias);
        let (ns, ok) = touch_all(base, threads, Some(PATTERN));
        disarm();
        r.ns(
            format!("fault + copy via alias + mprotect, {threads} thread(s), per page"),
            ns,
            ok,
        );
        if threads == 1 {
            r.add(
                "VM entries after in-order installs",
                regions(base, len).to_string(),
            );
        }
        unmap(alias, len);
        unmap(base, len);
    }

    // Fault, copy into a staging page, remap it over the faulting page.
    {
        let base = map(len, libc::PROT_NONE);
        STAGING.store(
            map(PAGE, libc::PROT_READ | libc::PROT_WRITE),
            Ordering::SeqCst,
        );
        arm(base, len, Mode::Remap);
        let (ns, ok) = touch_all(base, 1, Some(PATTERN));
        disarm();
        r.ns(
            "fault + copy into staging + remap, 1 thread, per page",
            ns,
            ok,
        );
        r.add(
            "VM entries after remap installs",
            regions(base, len).to_string(),
        );
        unmap(STAGING.load(Ordering::Relaxed), PAGE);
        unmap(base, len);
    }

    // The collector's own installs (UFFDIO_COPY with no fault), one page
    // and sixteen pages per mprotect.
    for batch in [1, 16] {
        let base = map(len, libc::PROT_NONE);
        let alias = alias_of(base, len).expect("alias");
        let start = Instant::now();
        let mut i = 0;
        while i < PAGES {
            for k in 0..batch {
                // SAFETY: the alias view covers the region.
                unsafe { ptr::copy_nonoverlapping(src, (alias + (i + k) * PAGE) as *mut u8, PAGE) };
            }
            // SAFETY: pages of the region.
            unsafe {
                libc::mprotect(
                    (base + i * PAGE) as *mut _,
                    batch * PAGE,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };
            i += batch;
        }
        r.ns(
            format!("copy via alias + mprotect, no fault, {batch} page(s) per call, per page"),
            per_page(start, PAGES),
            true,
        );
        unmap(alias, len);
        unmap(base, len);
    }

    // Installs in scattered order split the map into many entries; what
    // does that do to later calls?
    {
        let base = map(len, libc::PROT_NONE);
        let order: Vec<usize> = shuffled(PAGES).collect();
        let quarter = PAGES / 4;
        let start = Instant::now();
        for &i in &order[..quarter] {
            protect_rw(base + i * PAGE);
        }
        let first = per_page(start, quarter);
        for &i in &order[quarter..PAGES - quarter] {
            protect_rw(base + i * PAGE);
        }
        let start = Instant::now();
        for &i in &order[PAGES - quarter..] {
            protect_rw(base + i * PAGE);
        }
        let last = per_page(start, quarter);
        r.ns("scattered mprotect, first quarter, per page", first, true);
        r.ns("scattered mprotect, last quarter, per page", last, true);
        r.add(
            "VM entries after scattered installs",
            regions(base, len).to_string(),
        );
        let start = Instant::now();
        let moved = move_to(base, len, 0);
        r.add(
            "move 64 MiB after scattered installs (mremap stand-in)",
            match moved {
                Some(_) => format!("{:.1} µs", start.elapsed().as_nanos() as f64 / 1000.0),
                None => "failed".into(),
            },
        );
        if let Some(m) = moved {
            unmap(m, len);
        }
        unmap(base, len);
    }

    // MREMAP_DONTUNMAP: move a populated range away and leave an empty
    // (here PROT_NONE, so "missing") range in its place.
    {
        let base = map(len, libc::PROT_READ | libc::PROT_WRITE);
        for i in 0..PAGES {
            // SAFETY: the mapping just made.
            unsafe { ptr::write_volatile((base + i * PAGE) as *mut u8, 1) };
        }
        let start = Instant::now();
        let moved = move_to(base, len, 0);
        // SAFETY: replaces the old range with an empty one.
        let p = unsafe {
            libc::mmap(
                base as *mut _,
                len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        let us = start.elapsed().as_nanos() as f64 / 1000.0;
        let ok = moved.is_some_and(|m| {
            // SAFETY: the moved range.
            (0..PAGES).all(|i| unsafe { ptr::read_volatile((m + i * PAGE) as *const u8) } == 1)
        }) && p as usize == base;
        r.add(
            "MREMAP_DONTUNMAP stand-in, 64 MiB populated",
            format!("{us:.1} µs{}", if ok { "" } else { " (failed)" }),
        );
        if let Some(m) = moved {
            unmap(m, len);
        }
        unmap(base, len);
    }
    // Which pages have memory behind them, as UFFDIO_REGISTER must know:
    // mincore after writes, reads, a move and a fresh mapping.
    {
        let len = PAGE * PAGES;
        let base = map(len, libc::PROT_READ | libc::PROT_WRITE);
        let mut vec = vec![0u8; PAGES];
        // Each census counts the pages by mincore's value, whose bits are
        // Darwin's MINCORE_* flags (0x1 in core, 0x20 paged out, 0x80
        // anonymous).
        let census = |at: usize, vec: &mut [u8]| -> (String, f64) {
            let start = Instant::now();
            // SAFETY: vec has one byte per page of the range.
            let rc = unsafe { libc::mincore(at as *mut _, len, vec.as_mut_ptr().cast()) };
            let us = start.elapsed().as_nanos() as f64 / 1000.0;
            if rc != 0 {
                return ("failed".into(), us);
            }
            let mut counts = std::collections::BTreeMap::new();
            for &b in vec.iter() {
                *counts.entry(b).or_insert(0usize) += 1;
            }
            let text = counts
                .iter()
                .map(|(v, n)| format!("{v:#04x}×{n}"))
                .collect::<Vec<_>>()
                .join(" ");
            (text, us)
        };
        let (fresh, us) = census(base, &mut vec);
        for i in (0..PAGES).step_by(2) {
            // SAFETY: the mapping just made.
            unsafe { ptr::write_volatile((base + i * PAGE) as *mut u8, 1) };
        }
        let (written, _) = census(base, &mut vec);
        for i in (1..PAGES).step_by(4) {
            // SAFETY: as above.
            unsafe { ptr::read_volatile((base + i * PAGE) as *const u8) };
        }
        let (read, _) = census(base, &mut vec);
        let moved = move_to(base, len, 0);
        // SAFETY: replaces the old range with an empty one.
        unsafe {
            libc::mmap(
                base as *mut _,
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        let (left, _) = census(base, &mut vec);
        let at_dest = moved.map_or_else(|| "no move".into(), |m| census(m, &mut vec).0);
        r.add(format!("mincore values of {PAGES} pages: fresh"), fresh);
        r.add("mincore values: half written", written);
        r.add("mincore values: then a quarter read", read);
        r.add("mincore values: replaced after the move", left);
        r.add("mincore values: moved to", at_dest);
        r.add("mincore of 64 MiB", format!("{us:.1} µs"));
        if let Some(m) = moved {
            unmap(m, len);
        }
        unmap(base, len);
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! `anzu`: developer commands.
//!
//! `anzu elf [--page BYTES] [--syscalls] PATH...` inspects every arm64 ELF
//! file under the given paths and prints one line per file, then a summary.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anzu_elf::{ElfReport, Linkage};

const USAGE: &str = "usage: anzu elf [--page BYTES] [--syscalls] PATH...";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("elf") => match elf(&args[1..]) {
            Ok(code) => code,
            Err(msg) => {
                eprintln!("anzu elf: {msg}\n{USAGE}");
                ExitCode::from(2)
            }
        },
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[derive(Default)]
struct Totals {
    files: u64,
    misaligned: Vec<PathBuf>,
    wx: Vec<PathBuf>,
    by_linkage: BTreeMap<&'static str, u64>,
    svc_sites: u64,
    svc_unknown: u64,
    tpidr_el0: u64,
    scs_files: u64,
    relocatable: u64,
    syscalls: BTreeMap<u32, u64>,
}

fn elf(args: &[String]) -> Result<ExitCode, String> {
    let mut page = 16384u64;
    let mut census = false;
    let mut roots = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--page" => {
                page = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|p: &u64| p.is_power_of_two())
                    .ok_or("--page wants a power of two")?;
            }
            "--syscalls" => census = true,
            _ => roots.push(PathBuf::from(a)),
        }
    }
    if roots.is_empty() {
        return Err("no paths given".into());
    }

    let mut files = Vec::new();
    for root in &roots {
        collect(root, &mut files).map_err(|e| format!("{}: {e}", root.display()))?;
    }
    files.sort();

    let mut t = Totals::default();
    for path in &files {
        let Ok(data) = std::fs::read(path) else {
            continue;
        };
        if !data.starts_with(b"\x7fELF") {
            continue;
        }
        match anzu_elf::inspect(&data) {
            Ok(r) => record(path, &r, page, &mut t),
            Err(e) => println!("{}\tskipped: {e}", path.display()),
        }
    }

    println!();
    println!(
        "{} arm64 ELF files; {:?}; {} relocatable objects skipped",
        t.files, t.by_linkage, t.relocatable
    );
    println!(
        "{} fit {page}-byte pages, {} do not",
        t.files - t.misaligned.len() as u64,
        t.misaligned.len()
    );
    for p in &t.misaligned {
        println!("  misaligned: {}", p.display());
    }
    for p in &t.wx {
        println!("  writable and executable segment: {}", p.display());
    }
    println!(
        "svc sites: {} ({} with a number the code does not state); tpidr_el0 accesses: {}",
        t.svc_sites, t.svc_unknown, t.tpidr_el0
    );
    println!("files with ShadowCallStack code: {}", t.scs_files);
    if census {
        println!("syscalls named at svc sites (number name sites):");
        for (nr, n) in &t.syscalls {
            println!(
                "  {nr:4} {:24} {n}",
                anzu_abi::syscall_name(*nr).unwrap_or("?")
            );
        }
    }
    Ok(if t.misaligned.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn record(path: &Path, r: &ElfReport, page: u64, t: &mut Totals) {
    let linkage = match &r.linkage {
        Linkage::Static => "static",
        Linkage::StaticPie => "static-pie",
        Linkage::Dynamic { .. } => "dynamic",
        Linkage::SharedObject => "shared",
        Linkage::Relocatable => {
            t.relocatable += 1;
            return;
        }
    };
    let fits = r.fits_page(page);
    let unknown = r
        .code
        .syscalls
        .iter()
        .filter(|s| s.number.is_none())
        .count() as u64;
    println!(
        "{}\t{linkage}\talign={:#x}\t{}\tsvc={}\ttpidr={}\tscs={}",
        path.display(),
        r.min_load_align().unwrap_or(0),
        if fits { "ok" } else { "MISALIGNED" },
        r.code.syscalls.len(),
        r.code.tpidr_el0_reads + r.code.tpidr_el0_writes,
        r.code.scs_sites,
    );
    t.files += 1;
    *t.by_linkage.entry(linkage).or_default() += 1;
    if !fits {
        t.misaligned.push(path.to_owned());
    }
    if r.has_wx_segment() {
        t.wx.push(path.to_owned());
    }
    t.svc_sites += r.code.syscalls.len() as u64;
    t.svc_unknown += unknown;
    t.tpidr_el0 += r.code.tpidr_el0_reads + r.code.tpidr_el0_writes;
    t.scs_files += u64::from(r.code.scs_sites > 0);
    for s in &r.code.syscalls {
        if let Some(nr) = s.number {
            *t.syscalls.entry(nr).or_default() += 1;
        }
    }
}

/// Every regular file under `path`, not following symlinks.
fn collect(path: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            collect(&entry?.path(), out)?;
        }
    } else if meta.is_file() {
        out.push(path.to_owned());
    }
    Ok(())
}

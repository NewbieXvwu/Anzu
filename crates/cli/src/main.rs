// SPDX-License-Identifier: GPL-3.0-or-later
//! `anzu`: developer commands.
//!
//! - `anzu elf [--page BYTES] [--syscalls] PATH...` inspects every arm64
//!   ELF file under the given paths and prints one line per file, then a
//!   summary.
//! - `anzu translate [--tp stub|sme] ELF -o IMAGE [--elf GUEST]` translates
//!   an ELF file into an Anzu image and, with `--elf`, writes the ELF file
//!   the guest sees in its place (`docs/loader.md`).
//! - `anzu translate [--tp stub|sme] --tree ROOT (-o OUT | --survey) [PATH...]`
//!   translates every arm64 program and library under ROOT (or under the
//!   given paths inside it) into `OUT/elf/PATH` and `OUT/image/PATH.anzu`.
//! - `anzu run [--root DIR [--translated OUT]] [--uid N] [--gid N]
//!   [--strace] IMAGE [ARGS...]`
//!   runs a signed image (Apple hosts only). With `--translated`, IMAGE is
//!   the program's guest path. The guest's environment comes from
//!   `ANZU_GUEST_ENV` (entries separated by `:`), or is anzu's own with
//!   `--inherit-env`, and its working directory from `--cwd DIR`.
//!   `--uid N` starts the guest with user id N and group id N (or
//!   `--gid`) in place of the host's; `--uid 0` is root, with every
//!   capability.
//! - `anzu props ROOT [-o DIR] [NAME...]` builds the system property
//!   files `init` would put in `/dev/__properties__` for an unpacked image
//!   root, writes them into DIR, and prints the value of each NAME.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anzu_elf::{ElfReport, Linkage};

const USAGE: &str = "usage: anzu elf [--page BYTES] [--syscalls] PATH...
       anzu translate [--tp stub|sme] ELF -o IMAGE [--elf GUEST]
       anzu translate [--tp stub|sme] --tree ROOT (-o OUT | --survey) [PATH...]
       anzu run [--root DIR [--translated OUT]] [--uid N] [--gid N] [--strace]
                IMAGE [ARGS...]
       anzu props ROOT [-o DIR] [NAME...]";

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
        Some("translate") => match translate(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("anzu translate: {msg}");
                ExitCode::from(1)
            }
        },
        Some("props") => match props(&args[1..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(msg) => {
                eprintln!("anzu props: {msg}");
                ExitCode::from(1)
            }
        },
        Some("run") => {
            let msg = run(&args[1..]);
            eprintln!("anzu run: {msg}");
            ExitCode::from(127)
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn props(args: &[String]) -> Result<(), String> {
    let mut root = None;
    let mut output = None;
    let mut names = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" => output = Some(PathBuf::from(it.next().ok_or("-o wants a directory")?)),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}\n{USAGE}")),
            _ if root.is_none() => root = Some(PathBuf::from(a)),
            _ => names.push(a.as_str()),
        }
    }
    let root = root.ok_or(format!("no image root\n{USAGE}"))?;
    let (props, warnings) =
        anzu_props::Properties::from_root(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    for w in &warnings {
        eprintln!("anzu props: skipped {w}");
    }
    for name in names {
        match props.get(name) {
            Some(value) => println!("{name}={value}"),
            None => println!("{name} is not set"),
        }
    }
    if let Some(dir) = output {
        props
            .write_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        eprintln!(
            "anzu props: wrote {} files to {}",
            props.files().len(),
            dir.display()
        );
    }
    Ok(())
}

fn translate(args: &[String]) -> Result<(), String> {
    let mut tp = anzu_image::TpMode::Stub;
    let mut tree = None;
    let mut survey = false;
    let mut output = None;
    let mut guest_elf = None;
    let mut paths = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--tp" => {
                tp = match it.next().map(String::as_str) {
                    Some("stub") => anzu_image::TpMode::Stub,
                    Some("sme") => anzu_image::TpMode::Sme,
                    _ => return Err("--tp wants stub or sme".into()),
                }
            }
            "-o" => output = Some(PathBuf::from(it.next().ok_or("-o wants a path")?)),
            "--elf" => guest_elf = Some(PathBuf::from(it.next().ok_or("--elf wants a path")?)),
            "--survey" => survey = true,
            "--tree" => tree = Some(PathBuf::from(it.next().ok_or("--tree wants a directory")?)),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}\n{USAGE}")),
            _ => paths.push(PathBuf::from(a)),
        }
    }
    if let Some(root) = tree {
        if survey == output.is_some() {
            return Err(USAGE.into());
        }
        return translate_tree(tp, &root, &paths, output.as_deref());
    }
    if survey {
        return Err(USAGE.into());
    }
    let output = output.ok_or(USAGE)?;
    let [input] = paths.as_slice() else {
        return Err(USAGE.into());
    };
    let data = std::fs::read(input).map_err(|e| format!("{}: {e}", input.display()))?;
    let t =
        anzu_translate::translate(&data, tp).map_err(|e| format!("{}: {e}", input.display()))?;
    std::fs::write(&output, &t.image).map_err(|e| format!("{}: {e}", output.display()))?;
    if let Some(path) = guest_elf {
        std::fs::write(&path, &t.elf).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    report(input, data.len(), &t);
    eprintln!(
        "{}: {} svc, {} tpidr_el0 reads, {} writes; {} bytes of stubs{}",
        input.display(),
        t.stats.svc,
        t.stats.tpidr_reads,
        t.stats.tpidr_writes,
        t.stats.stub_bytes,
        if t.stats.fips_hash {
            "; FIPS module hash replaced"
        } else {
            ""
        }
    );
    Ok(())
}

fn report(path: &Path, bytes: usize, t: &anzu_translate::Translation) {
    let s = &t.scan;
    let rewritten = t.stats.svc + t.stats.tpidr_reads + t.stats.tpidr_writes;
    let left = s.metadata + s.mapped_data + s.literal + s.unknown;
    let first = s
        .first_distance
        .map_or_else(|| "-".to_owned(), |n| n.to_string());
    println!(
        "{} bytes={bytes} rewritten={rewritten} left={left} metadata={} mapped_data={} literal={} unknown={} first_distance={first} max_distance={}",
        path.display(),
        s.metadata,
        s.mapped_data,
        s.literal,
        s.unknown,
        s.max_distance
    );
}

/// Whether `data` starts like an arm64 ELF program or shared library.
fn is_arm64_elf(data: &[u8]) -> bool {
    data.len() >= 20
        && data[..4] == *b"\x7fELF"
        && data[4] == 2
        && data[5] == 1
        && matches!(u16::from_le_bytes([data[16], data[17]]), 2 | 3)
        && u16::from_le_bytes([data[18], data[19]]) == 183
}

/// Match the unpacked APEX directory directly below the image's apex root.
fn legacy_vndk(rel: &Path) -> Option<&str> {
    let mut path = rel.strip_prefix("apex").ok()?.iter();
    let name = path.next()?.to_str()?;
    let version = name.strip_prefix("com.android.vndk.v")?;
    (path.next().is_some() && !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit()))
        .then_some(name)
}

fn translate_tree(
    tp: anzu_image::TpMode,
    root: &Path,
    paths: &[PathBuf],
    output: Option<&Path>,
) -> Result<(), String> {
    let mut files = Vec::new();
    let starts: Vec<PathBuf> = if paths.is_empty() {
        vec![root.to_owned()]
    } else {
        paths
            .iter()
            .map(|p| root.join(p.strip_prefix("/").unwrap_or(p)))
            .collect()
    };
    for start in &starts {
        collect(start, &mut files).map_err(|e| format!("{}: {e}", start.display()))?;
    }
    files.sort();
    let mut skipped = BTreeMap::<&str, u64>::new();
    let (mut done, mut failed, mut fips) = (0u64, 0u64, 0u64);
    for file in &files {
        let data = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        if !is_arm64_elf(&data) {
            continue;
        }
        let rel = file.strip_prefix(root).expect("collected under the root");
        if let Some(apex) = legacy_vndk(rel) {
            *skipped.entry(apex).or_default() += 1;
            continue;
        }
        let t = match anzu_translate::translate(&data, tp) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("/{}: {e}", rel.display());
                failed += 1;
                continue;
            }
        };
        done += 1;
        fips += u64::from(t.stats.fips_hash);
        let Some(output) = output else {
            report(rel, data.len(), &t);
            continue;
        };
        let elf = output.join("elf").join(rel);
        let mut image = output.join("image").join(rel).into_os_string();
        image.push(".anzu");
        for (path, bytes) in [(elf, &t.elf), (PathBuf::from(image), &t.image)] {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        // The ELF copy stands in for the original in the guest's view, so
        // it keeps the original's permissions (execute bits included).
        let perms = std::fs::metadata(file)
            .map_err(|e| format!("{}: {e}", file.display()))?
            .permissions();
        let elf = output.join("elf").join(rel);
        std::fs::set_permissions(&elf, perms).map_err(|e| format!("{}: {e}", elf.display()))?;
    }
    let legacy = skipped.values().sum::<u64>();
    for (name, count) in skipped {
        eprintln!("/apex/{name}: {count} legacy VNDK skipped");
    }
    eprintln!(
        "{done} files translated ({fips} FIPS module hashes replaced), {legacy} legacy VNDK skipped, {failed} failed"
    );
    if failed > 0 {
        return Err(format!("{failed} files could not be translated"));
    }
    Ok(())
}

#[cfg(target_vendor = "apple")]
fn run(mut args: &[String]) -> String {
    let mut root = None;
    let mut translated = None;
    let mut cwd = None;
    let mut uid = None;
    let mut gid = None;
    let mut cpu_profile = None;
    let mut cpu_profiles = None;
    let mut inherit_env = false;
    let mut strace = std::env::var_os("ANZU_STRACE").is_some_and(|v| v == "1");
    let check_invariants = std::env::var_os("ANZU_CHECK_INVARIANTS").is_some_and(|v| v == "1");
    loop {
        let flag = match args.first().map(String::as_str) {
            Some(f @ ("--inherit-env" | "--strace")) => f,
            Some(f) if f.starts_with("--") => f,
            _ => break,
        };
        if flag == "--inherit-env" || flag == "--strace" {
            if flag == "--strace" {
                strace = true;
            } else {
                inherit_env = true;
            }
            args = &args[1..];
            continue;
        }
        let Some(value) = args.get(1) else {
            return USAGE.into();
        };
        match flag {
            "--root" | "--translated" => {
                let p = match std::fs::canonicalize(value) {
                    Ok(p) => p,
                    Err(e) => return format!("{value}: {e}"),
                };
                if flag == "--root" {
                    root = Some(p);
                } else {
                    translated = Some(p);
                }
            }
            "--cwd" => cwd = Some(value.clone()),
            "--uid" | "--gid" => match value.parse::<u32>() {
                Ok(v) if flag == "--uid" => uid = Some(v),
                Ok(v) => gid = Some(v),
                Err(e) => return format!("{flag} {value}: {e}"),
            },
            "--cpu-profile" => match anzu_runtime::profile::Profile::parse(value) {
                Ok(p) => cpu_profile = Some(p),
                Err(e) => return format!("--cpu-profile {value:?}: {e}"),
            },
            "--cpu-profiles" => {
                let text = match std::fs::read_to_string(value) {
                    Ok(t) => t,
                    Err(e) => return format!("{value}: {e}"),
                };
                match anzu_runtime::profile::ProfileTable::parse(&text) {
                    Ok(t) => cpu_profiles = Some(t),
                    Err(e) => return format!("{value}: {e}"),
                }
            }
            _ => return USAGE.into(),
        }
        args = &args[2..];
    }
    let Some(program) = args.first() else {
        return USAGE.into();
    };
    if gid.is_some() && uid.is_none() {
        return "--gid needs --uid".into();
    }
    anzu_runtime::darwin::set_strace(strace);
    anzu_runtime::darwin::set_check_invariants(check_invariants);
    // The guest's argv[0] is the guest path with --translated, else the
    // image name without the .anzu suffix.
    let mut argv: Vec<String> = args.to_vec();
    if translated.is_none() {
        argv[0] = Path::new(program)
            .file_name()
            .map(|n| n.to_string_lossy().trim_end_matches(".anzu").to_string())
            .unwrap_or_default();
    }
    let env: Vec<String> = if inherit_env {
        std::env::vars_os()
            .map(|(k, v)| {
                let mut e = k;
                e.push("=");
                e.push(v);
                e.to_string_lossy().into_owned()
            })
            .collect()
    } else {
        std::env::var("ANZU_GUEST_ENV")
            .map(|e| {
                e.split(':')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    };
    let opts = anzu_runtime::darwin::Options {
        root: root.as_deref(),
        translated: translated.as_deref(),
        cwd,
        creds: uid.map(|u| anzu_runtime::cred::Creds::new(u, gid.unwrap_or(u))),
        cpu_profile,
        cpu_profiles,
        package: None,
    };
    match anzu_runtime::darwin::run(program, &argv, &env, &opts) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

#[cfg(not(target_vendor = "apple"))]
fn run(_args: &[String]) -> String {
    "running images needs an Apple host".into()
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

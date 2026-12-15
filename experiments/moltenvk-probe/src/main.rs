// SPDX-License-Identifier: GPL-3.0-or-later

//! Standalone MoltenVK capability probe for Apple Silicon and GitHub `macos-26`
//! runners (`#264`).
//!
//! Usage:
//! ```text
//! moltenvk-probe [--moltenvk <path/to/libMoltenVK.dylib>]
//! ```
//! Falls back to the `MOLTENVK_DYLIB` environment variable if `--moltenvk` is
//! not provided.

mod report;
mod spirv;

#[cfg(target_os = "macos")]
mod probe;

use std::path::PathBuf;
use std::process::ExitCode;

fn parse_moltenvk_arg() -> Result<Option<PathBuf>, String> {
    let mut args = std::env::args().skip(1);
    let mut path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--moltenvk" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--moltenvk requires a path argument".to_owned())?;
                path = Some(PathBuf::from(val));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: moltenvk-probe [--moltenvk <path/to/libMoltenVK.dylib>]\n\
                     Also reads MOLTENVK_DYLIB from the environment."
                );
                return Ok(None);
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }
    if path.is_none()
        && let Ok(env_path) = std::env::var("MOLTENVK_DYLIB")
        && !env_path.is_empty()
    {
        path = Some(PathBuf::from(env_path));
    }
    Ok(path)
}

#[cfg(target_os = "macos")]
fn main() -> ExitCode {
    let path = match parse_moltenvk_arg() {
        Ok(Some(p)) => p,
        Ok(None) => {
            // Either --help was printed or no path was supplied.
            if std::env::args().any(|a| a == "--help" || a == "-h") {
                return ExitCode::SUCCESS;
            }
            eprintln!("error: specify --moltenvk <path/to/libMoltenVK.dylib> or MOLTENVK_DYLIB");
            return ExitCode::from(2);
        }
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    match probe::run_probe(&path) {
        Ok(rep) => {
            let passed = rep.triangle_readback.passed;
            println!("{}", report::format_report(&rep));
            if passed {
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "error: offscreen triangle readback failed: {}",
                    rep.triangle_readback.detail
                );
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() -> ExitCode {
    // Keep platform-neutral helpers referenced on non-macOS hosts so dead_code
    // lints stay clean without `#[allow(dead_code)]`.
    let _ = (
        report::GFXSTREAM_REVISION,
        report::MOLTENVK_TAG,
        report::MOLTENVK_SHA256,
        report::REQUIREMENTS.len(),
        report::evaluate_requirements,
        report::verify_triangle_pixels,
        report::format_report,
        spirv::vertex_shader_words,
        spirv::fragment_shader_words,
    );
    match parse_moltenvk_arg() {
        Ok(_) => {
            eprintln!(
                "moltenvk-probe: MoltenVK Vulkan execution requires macOS \
                 (run `cargo test -p anzu-moltenvk-probe` on Linux to verify \
                 SPIR-V and report formatting)."
            );
            ExitCode::from(2)
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

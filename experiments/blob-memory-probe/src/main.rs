// SPDX-License-Identifier: GPL-3.0-or-later

//! Darwin host-visible blob memory probe (`#266`).

mod layout;
mod report;

#[cfg(target_os = "macos")]
mod probe;

use std::process::ExitCode;

#[cfg(target_os = "macos")]
fn main() -> ExitCode {
    match probe::run() {
        Ok(rep) => {
            println!("{}", report::format_report(&rep));
            // Require at least one full bidirectional backing path (all checks
            // passing in at least one category) so we catch broken harnesses
            // while still reporting PASS/FAIL faithfully if one candidate
            // mechanism (e.g. MTLHeap.contents) rejects mach_vm_remap.
            let mut categories: std::collections::BTreeMap<&str, bool> =
                std::collections::BTreeMap::new();
            for c in &rep.checks {
                let entry = categories.entry(c.category.as_str()).or_insert(true);
                *entry &= c.passed;
            }
            if categories.values().any(|&ok| ok) {
                ExitCode::SUCCESS
            } else {
                eprintln!(
                    "error: no candidate blob-memory backing passed all alias/coherence checks"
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
    // Keep platform-neutral helpers referenced on non-macOS hosts.
    let _ = (
        layout::PixelFormatKind::R8G8B8A8.minigbm_stride(1),
        layout::PixelFormatKind::R5G6B5.minigbm_stride(1),
        layout::summarize_strides,
        layout::fill_pattern,
        layout::verify_pattern,
        layout::verify_gpu_texture,
        report::percentile_us,
        report::format_report,
    );
    eprintln!(
        "blob-memory-probe: IOSurface/Metal/mach_vm_remap execution requires macOS \
         (run `cargo test -p anzu-blob-memory-probe` on Linux for layout/report tests)."
    );
    ExitCode::from(2)
}

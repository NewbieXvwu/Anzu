// SPDX-License-Identifier: GPL-3.0-or-later

//! Measures whether the kernel keeps a value that user code writes to
//! `TPIDR_EL0` (and, on CPUs with SME, `TPIDR2_EL0`) for each thread, across
//! the events that enter the kernel. See README.md beside this crate.

#[cfg(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux")))]
mod probe;

fn main() {
    #[cfg(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux")))]
    std::process::exit(probe::main());

    #[cfg(not(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux"))))]
    eprintln!("tpidr-probe runs on arm64 macOS or arm64 Linux only");
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Runs each instruction of a fixed list in a child process and reports what
//! happened: the value it left in `x0`, or the signal that killed it. See
//! README.md beside this crate.

#[cfg(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux")))]
mod probe;

fn main() {
    #[cfg(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux")))]
    probe::main();

    #[cfg(not(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux"))))]
    eprintln!("sysreg-probe runs on arm64 macOS or arm64 Linux only");
}

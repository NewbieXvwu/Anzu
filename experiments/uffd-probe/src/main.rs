// SPDX-License-Identifier: GPL-3.0-or-later
//! Measures the building blocks of userfaultfd's SIGBUS mode, which Android
//! 17's concurrent mark-compact collector uses: a thread touches a page that
//! is not there yet, gets a signal, installs the page with its contents and
//! returns to retry the access. On Linux the probe uses userfaultfd itself
//! (the control); on macOS it uses what the runtime would: a `PROT_NONE`
//! page, `mprotect` and Mach VM remapping. See `docs/gc.md`.

#[cfg(target_arch = "aarch64")]
mod probe;

#[cfg(target_arch = "aarch64")]
fn main() {
    probe::run();
}

#[cfg(not(target_arch = "aarch64"))]
fn main() {
    eprintln!("uffd-probe runs on arm64 only");
    std::process::exit(1);
}

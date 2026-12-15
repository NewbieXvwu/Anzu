// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS Metal + IOSurface + `CAMetalLayer` presentation probe.
//!
//! Creates a 1280x720 BGRA `IOSurface`, verifies `IOSurfaceLookup` round-trip,
//! wraps it as an `MTLTexture`, fills it with a deterministic pattern on the
//! GPU, blits it into a detached `CAMetalLayer` drawable, reads both back on
//! the CPU to verify byte-exact equality, and reports GPU family support plus
//! median/p99 frame times across 120 frames.

mod stats;

#[cfg(target_os = "macos")]
mod probe;

#[cfg(target_os = "macos")]
fn main() {
    probe::run();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("present-probe runs on macOS only");
    std::process::exit(1);
}

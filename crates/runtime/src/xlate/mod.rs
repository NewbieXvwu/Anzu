// SPDX-License-Identifier: GPL-3.0-or-later

//! Host-neutral Linux-to-Darwin translation tables for host-proxied sockets
//! and pseudo-terminals.
//!
//! Following [`crate::errno`], Darwin's numeric values and struct layouts are
//! written as plain Rust data so the translation logic builds and tests on
//! Linux as well as macOS, while `#[cfg(target_vendor = "apple")]` unit tests
//! cross-check every Darwin constant and struct size against the `libc` crate.

pub mod socket;
pub mod termios;

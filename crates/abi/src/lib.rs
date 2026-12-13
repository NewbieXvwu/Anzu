// SPDX-License-Identifier: GPL-3.0-or-later
//! The arm64 Linux user ABI as Android's userspace sees it.
//!
//! Host-neutral: nothing here depends on the platform the runtime runs on.
//! Definitions come from bionic's cleaned kernel UAPI headers, never from the
//! kernel tree (see CONTRIBUTING.md).

pub mod auxv;
pub mod errno;
mod syscalls;

pub use syscalls::{TABLE as SYSCALLS, nr};

/// The name of arm64 syscall `nr`, if it has one.
pub fn syscall_name(nr: u32) -> Option<&'static str> {
    SYSCALLS
        .binary_search_by_key(&nr, |&(n, _)| n)
        .ok()
        .map(|i| SYSCALLS[i].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_unique() {
        assert!(SYSCALLS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn well_known_numbers() {
        assert_eq!(nr::READ, 63);
        assert_eq!(nr::WRITE, 64);
        assert_eq!(nr::EXIT_GROUP, 94);
        assert_eq!(nr::MMAP, 222);
        assert_eq!(syscall_name(98), Some("futex"));
        assert_eq!(syscall_name(1000), None);
    }
}

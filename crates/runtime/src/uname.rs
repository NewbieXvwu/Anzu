// SPDX-License-Identifier: GPL-3.0-or-later
//! The `struct utsname` the runtime reports: six 65-byte fields.

/// Bytes in `struct utsname`.
pub const SIZE: usize = 6 * 65;

/// The kernel release Anzu reports, new enough for Android 17's bionic.
pub const RELEASE: &str = "6.12.0-anzu";

/// Fills a `struct utsname` for `nodename`.
pub fn utsname(nodename: &str) -> [u8; SIZE] {
    let mut u = [0u8; SIZE];
    let fields = [
        "Linux",
        nodename,
        RELEASE,
        "#1 SMP PREEMPT",
        "aarch64",
        "(none)",
    ];
    for (i, f) in fields.iter().enumerate() {
        let n = f.len().min(64);
        u[i * 65..i * 65 + n].copy_from_slice(&f.as_bytes()[..n]);
    }
    u
}

#[cfg(test)]
mod tests {
    #[test]
    fn fields() {
        let u = super::utsname("localhost");
        assert_eq!(&u[..6], b"Linux\0");
        assert_eq!(&u[4 * 65..4 * 65 + 8], b"aarch64\0");
    }
}

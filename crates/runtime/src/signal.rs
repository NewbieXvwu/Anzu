// SPDX-License-Identifier: GPL-3.0-or-later
//! Signal numbers: Linux's (arm64, asm-generic) and Darwin's differ above
//! the first few.

/// (Linux, Darwin) for every signal both have.
const MAP: &[(u32, u32)] = &[
    (1, 1),   // SIGHUP
    (2, 2),   // SIGINT
    (3, 3),   // SIGQUIT
    (4, 4),   // SIGILL
    (5, 5),   // SIGTRAP
    (6, 6),   // SIGABRT
    (7, 10),  // SIGBUS
    (8, 8),   // SIGFPE
    (9, 9),   // SIGKILL
    (10, 30), // SIGUSR1
    (11, 11), // SIGSEGV
    (12, 31), // SIGUSR2
    (13, 13), // SIGPIPE
    (14, 14), // SIGALRM
    (15, 15), // SIGTERM
    (17, 20), // SIGCHLD
    (18, 19), // SIGCONT
    (19, 17), // SIGSTOP
    (20, 18), // SIGTSTP
    (21, 21), // SIGTTIN
    (22, 22), // SIGTTOU
    (23, 16), // SIGURG
    (24, 24), // SIGXCPU
    (25, 25), // SIGXFSZ
    (26, 26), // SIGVTALRM
    (27, 27), // SIGPROF
    (28, 28), // SIGWINCH
    (29, 23), // SIGIO
    (31, 12), // SIGSYS
];

/// The Darwin signal for a Linux one, if Darwin has it.
pub fn to_darwin(linux: u32) -> Option<u32> {
    MAP.iter().find(|&&(l, _)| l == linux).map(|&(_, d)| d)
}

/// The Linux signal for a Darwin one, if Linux has it.
pub fn to_linux(darwin: u32) -> Option<u32> {
    MAP.iter().find(|&&(_, d)| d == darwin).map(|&(l, _)| l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_both_ways() {
        assert_eq!(to_darwin(17), Some(20));
        assert_eq!(to_linux(20), Some(17));
        assert_eq!(to_darwin(16), None); // SIGSTKFLT
        assert_eq!(to_linux(29), None); // SIGINFO
        for &(l, d) in MAP {
            assert_eq!(to_linux(to_darwin(l).unwrap()), Some(l));
            assert_eq!(to_darwin(to_linux(d).unwrap()), Some(d));
        }
    }
}

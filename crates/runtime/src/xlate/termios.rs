// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux-to-Darwin translation tables for `struct termios`, `struct termios2`,
//! `struct winsize`, baud rates, and TTY `ioctl` requests.
//!
//! Written from `man 3 termios`, `man 2 ioctl_tty`, bionic's cleaned UAPI
//! headers (`anzu_abi::uapi`), and Apple's open-source `sys/termios.h` and
//! `sys/ttycom.h`.

use anzu_abi::errno::{EINVAL, ENOTTY};
use anzu_abi::uapi;

/// Keep the existing request paths while sourcing the values from bionic.
pub mod linux {
    pub use anzu_abi::uapi::{TCGETS2, TCSETS2, TCSETSF2, TCSETSW2, TIOCGPTN, TIOCSPTLCK};
}

/// Darwin (64-bit macOS arm64) `termios` / `ttycom` constants and ABI structs
/// written as plain data.
pub mod darwin {
    pub const NCCS: usize = 20;
    pub const POSIX_VDISABLE: u8 = 0xff;

    // c_cc indices (sys/termios.h)
    pub const VEOF: usize = 0;
    pub const VEOL: usize = 1;
    pub const VEOL2: usize = 2;
    pub const VERASE: usize = 3;
    pub const VWERASE: usize = 4;
    pub const VKILL: usize = 5;
    pub const VREPRINT: usize = 6;
    pub const VINTR: usize = 8;
    pub const VQUIT: usize = 9;
    pub const VSUSP: usize = 10;
    pub const VDSUSP: usize = 11;
    pub const VSTART: usize = 12;
    pub const VSTOP: usize = 13;
    pub const VLNEXT: usize = 14;
    pub const VDISCARD: usize = 15;
    pub const VMIN: usize = 16;
    pub const VTIME: usize = 17;
    pub const VSTATUS: usize = 18;

    // c_iflag (sys/termios.h)
    pub const IGNBRK: u64 = 0x0000_0001;
    pub const BRKINT: u64 = 0x0000_0002;
    pub const IGNPAR: u64 = 0x0000_0004;
    pub const PARMRK: u64 = 0x0000_0008;
    pub const INPCK: u64 = 0x0000_0010;
    pub const ISTRIP: u64 = 0x0000_0020;
    pub const INLCR: u64 = 0x0000_0040;
    pub const IGNCR: u64 = 0x0000_0080;
    pub const ICRNL: u64 = 0x0000_0100;
    pub const IXON: u64 = 0x0000_0200;
    pub const IXOFF: u64 = 0x0000_0400;
    pub const IXANY: u64 = 0x0000_0800;
    pub const IMAXBEL: u64 = 0x0000_2000;
    pub const IUTF8: u64 = 0x0000_4000;

    // c_oflag (sys/termios.h)
    pub const OPOST: u64 = 0x0000_0001;
    pub const ONLCR: u64 = 0x0000_0002;
    pub const OXTABS: u64 = 0x0000_0004;
    pub const ONOEOT: u64 = 0x0000_0008;
    pub const OCRNL: u64 = 0x0000_0010;
    pub const ONOCR: u64 = 0x0000_0020;
    pub const ONLRET: u64 = 0x0000_0040;

    // c_cflag (sys/termios.h)
    pub const CSIZE: u64 = 0x0000_0300;
    pub const CS5: u64 = 0x0000_0000;
    pub const CS6: u64 = 0x0000_0100;
    pub const CS7: u64 = 0x0000_0200;
    pub const CS8: u64 = 0x0000_0300;
    pub const CSTOPB: u64 = 0x0000_0400;
    pub const CREAD: u64 = 0x0000_0800;
    pub const PARENB: u64 = 0x0000_1000;
    pub const PARODD: u64 = 0x0000_2000;
    pub const HUPCL: u64 = 0x0000_4000;
    pub const CLOCAL: u64 = 0x0000_8000;
    pub const CRTSCTS: u64 = 0x0003_0000;

    // c_lflag (sys/termios.h)
    pub const ECHOKE: u64 = 0x0000_0001;
    pub const ECHOE: u64 = 0x0000_0002;
    pub const ECHOK: u64 = 0x0000_0004;
    pub const ECHO: u64 = 0x0000_0008;
    pub const ECHONL: u64 = 0x0000_0010;
    pub const ECHOPRT: u64 = 0x0000_0020;
    pub const ECHOCTL: u64 = 0x0000_0040;
    pub const ISIG: u64 = 0x0000_0080;
    pub const ICANON: u64 = 0x0000_0100;
    pub const IEXTEN: u64 = 0x0000_0400;
    pub const TOSTOP: u64 = 0x0040_0000;
    pub const FLUSHO: u64 = 0x0080_0000;
    pub const PENDIN: u64 = 0x2000_0000;
    pub const NOFLSH: u64 = 0x8000_0000;

    // tcflush / tcflow actions (sys/termios.h)
    pub const TCIFLUSH: i32 = 1;
    pub const TCOFLUSH: i32 = 2;
    pub const TCIOFLUSH: i32 = 3;

    pub const TCOOFF: i32 = 1;
    pub const TCOON: i32 = 2;
    pub const TCIOFF: i32 = 3;
    pub const TCION: i32 = 4;

    // 64-bit Darwin TTY ioctl numbers (sys/ttycom.h, sys/filio.h)
    // sizeof(struct termios) == 72 == 0x48 on aarch64-apple-darwin.
    pub const TIOCEXCL: u64 = 0x2000_740d;
    pub const TIOCNXCL: u64 = 0x2000_740e;
    pub const TIOCFLUSH: u64 = 0x8004_7410;
    pub const TIOCGETA: u64 = 0x4048_7413;
    pub const TIOCSETA: u64 = 0x8048_7414;
    pub const TIOCSETAW: u64 = 0x8048_7415;
    pub const TIOCSETAF: u64 = 0x8048_7416;
    pub const TIOCPTYUNLK: u64 = 0x2000_7452;
    pub const TIOCPTYGNAME: u64 = 0x4080_7453;
    pub const TIOCPTYGRANT: u64 = 0x2000_7454;
    pub const TIOCDRAIN: u64 = 0x2000_745e;
    pub const TIOCSCTTY: u64 = 0x2000_7461;
    pub const TIOCSWINSZ: u64 = 0x8008_7467;
    pub const TIOCGWINSZ: u64 = 0x4008_7468;
    pub const TIOCSTART: u64 = 0x2000_746e;
    pub const TIOCSTOP: u64 = 0x2000_746f;
    pub const TIOCNOTTY: u64 = 0x2000_7471;
    pub const TIOCOUTQ: u64 = 0x4004_7473;
    pub const TIOCSPGRP: u64 = 0x8004_7476;
    pub const TIOCGPGRP: u64 = 0x4004_7477;
    pub const TIOCCBRK: u64 = 0x2000_747a;
    pub const TIOCSBRK: u64 = 0x2000_747b;
    pub const TIOCIXOFF: u64 = 0x2000_7480;
    pub const TIOCIXON: u64 = 0x2000_7481;

    pub const FIONREAD: u64 = 0x4004_667f;
    pub const FIONBIO: u64 = 0x8004_667e;

    /// 64-bit Darwin `struct termios` (72 bytes, `tcflag_t = u64`, `speed_t = u64`).
    #[repr(C)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct DarwinTermios {
        pub c_iflag: u64,
        pub c_oflag: u64,
        pub c_cflag: u64,
        pub c_lflag: u64,
        pub c_cc: [u8; NCCS],
        pub c_ispeed: u64,
        pub c_ospeed: u64,
    }

    impl Default for DarwinTermios {
        fn default() -> Self {
            Self {
                c_iflag: 0,
                c_oflag: 0,
                c_cflag: 0,
                c_lflag: 0,
                c_cc: [POSIX_VDISABLE; NCCS],
                c_ispeed: 0,
                c_ospeed: 0,
            }
        }
    }

    /// Darwin `struct winsize` (8 bytes).
    #[repr(C)]
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct DarwinWinsize {
        pub ws_row: u16,
        pub ws_col: u16,
        pub ws_xpixel: u16,
        pub ws_ypixel: u16,
    }

    pub const SIZEOF_TERMIOS: usize = core::mem::size_of::<DarwinTermios>();
    pub const SIZEOF_WINSIZE: usize = core::mem::size_of::<DarwinWinsize>();
}

const IFLAG_MAP: &[(u32, u64)] = &[
    (uapi::IGNBRK, darwin::IGNBRK),
    (uapi::BRKINT, darwin::BRKINT),
    (uapi::IGNPAR, darwin::IGNPAR),
    (uapi::PARMRK, darwin::PARMRK),
    (uapi::INPCK, darwin::INPCK),
    (uapi::ISTRIP, darwin::ISTRIP),
    (uapi::INLCR, darwin::INLCR),
    (uapi::IGNCR, darwin::IGNCR),
    (uapi::ICRNL, darwin::ICRNL),
    (uapi::IXON, darwin::IXON),
    (uapi::IXANY, darwin::IXANY),
    (uapi::IXOFF, darwin::IXOFF),
    (uapi::IMAXBEL, darwin::IMAXBEL),
    (uapi::IUTF8, darwin::IUTF8),
];

const OFLAG_MAP: &[(u32, u64)] = &[
    (uapi::OPOST, darwin::OPOST),
    (uapi::ONLCR, darwin::ONLCR),
    (uapi::OCRNL, darwin::OCRNL),
    (uapi::ONOCR, darwin::ONOCR),
    (uapi::ONLRET, darwin::ONLRET),
];

const CFLAG_MAP: &[(u32, u64)] = &[
    (uapi::CSTOPB, darwin::CSTOPB),
    (uapi::CREAD, darwin::CREAD),
    (uapi::PARENB, darwin::PARENB),
    (uapi::PARODD, darwin::PARODD),
    (uapi::HUPCL, darwin::HUPCL),
    (uapi::CLOCAL, darwin::CLOCAL),
    (uapi::CRTSCTS, darwin::CRTSCTS),
];

const LFLAG_MAP: &[(u32, u64)] = &[
    (uapi::ISIG, darwin::ISIG),
    (uapi::ICANON, darwin::ICANON),
    (uapi::ECHO, darwin::ECHO),
    (uapi::ECHOE, darwin::ECHOE),
    (uapi::ECHOK, darwin::ECHOK),
    (uapi::ECHONL, darwin::ECHONL),
    (uapi::NOFLSH, darwin::NOFLSH),
    (uapi::TOSTOP, darwin::TOSTOP),
    (uapi::ECHOCTL, darwin::ECHOCTL),
    (uapi::ECHOPRT, darwin::ECHOPRT),
    (uapi::ECHOKE, darwin::ECHOKE),
    (uapi::FLUSHO, darwin::FLUSHO),
    (uapi::PENDIN, darwin::PENDIN),
    (uapi::IEXTEN, darwin::IEXTEN),
];

const CC_INDEX_MAP: &[(usize, usize)] = &[
    (uapi::VINTR as usize, darwin::VINTR),
    (uapi::VQUIT as usize, darwin::VQUIT),
    (uapi::VERASE as usize, darwin::VERASE),
    (uapi::VKILL as usize, darwin::VKILL),
    (uapi::VEOF as usize, darwin::VEOF),
    (uapi::VTIME as usize, darwin::VTIME),
    (uapi::VMIN as usize, darwin::VMIN),
    (uapi::VSTART as usize, darwin::VSTART),
    (uapi::VSTOP as usize, darwin::VSTOP),
    (uapi::VSUSP as usize, darwin::VSUSP),
    (uapi::VEOL as usize, darwin::VEOL),
    (uapi::VREPRINT as usize, darwin::VREPRINT),
    (uapi::VDISCARD as usize, darwin::VDISCARD),
    (uapi::VWERASE as usize, darwin::VWERASE),
    (uapi::VLNEXT as usize, darwin::VLNEXT),
    (uapi::VEOL2 as usize, darwin::VEOL2),
];

const BAUD_TABLE: &[(u32, u64)] = &[
    (uapi::B0, 0),
    (uapi::B50, 50),
    (uapi::B75, 75),
    (uapi::B110, 110),
    (uapi::B134, 134),
    (uapi::B150, 150),
    (uapi::B200, 200),
    (uapi::B300, 300),
    (uapi::B600, 600),
    (uapi::B1200, 1200),
    (uapi::B1800, 1800),
    (uapi::B2400, 2400),
    (uapi::B4800, 4800),
    (uapi::B9600, 9600),
    (uapi::B19200, 19200),
    (uapi::B38400, 38400),
    (uapi::B57600, 57600),
    (uapi::B115200, 115200),
    (uapi::B230400, 230400),
    (uapi::B460800, 460800),
    (uapi::B500000, 500000),
    (uapi::B576000, 576000),
    (uapi::B921600, 921600),
    (uapi::B1000000, 1_000_000),
    (uapi::B1152000, 1_152_000),
    (uapi::B1500000, 1_500_000),
    (uapi::B2000000, 2_000_000),
    (uapi::B2500000, 2_500_000),
    (uapi::B3000000, 3_000_000),
    (uapi::B3500000, 3_500_000),
    (uapi::B4000000, 4_000_000),
];

const IBSHIFT: u32 = 16;

/// Converts a Linux `CBAUD` encoded baud code (e.g. `B115200`) to a numeric
/// Darwin `speed_t` (`u64` bits/sec). Returns `None` for `BOTHER` or unknown
/// codes.
pub fn baud_linux_code_to_speed(code: u32) -> Option<u64> {
    let masked = code & uapi::CBAUD;
    if masked == uapi::BOTHER {
        return None;
    }
    BAUD_TABLE
        .iter()
        .find_map(|&(c, spd)| (c == masked).then_some(spd))
}

/// Converts a numeric Darwin `speed_t` (bits/sec) to a Linux `CBAUD` code,
/// returning `uapi::BOTHER` when `speed` is not a standard Linux table entry.
pub fn speed_to_linux_baud_code(speed: u64) -> u32 {
    BAUD_TABLE
        .iter()
        .find_map(|&(c, spd)| (spd == speed).then_some(c))
        .unwrap_or(uapi::BOTHER)
}

pub fn iflag_linux_to_darwin(l: u32) -> u64 {
    let mut d = 0u64;
    for &(lb, db) in IFLAG_MAP {
        if (l & lb) != 0 {
            d |= db;
        }
    }
    d
}

pub fn iflag_darwin_to_linux(d: u64) -> u32 {
    let mut l = 0u32;
    for &(lb, db) in IFLAG_MAP {
        if (d & db) != 0 {
            l |= lb;
        }
    }
    l
}

pub fn oflag_linux_to_darwin(l: u32) -> u64 {
    let mut d = 0u64;
    for &(lb, db) in OFLAG_MAP {
        if (l & lb) != 0 {
            d |= db;
        }
    }
    if (l & uapi::TABDLY) == uapi::XTABS {
        d |= darwin::OXTABS;
    }
    d
}

pub fn oflag_darwin_to_linux(d: u64) -> u32 {
    let mut l = 0u32;
    for &(lb, db) in OFLAG_MAP {
        if (d & db) != 0 {
            l |= lb;
        }
    }
    if (d & darwin::OXTABS) != 0 {
        l |= uapi::XTABS;
    }
    l
}

pub fn cflag_linux_to_darwin(l: u32) -> u64 {
    let mut d = match l & uapi::CSIZE {
        uapi::CS5 => darwin::CS5,
        uapi::CS6 => darwin::CS6,
        uapi::CS7 => darwin::CS7,
        _ => darwin::CS8,
    };
    for &(lb, db) in CFLAG_MAP {
        if (l & lb) != 0 {
            d |= db;
        }
    }
    d
}

pub fn cflag_darwin_to_linux(d: u64, ispeed: u64, ospeed: u64) -> u32 {
    let mut l = match d & darwin::CSIZE {
        darwin::CS5 => uapi::CS5,
        darwin::CS6 => uapi::CS6,
        darwin::CS7 => uapi::CS7,
        _ => uapi::CS8,
    };
    for &(lb, db) in CFLAG_MAP {
        if (d & db) != 0 {
            l |= lb;
        }
    }
    let out_code = speed_to_linux_baud_code(ospeed);
    l |= out_code;
    if ispeed != 0 && ispeed != ospeed {
        let in_code = speed_to_linux_baud_code(ispeed);
        l |= (in_code << IBSHIFT) & uapi::CIBAUD;
    }
    l
}

pub fn lflag_linux_to_darwin(l: u32) -> u64 {
    let mut d = 0u64;
    for &(lb, db) in LFLAG_MAP {
        if (l & lb) != 0 {
            d |= db;
        }
    }
    d
}

pub fn lflag_darwin_to_linux(d: u64) -> u32 {
    let mut l = 0u32;
    for &(lb, db) in LFLAG_MAP {
        if (d & db) != 0 {
            l |= lb;
        }
    }
    l
}

fn cc_linux_to_darwin(src: &[u8; 19]) -> [u8; darwin::NCCS] {
    let mut dst = [darwin::POSIX_VDISABLE; darwin::NCCS];
    for &(li, di) in CC_INDEX_MAP {
        dst[di] = src[li];
    }
    dst
}

fn cc_darwin_to_linux(src: &[u8; darwin::NCCS]) -> [u8; 19] {
    let mut dst = [0u8; 19];
    for &(li, di) in CC_INDEX_MAP {
        dst[li] = src[di];
    }
    dst
}

/// Converts a Linux `struct termios` to Darwin `DarwinTermios`.
pub fn termios_linux_to_darwin(l: &uapi::termios) -> darwin::DarwinTermios {
    let ospeed = baud_linux_code_to_speed(l.c_cflag & uapi::CBAUD).unwrap_or(38400);
    let in_bits = (l.c_cflag & uapi::CIBAUD) >> IBSHIFT;
    let ispeed = if in_bits == 0 {
        ospeed
    } else {
        baud_linux_code_to_speed(in_bits).unwrap_or(ospeed)
    };
    darwin::DarwinTermios {
        c_iflag: iflag_linux_to_darwin(l.c_iflag),
        c_oflag: oflag_linux_to_darwin(l.c_oflag),
        c_cflag: cflag_linux_to_darwin(l.c_cflag),
        c_lflag: lflag_linux_to_darwin(l.c_lflag),
        c_cc: cc_linux_to_darwin(&l.c_cc),
        c_ispeed: ispeed,
        c_ospeed: ospeed,
    }
}

/// Converts a Darwin `DarwinTermios` back to Linux `struct termios`.
pub fn termios_darwin_to_linux(d: &darwin::DarwinTermios) -> uapi::termios {
    uapi::termios {
        c_iflag: iflag_darwin_to_linux(d.c_iflag),
        c_oflag: oflag_darwin_to_linux(d.c_oflag),
        c_cflag: cflag_darwin_to_linux(d.c_cflag, d.c_ispeed, d.c_ospeed),
        c_lflag: lflag_darwin_to_linux(d.c_lflag),
        c_line: 0,
        c_cc: cc_darwin_to_linux(&d.c_cc),
    }
}

/// Converts a Linux `struct termios2` (supporting `BOTHER` arbitrary speeds) to
/// Darwin `DarwinTermios`.
pub fn termios2_linux_to_darwin(l: &uapi::termios2) -> darwin::DarwinTermios {
    let out_code = l.c_cflag & uapi::CBAUD;
    let ospeed = if out_code == uapi::BOTHER {
        u64::from(l.c_ospeed)
    } else {
        baud_linux_code_to_speed(out_code).unwrap_or(u64::from(l.c_ospeed))
    };
    let in_code = (l.c_cflag & uapi::CIBAUD) >> IBSHIFT;
    let ispeed = if in_code == uapi::BOTHER {
        u64::from(l.c_ispeed)
    } else if in_code == 0 {
        if out_code == uapi::BOTHER && l.c_ispeed != 0 {
            u64::from(l.c_ispeed)
        } else {
            ospeed
        }
    } else {
        baud_linux_code_to_speed(in_code).unwrap_or(ospeed)
    };
    darwin::DarwinTermios {
        c_iflag: iflag_linux_to_darwin(l.c_iflag),
        c_oflag: oflag_linux_to_darwin(l.c_oflag),
        c_cflag: cflag_linux_to_darwin(l.c_cflag),
        c_lflag: lflag_linux_to_darwin(l.c_lflag),
        c_cc: cc_linux_to_darwin(&l.c_cc),
        c_ispeed: ispeed,
        c_ospeed: ospeed,
    }
}

/// Converts a Darwin `DarwinTermios` back to Linux `struct termios2`.
pub fn termios2_darwin_to_linux(d: &darwin::DarwinTermios) -> uapi::termios2 {
    uapi::termios2 {
        c_iflag: iflag_darwin_to_linux(d.c_iflag),
        c_oflag: oflag_darwin_to_linux(d.c_oflag),
        c_cflag: cflag_darwin_to_linux(d.c_cflag, d.c_ispeed, d.c_ospeed),
        c_lflag: lflag_darwin_to_linux(d.c_lflag),
        c_line: 0,
        c_cc: cc_darwin_to_linux(&d.c_cc),
        c_ispeed: d.c_ispeed.min(u64::from(u32::MAX)) as u32,
        c_ospeed: d.c_ospeed.min(u64::from(u32::MAX)) as u32,
    }
}

/// Converts a Linux `struct winsize` to Darwin `DarwinWinsize`.
pub fn winsize_linux_to_darwin(l: &uapi::winsize) -> darwin::DarwinWinsize {
    darwin::DarwinWinsize {
        ws_row: l.ws_row,
        ws_col: l.ws_col,
        ws_xpixel: l.ws_xpixel,
        ws_ypixel: l.ws_ypixel,
    }
}

/// Converts a Darwin `DarwinWinsize` back to Linux `struct winsize`.
pub fn winsize_darwin_to_linux(d: &darwin::DarwinWinsize) -> uapi::winsize {
    uapi::winsize {
        ws_row: d.ws_row,
        ws_col: d.ws_col,
        ws_xpixel: d.ws_xpixel,
        ws_ypixel: d.ws_ypixel,
    }
}

/// Decodes a Linux `struct winsize` from a raw byte buffer (`EINVAL` if < 8 bytes).
pub fn winsize_from_linux_bytes(buf: &[u8]) -> Result<uapi::winsize, i64> {
    if buf.len() < core::mem::size_of::<uapi::winsize>() {
        return Err(EINVAL);
    }
    Ok(uapi::winsize {
        ws_row: u16::from_ne_bytes([buf[0], buf[1]]),
        ws_col: u16::from_ne_bytes([buf[2], buf[3]]),
        ws_xpixel: u16::from_ne_bytes([buf[4], buf[5]]),
        ws_ypixel: u16::from_ne_bytes([buf[6], buf[7]]),
    })
}

/// Encodes a Linux `struct winsize` to 8 raw bytes.
pub fn winsize_to_linux_bytes(ws: &uapi::winsize) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&ws.ws_row.to_ne_bytes());
    out[2..4].copy_from_slice(&ws.ws_col.to_ne_bytes());
    out[4..6].copy_from_slice(&ws.ws_xpixel.to_ne_bytes());
    out[6..8].copy_from_slice(&ws.ws_ypixel.to_ne_bytes());
    out
}

/// Translates Linux `TCFLSH` queue selector (`TCIFLUSH`, `TCOFLUSH`,
/// `TCIOFLUSH`) to Darwin's `tcflush` / `TIOCFLUSH` selector.
pub fn tcflush_queue_linux_to_darwin(linux_queue: i32) -> Result<i32, i64> {
    match linux_queue as u32 {
        uapi::TCIFLUSH => Ok(darwin::TCIFLUSH),
        uapi::TCOFLUSH => Ok(darwin::TCOFLUSH),
        uapi::TCIOFLUSH => Ok(darwin::TCIOFLUSH),
        _ => Err(EINVAL),
    }
}

/// Translates Linux `TCXONC` flow-control action (`TCOOFF`, `TCOON`, `TCIOFF`,
/// `TCION`) to Darwin's `tcflow` selector.
pub fn tcflow_action_linux_to_darwin(linux_action: i32) -> Result<i32, i64> {
    match linux_action as u32 {
        uapi::TCOOFF => Ok(darwin::TCOOFF),
        uapi::TCOON => Ok(darwin::TCOON),
        uapi::TCIOFF => Ok(darwin::TCIOFF),
        uapi::TCION => Ok(darwin::TCION),
        _ => Err(EINVAL),
    }
}

/// Action returned by [`tty_ioctl_linux_to_darwin`] for TTY / PTY `ioctl(2)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TtyIoctlAction {
    /// Query terminal attributes (`TCGETS` / `TCGETS2` -> `TIOCGETA`).
    GetTermios { darwin_req: u64, termios2: bool },
    /// Set terminal attributes (`TCSETS*` / `TCSETS*2` -> `TIOCSETA*`).
    SetTermios { darwin_req: u64, termios2: bool },
    /// Query or set window size (`TIOCGWINSZ` / `TIOCSWINSZ`).
    Winsize { darwin_req: u64, write: bool },
    /// Direct `c_int` pointer ioctl (`TIOCGPGRP`, `TIOCSPGRP`, `FIONREAD`,
    /// `FIONBIO`, `TIOCOUTQ`).
    DirectInt { darwin_req: u64 },
    /// Direct no-argument ioctl (`TIOCSCTTY`, `TIOCNOTTY`, `TIOCEXCL`,
    /// `TIOCNXCL`, `TIOCSBRK`, `TIOCCBRK`).
    DirectVoid { darwin_req: u64 },
    /// `TIOCGPTN`: query PTY slave number (caller uses `ptsname` / `TIOCPTYGNAME`).
    PtyGetNumber,
    /// `TIOCSPTLCK`: unlock/lock PTY slave (caller calls `grantpt`/`unlockpt`
    /// or `TIOCPTYGRANT`/`TIOCPTYUNLK`).
    PtySetLock,
    /// `TCFLSH`: flush input/output queues via [`tcflush_queue_linux_to_darwin`].
    Flush,
    /// `TCXONC`: software flow control via [`tcflow_action_linux_to_darwin`].
    FlowControl,
    /// `TCSBRK`: arg == 0 sends break (`tcsendbreak`), arg != 0 drains (`TIOCDRAIN`).
    SendBreak,
}

/// Translates a Linux arm64 TTY/PTY `ioctl(2)` request number to its Darwin
/// action (`ENOTTY` for unrecognized requests).
pub fn tty_ioctl_linux_to_darwin(linux_req: u32) -> Result<TtyIoctlAction, i64> {
    match linux_req {
        uapi::TCGETS => Ok(TtyIoctlAction::GetTermios {
            darwin_req: darwin::TIOCGETA,
            termios2: false,
        }),
        linux::TCGETS2 => Ok(TtyIoctlAction::GetTermios {
            darwin_req: darwin::TIOCGETA,
            termios2: true,
        }),
        uapi::TCSETS => Ok(TtyIoctlAction::SetTermios {
            darwin_req: darwin::TIOCSETA,
            termios2: false,
        }),
        uapi::TCSETSW => Ok(TtyIoctlAction::SetTermios {
            darwin_req: darwin::TIOCSETAW,
            termios2: false,
        }),
        uapi::TCSETSF => Ok(TtyIoctlAction::SetTermios {
            darwin_req: darwin::TIOCSETAF,
            termios2: false,
        }),
        linux::TCSETS2 => Ok(TtyIoctlAction::SetTermios {
            darwin_req: darwin::TIOCSETA,
            termios2: true,
        }),
        linux::TCSETSW2 => Ok(TtyIoctlAction::SetTermios {
            darwin_req: darwin::TIOCSETAW,
            termios2: true,
        }),
        linux::TCSETSF2 => Ok(TtyIoctlAction::SetTermios {
            darwin_req: darwin::TIOCSETAF,
            termios2: true,
        }),
        uapi::TIOCGWINSZ => Ok(TtyIoctlAction::Winsize {
            darwin_req: darwin::TIOCGWINSZ,
            write: false,
        }),
        uapi::TIOCSWINSZ => Ok(TtyIoctlAction::Winsize {
            darwin_req: darwin::TIOCSWINSZ,
            write: true,
        }),
        uapi::TIOCGPGRP => Ok(TtyIoctlAction::DirectInt {
            darwin_req: darwin::TIOCGPGRP,
        }),
        uapi::TIOCSPGRP => Ok(TtyIoctlAction::DirectInt {
            darwin_req: darwin::TIOCSPGRP,
        }),
        uapi::FIONREAD => Ok(TtyIoctlAction::DirectInt {
            darwin_req: darwin::FIONREAD,
        }),
        uapi::FIONBIO => Ok(TtyIoctlAction::DirectInt {
            darwin_req: darwin::FIONBIO,
        }),
        uapi::TIOCOUTQ => Ok(TtyIoctlAction::DirectInt {
            darwin_req: darwin::TIOCOUTQ,
        }),
        uapi::TIOCSCTTY => Ok(TtyIoctlAction::DirectVoid {
            darwin_req: darwin::TIOCSCTTY,
        }),
        uapi::TIOCNOTTY => Ok(TtyIoctlAction::DirectVoid {
            darwin_req: darwin::TIOCNOTTY,
        }),
        uapi::TIOCEXCL => Ok(TtyIoctlAction::DirectVoid {
            darwin_req: darwin::TIOCEXCL,
        }),
        uapi::TIOCNXCL => Ok(TtyIoctlAction::DirectVoid {
            darwin_req: darwin::TIOCNXCL,
        }),
        uapi::TIOCSBRK => Ok(TtyIoctlAction::DirectVoid {
            darwin_req: darwin::TIOCSBRK,
        }),
        uapi::TIOCCBRK => Ok(TtyIoctlAction::DirectVoid {
            darwin_req: darwin::TIOCCBRK,
        }),
        linux::TIOCGPTN => Ok(TtyIoctlAction::PtyGetNumber),
        linux::TIOCSPTLCK => Ok(TtyIoctlAction::PtySetLock),
        uapi::TCFLSH => Ok(TtyIoctlAction::Flush),
        uapi::TCXONC => Ok(TtyIoctlAction::FlowControl),
        uapi::TCSBRK => Ok(TtyIoctlAction::SendBreak),
        _ => Err(ENOTTY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_and_raw_termios_round_trip() {
        // Canonical cooked terminal at 38400 bps (typical `sh` / `adb shell`).
        let mut cooked = uapi::termios {
            c_iflag: uapi::ICRNL | uapi::IXON | uapi::IUTF8,
            c_oflag: uapi::OPOST | uapi::ONLCR,
            c_cflag: uapi::B38400 | uapi::CS8 | uapi::CREAD | uapi::HUPCL,
            c_lflag: uapi::ISIG
                | uapi::ICANON
                | uapi::ECHO
                | uapi::ECHOE
                | uapi::ECHOK
                | uapi::ECHOCTL
                | uapi::ECHOKE
                | uapi::IEXTEN,
            c_line: 0,
            c_cc: [0; 19],
        };
        cooked.c_cc[uapi::VINTR as usize] = 3; // ^C
        cooked.c_cc[uapi::VQUIT as usize] = 28; // ^\
        cooked.c_cc[uapi::VERASE as usize] = 127; // DEL
        cooked.c_cc[uapi::VKILL as usize] = 21; // ^U
        cooked.c_cc[uapi::VEOF as usize] = 4; // ^D
        cooked.c_cc[uapi::VSTART as usize] = 17; // ^Q
        cooked.c_cc[uapi::VSTOP as usize] = 19; // ^S
        cooked.c_cc[uapi::VSUSP as usize] = 26; // ^Z
        cooked.c_cc[uapi::VMIN as usize] = 1;
        cooked.c_cc[uapi::VTIME as usize] = 0;

        let d = termios_linux_to_darwin(&cooked);
        assert_eq!(d.c_iflag, darwin::ICRNL | darwin::IXON | darwin::IUTF8);
        assert_eq!(d.c_oflag, darwin::OPOST | darwin::ONLCR);
        assert_eq!(d.c_cflag, darwin::CS8 | darwin::CREAD | darwin::HUPCL);
        assert_eq!(
            d.c_lflag,
            darwin::ISIG
                | darwin::ICANON
                | darwin::ECHO
                | darwin::ECHOE
                | darwin::ECHOK
                | darwin::ECHOCTL
                | darwin::ECHOKE
                | darwin::IEXTEN
        );
        assert_eq!(d.c_cc[darwin::VINTR], 3);
        assert_eq!(d.c_cc[darwin::VEOF], 4);
        assert_eq!(d.c_cc[darwin::VMIN], 1);
        assert_eq!(d.c_ispeed, 38400);
        assert_eq!(d.c_ospeed, 38400);

        let back = termios_darwin_to_linux(&d);
        assert_eq!(back.c_iflag, cooked.c_iflag);
        assert_eq!(back.c_oflag, cooked.c_oflag);
        assert_eq!(back.c_cflag, cooked.c_cflag);
        assert_eq!(back.c_lflag, cooked.c_lflag);
        assert_eq!(back.c_cc, cooked.c_cc);

        // Raw mode (cfmakeraw) at 115200 bps.
        let mut raw = uapi::termios {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: uapi::B115200 | uapi::CS8 | uapi::CREAD | uapi::CLOCAL,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0; 19],
        };
        raw.c_cc[uapi::VMIN as usize] = 1;
        raw.c_cc[uapi::VTIME as usize] = 5;

        let d_raw = termios_linux_to_darwin(&raw);
        assert_eq!(d_raw.c_iflag, 0);
        assert_eq!(d_raw.c_oflag, 0);
        assert_eq!(d_raw.c_lflag, 0);
        assert_eq!(d_raw.c_cflag, darwin::CS8 | darwin::CREAD | darwin::CLOCAL);
        assert_eq!(d_raw.c_cc[darwin::VMIN], 1);
        assert_eq!(d_raw.c_cc[darwin::VTIME], 5);
        assert_eq!(d_raw.c_ospeed, 115200);
        assert_eq!(termios_darwin_to_linux(&d_raw).c_cflag, raw.c_cflag);
    }

    #[test]
    fn generated_termios2_requests_select_the_expected_actions() {
        assert_eq!(
            tty_ioctl_linux_to_darwin(uapi::TCGETS2),
            Ok(TtyIoctlAction::GetTermios {
                darwin_req: darwin::TIOCGETA,
                termios2: true,
            })
        );
        for (request, darwin_req) in [
            (uapi::TCSETS2, darwin::TIOCSETA),
            (uapi::TCSETSW2, darwin::TIOCSETAW),
            (uapi::TCSETSF2, darwin::TIOCSETAF),
        ] {
            assert_eq!(
                tty_ioctl_linux_to_darwin(request),
                Ok(TtyIoctlAction::SetTermios {
                    darwin_req,
                    termios2: true,
                })
            );
        }
    }

    #[test]
    fn termios2_custom_bother_speed_winsize_and_ioctls() {
        // Arbitrary non-standard baud rate via BOTHER (e.g. 250_000 bps).
        let t2 = uapi::termios2 {
            c_iflag: uapi::IGNBRK,
            c_oflag: uapi::OPOST | uapi::XTABS,
            c_cflag: uapi::BOTHER | uapi::CS8 | uapi::CREAD,
            c_lflag: uapi::NOFLSH,
            c_line: 0,
            c_cc: [0; 19],
            c_ispeed: 250_000,
            c_ospeed: 250_000,
        };
        let d = termios2_linux_to_darwin(&t2);
        assert_eq!(d.c_ispeed, 250_000);
        assert_eq!(d.c_ospeed, 250_000);
        assert_eq!(d.c_oflag, darwin::OPOST | darwin::OXTABS);

        let back = termios2_darwin_to_linux(&d);
        assert_eq!(back.c_cflag & uapi::CBAUD, uapi::BOTHER);
        assert_eq!(back.c_ispeed, 250_000);
        assert_eq!(back.c_ospeed, 250_000);
        assert_eq!(back.c_oflag, uapi::OPOST | uapi::XTABS);

        // Winsize round trip + short buffer error.
        let ws = uapi::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 960,
            ws_ypixel: 640,
        };
        let bytes = winsize_to_linux_bytes(&ws);
        let decoded = winsize_from_linux_bytes(&bytes).unwrap();
        assert_eq!(
            winsize_darwin_to_linux(&winsize_linux_to_darwin(&decoded)).ws_col,
            120
        );
        assert_eq!(winsize_from_linux_bytes(&bytes[..4]).err(), Some(EINVAL));

        // TTY ioctl & queue/flow translations.
        assert_eq!(
            tty_ioctl_linux_to_darwin(uapi::TCGETS),
            Ok(TtyIoctlAction::GetTermios {
                darwin_req: darwin::TIOCGETA,
                termios2: false,
            })
        );
        assert_eq!(
            tty_ioctl_linux_to_darwin(linux::TCSETSW2),
            Ok(TtyIoctlAction::SetTermios {
                darwin_req: darwin::TIOCSETAW,
                termios2: true,
            })
        );
        assert_eq!(
            tty_ioctl_linux_to_darwin(uapi::TIOCGWINSZ),
            Ok(TtyIoctlAction::Winsize {
                darwin_req: darwin::TIOCGWINSZ,
                write: false,
            })
        );
        assert_eq!(
            tty_ioctl_linux_to_darwin(linux::TIOCGPTN),
            Ok(TtyIoctlAction::PtyGetNumber)
        );
        assert_eq!(
            tty_ioctl_linux_to_darwin(linux::TIOCSPTLCK),
            Ok(TtyIoctlAction::PtySetLock)
        );
        assert_eq!(tty_ioctl_linux_to_darwin(0xdead_beef), Err(ENOTTY));

        assert_eq!(
            tcflush_queue_linux_to_darwin(uapi::TCIOFLUSH as i32),
            Ok(darwin::TCIOFLUSH)
        );
        assert_eq!(tcflush_queue_linux_to_darwin(99), Err(EINVAL));
        assert_eq!(
            tcflow_action_linux_to_darwin(uapi::TCOOFF as i32),
            Ok(darwin::TCOOFF)
        );
        assert_eq!(tcflow_action_linux_to_darwin(99), Err(EINVAL));

        assert_eq!(darwin::SIZEOF_TERMIOS, 72);
        assert_eq!(darwin::SIZEOF_WINSIZE, 8);
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn darwin_termios_constants_and_sizes_match_libc() {
        assert_eq!(darwin::NCCS, libc::NCCS);
        assert_eq!(darwin::VEOF, libc::VEOF);
        assert_eq!(darwin::VEOL, libc::VEOL);
        assert_eq!(darwin::VEOL2, libc::VEOL2);
        assert_eq!(darwin::VERASE, libc::VERASE);
        assert_eq!(darwin::VWERASE, libc::VWERASE);
        assert_eq!(darwin::VKILL, libc::VKILL);
        assert_eq!(darwin::VREPRINT, libc::VREPRINT);
        assert_eq!(darwin::VINTR, libc::VINTR);
        assert_eq!(darwin::VQUIT, libc::VQUIT);
        assert_eq!(darwin::VSUSP, libc::VSUSP);
        assert_eq!(darwin::VDSUSP, libc::VDSUSP);
        assert_eq!(darwin::VSTART, libc::VSTART);
        assert_eq!(darwin::VSTOP, libc::VSTOP);
        assert_eq!(darwin::VLNEXT, libc::VLNEXT);
        assert_eq!(darwin::VDISCARD, libc::VDISCARD);
        assert_eq!(darwin::VMIN, libc::VMIN);
        assert_eq!(darwin::VTIME, libc::VTIME);
        assert_eq!(darwin::VSTATUS, libc::VSTATUS);

        assert_eq!(darwin::IGNBRK, libc::IGNBRK);
        assert_eq!(darwin::BRKINT, libc::BRKINT);
        assert_eq!(darwin::IGNPAR, libc::IGNPAR);
        assert_eq!(darwin::PARMRK, libc::PARMRK);
        assert_eq!(darwin::INPCK, libc::INPCK);
        assert_eq!(darwin::ISTRIP, libc::ISTRIP);
        assert_eq!(darwin::INLCR, libc::INLCR);
        assert_eq!(darwin::IGNCR, libc::IGNCR);
        assert_eq!(darwin::ICRNL, libc::ICRNL);
        assert_eq!(darwin::IXON, libc::IXON);
        assert_eq!(darwin::IXOFF, libc::IXOFF);
        assert_eq!(darwin::IXANY, libc::IXANY);
        assert_eq!(darwin::IMAXBEL, libc::IMAXBEL);
        assert_eq!(darwin::IUTF8, libc::IUTF8);

        assert_eq!(darwin::OPOST, libc::OPOST);
        assert_eq!(darwin::ONLCR, libc::ONLCR);
        assert_eq!(darwin::OXTABS, libc::OXTABS);
        assert_eq!(darwin::ONOEOT, libc::ONOEOT);
        assert_eq!(darwin::OCRNL, libc::OCRNL);
        assert_eq!(darwin::ONOCR, libc::ONOCR);
        assert_eq!(darwin::ONLRET, libc::ONLRET);

        assert_eq!(darwin::CSIZE, libc::CSIZE);
        assert_eq!(darwin::CS5, libc::CS5);
        assert_eq!(darwin::CS6, libc::CS6);
        assert_eq!(darwin::CS7, libc::CS7);
        assert_eq!(darwin::CS8, libc::CS8);
        assert_eq!(darwin::CSTOPB, libc::CSTOPB);
        assert_eq!(darwin::CREAD, libc::CREAD);
        assert_eq!(darwin::PARENB, libc::PARENB);
        assert_eq!(darwin::PARODD, libc::PARODD);
        assert_eq!(darwin::HUPCL, libc::HUPCL);
        assert_eq!(darwin::CLOCAL, libc::CLOCAL);
        assert_eq!(darwin::CRTSCTS, libc::CRTSCTS);

        assert_eq!(darwin::ECHOKE, libc::ECHOKE);
        assert_eq!(darwin::ECHOE, libc::ECHOE);
        assert_eq!(darwin::ECHOK, libc::ECHOK);
        assert_eq!(darwin::ECHO, libc::ECHO);
        assert_eq!(darwin::ECHONL, libc::ECHONL);
        assert_eq!(darwin::ECHOPRT, libc::ECHOPRT);
        assert_eq!(darwin::ECHOCTL, libc::ECHOCTL);
        assert_eq!(darwin::ISIG, libc::ISIG);
        assert_eq!(darwin::ICANON, libc::ICANON);
        assert_eq!(darwin::IEXTEN, libc::IEXTEN);
        assert_eq!(darwin::TOSTOP, libc::TOSTOP);
        assert_eq!(darwin::FLUSHO, libc::FLUSHO);
        assert_eq!(darwin::PENDIN, libc::PENDIN);
        assert_eq!(darwin::NOFLSH, libc::NOFLSH);

        assert_eq!(darwin::TCIFLUSH, libc::TCIFLUSH);
        assert_eq!(darwin::TCOFLUSH, libc::TCOFLUSH);
        assert_eq!(darwin::TCIOFLUSH, libc::TCIOFLUSH);
        assert_eq!(darwin::TCOOFF, libc::TCOOFF);
        assert_eq!(darwin::TCOON, libc::TCOON);
        assert_eq!(darwin::TCIOFF, libc::TCIOFF);
        assert_eq!(darwin::TCION, libc::TCION);

        assert_eq!(darwin::TIOCEXCL, libc::TIOCEXCL as u64);
        assert_eq!(darwin::TIOCNXCL, libc::TIOCNXCL as u64);
        assert_eq!(darwin::TIOCFLUSH, libc::TIOCFLUSH);
        assert_eq!(darwin::TIOCGETA, libc::TIOCGETA);
        assert_eq!(darwin::TIOCSETA, libc::TIOCSETA);
        assert_eq!(darwin::TIOCSETAW, libc::TIOCSETAW);
        assert_eq!(darwin::TIOCSETAF, libc::TIOCSETAF);
        assert_eq!(darwin::TIOCPTYUNLK, libc::TIOCPTYUNLK as u64);
        assert_eq!(darwin::TIOCPTYGNAME, libc::TIOCPTYGNAME as u64);
        assert_eq!(darwin::TIOCPTYGRANT, libc::TIOCPTYGRANT as u64);
        assert_eq!(darwin::TIOCDRAIN, libc::TIOCDRAIN as u64);
        assert_eq!(darwin::TIOCSCTTY, libc::TIOCSCTTY as u64);
        assert_eq!(darwin::TIOCSWINSZ, libc::TIOCSWINSZ);
        assert_eq!(darwin::TIOCGWINSZ, libc::TIOCGWINSZ);
        assert_eq!(darwin::TIOCSTART, libc::TIOCSTART as u64);
        assert_eq!(darwin::TIOCSTOP, libc::TIOCSTOP as u64);
        assert_eq!(darwin::TIOCNOTTY, libc::TIOCNOTTY);
        assert_eq!(darwin::TIOCOUTQ, libc::TIOCOUTQ);
        assert_eq!(darwin::TIOCSPGRP, libc::TIOCSPGRP);
        assert_eq!(darwin::TIOCGPGRP, libc::TIOCGPGRP);
        assert_eq!(darwin::TIOCCBRK, libc::TIOCCBRK as u64);
        assert_eq!(darwin::TIOCSBRK, libc::TIOCSBRK as u64);
        assert_eq!(darwin::TIOCIXOFF, libc::TIOCIXOFF as u64);
        assert_eq!(darwin::TIOCIXON, libc::TIOCIXON as u64);
        assert_eq!(darwin::FIONREAD, libc::FIONREAD);
        assert_eq!(darwin::FIONBIO, libc::FIONBIO);

        assert_eq!(
            darwin::SIZEOF_TERMIOS,
            core::mem::size_of::<libc::termios>()
        );
        assert_eq!(
            darwin::SIZEOF_WINSIZE,
            core::mem::size_of::<libc::winsize>()
        );
    }
}

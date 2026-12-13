// SPDX-License-Identifier: GPL-3.0-or-later
//! Darwin errno values to Linux ones. Both keep the historical Unix numbers
//! up to `ERANGE` (34); above that they differ.

use anzu_abi::errno::*;

/// The Linux errno for Darwin errno `e`.
pub fn from_darwin(e: i32) -> i64 {
    let e = i64::from(e);
    if (1..=34).contains(&e) {
        return e;
    }
    match e {
        35 => EAGAIN,
        36 => EINPROGRESS,
        37 => EALREADY,
        38 => ENOTSOCK,
        39 => EDESTADDRREQ,
        40 => EMSGSIZE,
        41 => EPROTOTYPE,
        42 => ENOPROTOOPT,
        43 => EPROTONOSUPPORT,
        44 => ESOCKTNOSUPPORT,
        45 => EOPNOTSUPP,
        46 => EPFNOSUPPORT,
        47 => EAFNOSUPPORT,
        48 => EADDRINUSE,
        49 => EADDRNOTAVAIL,
        50 => ENETDOWN,
        51 => ENETUNREACH,
        52 => ENETRESET,
        53 => ECONNABORTED,
        54 => ECONNRESET,
        55 => ENOBUFS,
        56 => EISCONN,
        57 => ENOTCONN,
        58 => ESHUTDOWN,
        59 => ETOOMANYREFS,
        60 => ETIMEDOUT,
        61 => ECONNREFUSED,
        62 => ELOOP,
        63 => ENAMETOOLONG,
        64 => EHOSTDOWN,
        65 => EHOSTUNREACH,
        66 => ENOTEMPTY,
        68 => EUSERS,
        69 => EDQUOT,
        70 => ESTALE,
        77 => ENOLCK,
        78 => ENOSYS,
        84 => EOVERFLOW,
        89 => ECANCELED,
        90 => EIDRM,
        91 => ENOMSG,
        92 => EILSEQ,
        94 => EBADMSG,
        96 => ENODATA,
        100 => EPROTO,
        101 => ETIME,
        102 => EOPNOTSUPP, // EOPNOTSUPP on sockets
        104 => ENOTRECOVERABLE,
        105 => EOWNERDEAD,
        _ => EIO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps() {
        assert_eq!(from_darwin(9), EBADF);
        assert_eq!(from_darwin(35), 11);
        assert_eq!(from_darwin(78), 38);
        assert_eq!(from_darwin(62), 40);
        assert_eq!(from_darwin(9999), EIO);
    }
}

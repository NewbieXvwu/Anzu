// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux-to-Darwin translation tables for address families, socket types,
//! `sockaddr_*` byte buffers, `setsockopt`/`getsockopt` levels and option
//! names, `timeval`, and `MSG_*` flags.
//!
//! Written from `man 7 socket`, `man 7 ip`, `man 7 ipv6`, `man 7 tcp`,
//! bionic's cleaned UAPI headers (`anzu_abi::uapi`), and Apple's open-source
//! `sys/socket.h`, `sys/un.h`, `netinet/in.h`, `netinet6/in6.h`, and
//! `netinet/tcp.h`.

use anzu_abi::errno::{
    EAFNOSUPPORT, EDOM, EINVAL, ENAMETOOLONG, ENOPROTOOPT, EOPNOTSUPP, ESOCKTNOSUPPORT,
};
use anzu_abi::uapi;

/// Linux `IPPROTO_IP` / `IPPROTO_IPV6` / `IPPROTO_TCP` option numbers not yet
/// generated in `anzu_abi::uapi`.
pub mod linux {
    // linux/in.h
    pub const IP_TOS: i32 = 1;
    pub const IP_TTL: i32 = 2;
    pub const IP_HDRINCL: i32 = 3;
    pub const IP_OPTIONS: i32 = 4;
    pub const IP_PKTINFO: i32 = 8;
    pub const IP_MTU_DISCOVER: i32 = 10;
    pub const IP_RECVERR: i32 = 11;
    pub const IP_RECVTTL: i32 = 12;
    pub const IP_RECVTOS: i32 = 13;
    pub const IP_MTU: i32 = 14;
    pub const IP_MULTICAST_IF: i32 = 32;
    pub const IP_MULTICAST_TTL: i32 = 33;
    pub const IP_MULTICAST_LOOP: i32 = 34;
    pub const IP_ADD_MEMBERSHIP: i32 = 35;
    pub const IP_DROP_MEMBERSHIP: i32 = 36;

    // linux/in6.h
    pub const IPV6_UNICAST_HOPS: i32 = 16;
    pub const IPV6_MULTICAST_IF: i32 = 17;
    pub const IPV6_MULTICAST_HOPS: i32 = 18;
    pub const IPV6_MULTICAST_LOOP: i32 = 19;
    pub const IPV6_ADD_MEMBERSHIP: i32 = 20;
    pub const IPV6_DROP_MEMBERSHIP: i32 = 21;
    pub const IPV6_RECVERR: i32 = 25;
    pub const IPV6_V6ONLY: i32 = 26;
    pub const IPV6_RECVPKTINFO: i32 = 49;
    pub const IPV6_PKTINFO: i32 = 50;
    pub const IPV6_RECVHOPLIMIT: i32 = 51;
    pub const IPV6_HOPLIMIT: i32 = 52;
    pub const IPV6_RECVTCLASS: i32 = 66;
    pub const IPV6_TCLASS: i32 = 67;

    // linux/tcp.h
    pub const TCP_NODELAY: i32 = 1;
    pub const TCP_MAXSEG: i32 = 2;
    pub const TCP_CORK: i32 = 3;
    pub const TCP_KEEPIDLE: i32 = 4;
    pub const TCP_KEEPINTVL: i32 = 5;
    pub const TCP_KEEPCNT: i32 = 6;
    pub const TCP_SYNCNT: i32 = 7;
    pub const TCP_LINGER2: i32 = 8;
    pub const TCP_DEFER_ACCEPT: i32 = 9;
    pub const TCP_INFO: i32 = 11;
    pub const TCP_QUICKACK: i32 = 12;
    pub const TCP_USER_TIMEOUT: i32 = 18;
    pub const TCP_FASTOPEN: i32 = 23;
}

/// Darwin (macOS arm64) socket constants and ABI sizes as plain data.
pub mod darwin {
    // Address families (sys/socket.h)
    pub const AF_UNSPEC: i32 = 0;
    pub const AF_UNIX: i32 = 1;
    pub const AF_INET: i32 = 2;
    pub const AF_INET6: i32 = 30;

    // Socket types (sys/socket.h)
    pub const SOCK_STREAM: i32 = 1;
    pub const SOCK_DGRAM: i32 = 2;
    pub const SOCK_RAW: i32 = 3;
    pub const SOCK_RDM: i32 = 4;
    pub const SOCK_SEQPACKET: i32 = 5;

    // Socket option levels
    pub const SOL_SOCKET: i32 = 0xffff;
    pub const IPPROTO_IP: i32 = 0;
    pub const IPPROTO_ICMP: i32 = 1;
    pub const IPPROTO_TCP: i32 = 6;
    pub const IPPROTO_UDP: i32 = 17;
    pub const IPPROTO_IPV6: i32 = 41;
    pub const IPPROTO_RAW: i32 = 255;

    // SOL_SOCKET options (sys/socket.h)
    pub const SO_DEBUG: i32 = 0x0001;
    pub const SO_ACCEPTCONN: i32 = 0x0002;
    pub const SO_REUSEADDR: i32 = 0x0004;
    pub const SO_KEEPALIVE: i32 = 0x0008;
    pub const SO_DONTROUTE: i32 = 0x0010;
    pub const SO_BROADCAST: i32 = 0x0020;
    pub const SO_LINGER: i32 = 0x0080;
    pub const SO_OOBINLINE: i32 = 0x0100;
    pub const SO_REUSEPORT: i32 = 0x0200;
    pub const SO_TIMESTAMP: i32 = 0x0400;
    pub const SO_SNDBUF: i32 = 0x1001;
    pub const SO_RCVBUF: i32 = 0x1002;
    pub const SO_SNDLOWAT: i32 = 0x1003;
    pub const SO_RCVLOWAT: i32 = 0x1004;
    pub const SO_SNDTIMEO: i32 = 0x1005;
    pub const SO_RCVTIMEO: i32 = 0x1006;
    pub const SO_ERROR: i32 = 0x1007;
    pub const SO_TYPE: i32 = 0x1008;
    pub const SO_NOSIGPIPE: i32 = 0x1022;

    // IPPROTO_IP options (netinet/in.h)
    pub const IP_HDRINCL: i32 = 2;
    pub const IP_TOS: i32 = 3;
    pub const IP_TTL: i32 = 4;
    pub const IP_MULTICAST_IF: i32 = 9;
    pub const IP_MULTICAST_TTL: i32 = 10;
    pub const IP_MULTICAST_LOOP: i32 = 11;
    pub const IP_ADD_MEMBERSHIP: i32 = 12;
    pub const IP_DROP_MEMBERSHIP: i32 = 13;
    pub const IP_RECVTTL: i32 = 24;
    pub const IP_PKTINFO: i32 = 26;
    pub const IP_RECVTOS: i32 = 27;

    // IPPROTO_IPV6 options (netinet6/in6.h)
    pub const IPV6_UNICAST_HOPS: i32 = 4;
    pub const IPV6_MULTICAST_IF: i32 = 9;
    pub const IPV6_MULTICAST_HOPS: i32 = 10;
    pub const IPV6_MULTICAST_LOOP: i32 = 11;
    pub const IPV6_JOIN_GROUP: i32 = 12;
    pub const IPV6_LEAVE_GROUP: i32 = 13;
    pub const IPV6_V6ONLY: i32 = 27;
    pub const IPV6_RECVTCLASS: i32 = 35;
    pub const IPV6_TCLASS: i32 = 36;
    pub const IPV6_RECVHOPLIMIT: i32 = 37;
    pub const IPV6_PKTINFO: i32 = 46;
    pub const IPV6_HOPLIMIT: i32 = 47;
    pub const IPV6_RECVPKTINFO: i32 = 61;

    // IPPROTO_TCP options (netinet/tcp.h)
    pub const TCP_NODELAY: i32 = 1;
    pub const TCP_MAXSEG: i32 = 2;
    pub const TCP_NOPUSH: i32 = 4;
    pub const TCP_KEEPALIVE: i32 = 0x10;
    pub const TCP_KEEPINTVL: i32 = 0x101;
    pub const TCP_KEEPCNT: i32 = 0x102;
    pub const TCP_FASTOPEN: i32 = 0x105;

    // MSG_* flags (sys/socket.h)
    pub const MSG_OOB: i32 = 0x0001;
    pub const MSG_PEEK: i32 = 0x0002;
    pub const MSG_DONTROUTE: i32 = 0x0004;
    pub const MSG_EOR: i32 = 0x0008;
    pub const MSG_TRUNC: i32 = 0x0010;
    pub const MSG_CTRUNC: i32 = 0x0020;
    pub const MSG_WAITALL: i32 = 0x0040;
    pub const MSG_DONTWAIT: i32 = 0x0080;
    pub const MSG_EOF: i32 = 0x0100;

    // Structure sizes on 64-bit Darwin (aarch64-apple-darwin)
    pub const SIZEOF_SOCKADDR_IN: usize = 16;
    pub const SIZEOF_SOCKADDR_IN6: usize = 28;
    pub const SIZEOF_SOCKADDR_UN: usize = 106;
    pub const SUN_PATH_LEN: usize = 104;
    pub const SIZEOF_TIMEVAL: usize = 16;
    pub const SIZEOF_LINGER: usize = 8;
}

const LINUX_SOCKADDR_IN_LEN: usize = 16;
const LINUX_SOCKADDR_IN6_LEN: usize = 28;
const LINUX_SUN_PATH_LEN: usize = 108;
const LINUX_TIMEVAL_LEN: usize = 16;

/// Result of splitting a Linux `socket(2)` `type` argument into a Darwin
/// socket type plus `SOCK_NONBLOCK` / `SOCK_CLOEXEC` flags.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SplitSocketType {
    pub darwin_type: i32,
    pub nonblock: bool,
    pub cloexec: bool,
}

/// Translates a Linux `AF_*` address family to Darwin.
///
/// Families served in-process rather than via Darwin host sockets (such as
/// `AF_NETLINK`) or unknown values return `Err(EAFNOSUPPORT)`.
pub fn family_linux_to_darwin(linux_af: i32) -> Result<i32, i64> {
    match linux_af as u32 {
        uapi::AF_UNSPEC => Ok(darwin::AF_UNSPEC),
        uapi::AF_UNIX => Ok(darwin::AF_UNIX),
        uapi::AF_INET => Ok(darwin::AF_INET),
        uapi::AF_INET6 => Ok(darwin::AF_INET6),
        _ => Err(EAFNOSUPPORT),
    }
}

/// Translates a Darwin `AF_*` address family back to Linux.
pub fn family_darwin_to_linux(darwin_af: i32) -> Result<u16, i64> {
    match darwin_af {
        darwin::AF_UNSPEC => Ok(uapi::AF_UNSPEC as u16),
        darwin::AF_UNIX => Ok(uapi::AF_UNIX as u16),
        darwin::AF_INET => Ok(uapi::AF_INET as u16),
        darwin::AF_INET6 => Ok(uapi::AF_INET6 as u16),
        _ => Err(EAFNOSUPPORT),
    }
}

/// Splits a Linux `socket(2)` `type` argument (e.g.
/// `SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC`) into its Darwin socket type
/// and separate `nonblock`/`cloexec` flags.
pub fn socket_type_linux_to_darwin(linux_type: i32) -> Result<SplitSocketType, i64> {
    if linux_type < 0 {
        return Err(EINVAL);
    }
    let raw = linux_type as u32;
    let allowed_flags = uapi::SOCK_NONBLOCK | uapi::SOCK_CLOEXEC;
    let flags = raw & !0xff;
    if (flags & !allowed_flags) != 0 {
        return Err(EINVAL);
    }
    let base = raw & 0xff;
    let darwin_type = match base {
        uapi::SOCK_STREAM => darwin::SOCK_STREAM,
        uapi::SOCK_DGRAM => darwin::SOCK_DGRAM,
        uapi::SOCK_RAW => darwin::SOCK_RAW,
        uapi::SOCK_RDM => darwin::SOCK_RDM,
        uapi::SOCK_SEQPACKET => darwin::SOCK_SEQPACKET,
        _ => return Err(ESOCKTNOSUPPORT),
    };
    Ok(SplitSocketType {
        darwin_type,
        nonblock: (raw & uapi::SOCK_NONBLOCK) != 0,
        cloexec: (raw & uapi::SOCK_CLOEXEC) != 0,
    })
}

/// Translates a Darwin `SOCK_*` base type back to Linux.
pub fn socket_type_darwin_to_linux(darwin_type: i32) -> Result<i32, i64> {
    match darwin_type {
        darwin::SOCK_STREAM => Ok(uapi::SOCK_STREAM as i32),
        darwin::SOCK_DGRAM => Ok(uapi::SOCK_DGRAM as i32),
        darwin::SOCK_RAW => Ok(uapi::SOCK_RAW as i32),
        darwin::SOCK_RDM => Ok(uapi::SOCK_RDM as i32),
        darwin::SOCK_SEQPACKET => Ok(uapi::SOCK_SEQPACKET as i32),
        _ => Err(ESOCKTNOSUPPORT),
    }
}

/// Converts a Linux `sockaddr` byte buffer (`sockaddr_in`, `sockaddr_in6`,
/// `sockaddr_un`, or `AF_UNSPEC`) to a Darwin `sockaddr` byte buffer with
/// `sa_len` filled in.
///
/// Linux abstract `AF_UNIX` addresses (`sun_path[0] == 0` with length > 2)
/// return `Err(EOPNOTSUPP)` because Darwin host sockets do not support
/// abstract names (the runtime handles them in-process via [`crate::unix`]).
pub fn sockaddr_linux_to_darwin(linux_buf: &[u8]) -> Result<Vec<u8>, i64> {
    if linux_buf.len() < 2 {
        return Err(EINVAL);
    }
    let family = u16::from_ne_bytes([linux_buf[0], linux_buf[1]]) as u32;
    match family {
        uapi::AF_UNSPEC => {
            let len = linux_buf.len().min(16);
            let mut out = vec![0u8; len];
            out[0] = len as u8;
            out[1] = darwin::AF_UNSPEC as u8;
            Ok(out)
        }
        uapi::AF_INET => {
            if linux_buf.len() < LINUX_SOCKADDR_IN_LEN {
                return Err(EINVAL);
            }
            let mut out = vec![0u8; darwin::SIZEOF_SOCKADDR_IN];
            out[0] = darwin::SIZEOF_SOCKADDR_IN as u8;
            out[1] = darwin::AF_INET as u8;
            // sin_port (2 bytes) + sin_addr (4 bytes) are identical in layout
            // and already in network byte order; sin_zero stays zeroed.
            out[2..8].copy_from_slice(&linux_buf[2..8]);
            Ok(out)
        }
        uapi::AF_INET6 => {
            if linux_buf.len() < LINUX_SOCKADDR_IN6_LEN {
                return Err(EINVAL);
            }
            let mut out = vec![0u8; darwin::SIZEOF_SOCKADDR_IN6];
            out[0] = darwin::SIZEOF_SOCKADDR_IN6 as u8;
            out[1] = darwin::AF_INET6 as u8;
            // sin6_port (2), sin6_flowinfo (4), sin6_addr (16), sin6_scope_id (4)
            out[2..28].copy_from_slice(&linux_buf[2..28]);
            Ok(out)
        }
        uapi::AF_UNIX => {
            if linux_buf.len() == 2 {
                // Unnamed AF_UNIX address.
                return Ok(vec![2, darwin::AF_UNIX as u8]);
            }
            if linux_buf[2] == 0 {
                // Abstract namespace AF_UNIX is Linux-only.
                return Err(EOPNOTSUPP);
            }
            let raw_path = &linux_buf[2..linux_buf.len().min(2 + LINUX_SUN_PATH_LEN)];
            let path_len = raw_path
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_path.len());
            if path_len >= darwin::SUN_PATH_LEN {
                return Err(ENAMETOOLONG);
            }
            let total_len = 2 + path_len + 1;
            let mut out = vec![0u8; total_len];
            out[0] = total_len as u8;
            out[1] = darwin::AF_UNIX as u8;
            out[2..2 + path_len].copy_from_slice(&raw_path[..path_len]);
            out[2 + path_len] = 0;
            Ok(out)
        }
        _ => Err(EAFNOSUPPORT),
    }
}

/// Converts a Darwin `sockaddr` byte buffer back to a Linux `sockaddr` byte
/// buffer (`sockaddr_in`, `sockaddr_in6`, `sockaddr_un`, or `AF_UNSPEC`).
pub fn sockaddr_darwin_to_linux(darwin_buf: &[u8]) -> Result<Vec<u8>, i64> {
    if darwin_buf.len() < 2 {
        return Err(EINVAL);
    }
    let family = i32::from(darwin_buf[1]);
    match family {
        darwin::AF_UNSPEC => {
            let len = darwin_buf.len().min(16);
            let mut out = vec![0u8; len];
            out[0..2].copy_from_slice(&(uapi::AF_UNSPEC as u16).to_ne_bytes());
            Ok(out)
        }
        darwin::AF_INET => {
            if darwin_buf.len() < darwin::SIZEOF_SOCKADDR_IN {
                return Err(EINVAL);
            }
            let mut out = vec![0u8; LINUX_SOCKADDR_IN_LEN];
            out[0..2].copy_from_slice(&(uapi::AF_INET as u16).to_ne_bytes());
            out[2..8].copy_from_slice(&darwin_buf[2..8]);
            Ok(out)
        }
        darwin::AF_INET6 => {
            if darwin_buf.len() < darwin::SIZEOF_SOCKADDR_IN6 {
                return Err(EINVAL);
            }
            let mut out = vec![0u8; LINUX_SOCKADDR_IN6_LEN];
            out[0..2].copy_from_slice(&(uapi::AF_INET6 as u16).to_ne_bytes());
            out[2..28].copy_from_slice(&darwin_buf[2..28]);
            Ok(out)
        }
        darwin::AF_UNIX => {
            let effective_len = if darwin_buf[0] >= 2 {
                (darwin_buf[0] as usize).min(darwin_buf.len())
            } else {
                darwin_buf.len()
            };
            let raw_path = &darwin_buf[2..effective_len.min(darwin::SIZEOF_SOCKADDR_UN)];
            let path_len = raw_path
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_path.len());
            if path_len == 0 {
                return Ok((uapi::AF_UNIX as u16).to_ne_bytes().to_vec());
            }
            let mut out = Vec::with_capacity(2 + path_len + 1);
            out.extend_from_slice(&(uapi::AF_UNIX as u16).to_ne_bytes());
            out.extend_from_slice(&raw_path[..path_len]);
            out.push(0);
            Ok(out)
        }
        _ => Err(EAFNOSUPPORT),
    }
}

/// Converts a Linux arm64 `struct timeval` (`tv_sec: i64, tv_usec: i64`) to a
/// Darwin 64-bit `struct timeval` (`tv_sec: i64, tv_usec: i32, _pad: i32`).
pub fn timeval_linux_to_darwin(linux_buf: &[u8]) -> Result<[u8; darwin::SIZEOF_TIMEVAL], i64> {
    if linux_buf.len() < LINUX_TIMEVAL_LEN {
        return Err(EINVAL);
    }
    let tv_sec = i64::from_ne_bytes(linux_buf[0..8].try_into().unwrap());
    let tv_usec = i64::from_ne_bytes(linux_buf[8..16].try_into().unwrap());
    if !(0..1_000_000).contains(&tv_usec) {
        return Err(EDOM);
    }
    if tv_sec < 0 {
        return Err(EDOM);
    }
    let mut out = [0u8; darwin::SIZEOF_TIMEVAL];
    out[0..8].copy_from_slice(&tv_sec.to_ne_bytes());
    out[8..12].copy_from_slice(&(tv_usec as i32).to_ne_bytes());
    Ok(out)
}

/// Converts a Darwin 64-bit `struct timeval` (`tv_sec: i64, tv_usec: i32,
/// _pad: i32`) back to a Linux arm64 `struct timeval`.
pub fn timeval_darwin_to_linux(darwin_buf: &[u8]) -> Result<[u8; LINUX_TIMEVAL_LEN], i64> {
    if darwin_buf.len() < darwin::SIZEOF_TIMEVAL {
        return Err(EINVAL);
    }
    let tv_sec = i64::from_ne_bytes(darwin_buf[0..8].try_into().unwrap());
    let tv_usec = i64::from(i32::from_ne_bytes(darwin_buf[8..12].try_into().unwrap()));
    let mut out = [0u8; LINUX_TIMEVAL_LEN];
    out[0..8].copy_from_slice(&tv_sec.to_ne_bytes());
    out[8..16].copy_from_slice(&tv_usec.to_ne_bytes());
    Ok(out)
}

/// Reproduces Linux's `getsockopt(SO_RCVBUF)` / `getsockopt(SO_SNDBUF)`
/// doubling on top of a Darwin buffer size.
pub fn sockbuf_darwin_to_linux(darwin_bytes: i32) -> i32 {
    darwin_bytes.saturating_mul(2)
}

/// Value conversion required when forwarding a socket option to Darwin.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SockOptShape {
    /// Identical value layout between Linux and Darwin (e.g. `c_int`,
    /// `struct linger`, `struct ip_mreq`, `struct ipv6_mreq`).
    Direct,
    /// `struct timeval`: convert between Linux `(i64, i64)` and Darwin
    /// `(i64, i32, pad)`.
    Timeval,
    /// `SO_RCVBUF` / `SO_SNDBUF`: `getsockopt` doubles the host value to match
    /// Linux's bookkeeping convention.
    BufDoubled,
    /// `SO_ERROR`: `getsockopt` translates the Darwin errno via
    /// [`crate::errno::from_darwin`].
    ErrorCode,
    /// `SO_TYPE`: `getsockopt` translates the Darwin socket type via
    /// [`socket_type_darwin_to_linux`].
    SocketType,
}

/// Linux socket options that have no Darwin host equivalent and are emulated
/// in the runtime's per-socket state.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EmulatedSockOpt {
    SoDomain,
    SoProtocol,
    SoPeekOff,
    SoMark,
    TcpQuickAck,
    TcpUserTimeout,
}

/// How the runtime should execute a guest `setsockopt` / `getsockopt`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SockOptAction {
    Host {
        level: i32,
        optname: i32,
        shape: SockOptShape,
    },
    Emulated(EmulatedSockOpt),
}

/// Translates a Linux `(level, optname)` pair for `setsockopt`/`getsockopt`.
///
/// Unsupported levels or option names return `Err(ENOPROTOOPT)`.
pub fn sockopt_linux_to_darwin(level: i32, optname: i32) -> Result<SockOptAction, i64> {
    let host = |level, optname, shape| {
        Ok(SockOptAction::Host {
            level,
            optname,
            shape,
        })
    };

    match level as u32 {
        uapi::SOL_SOCKET => match optname as u32 {
            uapi::SO_DEBUG => host(darwin::SOL_SOCKET, darwin::SO_DEBUG, SockOptShape::Direct),
            uapi::SO_REUSEADDR => host(
                darwin::SOL_SOCKET,
                darwin::SO_REUSEADDR,
                SockOptShape::Direct,
            ),
            uapi::SO_TYPE => host(
                darwin::SOL_SOCKET,
                darwin::SO_TYPE,
                SockOptShape::SocketType,
            ),
            uapi::SO_ERROR => host(
                darwin::SOL_SOCKET,
                darwin::SO_ERROR,
                SockOptShape::ErrorCode,
            ),
            uapi::SO_DONTROUTE => host(
                darwin::SOL_SOCKET,
                darwin::SO_DONTROUTE,
                SockOptShape::Direct,
            ),
            uapi::SO_BROADCAST => host(
                darwin::SOL_SOCKET,
                darwin::SO_BROADCAST,
                SockOptShape::Direct,
            ),
            uapi::SO_SNDBUF | uapi::SO_SNDBUFFORCE => host(
                darwin::SOL_SOCKET,
                darwin::SO_SNDBUF,
                SockOptShape::BufDoubled,
            ),
            uapi::SO_RCVBUF | uapi::SO_RCVBUFFORCE => host(
                darwin::SOL_SOCKET,
                darwin::SO_RCVBUF,
                SockOptShape::BufDoubled,
            ),
            uapi::SO_KEEPALIVE => host(
                darwin::SOL_SOCKET,
                darwin::SO_KEEPALIVE,
                SockOptShape::Direct,
            ),
            uapi::SO_OOBINLINE => host(
                darwin::SOL_SOCKET,
                darwin::SO_OOBINLINE,
                SockOptShape::Direct,
            ),
            uapi::SO_LINGER => host(darwin::SOL_SOCKET, darwin::SO_LINGER, SockOptShape::Direct),
            uapi::SO_REUSEPORT => host(
                darwin::SOL_SOCKET,
                darwin::SO_REUSEPORT,
                SockOptShape::Direct,
            ),
            uapi::SO_RCVLOWAT => host(
                darwin::SOL_SOCKET,
                darwin::SO_RCVLOWAT,
                SockOptShape::Direct,
            ),
            uapi::SO_SNDLOWAT => host(
                darwin::SOL_SOCKET,
                darwin::SO_SNDLOWAT,
                SockOptShape::Direct,
            ),
            uapi::SO_RCVTIMEO | uapi::SO_RCVTIMEO_NEW => host(
                darwin::SOL_SOCKET,
                darwin::SO_RCVTIMEO,
                SockOptShape::Timeval,
            ),
            uapi::SO_SNDTIMEO | uapi::SO_SNDTIMEO_NEW => host(
                darwin::SOL_SOCKET,
                darwin::SO_SNDTIMEO,
                SockOptShape::Timeval,
            ),
            uapi::SO_TIMESTAMP | uapi::SO_TIMESTAMP_NEW => host(
                darwin::SOL_SOCKET,
                darwin::SO_TIMESTAMP,
                SockOptShape::Direct,
            ),
            uapi::SO_ACCEPTCONN => host(
                darwin::SOL_SOCKET,
                darwin::SO_ACCEPTCONN,
                SockOptShape::Direct,
            ),
            uapi::SO_DOMAIN => Ok(SockOptAction::Emulated(EmulatedSockOpt::SoDomain)),
            uapi::SO_PROTOCOL => Ok(SockOptAction::Emulated(EmulatedSockOpt::SoProtocol)),
            uapi::SO_PEEK_OFF => Ok(SockOptAction::Emulated(EmulatedSockOpt::SoPeekOff)),
            uapi::SO_MARK => Ok(SockOptAction::Emulated(EmulatedSockOpt::SoMark)),
            _ => Err(ENOPROTOOPT),
        },

        uapi::IPPROTO_IP => match optname {
            linux::IP_TOS => host(darwin::IPPROTO_IP, darwin::IP_TOS, SockOptShape::Direct),
            linux::IP_TTL => host(darwin::IPPROTO_IP, darwin::IP_TTL, SockOptShape::Direct),
            linux::IP_HDRINCL => host(darwin::IPPROTO_IP, darwin::IP_HDRINCL, SockOptShape::Direct),
            linux::IP_PKTINFO => host(darwin::IPPROTO_IP, darwin::IP_PKTINFO, SockOptShape::Direct),
            linux::IP_RECVTTL => host(darwin::IPPROTO_IP, darwin::IP_RECVTTL, SockOptShape::Direct),
            linux::IP_RECVTOS => host(darwin::IPPROTO_IP, darwin::IP_RECVTOS, SockOptShape::Direct),
            linux::IP_MULTICAST_IF => host(
                darwin::IPPROTO_IP,
                darwin::IP_MULTICAST_IF,
                SockOptShape::Direct,
            ),
            linux::IP_MULTICAST_TTL => host(
                darwin::IPPROTO_IP,
                darwin::IP_MULTICAST_TTL,
                SockOptShape::Direct,
            ),
            linux::IP_MULTICAST_LOOP => host(
                darwin::IPPROTO_IP,
                darwin::IP_MULTICAST_LOOP,
                SockOptShape::Direct,
            ),
            linux::IP_ADD_MEMBERSHIP => host(
                darwin::IPPROTO_IP,
                darwin::IP_ADD_MEMBERSHIP,
                SockOptShape::Direct,
            ),
            linux::IP_DROP_MEMBERSHIP => host(
                darwin::IPPROTO_IP,
                darwin::IP_DROP_MEMBERSHIP,
                SockOptShape::Direct,
            ),
            _ => Err(ENOPROTOOPT),
        },

        uapi::IPPROTO_IPV6 => match optname {
            linux::IPV6_UNICAST_HOPS => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_UNICAST_HOPS,
                SockOptShape::Direct,
            ),
            linux::IPV6_MULTICAST_IF => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_MULTICAST_IF,
                SockOptShape::Direct,
            ),
            linux::IPV6_MULTICAST_HOPS => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_MULTICAST_HOPS,
                SockOptShape::Direct,
            ),
            linux::IPV6_MULTICAST_LOOP => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_MULTICAST_LOOP,
                SockOptShape::Direct,
            ),
            linux::IPV6_ADD_MEMBERSHIP => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_JOIN_GROUP,
                SockOptShape::Direct,
            ),
            linux::IPV6_DROP_MEMBERSHIP => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_LEAVE_GROUP,
                SockOptShape::Direct,
            ),
            linux::IPV6_V6ONLY => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_V6ONLY,
                SockOptShape::Direct,
            ),
            linux::IPV6_RECVPKTINFO => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_RECVPKTINFO,
                SockOptShape::Direct,
            ),
            linux::IPV6_PKTINFO => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_PKTINFO,
                SockOptShape::Direct,
            ),
            linux::IPV6_RECVHOPLIMIT => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_RECVHOPLIMIT,
                SockOptShape::Direct,
            ),
            linux::IPV6_HOPLIMIT => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_HOPLIMIT,
                SockOptShape::Direct,
            ),
            linux::IPV6_RECVTCLASS => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_RECVTCLASS,
                SockOptShape::Direct,
            ),
            linux::IPV6_TCLASS => host(
                darwin::IPPROTO_IPV6,
                darwin::IPV6_TCLASS,
                SockOptShape::Direct,
            ),
            _ => Err(ENOPROTOOPT),
        },

        uapi::IPPROTO_TCP => match optname {
            linux::TCP_NODELAY => host(
                darwin::IPPROTO_TCP,
                darwin::TCP_NODELAY,
                SockOptShape::Direct,
            ),
            linux::TCP_MAXSEG => host(
                darwin::IPPROTO_TCP,
                darwin::TCP_MAXSEG,
                SockOptShape::Direct,
            ),
            linux::TCP_CORK => host(
                darwin::IPPROTO_TCP,
                darwin::TCP_NOPUSH,
                SockOptShape::Direct,
            ),
            linux::TCP_KEEPIDLE => host(
                darwin::IPPROTO_TCP,
                darwin::TCP_KEEPALIVE,
                SockOptShape::Direct,
            ),
            linux::TCP_KEEPINTVL => host(
                darwin::IPPROTO_TCP,
                darwin::TCP_KEEPINTVL,
                SockOptShape::Direct,
            ),
            linux::TCP_KEEPCNT => host(
                darwin::IPPROTO_TCP,
                darwin::TCP_KEEPCNT,
                SockOptShape::Direct,
            ),
            linux::TCP_FASTOPEN => host(
                darwin::IPPROTO_TCP,
                darwin::TCP_FASTOPEN,
                SockOptShape::Direct,
            ),
            linux::TCP_QUICKACK => Ok(SockOptAction::Emulated(EmulatedSockOpt::TcpQuickAck)),
            linux::TCP_USER_TIMEOUT => Ok(SockOptAction::Emulated(EmulatedSockOpt::TcpUserTimeout)),
            _ => Err(ENOPROTOOPT),
        },

        _ => Err(ENOPROTOOPT),
    }
}

/// Translated `MSG_*` flags for `send*`/`recv*` syscalls, with Linux-only
/// caller-side flags split out.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitMsgFlags {
    pub darwin_flags: i32,
    /// `MSG_NOSIGNAL`: caller ensures `SO_NOSIGPIPE` is set on the host socket.
    pub nosignal: bool,
    /// `MSG_CMSG_CLOEXEC`: caller marks received `SCM_RIGHTS` fds close-on-exec.
    pub cmsg_cloexec: bool,
    /// `MSG_WAITFORONE`: caller toggles non-blocking after the first `recvmmsg`
    /// datagram.
    pub waitforone: bool,
}

const MSG_FLAG_TABLE: &[(u32, i32)] = &[
    (uapi::MSG_OOB, darwin::MSG_OOB),
    (uapi::MSG_PEEK, darwin::MSG_PEEK),
    (uapi::MSG_DONTROUTE, darwin::MSG_DONTROUTE),
    (uapi::MSG_EOR, darwin::MSG_EOR),
    (uapi::MSG_TRUNC, darwin::MSG_TRUNC),
    (uapi::MSG_CTRUNC, darwin::MSG_CTRUNC),
    (uapi::MSG_WAITALL, darwin::MSG_WAITALL),
    (uapi::MSG_DONTWAIT, darwin::MSG_DONTWAIT),
];

/// Translates Linux `MSG_*` send/recv flags to Darwin, splitting out
/// `MSG_NOSIGNAL`, `MSG_CMSG_CLOEXEC`, and `MSG_WAITFORONE`.
///
/// Unknown or unsupported flag bits return `Err(EINVAL)`.
pub fn msg_flags_linux_to_darwin(linux_flags: u32) -> Result<SplitMsgFlags, i64> {
    let mut rem = linux_flags;
    let mut out = SplitMsgFlags::default();

    for &(l_bit, d_bit) in MSG_FLAG_TABLE {
        if (rem & l_bit) != 0 {
            out.darwin_flags |= d_bit;
            rem &= !l_bit;
        }
    }
    if (rem & uapi::MSG_NOSIGNAL) != 0 {
        out.nosignal = true;
        rem &= !uapi::MSG_NOSIGNAL;
    }
    if (rem & uapi::MSG_CMSG_CLOEXEC) != 0 {
        out.cmsg_cloexec = true;
        rem &= !uapi::MSG_CMSG_CLOEXEC;
    }
    if (rem & uapi::MSG_WAITFORONE) != 0 {
        out.waitforone = true;
        rem &= !uapi::MSG_WAITFORONE;
    }
    if rem != 0 {
        return Err(EINVAL);
    }
    Ok(out)
}

/// Translates Darwin `MSG_*` output flags (such as `msghdr.msg_flags`) back to
/// Linux.
pub fn msg_flags_darwin_to_linux(darwin_flags: i32) -> u32 {
    let mut out = 0u32;
    for &(l_bit, d_bit) in MSG_FLAG_TABLE {
        if (darwin_flags & d_bit) != 0 {
            out |= l_bit;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_and_socket_types_round_trip() {
        for &(l_af, d_af) in &[
            (uapi::AF_UNSPEC as i32, darwin::AF_UNSPEC),
            (uapi::AF_UNIX as i32, darwin::AF_UNIX),
            (uapi::AF_INET as i32, darwin::AF_INET),
            (uapi::AF_INET6 as i32, darwin::AF_INET6),
        ] {
            assert_eq!(family_linux_to_darwin(l_af), Ok(d_af));
            assert_eq!(family_darwin_to_linux(d_af), Ok(l_af as u16));
        }
        assert_eq!(
            family_linux_to_darwin(uapi::AF_NETLINK as i32),
            Err(EAFNOSUPPORT)
        );
        assert_eq!(family_darwin_to_linux(99), Err(EAFNOSUPPORT));

        let split = socket_type_linux_to_darwin(
            (uapi::SOCK_STREAM | uapi::SOCK_NONBLOCK | uapi::SOCK_CLOEXEC) as i32,
        )
        .unwrap();
        assert_eq!(
            split,
            SplitSocketType {
                darwin_type: darwin::SOCK_STREAM,
                nonblock: true,
                cloexec: true,
            }
        );
        assert_eq!(
            socket_type_darwin_to_linux(split.darwin_type),
            Ok(uapi::SOCK_STREAM as i32)
        );
        assert_eq!(socket_type_linux_to_darwin(0x0040_0001), Err(EINVAL));
        assert_eq!(socket_type_linux_to_darwin(99), Err(ESOCKTNOSUPPORT));
    }

    #[test]
    fn sockaddr_in_in6_un_exact_bytes_and_errors() {
        // 127.0.0.1:8080 (0x1f90)
        let linux_in: [u8; 16] = [
            2, 0, // AF_INET (LE)
            0x1f, 0x90, // port 8080 (BE)
            127, 0, 0, 1, // 127.0.0.1
            0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let expected_darwin_in: [u8; 16] = [
            16, 2, // sin_len=16, sin_family=AF_INET(2)
            0x1f, 0x90, // port 8080
            127, 0, 0, 1, // 127.0.0.1
            0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(
            sockaddr_linux_to_darwin(&linux_in).unwrap(),
            expected_darwin_in
        );
        assert_eq!(
            sockaddr_darwin_to_linux(&expected_darwin_in).unwrap(),
            linux_in
        );

        // [::1]:443 (0x01bb), scope_id = 3
        let mut linux_in6 = [0u8; 28];
        linux_in6[0..2].copy_from_slice(&(uapi::AF_INET6 as u16).to_ne_bytes());
        linux_in6[2..4].copy_from_slice(&443u16.to_be_bytes());
        linux_in6[23] = 1; // ::1
        linux_in6[24..28].copy_from_slice(&3u32.to_ne_bytes());

        let mut expected_darwin_in6 = [0u8; 28];
        expected_darwin_in6[0] = 28;
        expected_darwin_in6[1] = 30; // darwin::AF_INET6
        expected_darwin_in6[2..4].copy_from_slice(&443u16.to_be_bytes());
        expected_darwin_in6[23] = 1;
        expected_darwin_in6[24..28].copy_from_slice(&3u32.to_ne_bytes());

        assert_eq!(
            sockaddr_linux_to_darwin(&linux_in6).unwrap(),
            expected_darwin_in6
        );
        assert_eq!(
            sockaddr_darwin_to_linux(&expected_darwin_in6).unwrap(),
            linux_in6
        );

        // Pathname AF_UNIX: "/dev/socket/logd"
        let path = b"/dev/socket/logd";
        let mut linux_un = Vec::new();
        linux_un.extend_from_slice(&(uapi::AF_UNIX as u16).to_ne_bytes());
        linux_un.extend_from_slice(path);
        linux_un.push(0);

        let mut expected_darwin_un = vec![(2 + path.len() + 1) as u8, 1];
        expected_darwin_un.extend_from_slice(path);
        expected_darwin_un.push(0);

        assert_eq!(
            sockaddr_linux_to_darwin(&linux_un).unwrap(),
            expected_darwin_un
        );
        assert_eq!(
            sockaddr_darwin_to_linux(&expected_darwin_un).unwrap(),
            linux_un
        );

        // Abstract AF_UNIX rejected for host sockets.
        let linux_abstract = [1u8, 0, 0, b'a', b'n', b'z', b'u'];
        assert_eq!(sockaddr_linux_to_darwin(&linux_abstract), Err(EOPNOTSUPP));

        // Short buffers and unsupported families.
        assert_eq!(sockaddr_linux_to_darwin(&[2]), Err(EINVAL));
        assert_eq!(sockaddr_linux_to_darwin(&linux_in[..10]), Err(EINVAL));
        assert_eq!(sockaddr_linux_to_darwin(&linux_in6[..20]), Err(EINVAL));
        assert_eq!(sockaddr_darwin_to_linux(&[16, 2, 0]), Err(EINVAL));
        assert_eq!(sockaddr_linux_to_darwin(&[16, 0, 0, 0]), Err(EAFNOSUPPORT));
        let mut too_long = vec![1u8, 0];
        too_long.extend_from_slice(&[b'a'; 105]);
        assert_eq!(sockaddr_linux_to_darwin(&too_long), Err(ENAMETOOLONG));
    }

    #[test]
    fn sockopts_timeval_rcvbuf_and_msg_flags() {
        assert_eq!(
            sockopt_linux_to_darwin(uapi::SOL_SOCKET as i32, uapi::SO_REUSEADDR as i32),
            Ok(SockOptAction::Host {
                level: darwin::SOL_SOCKET,
                optname: darwin::SO_REUSEADDR,
                shape: SockOptShape::Direct,
            })
        );
        assert_eq!(
            sockopt_linux_to_darwin(uapi::SOL_SOCKET as i32, uapi::SO_RCVBUF as i32),
            Ok(SockOptAction::Host {
                level: darwin::SOL_SOCKET,
                optname: darwin::SO_RCVBUF,
                shape: SockOptShape::BufDoubled,
            })
        );
        assert_eq!(sockbuf_darwin_to_linux(65_536), 131_072);
        assert_eq!(
            sockopt_linux_to_darwin(uapi::SOL_SOCKET as i32, uapi::SO_RCVTIMEO as i32),
            Ok(SockOptAction::Host {
                level: darwin::SOL_SOCKET,
                optname: darwin::SO_RCVTIMEO,
                shape: SockOptShape::Timeval,
            })
        );
        assert_eq!(
            sockopt_linux_to_darwin(uapi::IPPROTO_TCP as i32, linux::TCP_KEEPIDLE),
            Ok(SockOptAction::Host {
                level: darwin::IPPROTO_TCP,
                optname: darwin::TCP_KEEPALIVE,
                shape: SockOptShape::Direct,
            })
        );
        assert_eq!(
            sockopt_linux_to_darwin(uapi::IPPROTO_IPV6 as i32, linux::IPV6_V6ONLY),
            Ok(SockOptAction::Host {
                level: darwin::IPPROTO_IPV6,
                optname: darwin::IPV6_V6ONLY,
                shape: SockOptShape::Direct,
            })
        );
        assert_eq!(
            sockopt_linux_to_darwin(uapi::SOL_SOCKET as i32, uapi::SO_DOMAIN as i32),
            Ok(SockOptAction::Emulated(EmulatedSockOpt::SoDomain))
        );
        assert_eq!(
            sockopt_linux_to_darwin(uapi::SOL_SOCKET as i32, uapi::SO_MARK as i32),
            Ok(SockOptAction::Emulated(EmulatedSockOpt::SoMark))
        );
        assert_eq!(
            sockopt_linux_to_darwin(uapi::SOL_SOCKET as i32, 9999),
            Err(ENOPROTOOPT)
        );
        assert_eq!(sockopt_linux_to_darwin(999, 1), Err(ENOPROTOOPT));

        // timeval round trip + invalid tv_usec
        let mut l_tv = [0u8; 16];
        l_tv[0..8].copy_from_slice(&5i64.to_ne_bytes());
        l_tv[8..16].copy_from_slice(&250_000i64.to_ne_bytes());
        let d_tv = timeval_linux_to_darwin(&l_tv).unwrap();
        assert_eq!(i64::from_ne_bytes(d_tv[0..8].try_into().unwrap()), 5);
        assert_eq!(i32::from_ne_bytes(d_tv[8..12].try_into().unwrap()), 250_000);
        assert_eq!(timeval_darwin_to_linux(&d_tv).unwrap(), l_tv);
        assert_eq!(timeval_linux_to_darwin(&l_tv[..8]), Err(EINVAL));
        l_tv[8..16].copy_from_slice(&1_000_000i64.to_ne_bytes());
        assert_eq!(timeval_linux_to_darwin(&l_tv), Err(EDOM));

        // MSG_* flags
        let split = msg_flags_linux_to_darwin(
            uapi::MSG_PEEK
                | uapi::MSG_DONTWAIT
                | uapi::MSG_NOSIGNAL
                | uapi::MSG_CMSG_CLOEXEC
                | uapi::MSG_WAITFORONE,
        )
        .unwrap();
        assert_eq!(split.darwin_flags, darwin::MSG_PEEK | darwin::MSG_DONTWAIT);
        assert!(split.nosignal);
        assert!(split.cmsg_cloexec);
        assert!(split.waitforone);
        assert_eq!(
            msg_flags_darwin_to_linux(split.darwin_flags | darwin::MSG_CTRUNC),
            uapi::MSG_PEEK | uapi::MSG_DONTWAIT | uapi::MSG_CTRUNC
        );
        assert_eq!(msg_flags_linux_to_darwin(1 << 25), Err(EINVAL));
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn darwin_socket_constants_and_sizes_match_libc() {
        assert_eq!(darwin::AF_UNSPEC, libc::AF_UNSPEC);
        assert_eq!(darwin::AF_UNIX, libc::AF_UNIX);
        assert_eq!(darwin::AF_INET, libc::AF_INET);
        assert_eq!(darwin::AF_INET6, libc::AF_INET6);

        assert_eq!(darwin::SOCK_STREAM, libc::SOCK_STREAM);
        assert_eq!(darwin::SOCK_DGRAM, libc::SOCK_DGRAM);
        assert_eq!(darwin::SOCK_RAW, libc::SOCK_RAW);
        assert_eq!(darwin::SOCK_RDM, libc::SOCK_RDM);
        assert_eq!(darwin::SOCK_SEQPACKET, libc::SOCK_SEQPACKET);

        assert_eq!(darwin::SOL_SOCKET, libc::SOL_SOCKET);
        assert_eq!(darwin::IPPROTO_IP, libc::IPPROTO_IP);
        assert_eq!(darwin::IPPROTO_ICMP, libc::IPPROTO_ICMP);
        assert_eq!(darwin::IPPROTO_TCP, libc::IPPROTO_TCP);
        assert_eq!(darwin::IPPROTO_UDP, libc::IPPROTO_UDP);
        assert_eq!(darwin::IPPROTO_IPV6, libc::IPPROTO_IPV6);
        assert_eq!(darwin::IPPROTO_RAW, libc::IPPROTO_RAW);

        assert_eq!(darwin::SO_DEBUG, libc::SO_DEBUG);
        assert_eq!(darwin::SO_ACCEPTCONN, libc::SO_ACCEPTCONN);
        assert_eq!(darwin::SO_REUSEADDR, libc::SO_REUSEADDR);
        assert_eq!(darwin::SO_KEEPALIVE, libc::SO_KEEPALIVE);
        assert_eq!(darwin::SO_DONTROUTE, libc::SO_DONTROUTE);
        assert_eq!(darwin::SO_BROADCAST, libc::SO_BROADCAST);
        assert_eq!(darwin::SO_LINGER, libc::SO_LINGER);
        assert_eq!(darwin::SO_OOBINLINE, libc::SO_OOBINLINE);
        assert_eq!(darwin::SO_REUSEPORT, libc::SO_REUSEPORT);
        assert_eq!(darwin::SO_TIMESTAMP, libc::SO_TIMESTAMP);
        assert_eq!(darwin::SO_SNDBUF, libc::SO_SNDBUF);
        assert_eq!(darwin::SO_RCVBUF, libc::SO_RCVBUF);
        assert_eq!(darwin::SO_SNDLOWAT, libc::SO_SNDLOWAT);
        assert_eq!(darwin::SO_RCVLOWAT, libc::SO_RCVLOWAT);
        assert_eq!(darwin::SO_SNDTIMEO, libc::SO_SNDTIMEO);
        assert_eq!(darwin::SO_RCVTIMEO, libc::SO_RCVTIMEO);
        assert_eq!(darwin::SO_ERROR, libc::SO_ERROR);
        assert_eq!(darwin::SO_TYPE, libc::SO_TYPE);
        assert_eq!(darwin::SO_NOSIGPIPE, libc::SO_NOSIGPIPE);

        assert_eq!(darwin::IP_HDRINCL, libc::IP_HDRINCL);
        assert_eq!(darwin::IP_TOS, libc::IP_TOS);
        assert_eq!(darwin::IP_TTL, libc::IP_TTL);
        assert_eq!(darwin::IP_MULTICAST_IF, libc::IP_MULTICAST_IF);
        assert_eq!(darwin::IP_MULTICAST_TTL, libc::IP_MULTICAST_TTL);
        assert_eq!(darwin::IP_MULTICAST_LOOP, libc::IP_MULTICAST_LOOP);
        assert_eq!(darwin::IP_ADD_MEMBERSHIP, libc::IP_ADD_MEMBERSHIP);
        assert_eq!(darwin::IP_DROP_MEMBERSHIP, libc::IP_DROP_MEMBERSHIP);
        assert_eq!(darwin::IP_RECVTTL, libc::IP_RECVTTL);
        assert_eq!(darwin::IP_PKTINFO, libc::IP_PKTINFO);
        assert_eq!(darwin::IP_RECVTOS, libc::IP_RECVTOS);

        assert_eq!(darwin::IPV6_UNICAST_HOPS, libc::IPV6_UNICAST_HOPS);
        assert_eq!(darwin::IPV6_MULTICAST_IF, libc::IPV6_MULTICAST_IF);
        assert_eq!(darwin::IPV6_MULTICAST_HOPS, libc::IPV6_MULTICAST_HOPS);
        assert_eq!(darwin::IPV6_MULTICAST_LOOP, libc::IPV6_MULTICAST_LOOP);
        assert_eq!(darwin::IPV6_JOIN_GROUP, libc::IPV6_JOIN_GROUP);
        assert_eq!(darwin::IPV6_LEAVE_GROUP, libc::IPV6_LEAVE_GROUP);
        assert_eq!(darwin::IPV6_V6ONLY, libc::IPV6_V6ONLY);
        assert_eq!(darwin::IPV6_RECVTCLASS, libc::IPV6_RECVTCLASS);
        assert_eq!(darwin::IPV6_TCLASS, libc::IPV6_TCLASS);
        assert_eq!(darwin::IPV6_RECVHOPLIMIT, libc::IPV6_RECVHOPLIMIT);
        assert_eq!(darwin::IPV6_PKTINFO, libc::IPV6_PKTINFO);
        assert_eq!(darwin::IPV6_HOPLIMIT, libc::IPV6_HOPLIMIT);
        assert_eq!(darwin::IPV6_RECVPKTINFO, libc::IPV6_RECVPKTINFO);

        assert_eq!(darwin::TCP_NODELAY, libc::TCP_NODELAY);
        assert_eq!(darwin::TCP_MAXSEG, libc::TCP_MAXSEG);
        assert_eq!(darwin::TCP_NOPUSH, libc::TCP_NOPUSH);
        assert_eq!(darwin::TCP_KEEPALIVE, libc::TCP_KEEPALIVE);
        assert_eq!(darwin::TCP_KEEPINTVL, libc::TCP_KEEPINTVL);
        assert_eq!(darwin::TCP_KEEPCNT, libc::TCP_KEEPCNT);
        assert_eq!(darwin::TCP_FASTOPEN, libc::TCP_FASTOPEN);

        assert_eq!(darwin::MSG_OOB, libc::MSG_OOB);
        assert_eq!(darwin::MSG_PEEK, libc::MSG_PEEK);
        assert_eq!(darwin::MSG_DONTROUTE, libc::MSG_DONTROUTE);
        assert_eq!(darwin::MSG_EOR, libc::MSG_EOR);
        assert_eq!(darwin::MSG_TRUNC, libc::MSG_TRUNC);
        assert_eq!(darwin::MSG_CTRUNC, libc::MSG_CTRUNC);
        assert_eq!(darwin::MSG_WAITALL, libc::MSG_WAITALL);
        assert_eq!(darwin::MSG_DONTWAIT, libc::MSG_DONTWAIT);
        assert_eq!(darwin::MSG_EOF, libc::MSG_EOF);

        assert_eq!(
            darwin::SIZEOF_SOCKADDR_IN,
            core::mem::size_of::<libc::sockaddr_in>()
        );
        assert_eq!(
            darwin::SIZEOF_SOCKADDR_IN6,
            core::mem::size_of::<libc::sockaddr_in6>()
        );
        assert_eq!(
            darwin::SIZEOF_SOCKADDR_UN,
            core::mem::size_of::<libc::sockaddr_un>()
        );
        assert_eq!(
            darwin::SIZEOF_TIMEVAL,
            core::mem::size_of::<libc::timeval>()
        );
        assert_eq!(darwin::SIZEOF_LINGER, core::mem::size_of::<libc::linger>());
    }
}

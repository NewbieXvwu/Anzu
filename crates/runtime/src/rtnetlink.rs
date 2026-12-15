// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral `NETLINK_ROUTE` protocol handler.
//!
//! Anzu has no network stack of its own: guest sockets map onto host
//! sockets. The guest still asks the kernel about interfaces through
//! `NETLINK_ROUTE` (bionic's `getifaddrs`, `netd`, toybox `ip`, Java's
//! `NetworkInterface`), so this module answers from a small model that the
//! runtime fills: links, their IPv4 and IPv6 addresses, and routes.
//!
//! [`RouteNetlink`] plugs into [`NetlinkHub`] as the handler for
//! `NETLINK_ROUTE` and answers as Linux does (`man 7 rtnetlink`,
//! `man 7 netlink`, `net/core/rtnetlink.c` and `net/netlink/af_netlink.c`
//! read for semantics, checked against Linux 7.2 on arm64):
//!
//! - `RTM_GETLINK`, `RTM_GETADDR` and `RTM_GETROUTE` with `NLM_F_DUMP` reply
//!   with `NLM_F_MULTI` messages that carry the request's sequence number and
//!   the requester's port ID, followed by `NLMSG_DONE`. `NLMSG_DONE` comes in
//!   its own datagram, except after an `AF_INET6`-only address dump, where
//!   Linux appends it to the last one. Dumps of tables the model does not
//!   hold (`RTM_GETNEIGH`, `RTM_GETRULE`, …) are empty: only `NLMSG_DONE`.
//!   A dump ends the processing of its datagram.
//! - A single `RTM_GETLINK` looks up `ifi_index` when it is positive, else
//!   `IFLA_IFNAME` or `IFLA_ALT_IFNAME` (`EINVAL` with neither, `ENODEV`
//!   when nothing matches). A single `AF_INET6` `RTM_GETADDR` looks up
//!   `IFA_ADDRESS` or `IFA_LOCAL` (`EADDRNOTAVAIL` when nothing matches).
//!   Other single requests, route lookups among them, fail with
//!   `EOPNOTSUPP`.
//! - `NLM_F_ACK` produces `NLMSG_ERROR` with error 0, `NLM_F_CAPPED` and
//!   only the request header. Errors echo the whole request.
//! - Changes (`RTM_NEW*`, `RTM_DEL*`, `RTM_SET*`) need `CAP_NET_ADMIN` in
//!   Linux; every guest is treated as unprivileged, so they fail with
//!   `EPERM`. Unknown message types fail with `EOPNOTSUPP`.
//! - [`RouteNetlink::update`] changes the model and sends `RTM_NEWLINK`,
//!   `RTM_DELLINK`, `RTM_NEWADDR`, `RTM_DELADDR`, `RTM_NEWROUTE` and
//!   `RTM_DELROUTE` to the `RTNLGRP_LINK`, `RTNLGRP_IPV4_IFADDR`,
//!   `RTNLGRP_IPV6_IFADDR`, `RTNLGRP_IPV4_ROUTE` and `RTNLGRP_IPV6_ROUTE`
//!   multicast groups, with sequence number and port ID 0. A change and the
//!   queueing of its notifications are serialized, so writers publish in
//!   commit order; the batches are dispatched outside the model lock, so a
//!   subscriber reading the model from a readiness callback sees the
//!   published state. A rename re-announces IPv4 addresses whose implicit
//!   label followed the link name.
//!
//! Messages and attributes are padded to `NLMSG_ALIGNTO`/`RTA_ALIGNTO` with
//! zero bytes and lengths include the padding, as Linux's `nlmsg_end` does.

use std::collections::VecDeque;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, Weak};

use anzu_abi::errno::{EADDRNOTAVAIL, EINVAL, ENODEV, EOPNOTSUPP, EPERM};
use anzu_abi::uapi::{
    __RTM_MAX, AF_INET, AF_INET6, AF_UNSPEC, ARPHRD_ETHER, ARPHRD_LOOPBACK, IF_LINK_MODE_DEFAULT,
    IF_OPER_DOWN, IF_OPER_UNKNOWN, IF_OPER_UP, IFA_ADDRESS, IFA_BROADCAST, IFA_CACHEINFO,
    IFA_F_PERMANENT, IFA_FLAGS, IFA_LABEL, IFA_LOCAL, IFA_PROTO, IFAPROT_KERNEL_LO, IFF_BROADCAST,
    IFF_LOOPBACK, IFF_LOWER_UP, IFF_MULTICAST, IFF_RUNNING, IFF_UP, IFLA_ADDRESS, IFLA_ALT_IFNAME,
    IFLA_BROADCAST, IFLA_CARRIER, IFLA_CARRIER_CHANGES, IFLA_GROUP, IFLA_IFNAME, IFLA_LINKMODE,
    IFLA_MAX_MTU, IFLA_MIN_MTU, IFLA_MTU, IFLA_NUM_RX_QUEUES, IFLA_NUM_TX_QUEUES, IFLA_OPERSTATE,
    IFLA_PROMISCUITY, IFLA_PROTO_DOWN, IFLA_QDISC, IFLA_STATS, IFLA_STATS64, IFLA_TXQLEN,
    NETLINK_ROUTE, NLM_F_ACK, NLM_F_CAPPED, NLM_F_DUMP, NLM_F_MULTI, NLM_F_REQUEST, NLMSG_ALIGNTO,
    NLMSG_DONE, NLMSG_ERROR, NLMSG_MIN_TYPE, RT_SCOPE_HOST, RT_SCOPE_LINK, RT_SCOPE_UNIVERSE,
    RT_TABLE_COMPAT, RT_TABLE_LOCAL, RT_TABLE_MAIN, RTA_ALIGNTO, RTA_CACHEINFO, RTA_DST,
    RTA_GATEWAY, RTA_OIF, RTA_PREF, RTA_PREFSRC, RTA_PRIORITY, RTA_TABLE, RTM_BASE, RTM_DELADDR,
    RTM_DELLINK, RTM_DELROUTE, RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK,
    RTM_NEWROUTE, RTN_BROADCAST, RTN_LOCAL, RTN_UNICAST, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE,
    RTNLGRP_IPV6_IFADDR, RTNLGRP_IPV6_ROUTE, RTNLGRP_LINK, RTPROT_BOOT, RTPROT_KERNEL,
    ifa_cacheinfo, ifaddrmsg, ifinfomsg, nlmsgerr, nlmsghdr, rta_cacheinfo, rtattr, rtgenmsg,
    rtmsg, rtnl_link_stats, rtnl_link_stats64,
};

use crate::netlink::{KERNEL_UCRED, NetlinkHub, NetlinkProtocol};

/// Largest dump datagram [`RouteNetlink::register`] builds: one 4 KiB page.
///
/// Linux sizes each dump buffer from `NLMSG_GOODSIZE` (a page, less socket
/// buffer overhead) and the largest buffer the reader passed to `recvmsg`.
/// The netlink core builds every reply when the request is sent, before any
/// read, so this handler packs dumps into datagrams of a fixed size that a
/// reader using a page-sized buffer (glibc) or bionic's 8 KiB buffer accepts.
pub const DEFAULT_DUMP_SIZE: usize = 4096;

/// `INFINITY_LIFE_TIME` from `net/ipv4/devinet.c`/`include/net/addrconf.h`:
/// the lifetime of a permanent address in `IFA_CACHEINFO`.
pub const INFINITY_LIFE_TIME: u32 = u32::MAX;

const NLMSG_HDRLEN: usize = size_of::<nlmsghdr>();
const RTA_HDRLEN: usize = size_of::<rtattr>();
const RTM_MAX: u32 = __RTM_MAX - 1;

const fn nlmsg_align(len: usize) -> usize {
    let a = NLMSG_ALIGNTO as usize;
    (len + a - 1) & !(a - 1)
}

const fn rta_align(len: usize) -> usize {
    let a = RTA_ALIGNTO as usize;
    (len + a - 1) & !(a - 1)
}

/// One network interface as `RTM_NEWLINK` describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// Interface index (`ifi_index`), unique and positive.
    pub index: u32,
    /// Interface name (`IFLA_IFNAME`), shorter than `IFNAMSIZ`.
    pub name: String,
    /// Hardware type, an `ARPHRD_*` value (`ifi_type`).
    pub hw_type: u16,
    /// `IFF_*` flags (`ifi_flags`).
    pub flags: u32,
    /// `IFLA_MTU`.
    pub mtu: u32,
    /// `IFLA_MIN_MTU`.
    pub min_mtu: u32,
    /// `IFLA_MAX_MTU`.
    pub max_mtu: u32,
    /// `IFLA_TXQLEN`.
    pub txqlen: u32,
    /// RFC 2863 operational state, an `IF_OPER_*` value (`IFLA_OPERSTATE`).
    pub operstate: u8,
    /// Hardware address (`IFLA_ADDRESS`); empty for links without one, which
    /// then carry neither `IFLA_ADDRESS` nor `IFLA_BROADCAST`, as in Linux.
    pub address: Vec<u8>,
    /// Hardware broadcast address (`IFLA_BROADCAST`).
    pub broadcast: Vec<u8>,
}

impl Link {
    /// Linux's loopback device: `lo`, index 1, MTU 65536, all-zero
    /// addresses, flags `UP|LOOPBACK|RUNNING|LOWER_UP` and operational
    /// state `UNKNOWN` (`drivers/net/loopback.c`).
    pub fn loopback() -> Self {
        Self {
            index: 1,
            name: "lo".to_owned(),
            hw_type: ARPHRD_LOOPBACK as u16,
            flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP,
            mtu: 65536,
            min_mtu: 0,
            max_mtu: 0,
            txqlen: 1000,
            operstate: IF_OPER_UNKNOWN as u8,
            address: vec![0; 6],
            broadcast: vec![0; 6],
        }
    }

    /// An Ethernet device with carrier (`ether_setup` defaults): flags
    /// `UP|BROADCAST|RUNNING|MULTICAST|LOWER_UP`, operational state `UP`,
    /// MTU 1500 (68 to 65535), queue length 1000 and broadcast address
    /// `ff:ff:ff:ff:ff:ff`.
    pub fn ethernet(index: u32, name: &str, mac: [u8; 6]) -> Self {
        Self {
            index,
            name: name.to_owned(),
            hw_type: ARPHRD_ETHER as u16,
            flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP,
            mtu: 1500,
            min_mtu: 68,
            max_mtu: 65535,
            txqlen: 1000,
            operstate: IF_OPER_UP as u8,
            address: mac.to_vec(),
            broadcast: vec![0xff; 6],
        }
    }

    fn carrier(&self) -> bool {
        self.flags & IFF_LOWER_UP != 0
    }
}

/// One interface address as `RTM_NEWADDR` describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// Index of the link that holds the address (`ifa_index`).
    pub index: u32,
    /// The address (`IFA_ADDRESS` and, for IPv4, `IFA_LOCAL`).
    pub address: IpAddr,
    /// Prefix length (`ifa_prefixlen`).
    pub prefix_len: u8,
    /// `RT_SCOPE_*` value (`ifa_scope`).
    pub scope: u8,
    /// `IFA_F_*` flags (`IFA_FLAGS`; the low eight bits also in
    /// `ifa_flags`).
    pub flags: u32,
    /// IPv4 broadcast address (`IFA_BROADCAST`).
    pub broadcast: Option<Ipv4Addr>,
    /// IPv4 label (`IFA_LABEL`); `None` uses the link's name. Linux sends no
    /// label with IPv6 addresses.
    pub label: Option<String>,
    /// `IFAPROT_*` origin (`IFA_PROTO`), sent when not zero.
    pub proto: u8,
    /// Preferred lifetime in seconds (`ifa_prefered`).
    pub preferred_lft: u32,
    /// Valid lifetime in seconds (`ifa_valid`).
    pub valid_lft: u32,
    /// Creation time in hundredths of a second since boot (`cstamp`).
    pub created: u32,
    /// Last update time in hundredths of a second since boot (`tstamp`).
    pub updated: u32,
}

impl Address {
    /// A permanent address (`IFA_F_PERMANENT`, infinite lifetimes) with no
    /// broadcast address or label override.
    pub fn permanent(index: u32, address: IpAddr, prefix_len: u8, scope: u8) -> Self {
        Self {
            index,
            address,
            prefix_len,
            scope,
            flags: IFA_F_PERMANENT,
            broadcast: None,
            label: None,
            proto: 0,
            preferred_lft: INFINITY_LIFE_TIME,
            valid_lft: INFINITY_LIFE_TIME,
            created: 0,
            updated: 0,
        }
    }

    fn family(&self) -> u8 {
        family_of(self.address)
    }
}

/// One route as `RTM_NEWROUTE` describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Destination (`RTA_DST`, sent when `dst_len` is not zero). Its family
    /// is the route's family.
    pub dst: IpAddr,
    /// Destination prefix length (`rtm_dst_len`).
    pub dst_len: u8,
    /// Next hop (`RTA_GATEWAY`).
    pub gateway: Option<IpAddr>,
    /// Preferred source address (`RTA_PREFSRC`).
    pub prefsrc: Option<IpAddr>,
    /// Output interface index (`RTA_OIF`), 0 for none.
    pub oif: u32,
    /// Routing table (`RTA_TABLE`; `rtm_table` holds `RT_TABLE_COMPAT` for
    /// tables above 255).
    pub table: u32,
    /// `RTPROT_*` origin (`rtm_protocol`).
    pub protocol: u8,
    /// `RT_SCOPE_*` value (`rtm_scope`).
    pub scope: u8,
    /// `RTN_*` route type (`rtm_type`).
    pub kind: u8,
    /// Metric (`RTA_PRIORITY`; Linux sends it for IPv4 only when not zero
    /// and always for IPv6).
    pub priority: u32,
}

impl Route {
    fn family(&self) -> u8 {
        family_of(self.dst)
    }
}

/// The interfaces, addresses and routes the guest sees.
///
/// Dumps list links in vector order, then addresses by family (IPv4 first)
/// in vector order, then routes by family in vector order; the default model
/// keeps Linux's order (by index, and for routes the main table before the
/// local one, each by destination).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteModel {
    pub links: Vec<Link>,
    pub addresses: Vec<Address>,
    pub routes: Vec<Route>,
}

/// IPv4 configuration of the uplink interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Config {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
}

/// IPv6 configuration of the uplink interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Config {
    pub address: Ipv6Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv6Addr>,
}

/// The virtual interface that stands for the host's network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UplinkConfig {
    pub name: String,
    pub mac: [u8; 6],
    pub mtu: u32,
    pub ipv4: Option<Ipv4Config>,
    pub ipv6: Option<Ipv6Config>,
}

impl RouteModel {
    /// `lo` (index 1, `127.0.0.1/8`, `::1/128`) and the uplink (index 2,
    /// normally `eth0`) with its addresses, plus the routes Linux creates for
    /// them: in the main table the uplink's subnet (`proto kernel scope
    /// link`) and default route (`proto boot`), and in the local table the
    /// local and broadcast routes of each IPv4 address and the local route
    /// of each IPv6 address.
    pub fn default_model(uplink: &UplinkConfig) -> Self {
        const LO: u32 = 1;
        const UPLINK: u32 = 2;
        let lo4 = Ipv4Addr::LOCALHOST;
        let mut eth = Link::ethernet(UPLINK, &uplink.name, uplink.mac);
        eth.mtu = uplink.mtu;
        let mut m = Self {
            links: vec![Link::loopback(), eth],
            ..Self::default()
        };

        m.addresses
            .push(Address::permanent(LO, lo4.into(), 8, RT_SCOPE_HOST as u8));
        if let Some(v4) = uplink.ipv4 {
            let mut a = Address::permanent(
                UPLINK,
                v4.address.into(),
                v4.prefix_len,
                RT_SCOPE_UNIVERSE as u8,
            );
            a.broadcast = ipv4_broadcast(v4.address, v4.prefix_len);
            m.addresses.push(a);
        }
        let mut lo6 = Address::permanent(LO, Ipv6Addr::LOCALHOST.into(), 128, RT_SCOPE_HOST as u8);
        lo6.proto = IFAPROT_KERNEL_LO as u8;
        m.addresses.push(lo6);
        if let Some(v6) = uplink.ipv6 {
            m.addresses.push(Address::permanent(
                UPLINK,
                v6.address.into(),
                v6.prefix_len,
                RT_SCOPE_UNIVERSE as u8,
            ));
        }

        let route = |dst: IpAddr, dst_len, table, protocol, scope, kind, oif| Route {
            dst,
            dst_len,
            gateway: None,
            prefsrc: None,
            oif,
            table,
            protocol,
            scope,
            kind,
            priority: 0,
        };
        let kernel = RTPROT_KERNEL as u8;
        let (unicast, local, broadcast) = (RTN_UNICAST as u8, RTN_LOCAL as u8, RTN_BROADCAST as u8);
        let (universe, link, host) = (
            RT_SCOPE_UNIVERSE as u8,
            RT_SCOPE_LINK as u8,
            RT_SCOPE_HOST as u8,
        );

        // IPv4, main table.
        if let Some(v4) = uplink.ipv4 {
            if let Some(gw) = v4.gateway {
                let mut r = route(
                    Ipv4Addr::UNSPECIFIED.into(),
                    0,
                    RT_TABLE_MAIN,
                    RTPROT_BOOT as u8,
                    universe,
                    unicast,
                    UPLINK,
                );
                r.gateway = Some(gw.into());
                m.routes.push(r);
            }
            let mut r = route(
                ipv4_network(v4.address, v4.prefix_len).into(),
                v4.prefix_len,
                RT_TABLE_MAIN,
                kernel,
                link,
                unicast,
                UPLINK,
            );
            r.prefsrc = Some(v4.address.into());
            m.routes.push(r);
        }
        // IPv4, local table.
        let mut v4_local = vec![
            (Ipv4Addr::new(127, 0, 0, 0), 8, local, host, LO, lo4),
            (lo4, 32, local, host, LO, lo4),
            (
                Ipv4Addr::new(127, 255, 255, 255),
                32,
                broadcast,
                link,
                LO,
                lo4,
            ),
        ];
        if let Some(v4) = uplink.ipv4 {
            v4_local.push((v4.address, 32, local, host, UPLINK, v4.address));
            if let Some(b) = ipv4_broadcast(v4.address, v4.prefix_len) {
                v4_local.push((b, 32, broadcast, link, UPLINK, v4.address));
            }
        }
        for (dst, len, kind, scope, oif, src) in v4_local {
            let mut r = route(dst.into(), len, RT_TABLE_LOCAL, kernel, scope, kind, oif);
            r.prefsrc = Some(src.into());
            m.routes.push(r);
        }
        // IPv6: main table, then local table.
        if let Some(v6) = uplink.ipv6 {
            if let Some(gw) = v6.gateway {
                let mut r = route(
                    Ipv6Addr::UNSPECIFIED.into(),
                    0,
                    RT_TABLE_MAIN,
                    RTPROT_BOOT as u8,
                    universe,
                    unicast,
                    UPLINK,
                );
                r.gateway = Some(gw.into());
                r.priority = 1024;
                m.routes.push(r);
            }
            let mut r = route(
                ipv6_network(v6.address, v6.prefix_len).into(),
                v6.prefix_len,
                RT_TABLE_MAIN,
                kernel,
                universe,
                unicast,
                UPLINK,
            );
            r.priority = 256;
            m.routes.push(r);
        }
        m.routes.push(route(
            Ipv6Addr::LOCALHOST.into(),
            128,
            RT_TABLE_LOCAL,
            kernel,
            universe,
            local,
            LO,
        ));
        if let Some(v6) = uplink.ipv6 {
            m.routes.push(route(
                v6.address.into(),
                128,
                RT_TABLE_LOCAL,
                kernel,
                universe,
                local,
                UPLINK,
            ));
        }
        m
    }

    fn link(&self, index: u32) -> Option<&Link> {
        self.links.iter().find(|l| l.index == index)
    }
}

fn family_of(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => AF_INET as u8,
        IpAddr::V6(_) => AF_INET6 as u8,
    }
}

fn ipv4_network(addr: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(prefix_len.min(32)))
        .unwrap_or(0);
    Ipv4Addr::from(u32::from(addr) & mask)
}

/// Subnet broadcast address, which Linux's `ip addr add … brd +` and DHCP
/// clients set; /31 and /32 networks have none.
fn ipv4_broadcast(addr: Ipv4Addr, prefix_len: u8) -> Option<Ipv4Addr> {
    if prefix_len >= 31 {
        return None;
    }
    let host = u32::MAX >> prefix_len;
    Some(Ipv4Addr::from(u32::from(addr) | host))
}

fn ipv6_network(addr: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let mask = u128::MAX
        .checked_shl(128 - u32::from(prefix_len.min(128)))
        .unwrap_or(0);
    Ipv6Addr::from(u128::from(addr) & mask)
}

fn ip_octets(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

// ---- Message encoding ----------------------------------------------------

fn put_nlmsghdr(buf: &mut Vec<u8>, h: &nlmsghdr) {
    buf.extend_from_slice(&h.nlmsg_len.to_ne_bytes());
    buf.extend_from_slice(&h.nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&h.nlmsg_flags.to_ne_bytes());
    buf.extend_from_slice(&h.nlmsg_seq.to_ne_bytes());
    buf.extend_from_slice(&h.nlmsg_pid.to_ne_bytes());
}

fn read_nlmsghdr(b: &[u8]) -> Option<nlmsghdr> {
    let b = b.get(..NLMSG_HDRLEN)?;
    Some(nlmsghdr {
        nlmsg_len: u32::from_ne_bytes(b[0..4].try_into().ok()?),
        nlmsg_type: u16::from_ne_bytes(b[4..6].try_into().ok()?),
        nlmsg_flags: u16::from_ne_bytes(b[6..8].try_into().ok()?),
        nlmsg_seq: u32::from_ne_bytes(b[8..12].try_into().ok()?),
        nlmsg_pid: u32::from_ne_bytes(b[12..16].try_into().ok()?),
    })
}

/// Builds one netlink message: header, fixed family header, attributes.
struct MsgBuilder {
    buf: Vec<u8>,
}

impl MsgBuilder {
    fn new(ty: u32, flags: u32, seq: u32, pid: u32) -> Self {
        let mut buf = Vec::with_capacity(256);
        put_nlmsghdr(
            &mut buf,
            &nlmsghdr {
                nlmsg_len: 0,
                nlmsg_type: ty as u16,
                nlmsg_flags: flags as u16,
                nlmsg_seq: seq,
                nlmsg_pid: pid,
            },
        );
        Self { buf }
    }

    fn bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        self.buf.resize(nlmsg_align(self.buf.len()), 0);
    }

    fn attr(&mut self, ty: u32, data: &[u8]) {
        let hdr = rtattr {
            rta_len: (RTA_HDRLEN + data.len()) as u16,
            rta_type: ty as u16,
        };
        self.buf.extend_from_slice(&hdr.rta_len.to_ne_bytes());
        self.buf.extend_from_slice(&hdr.rta_type.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(rta_align(self.buf.len()), 0);
    }

    fn attr_u8(&mut self, ty: u32, v: u8) {
        self.attr(ty, &[v]);
    }

    fn attr_u32(&mut self, ty: u32, v: u32) {
        self.attr(ty, &v.to_ne_bytes());
    }

    fn attr_str(&mut self, ty: u32, s: &str) {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        self.attr(ty, &v);
    }

    fn attr_ip(&mut self, ty: u32, addr: IpAddr) {
        self.attr(ty, &ip_octets(addr));
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn ifinfomsg_bytes(m: &ifinfomsg) -> Vec<u8> {
    let mut b = Vec::with_capacity(size_of::<ifinfomsg>());
    b.push(m.ifi_family);
    b.push(m.__ifi_pad);
    b.extend_from_slice(&m.ifi_type.to_ne_bytes());
    b.extend_from_slice(&m.ifi_index.to_ne_bytes());
    b.extend_from_slice(&m.ifi_flags.to_ne_bytes());
    b.extend_from_slice(&m.ifi_change.to_ne_bytes());
    b
}

fn ifaddrmsg_bytes(m: &ifaddrmsg) -> Vec<u8> {
    let mut b = vec![m.ifa_family, m.ifa_prefixlen, m.ifa_flags, m.ifa_scope];
    b.extend_from_slice(&m.ifa_index.to_ne_bytes());
    b
}

fn rtmsg_bytes(m: &rtmsg) -> Vec<u8> {
    let mut b = vec![
        m.rtm_family,
        m.rtm_dst_len,
        m.rtm_src_len,
        m.rtm_tos,
        m.rtm_table,
        m.rtm_protocol,
        m.rtm_scope,
        m.rtm_type,
    ];
    b.extend_from_slice(&m.rtm_flags.to_ne_bytes());
    b
}

fn ifa_cacheinfo_bytes(c: &ifa_cacheinfo) -> Vec<u8> {
    [c.ifa_prefered, c.ifa_valid, c.cstamp, c.tstamp]
        .iter()
        .flat_map(|v| v.to_ne_bytes())
        .collect()
}

/// `RTM_NEWLINK`/`RTM_DELLINK` for `link`, with the subset of Linux's
/// attributes the model knows, in Linux's order (`rtnl_fill_ifinfo`).
/// Statistics are zero.
fn link_msg(link: &Link, ty: u32, flags: u32, seq: u32, pid: u32, change: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(ty, flags, seq, pid);
    m.bytes(&ifinfomsg_bytes(&ifinfomsg {
        ifi_family: AF_UNSPEC as u8,
        __ifi_pad: 0,
        ifi_type: link.hw_type,
        ifi_index: link.index as i32,
        ifi_flags: link.flags,
        ifi_change: change,
    }));
    m.attr_str(IFLA_IFNAME, &link.name);
    m.attr_u32(IFLA_TXQLEN, link.txqlen);
    m.attr_u8(IFLA_OPERSTATE, link.operstate);
    m.attr_u8(IFLA_LINKMODE, IF_LINK_MODE_DEFAULT as u8);
    m.attr_u32(IFLA_MTU, link.mtu);
    m.attr_u32(IFLA_MIN_MTU, link.min_mtu);
    m.attr_u32(IFLA_MAX_MTU, link.max_mtu);
    m.attr_u32(IFLA_GROUP, 0);
    m.attr_u32(IFLA_PROMISCUITY, 0);
    m.attr_u32(IFLA_NUM_TX_QUEUES, 1);
    m.attr_u32(IFLA_NUM_RX_QUEUES, 1);
    m.attr_u8(IFLA_CARRIER, u8::from(link.carrier()));
    m.attr_u32(IFLA_CARRIER_CHANGES, 0);
    m.attr_u8(IFLA_PROTO_DOWN, 0);
    if !link.address.is_empty() {
        m.attr(IFLA_ADDRESS, &link.address);
        m.attr(IFLA_BROADCAST, &link.broadcast);
    }
    m.attr(IFLA_STATS64, &[0; size_of::<rtnl_link_stats64>()]);
    m.attr(IFLA_STATS, &[0; size_of::<rtnl_link_stats>()]);
    m.attr_str(IFLA_QDISC, "noqueue");
    m.finish()
}

/// The `IFA_LABEL` a dump sends for `a` on a link named `link_name`: the
/// address's explicit label, or the link's name when it has none.
fn effective_label<'a>(a: &'a Address, link_name: &'a str) -> &'a str {
    a.label.as_deref().unwrap_or(link_name)
}

/// `RTM_NEWADDR`/`RTM_DELADDR` in Linux's attribute order:
/// `inet_fill_ifaddr` for IPv4, `inet6_fill_ifaddr` for IPv6.
fn addr_msg(a: &Address, link_name: &str, ty: u32, flags: u32, seq: u32, pid: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(ty, flags, seq, pid);
    m.bytes(&ifaddrmsg_bytes(&ifaddrmsg {
        ifa_family: a.family(),
        ifa_prefixlen: a.prefix_len,
        ifa_flags: a.flags as u8,
        ifa_scope: a.scope,
        ifa_index: a.index,
    }));
    let cache = ifa_cacheinfo_bytes(&ifa_cacheinfo {
        ifa_prefered: a.preferred_lft,
        ifa_valid: a.valid_lft,
        cstamp: a.created,
        tstamp: a.updated,
    });
    match a.address {
        IpAddr::V4(_) => {
            m.attr_ip(IFA_ADDRESS, a.address);
            m.attr_ip(IFA_LOCAL, a.address);
            if let Some(b) = a.broadcast {
                m.attr_ip(IFA_BROADCAST, b.into());
            }
            m.attr_str(IFA_LABEL, effective_label(a, link_name));
            m.attr_u32(IFA_FLAGS, a.flags);
            if a.proto != 0 {
                m.attr_u8(IFA_PROTO, a.proto);
            }
            m.attr(IFA_CACHEINFO, &cache);
        }
        IpAddr::V6(_) => {
            m.attr_ip(IFA_ADDRESS, a.address);
            m.attr(IFA_CACHEINFO, &cache);
            m.attr_u32(IFA_FLAGS, a.flags);
            if a.proto != 0 {
                m.attr_u8(IFA_PROTO, a.proto);
            }
        }
    }
    m.finish()
}

/// `RTM_NEWROUTE`/`RTM_DELROUTE` in Linux's attribute order:
/// `fib_dump_info` for IPv4, `rt6_fill_node` for IPv6.
fn route_msg(r: &Route, ty: u32, flags: u32, seq: u32, pid: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(ty, flags, seq, pid);
    m.bytes(&rtmsg_bytes(&rtmsg {
        rtm_family: r.family(),
        rtm_dst_len: r.dst_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table: if r.table < 256 {
            r.table as u8
        } else {
            RT_TABLE_COMPAT as u8
        },
        rtm_protocol: r.protocol,
        rtm_scope: r.scope,
        rtm_type: r.kind,
        rtm_flags: 0,
    }));
    m.attr_u32(RTA_TABLE, r.table);
    if r.dst_len != 0 {
        m.attr_ip(RTA_DST, r.dst);
    }
    let v6 = r.dst.is_ipv6();
    if v6 {
        if let Some(src) = r.prefsrc {
            m.attr_ip(RTA_PREFSRC, src);
        }
        m.attr_u32(RTA_PRIORITY, r.priority);
    } else {
        if r.priority != 0 {
            m.attr_u32(RTA_PRIORITY, r.priority);
        }
        if let Some(src) = r.prefsrc {
            m.attr_ip(RTA_PREFSRC, src);
        }
    }
    if let Some(gw) = r.gateway {
        m.attr_ip(RTA_GATEWAY, gw);
    }
    if r.oif != 0 {
        m.attr_u32(RTA_OIF, r.oif);
    }
    if v6 {
        let ci = rta_cacheinfo {
            rta_clntref: 0,
            rta_lastuse: 0,
            rta_expires: 0,
            rta_error: 0,
            rta_used: 0,
            rta_id: 0,
            rta_ts: 0,
            rta_tsage: 0,
        };
        let bytes: Vec<u8> = [
            ci.rta_clntref,
            ci.rta_lastuse,
            ci.rta_expires as u32,
            ci.rta_error,
            ci.rta_used,
            ci.rta_id,
            ci.rta_ts,
            ci.rta_tsage,
        ]
        .iter()
        .flat_map(|v| v.to_ne_bytes())
        .collect();
        m.attr(RTA_CACHEINFO, &bytes);
        // ICMPV6_ROUTER_PREF_MEDIUM.
        m.attr_u8(RTA_PREF, 0);
    }
    m.finish()
}

/// `NLMSG_DONE` with error 0, as `netlink_dump_done` builds it.
fn done_msg(seq: u32, pid: u32) -> Vec<u8> {
    let mut m = MsgBuilder::new(NLMSG_DONE, NLM_F_MULTI, seq, pid);
    m.bytes(&0i32.to_ne_bytes());
    m.finish()
}

/// `NLMSG_ERROR` for `request` (a whole message), as `netlink_ack` builds
/// it: an acknowledgement (`err == 0`) carries `NLM_F_CAPPED` and only the
/// request header; an error echoes the whole request.
fn error_msg(request: &[u8], req: &nlmsghdr, pid: u32, err: i64) -> Vec<u8> {
    let capped = err == 0;
    let mut m = MsgBuilder::new(
        NLMSG_ERROR,
        if capped { NLM_F_CAPPED } else { 0 },
        req.nlmsg_seq,
        pid,
    );
    let e = nlmsgerr {
        error: -(err as i32),
        msg: *req,
    };
    m.buf.extend_from_slice(&e.error.to_ne_bytes());
    put_nlmsghdr(&mut m.buf, &e.msg);
    if !capped {
        m.bytes(&request[NLMSG_HDRLEN..]);
    }
    m.finish()
}

/// Iterates the attributes of `buf` as `nla_parse` does in liberal mode:
/// stops at the first malformed attribute and ignores trailing bytes.
fn attrs(buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    let mut off = 0;
    std::iter::from_fn(move || {
        let hdr = buf.get(off..off + RTA_HDRLEN)?;
        let len = usize::from(u16::from_ne_bytes([hdr[0], hdr[1]]));
        let ty = u16::from_ne_bytes([hdr[2], hdr[3]]);
        if len < RTA_HDRLEN || off + len > buf.len() {
            return None;
        }
        let data = &buf[off + RTA_HDRLEN..off + len];
        off += rta_align(len);
        // The type field's top bits are NLA_F_NESTED/NLA_F_NET_BYTEORDER.
        Some((ty & 0x3fff, data))
    })
}

fn c_str(data: &[u8]) -> &[u8] {
    data.split(|&b| b == 0).next().unwrap_or(data)
}

// ---- Protocol handler ----------------------------------------------------

enum Reply {
    /// Nothing besides an acknowledgement when `NLM_F_ACK` is set.
    None,
    /// One message, then an acknowledgement when `NLM_F_ACK` is set.
    Single(Vec<u8>),
    /// A complete dump; no acknowledgement follows.
    Dump(Vec<Vec<u8>>),
}

/// Notification batches waiting to be dispatched, in the order their updates
/// committed. At most one thread drains them at a time.
#[derive(Default)]
struct PendingNotes {
    batches: VecDeque<Vec<(u32, Vec<u8>)>>,
    draining: bool,
}

/// Clears the draining flag when a dispatch panics, so a later update is not
/// left with batches nobody dispatches.
struct ResetOnPanic<'a> {
    pending: &'a Mutex<PendingNotes>,
}

impl Drop for ResetOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let mut pending = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            pending.draining = false;
        }
    }
}

/// `NETLINK_ROUTE` handler that answers from a [`RouteModel`] and multicasts
/// its changes. See the module documentation for the behaviour.
pub struct RouteNetlink {
    model: Mutex<RouteModel>,
    /// Notification batches queued under the model lock and dispatched by one
    /// drainer outside it.
    pending: Mutex<PendingNotes>,
    hub: Weak<NetlinkHub>,
    dump_size: usize,
    /// Test-only one-shot hook that [`update`](Self::update) runs after it
    /// commits a change and before it queues the notifications, with the
    /// model lock held. It lets the two-writer test pause the first writer in
    /// the commit-to-publish window the review flagged.
    #[cfg(test)]
    before_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl RouteNetlink {
    /// Creates the handler and registers it on `hub` for `NETLINK_ROUTE`.
    pub fn register(hub: &Arc<NetlinkHub>, model: RouteModel) -> Arc<Self> {
        Self::register_with_dump_size(hub, model, DEFAULT_DUMP_SIZE)
    }

    /// Like [`register`](Self::register), packing dump replies into
    /// datagrams of at most `dump_size` bytes (a message longer than that
    /// goes alone in its datagram).
    pub fn register_with_dump_size(
        hub: &Arc<NetlinkHub>,
        model: RouteModel,
        dump_size: usize,
    ) -> Arc<Self> {
        let handler = Arc::new(Self {
            model: Mutex::new(model),
            pending: Mutex::new(PendingNotes::default()),
            hub: Arc::downgrade(hub),
            dump_size,
            #[cfg(test)]
            before_publish: Mutex::new(None),
        });
        hub.register_protocol(
            NETLINK_ROUTE,
            Arc::clone(&handler) as Arc<dyn NetlinkProtocol>,
        );
        handler
    }

    /// Returns a copy of the current model.
    pub fn model(&self) -> RouteModel {
        self.model.lock().unwrap().clone()
    }

    /// Changes the model with `f` and multicasts the differences to
    /// subscribed sockets, in the order Linux sends them: `RTM_NEWLINK` for
    /// new and changed links (`ifi_change` holds the changed flags, or all
    /// ones for a new link), `RTM_DELADDR` and `RTM_DELROUTE` for what went
    /// away, `RTM_DELLINK` for removed links, then `RTM_NEWADDR` and
    /// `RTM_NEWROUTE` for new and changed entries. Links are matched by
    /// index, addresses by link index and address, routes by value. An IPv4
    /// address whose effective `IFA_LABEL` changed (an implicit label follows
    /// its link's name, so a rename relabels it) is announced again as
    /// `RTM_NEWADDR`, as `inetdev_changename` does in Linux.
    ///
    /// The model lock is held from the change through queueing the
    /// notification batch, so updates are atomic with their announcements:
    /// batches enter the queue in the order their updates committed and one
    /// drainer dispatches them in that order. Observers run after the model
    /// lock is released, so a subscriber that calls [`model`](Self::model)
    /// from a readiness callback sees the published state rather than
    /// deadlocking, and the last notification a socket receives matches the
    /// model and a fresh dump. Lock order is the model lock → the
    /// publication queue lock; the drainer then takes `NetlinkHub`'s
    /// protocol-table lock → each socket's state lock. The hub releases its
    /// table lock before taking a socket lock, each socket lock is released
    /// before the next socket, and the queue lock is released before any
    /// broadcast; no path takes the model lock while holding a hub, socket or
    /// queue lock (requests are dispatched after the hub lock is released and
    /// sockets never hold their state lock while queuing).
    pub fn update(&self, f: impl FnOnce(&mut RouteModel)) {
        let hub = self.hub.upgrade();
        let mut model = self.model.lock().unwrap();
        let old = model.clone();
        f(&mut model);
        let notes = diff(&old, &model);
        #[cfg(test)]
        {
            let hook = self.before_publish.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        // Queue the batch while still holding the model lock: a second writer
        // cannot queue its batch until this one has, and a batch queued by a
        // writer that is not the drainer is picked up by the current drainer
        // after the batch ahead of it. Keep `draining` set whenever a batch is
        // queued, whether or not this caller becomes the drainer: a writer
        // that saw it set must not clear the flag of the drainer already
        // running, or a third writer could start a concurrent or recursive
        // drain while that drainer is still dispatching observers.
        let drain = {
            let mut pending = self.pending.lock().unwrap();
            let mut drain = false;
            if !notes.is_empty() {
                pending.batches.push_back(notes);
                drain = !pending.draining;
                pending.draining = true;
            }
            drain
        };
        drop(model);
        if drain {
            self.drain_notifications(hub.as_deref());
        }
    }

    /// Dispatches queued notification batches in commit order until the queue
    /// is empty, then clears the draining flag in the same lock acquisition
    /// that observes the queue empty. A writer that queues a batch while this
    /// runs sees `draining` set, leaves it set and returns; this loop pops and
    /// dispatches its batch next, so no wakeup is lost, only this drainer
    /// dispatches, and order is preserved.
    fn drain_notifications(&self, hub: Option<&NetlinkHub>) {
        let _reset = ResetOnPanic {
            pending: &self.pending,
        };
        loop {
            let batch = {
                let mut pending = self.pending.lock().unwrap();
                match pending.batches.pop_front() {
                    Some(batch) => batch,
                    None => {
                        pending.draining = false;
                        return;
                    }
                }
            };
            if let Some(hub) = hub {
                for (group, msg) in batch {
                    hub.broadcast(NETLINK_ROUTE, group, &msg, 0, KERNEL_UCRED);
                }
            }
        }
    }

    /// Sets or clears the carrier of link `index`, as the host's network
    /// coming up or going down would: `IFF_RUNNING` and `IFF_LOWER_UP`
    /// follow it, and the operational state becomes `UP` or `DOWN`. The link
    /// stays administratively up. Returns `false` when no such link exists.
    pub fn set_carrier(&self, index: u32, on: bool) -> bool {
        let mut found = false;
        self.update(|m| {
            if let Some(l) = m.links.iter_mut().find(|l| l.index == index) {
                found = true;
                if on {
                    l.flags |= IFF_RUNNING | IFF_LOWER_UP;
                    l.operstate = IF_OPER_UP as u8;
                } else {
                    l.flags &= !(IFF_RUNNING | IFF_LOWER_UP);
                    l.operstate = IF_OPER_DOWN as u8;
                }
            }
        });
        found
    }

    fn pack_dump(&self, msgs: Vec<Vec<u8>>, done: Vec<u8>, done_alone: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut cur: Vec<u8> = Vec::new();
        for msg in msgs {
            if !cur.is_empty() && cur.len() + msg.len() > self.dump_size {
                out.push(std::mem::take(&mut cur));
            }
            cur.extend_from_slice(&msg);
        }
        if done_alone || cur.len() + done.len() > self.dump_size {
            if !cur.is_empty() {
                out.push(cur);
            }
            out.push(done);
        } else {
            cur.extend_from_slice(&done);
            out.push(cur);
        }
        out
    }

    fn dump(&self, model: &RouteModel, ty: u32, family: u8, req: &nlmsghdr, pid: u32) -> Reply {
        let seq = req.nlmsg_seq;
        let wants = |f: u8| !(family == AF_INET as u8 || family == AF_INET6 as u8) || family == f;
        let (msgs, done_alone): (Vec<Vec<u8>>, bool) = match ty {
            RTM_GETLINK => (
                model
                    .links
                    .iter()
                    .map(|l| link_msg(l, RTM_NEWLINK, NLM_F_MULTI, seq, pid, 0))
                    .collect(),
                true,
            ),
            RTM_GETADDR => {
                let mut msgs = Vec::new();
                for fam in [AF_INET as u8, AF_INET6 as u8] {
                    if !wants(fam) {
                        continue;
                    }
                    for a in model.addresses.iter().filter(|a| a.family() == fam) {
                        let name = model.link(a.index).map_or("", |l| l.name.as_str());
                        msgs.push(addr_msg(a, name, RTM_NEWADDR, NLM_F_MULTI, seq, pid));
                    }
                }
                // Linux 6.10 and later append NLMSG_DONE to the last IPv6
                // address datagram but keep it apart after IPv4 dumps
                // (RTNL_FLAG_DUMP_SPLIT_NLM_DONE on inet_dump_ifaddr).
                (msgs, family != AF_INET6 as u8)
            }
            RTM_GETROUTE => {
                let mut msgs = Vec::new();
                for fam in [AF_INET as u8, AF_INET6 as u8] {
                    if !wants(fam) {
                        continue;
                    }
                    for r in model.routes.iter().filter(|r| r.family() == fam) {
                        msgs.push(route_msg(r, RTM_NEWROUTE, NLM_F_MULTI, seq, pid));
                    }
                }
                (msgs, true)
            }
            // Tables the model does not hold (neighbours, rules, …) are
            // empty: the dump is only NLMSG_DONE.
            _ => (Vec::new(), true),
        };
        Reply::Dump(self.pack_dump(msgs, done_msg(seq, pid), done_alone))
    }

    /// Single `RTM_GETLINK` (`rtnl_getlink`).
    fn get_link(model: &RouteModel, body: &[u8], req: &nlmsghdr, pid: u32) -> Result<Reply, i64> {
        if body.len() < size_of::<ifinfomsg>() {
            return Err(EINVAL);
        }
        let index = i32::from_ne_bytes(body[4..8].try_into().unwrap());
        let link = if index > 0 {
            model.link(index as u32)
        } else {
            let name = attrs(&body[size_of::<ifinfomsg>()..])
                .find(|&(ty, _)| u32::from(ty) == IFLA_IFNAME || u32::from(ty) == IFLA_ALT_IFNAME)
                .map(|(_, data)| c_str(data))
                .ok_or(EINVAL)?;
            model.links.iter().find(|l| l.name.as_bytes() == name)
        };
        let link = link.ok_or(ENODEV)?;
        Ok(Reply::Single(link_msg(
            link,
            RTM_NEWLINK,
            0,
            req.nlmsg_seq,
            pid,
            0,
        )))
    }

    /// Single `AF_INET6` `RTM_GETADDR` (`inet6_rtm_getaddr`).
    fn get_addr6(model: &RouteModel, body: &[u8], req: &nlmsghdr, pid: u32) -> Result<Reply, i64> {
        if body.len() < size_of::<ifaddrmsg>() {
            return Err(EINVAL);
        }
        let index = u32::from_ne_bytes(body[4..8].try_into().unwrap());
        let mut want = None;
        for (ty, data) in attrs(&body[size_of::<ifaddrmsg>()..]) {
            let ty = u32::from(ty);
            if (ty == IFA_ADDRESS || (ty == IFA_LOCAL && want.is_none()))
                && let Ok(octets) = <[u8; 16]>::try_from(data)
            {
                want = Some(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        let want = want.ok_or(EINVAL)?;
        let a = model
            .addresses
            .iter()
            .find(|a| a.address == want && (index == 0 || a.index == index))
            .ok_or(EADDRNOTAVAIL)?;
        let name = model.link(a.index).map_or("", |l| l.name.as_str());
        Ok(Reply::Single(addr_msg(
            a,
            name,
            RTM_NEWADDR,
            0,
            req.nlmsg_seq,
            pid,
        )))
    }

    /// One request (`rtnetlink_rcv_msg`).
    fn dispatch(&self, req: &nlmsghdr, body: &[u8], pid: u32) -> Result<Reply, i64> {
        let ty = u32::from(req.nlmsg_type);
        if ty > RTM_MAX {
            return Err(EOPNOTSUPP);
        }
        // Every message carries at least an rtgenmsg; shorter ones are
        // ignored.
        if body.len() < size_of::<rtgenmsg>() {
            return Ok(Reply::None);
        }
        let family = body[0];
        let kind = (ty - RTM_BASE) & 3;
        if kind != 2 {
            return Err(EPERM);
        }
        let model = self.model.lock().unwrap();
        let flags = u32::from(req.nlmsg_flags);
        // Either bit of NLM_F_DUMP (NLM_F_ROOT, NLM_F_MATCH) starts a dump.
        if flags & NLM_F_DUMP != 0 {
            return Ok(self.dump(&model, ty, family, req, pid));
        }
        match ty {
            RTM_GETLINK => Self::get_link(&model, body, req, pid),
            RTM_GETADDR if family == AF_INET6 as u8 => Self::get_addr6(&model, body, req, pid),
            // Route lookups (inet_rtm_getroute) are not modelled.
            _ => Err(EOPNOTSUPP),
        }
    }
}

impl NetlinkProtocol for RouteNetlink {
    /// Processes every message in the datagram as `netlink_rcv_skb` does:
    /// stops at a truncated header, skips messages without `NLM_F_REQUEST`
    /// and control messages, and stops after a dump request, whose reply
    /// Linux builds in place of the rest of the datagram.
    fn handle_unicast(&self, sender_pid: u32, payload: &[u8]) -> Result<Vec<Vec<u8>>, i64> {
        let mut out = Vec::new();
        let mut off = 0;
        while let Some(req) = read_nlmsghdr(&payload[off..]) {
            let len = req.nlmsg_len as usize;
            if len < NLMSG_HDRLEN || len > payload.len() - off {
                break;
            }
            let msg = &payload[off..off + len];
            let flags = u32::from(req.nlmsg_flags);
            let result = if flags & NLM_F_REQUEST == 0 || u32::from(req.nlmsg_type) < NLMSG_MIN_TYPE
            {
                Ok(Reply::None)
            } else {
                self.dispatch(&req, &msg[NLMSG_HDRLEN..], sender_pid)
            };
            match result {
                Ok(Reply::Dump(dgrams)) => {
                    out.extend(dgrams);
                    break;
                }
                Ok(reply) => {
                    if let Reply::Single(m) = reply {
                        out.push(m);
                    }
                    if flags & NLM_F_ACK != 0 {
                        out.push(error_msg(msg, &req, sender_pid, 0));
                    }
                }
                Err(e) => out.push(error_msg(msg, &req, sender_pid, e)),
            }
            off += nlmsg_align(len).min(payload.len() - off);
        }
        Ok(out)
    }
}

/// Notifications for the change from `old` to `new`, as (group, message).
fn diff(old: &RouteModel, new: &RouteModel) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    let addr_group = |a: &Address| {
        if a.address.is_ipv4() {
            RTNLGRP_IPV4_IFADDR
        } else {
            RTNLGRP_IPV6_IFADDR
        }
    };
    let route_group = |r: &Route| {
        if r.dst.is_ipv4() {
            RTNLGRP_IPV4_ROUTE
        } else {
            RTNLGRP_IPV6_ROUTE
        }
    };
    let same_addr = |a: &Address, b: &Address| a.index == b.index && a.address == b.address;
    // The label a dump shows for an address on `model`'s link: an explicit
    // label as stored, else the link's name.
    let label_of = |model: &RouteModel, a: &Address| {
        let name = model.link(a.index).map_or("", |l| l.name.as_str());
        effective_label(a, name).to_owned()
    };

    for l in &new.links {
        let change = match old.link(l.index) {
            Some(o) if o == l => continue,
            Some(o) => o.flags ^ l.flags,
            None => u32::MAX,
        };
        out.push((RTNLGRP_LINK, link_msg(l, RTM_NEWLINK, 0, 0, 0, change)));
    }
    for a in &old.addresses {
        if !new.addresses.iter().any(|b| same_addr(a, b)) {
            let name = old.link(a.index).map_or("", |l| l.name.as_str());
            out.push((addr_group(a), addr_msg(a, name, RTM_DELADDR, 0, 0, 0)));
        }
    }
    for r in &old.routes {
        if !new.routes.contains(r) {
            out.push((route_group(r), route_msg(r, RTM_DELROUTE, 0, 0, 0)));
        }
    }
    for l in &old.links {
        if new.link(l.index).is_none() {
            out.push((RTNLGRP_LINK, link_msg(l, RTM_DELLINK, 0, 0, 0, u32::MAX)));
        }
    }
    for a in &new.addresses {
        let old_a = old.addresses.iter().find(|b| same_addr(a, b));
        // Linux's `inetdev_changename` rewrites the label of every IPv4
        // address on a renamed link and sends `rtmsg_ifa(RTM_NEWADDR, ifa,
        // NULL, 0)` for each. Here an implicit label is the link's name, so
        // it changes with a rename and the address is announced again; an
        // explicit label is stored literally and stays put, so a rename
        // sends nothing for that address.
        let relabelled =
            a.address.is_ipv4() && old_a.is_some_and(|o| label_of(old, o) != label_of(new, a));
        if old_a.is_none_or(|o| o != a || relabelled) {
            let name = new.link(a.index).map_or("", |l| l.name.as_str());
            out.push((addr_group(a), addr_msg(a, name, RTM_NEWADDR, 0, 0, 0)));
        }
    }
    for r in &new.routes {
        if !old.routes.contains(r) {
            out.push((route_group(r), route_msg(r, RTM_NEWROUTE, 0, 0, 0)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use anzu_abi::uapi::{
        AF_NETLINK, EPOLLIN, IFF_RUNNING, MSG_DONTWAIT, MSG_TRUNC, NETLINK_ADD_MEMBERSHIP,
        NLM_F_MATCH, NLM_F_ROOT, RTM_DELADDR, RTM_GETNEIGH, RTM_SETLINK, RTMGRP_IPV4_IFADDR,
        RTMGRP_LINK, SOCK_DGRAM, SOCK_RAW, sockaddr_nl,
    };

    use crate::netlink::{NetlinkSocket, SOL_NETLINK};
    use crate::waitq::Pollable;

    const PID: u32 = 4321;

    /// One decoded message.
    #[derive(Debug)]
    struct Msg {
        len: u32,
        ty: u16,
        flags: u16,
        seq: u32,
        pid: u32,
        body: Vec<u8>,
    }

    /// Splits a datagram into messages, checking that each starts at an
    /// `NLMSG_ALIGN` boundary and that the datagram holds nothing else.
    fn parse(d: &[u8]) -> Vec<Msg> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < d.len() {
            let h = read_nlmsghdr(&d[off..]).expect("truncated header");
            let len = h.nlmsg_len as usize;
            assert!(
                len >= NLMSG_HDRLEN && off + len <= d.len(),
                "bad nlmsg_len {len}"
            );
            assert_eq!(len % 4, 0, "nlmsg_len {len} includes its padding");
            out.push(Msg {
                len: h.nlmsg_len,
                ty: h.nlmsg_type,
                flags: h.nlmsg_flags,
                seq: h.nlmsg_seq,
                pid: h.nlmsg_pid,
                body: d[off + NLMSG_HDRLEN..off + len].to_vec(),
            });
            off += nlmsg_align(len);
        }
        assert_eq!(off, d.len());
        out
    }

    /// Strictly decodes attributes: each is at least a header, padding is
    /// zero, and they fill `b` exactly.
    fn parse_attrs(b: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < b.len() {
            let len = usize::from(u16::from_ne_bytes([b[off], b[off + 1]]));
            let ty = u16::from_ne_bytes([b[off + 2], b[off + 3]]);
            assert!(
                len >= RTA_HDRLEN && off + len <= b.len(),
                "bad rta_len {len}"
            );
            out.push((ty, b[off + RTA_HDRLEN..off + len].to_vec()));
            let end = rta_align(off + len).min(b.len());
            assert!(b[off + len..end].iter().all(|&x| x == 0), "padding");
            assert_eq!(rta_align(off + len), end);
            off = end;
        }
        out
    }

    fn u32_of(v: &[u8]) -> u32 {
        u32::from_ne_bytes(v.try_into().unwrap())
    }

    fn i32_at(b: &[u8], off: usize) -> i32 {
        i32::from_ne_bytes(b[off..off + 4].try_into().unwrap())
    }

    fn types(attrs: &[(u16, Vec<u8>)]) -> Vec<u32> {
        attrs.iter().map(|(t, _)| u32::from(*t)).collect()
    }

    fn get(attrs: &[(u16, Vec<u8>)], ty: u32) -> &[u8] {
        &attrs
            .iter()
            .find(|(t, _)| u32::from(*t) == ty)
            .unwrap_or_else(|| panic!("no attribute {ty}"))
            .1
    }

    fn uplink() -> UplinkConfig {
        UplinkConfig {
            name: "eth0".to_owned(),
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            mtu: 1500,
            ipv4: Some(Ipv4Config {
                address: Ipv4Addr::new(10, 0, 2, 15),
                prefix_len: 24,
                gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
            }),
            ipv6: Some(Ipv6Config {
                address: "fec0::15".parse().unwrap(),
                prefix_len: 64,
                gateway: Some("fec0::2".parse().unwrap()),
            }),
        }
    }

    fn nl_addr(pid: u32, groups: u32) -> sockaddr_nl {
        sockaddr_nl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: pid,
            nl_groups: groups,
        }
    }

    fn setup_with(dump_size: usize) -> (Arc<NetlinkHub>, Arc<RouteNetlink>, NetlinkSocket) {
        let hub = NetlinkHub::new();
        let rt = RouteNetlink::register_with_dump_size(
            &hub,
            RouteModel::default_model(&uplink()),
            dump_size,
        );
        let sock = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        sock.bind(nl_addr(0, 0), PID).unwrap();
        (hub, rt, sock)
    }

    fn setup() -> (Arc<NetlinkHub>, Arc<RouteNetlink>, NetlinkSocket) {
        setup_with(DEFAULT_DUMP_SIZE)
    }

    fn msg(ty: u32, flags: u32, seq: u32, body: &[u8]) -> Vec<u8> {
        let mut m = MsgBuilder::new(ty, flags, seq, 0);
        // Like bionic's 17-byte dump request, the body is not padded.
        m.buf.extend_from_slice(body);
        m.finish()
    }

    fn send(sock: &NetlinkSocket, payload: &[u8]) {
        let len = sock
            .sendmsg(Some(nl_addr(0, 0)), payload, PID, KERNEL_UCRED)
            .unwrap();
        assert_eq!(len, payload.len());
    }

    /// Reads every queued datagram.
    fn recv_all(sock: &NetlinkSocket) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = vec![0; 65536];
        while let Ok(r) = sock.recvmsg(&mut buf, MSG_DONTWAIT, None) {
            assert_eq!(r.sender.nl_pid, 0);
            assert_eq!(r.flags & MSG_TRUNC, 0);
            out.push(buf[..r.len].to_vec());
        }
        out
    }

    /// Reads every queued notification: `(group, message type, body)`. Each
    /// datagram holds one message with null sequence number and port ID.
    fn recv_notes(sock: &NetlinkSocket) -> Vec<(u32, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut buf = vec![0; 8192];
        while let Ok(r) = sock.recvmsg(&mut buf, MSG_DONTWAIT, None) {
            assert_eq!(r.sender.nl_pid, 0);
            let msgs = parse(&buf[..r.len]);
            assert_eq!(msgs.len(), 1);
            let m = &msgs[0];
            assert_eq!((m.flags, m.seq, m.pid), (0, 0, 0));
            out.push((r.sender.nl_groups, u32::from(m.ty), m.body.clone()));
        }
        out
    }

    /// Registers a nonblocking observer on `sock` for readiness notifications:
    /// each callback sends whether `rt.model()` can be locked immediately. If
    /// the publisher held the model lock while notifying observers, `try_lock`
    /// from the callback would fail; a blocking `model()` call would deadlock.
    fn observe_model_lock(
        rt: &Arc<RouteNetlink>,
        sock: &NetlinkSocket,
    ) -> (crate::waitq::WaitKey, std::sync::mpsc::Receiver<bool>) {
        use std::sync::mpsc::channel;

        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        let rt = Arc::clone(rt);
        let key = sock
            .register_waiter(
                EPOLLIN,
                false,
                Arc::new(move |_event| {
                    let ok = rt.model.try_lock().is_ok();
                    let _ = tx.lock().unwrap().send(ok);
                }),
            )
            .expect("socket wait queue is open");
        (key, rx)
    }

    fn ifinfo(index: i32) -> Vec<u8> {
        ifinfomsg_bytes(&ifinfomsg {
            ifi_family: AF_UNSPEC as u8,
            __ifi_pad: 0,
            ifi_type: 0,
            ifi_index: index,
            ifi_flags: 0,
            ifi_change: 0,
        })
    }

    fn with_attr(mut body: Vec<u8>, ty: u32, data: &[u8]) -> Vec<u8> {
        body.resize(nlmsg_align(body.len()), 0);
        let mut m = MsgBuilder { buf: Vec::new() };
        m.attr(ty, data);
        body.extend_from_slice(&m.buf);
        body
    }

    /// Checks a dump: every message but `NLMSG_DONE` has type `ty`, all
    /// carry `NLM_F_MULTI`, `seq` and the requester's port ID, and
    /// `NLMSG_DONE` ends the last datagram with error 0. Returns the
    /// messages before `NLMSG_DONE`.
    fn check_dump(dgrams: &[Vec<u8>], ty: u32, seq: u32) -> Vec<Msg> {
        let mut msgs: Vec<Msg> = dgrams.iter().flat_map(|d| parse(d)).collect();
        let done = msgs.pop().expect("empty dump");
        assert_eq!(u32::from(done.ty), NLMSG_DONE);
        assert_eq!(done.len, 20);
        assert_eq!(done.body, 0i32.to_ne_bytes());
        for m in msgs.iter().chain([&done]) {
            assert_eq!(u32::from(m.flags), NLM_F_MULTI);
            assert_eq!(m.seq, seq);
            assert_eq!(m.pid, PID);
        }
        for m in &msgs {
            assert_eq!(u32::from(m.ty), ty);
        }
        msgs
    }

    /// Checks an `NLMSG_ERROR` and returns the echoed request.
    fn check_error(d: &[u8], errno: i64, seq: u32) -> Vec<u8> {
        let msgs = parse(d);
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert_eq!(u32::from(m.ty), NLMSG_ERROR);
        assert_eq!(m.seq, seq);
        assert_eq!(m.pid, PID);
        assert_eq!(i64::from(i32_at(&m.body, 0)), -errno);
        let capped = if errno == 0 { NLM_F_CAPPED } else { 0 };
        assert_eq!(u32::from(m.flags), capped);
        m.body[4..].to_vec()
    }

    // ---- Dumps -------------------------------------------------------------

    /// Attribute order of `RTM_NEWLINK` for lo in Linux 7.2 (arm64), as
    /// measured: the model's attributes must appear in the same order.
    const LINUX_LINK_ORDER: &[u32] = &[
        3, 13, 16, 17, 67, 4, 50, 51, 27, 30, 61, 31, 40, 41, 58, 63, 64, 59, 60, 66, 32, 33, 35,
        47, 48, 68, 69, 39, 1, 2, 23, 7, 43, 6, 26, 14,
    ];

    fn is_subsequence(sub: &[u32], of: &[u32]) -> bool {
        let mut it = of.iter();
        sub.iter().all(|x| it.any(|y| y == x))
    }

    #[test]
    fn link_dump_bytes() {
        let (_hub, _rt, sock) = setup();
        send(
            &sock,
            &msg(
                RTM_GETLINK,
                NLM_F_REQUEST | NLM_F_DUMP,
                7,
                &[AF_UNSPEC as u8],
            ),
        );
        let dgrams = recv_all(&sock);
        // Links in one datagram, NLMSG_DONE alone in the next.
        assert_eq!(dgrams.len(), 2);
        assert_eq!(parse(&dgrams[1]).len(), 1);
        let msgs = check_dump(&dgrams, RTM_NEWLINK, 7);
        assert_eq!(msgs.len(), 2);

        let expected = [
            (
                1,
                "lo",
                ARPHRD_LOOPBACK,
                0x10049,
                65536,
                0,
                0,
                IF_OPER_UNKNOWN,
                1,
                vec![0; 6],
                vec![0; 6],
            ),
            (
                2,
                "eth0",
                ARPHRD_ETHER,
                0x11043,
                1500,
                68,
                65535,
                IF_OPER_UP,
                1,
                vec![2, 0, 0, 0, 0, 1],
                vec![0xff; 6],
            ),
        ];
        for (m, (index, name, ty, flags, mtu, min, max, oper, carrier, addr, brd)) in
            msgs.iter().zip(expected)
        {
            let b = &m.body;
            assert_eq!(b[0], AF_UNSPEC as u8);
            assert_eq!(b[1], 0);
            assert_eq!(u32::from(u16::from_ne_bytes([b[2], b[3]])), ty);
            assert_eq!(i32_at(b, 4), index);
            assert_eq!(u32_of(&b[8..12]), flags);
            assert_eq!(u32_of(&b[12..16]), 0, "ifi_change");
            let attrs = parse_attrs(&b[16..]);
            let t = types(&attrs);
            assert!(is_subsequence(&t, LINUX_LINK_ORDER), "{t:?}");
            assert_eq!(
                t,
                [
                    IFLA_IFNAME,
                    IFLA_TXQLEN,
                    IFLA_OPERSTATE,
                    IFLA_LINKMODE,
                    IFLA_MTU,
                    IFLA_MIN_MTU,
                    IFLA_MAX_MTU,
                    IFLA_GROUP,
                    IFLA_PROMISCUITY,
                    IFLA_NUM_TX_QUEUES,
                    IFLA_NUM_RX_QUEUES,
                    IFLA_CARRIER,
                    IFLA_CARRIER_CHANGES,
                    IFLA_PROTO_DOWN,
                    IFLA_ADDRESS,
                    IFLA_BROADCAST,
                    IFLA_STATS64,
                    IFLA_STATS,
                    IFLA_QDISC,
                ]
            );
            assert_eq!(get(&attrs, IFLA_IFNAME), format!("{name}\0").as_bytes());
            assert_eq!(u32_of(get(&attrs, IFLA_TXQLEN)), 1000);
            assert_eq!(get(&attrs, IFLA_OPERSTATE), [oper as u8]);
            assert_eq!(get(&attrs, IFLA_LINKMODE), [0]);
            assert_eq!(u32_of(get(&attrs, IFLA_MTU)), mtu);
            assert_eq!(u32_of(get(&attrs, IFLA_MIN_MTU)), min);
            assert_eq!(u32_of(get(&attrs, IFLA_MAX_MTU)), max);
            assert_eq!(get(&attrs, IFLA_CARRIER), [carrier]);
            assert_eq!(get(&attrs, IFLA_ADDRESS), addr);
            assert_eq!(get(&attrs, IFLA_BROADCAST), brd);
            assert_eq!(get(&attrs, IFLA_STATS64), [0; 200]);
            assert_eq!(get(&attrs, IFLA_STATS), [0; 96]);
            assert_eq!(get(&attrs, IFLA_QDISC), b"noqueue\0");
        }
    }

    #[test]
    fn link_without_hardware_address_omits_address_attributes() {
        let (_hub, rt, sock) = setup();
        rt.update(|m| {
            m.links[1].address.clear();
            m.links[1].broadcast.clear();
        });
        send(&sock, &msg(RTM_GETLINK, NLM_F_REQUEST, 1, &ifinfo(2)));
        let d = recv_all(&sock);
        let attrs = parse_attrs(&parse(&d[0])[0].body[16..]);
        assert!(!types(&attrs).contains(&IFLA_ADDRESS));
        assert!(!types(&attrs).contains(&IFLA_BROADCAST));
    }

    fn check_cacheinfo(v: &[u8]) {
        assert_eq!(v.len(), 16);
        assert_eq!(u32_of(&v[0..4]), INFINITY_LIFE_TIME);
        assert_eq!(u32_of(&v[4..8]), INFINITY_LIFE_TIME);
    }

    #[test]
    fn address_dump_bytes() {
        let (_hub, _rt, sock) = setup();
        send(
            &sock,
            &msg(
                RTM_GETADDR,
                NLM_F_REQUEST | NLM_F_DUMP,
                9,
                &[AF_UNSPEC as u8],
            ),
        );
        let dgrams = recv_all(&sock);
        assert_eq!(dgrams.len(), 2);
        assert_eq!(parse(&dgrams[1]).len(), 1, "NLMSG_DONE alone");
        let msgs = check_dump(&dgrams, RTM_NEWADDR, 9);
        assert_eq!(msgs.len(), 4);

        // ifaddrmsg: family, prefix length, flags, scope, index.
        let heads: Vec<(u8, u8, u8, u8, u32)> = msgs
            .iter()
            .map(|m| {
                (
                    m.body[0],
                    m.body[1],
                    m.body[2],
                    m.body[3],
                    u32_of(&m.body[4..8]),
                )
            })
            .collect();
        let (v4, v6) = (AF_INET as u8, AF_INET6 as u8);
        assert_eq!(
            heads,
            [
                (v4, 8, 0x80, 254, 1),
                (v4, 24, 0x80, 0, 2),
                (v6, 128, 0x80, 254, 1),
                (v6, 64, 0x80, 0, 2)
            ]
        );

        // IPv4 lo, measured on Linux: ADDRESS LOCAL LABEL FLAGS CACHEINFO.
        let lo4 = parse_attrs(&msgs[0].body[8..]);
        assert_eq!(
            types(&lo4),
            [IFA_ADDRESS, IFA_LOCAL, IFA_LABEL, IFA_FLAGS, IFA_CACHEINFO]
        );
        assert_eq!(get(&lo4, IFA_ADDRESS), [127, 0, 0, 1]);
        assert_eq!(get(&lo4, IFA_LOCAL), [127, 0, 0, 1]);
        assert_eq!(get(&lo4, IFA_LABEL), b"lo\0");
        assert_eq!(u32_of(get(&lo4, IFA_FLAGS)), IFA_F_PERMANENT);
        check_cacheinfo(get(&lo4, IFA_CACHEINFO));
        assert_eq!(msgs[0].len, 76, "as on Linux");

        // IPv4 eth0 adds IFA_BROADCAST after IFA_LOCAL.
        let eth4 = parse_attrs(&msgs[1].body[8..]);
        assert_eq!(
            types(&eth4),
            [
                IFA_ADDRESS,
                IFA_LOCAL,
                IFA_BROADCAST,
                IFA_LABEL,
                IFA_FLAGS,
                IFA_CACHEINFO
            ]
        );
        assert_eq!(get(&eth4, IFA_ADDRESS), [10, 0, 2, 15]);
        assert_eq!(get(&eth4, IFA_BROADCAST), [10, 0, 2, 255]);
        assert_eq!(get(&eth4, IFA_LABEL), b"eth0\0");
        assert_eq!(msgs[1].len, 88, "as on Linux");

        // IPv6 ::1, measured on Linux: ADDRESS CACHEINFO FLAGS PROTO, no label.
        let lo6 = parse_attrs(&msgs[2].body[8..]);
        assert_eq!(
            types(&lo6),
            [IFA_ADDRESS, IFA_CACHEINFO, IFA_FLAGS, IFA_PROTO]
        );
        assert_eq!(get(&lo6, IFA_ADDRESS), Ipv6Addr::LOCALHOST.octets());
        check_cacheinfo(get(&lo6, IFA_CACHEINFO));
        assert_eq!(u32_of(get(&lo6, IFA_FLAGS)), IFA_F_PERMANENT);
        assert_eq!(get(&lo6, IFA_PROTO), [IFAPROT_KERNEL_LO as u8]);
        assert_eq!(msgs[2].len, 80, "as on Linux");

        let eth6 = parse_attrs(&msgs[3].body[8..]);
        assert_eq!(types(&eth6), [IFA_ADDRESS, IFA_CACHEINFO, IFA_FLAGS]);
        let fec0: Ipv6Addr = "fec0::15".parse().unwrap();
        assert_eq!(get(&eth6, IFA_ADDRESS), fec0.octets());
    }

    #[test]
    fn address_dump_by_family() {
        let (_hub, _rt, sock) = setup();
        send(
            &sock,
            &msg(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 1, &[AF_INET as u8]),
        );
        let dgrams = recv_all(&sock);
        assert_eq!(dgrams.len(), 2);
        let msgs = check_dump(&dgrams, RTM_NEWADDR, 1);
        assert!(msgs.len() == 2 && msgs.iter().all(|m| m.body[0] == AF_INET as u8));

        // Linux appends NLMSG_DONE to an IPv6-only address dump.
        send(
            &sock,
            &msg(
                RTM_GETADDR,
                NLM_F_REQUEST | NLM_F_DUMP,
                2,
                &[AF_INET6 as u8],
            ),
        );
        let dgrams = recv_all(&sock);
        assert_eq!(dgrams.len(), 1);
        let msgs = check_dump(&dgrams, RTM_NEWADDR, 2);
        assert!(msgs.len() == 2 && msgs.iter().all(|m| m.body[0] == AF_INET6 as u8));

        // Other families dump everything, as Linux does for AF_PACKET.
        send(
            &sock,
            &msg(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, 3, &[17]),
        );
        assert_eq!(check_dump(&recv_all(&sock), RTM_NEWADDR, 3).len(), 4);
    }

    #[test]
    fn route_dump_bytes() {
        let (_hub, _rt, sock) = setup();
        send(
            &sock,
            &msg(
                RTM_GETROUTE,
                NLM_F_REQUEST | NLM_F_DUMP,
                5,
                &[AF_UNSPEC as u8],
            ),
        );
        let dgrams = recv_all(&sock);
        assert_eq!(parse(dgrams.last().unwrap()).len(), 1, "NLMSG_DONE alone");
        let msgs = check_dump(&dgrams, RTM_NEWROUTE, 5);

        let (v4, v6) = (AF_INET as u8, AF_INET6 as u8);
        let (main, local) = (RT_TABLE_MAIN as u8, RT_TABLE_LOCAL as u8);
        let (boot, kernel) = (RTPROT_BOOT as u8, RTPROT_KERNEL as u8);
        let (uni, lnk, host) = (0u8, RT_SCOPE_LINK as u8, RT_SCOPE_HOST as u8);
        let (ucast, lcl, bcast) = (RTN_UNICAST as u8, RTN_LOCAL as u8, RTN_BROADCAST as u8);
        let ip = |s: &str| s.parse::<IpAddr>().map(ip_octets).unwrap();
        let (gw4, src4) = (ip("10.0.2.2"), ip("10.0.2.15"));
        let lo4 = ip("127.0.0.1");
        let none: Vec<u8> = Vec::new();
        // (rtmsg bytes 0..8, RTA_DST, RTA_PREFSRC, RTA_GATEWAY, RTA_OIF,
        // RTA_PRIORITY)
        type Row = ([u8; 8], Vec<u8>, Vec<u8>, Vec<u8>, u32, Option<u32>);
        let rows: Vec<Row> = vec![
            (
                [v4, 0, 0, 0, main, boot, uni, ucast],
                none.clone(),
                none.clone(),
                gw4,
                2,
                None,
            ),
            (
                [v4, 24, 0, 0, main, kernel, lnk, ucast],
                ip("10.0.2.0"),
                src4.clone(),
                none.clone(),
                2,
                None,
            ),
            (
                [v4, 8, 0, 0, local, kernel, host, lcl],
                ip("127.0.0.0"),
                lo4.clone(),
                none.clone(),
                1,
                None,
            ),
            (
                [v4, 32, 0, 0, local, kernel, host, lcl],
                lo4.clone(),
                lo4.clone(),
                none.clone(),
                1,
                None,
            ),
            (
                [v4, 32, 0, 0, local, kernel, lnk, bcast],
                ip("127.255.255.255"),
                lo4.clone(),
                none.clone(),
                1,
                None,
            ),
            (
                [v4, 32, 0, 0, local, kernel, host, lcl],
                src4.clone(),
                src4.clone(),
                none.clone(),
                2,
                None,
            ),
            (
                [v4, 32, 0, 0, local, kernel, lnk, bcast],
                ip("10.0.2.255"),
                src4.clone(),
                none.clone(),
                2,
                None,
            ),
            (
                [v6, 0, 0, 0, main, boot, uni, ucast],
                none.clone(),
                none.clone(),
                ip("fec0::2"),
                2,
                Some(1024),
            ),
            (
                [v6, 64, 0, 0, main, kernel, uni, ucast],
                ip("fec0::"),
                none.clone(),
                none.clone(),
                2,
                Some(256),
            ),
            (
                [v6, 128, 0, 0, local, kernel, uni, lcl],
                ip("::1"),
                none.clone(),
                none.clone(),
                1,
                Some(0),
            ),
            (
                [v6, 128, 0, 0, local, kernel, uni, lcl],
                ip("fec0::15"),
                none.clone(),
                none.clone(),
                2,
                Some(0),
            ),
        ];
        assert_eq!(msgs.len(), rows.len());
        for (m, (head, dst, src, gw, oif, prio)) in msgs.iter().zip(rows) {
            assert_eq!(m.body[..8], head);
            assert_eq!(u32_of(&m.body[8..12]), 0, "rtm_flags");
            let attrs = parse_attrs(&m.body[12..]);
            let opt = |ty, v: &Vec<u8>| (!v.is_empty()).then_some(ty);
            let mut want: Vec<u32> = [Some(RTA_TABLE), opt(RTA_DST, &dst)]
                .into_iter()
                .flatten()
                .collect();
            if head[0] == v4 {
                // fib_dump_info order, as measured on Linux.
                want.extend(opt(RTA_PREFSRC, &src));
                want.extend(opt(RTA_GATEWAY, &gw));
                want.push(RTA_OIF);
            } else {
                // rt6_fill_node order, as measured on Linux for ::1.
                want.push(RTA_PRIORITY);
                want.extend(opt(RTA_GATEWAY, &gw));
                want.extend([RTA_OIF, RTA_CACHEINFO, RTA_PREF]);
            }
            assert_eq!(types(&attrs), want, "{head:?}");
            assert_eq!(u32_of(get(&attrs, RTA_TABLE)), u32::from(head[4]));
            for (ty, v) in [(RTA_DST, &dst), (RTA_PREFSRC, &src), (RTA_GATEWAY, &gw)] {
                if !v.is_empty() {
                    assert_eq!(get(&attrs, ty), v.as_slice());
                }
            }
            assert_eq!(u32_of(get(&attrs, RTA_OIF)), oif);
            if let Some(p) = prio {
                assert_eq!(u32_of(get(&attrs, RTA_PRIORITY)), p);
                assert_eq!(get(&attrs, RTA_CACHEINFO), [0; 32]);
                assert_eq!(get(&attrs, RTA_PREF), [0]);
            }
        }

        // ::1/128 matches Linux's message length.
        assert_eq!(msgs[9].len, 116);

        send(
            &sock,
            &msg(
                RTM_GETROUTE,
                NLM_F_REQUEST | NLM_F_DUMP,
                6,
                &[AF_INET6 as u8],
            ),
        );
        let msgs = check_dump(&recv_all(&sock), RTM_NEWROUTE, 6);
        assert!(msgs.len() == 4 && msgs.iter().all(|m| m.body[0] == v6));
    }

    #[test]
    fn dump_flag_bits_and_empty_tables() {
        let (_hub, _rt, sock) = setup();
        // Either half of NLM_F_DUMP starts a dump, as on Linux.
        for (seq, f) in [(1, NLM_F_ROOT), (2, NLM_F_MATCH)] {
            send(&sock, &msg(RTM_GETLINK, NLM_F_REQUEST | f, seq, &[0]));
            assert_eq!(check_dump(&recv_all(&sock), RTM_NEWLINK, seq).len(), 2);
        }
        // A table the model does not hold is an empty dump; a dump with
        // NLM_F_ACK gets no acknowledgement.
        send(
            &sock,
            &msg(
                RTM_GETNEIGH,
                NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK,
                3,
                &[0],
            ),
        );
        let dgrams = recv_all(&sock);
        assert_eq!(dgrams.len(), 1);
        assert!(check_dump(&dgrams, 0, 3).is_empty());
        // A dump request without even an rtgenmsg gets no reply.
        send(&sock, &msg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 4, &[]));
        assert!(recv_all(&sock).is_empty());
    }

    #[test]
    fn dump_split_across_reads() {
        let (_hub, _rt, big) = setup();
        let (_hub2, _rt2, small) = setup_with(200);
        let req = msg(
            RTM_GETROUTE,
            NLM_F_REQUEST | NLM_F_DUMP,
            3,
            &[AF_UNSPEC as u8],
        );
        send(&big, &req);
        send(&small, &req);
        let whole = recv_all(&big);
        let parts = recv_all(&small);
        assert_eq!(whole.len(), 2);
        assert!(parts.len() > 4, "{} datagrams", parts.len());
        for d in &parts {
            assert!(d.len() <= 200);
        }
        // Same messages, never split across datagrams.
        assert_eq!(whole.concat(), parts.concat());

        // Link messages are larger than the limit: one per datagram.
        send(
            &small,
            &msg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 4, &[0]),
        );
        let parts = recv_all(&small);
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|d| parse(d).len() == 1));
        assert_eq!(check_dump(&parts, RTM_NEWLINK, 4).len(), 2);

        // A reader with a buffer smaller than a datagram gets MSG_TRUNC and
        // loses its rest; the next read returns the next datagram.
        send(&small, &req);
        let mut buf = [0u8; 64];
        let r = small.recvmsg(&mut buf, MSG_DONTWAIT, None).unwrap();
        assert_eq!(r.flags & MSG_TRUNC, MSG_TRUNC);
        assert_eq!(r.len, 64);
        let first = &parts_of(&big, &req)[0];
        assert_eq!(buf[..], first[..64]);
        let r = small
            .recvmsg(&mut buf, MSG_DONTWAIT | MSG_TRUNC, None)
            .unwrap();
        assert!(r.len > 64, "MSG_TRUNC reports the real length");
    }

    fn parts_of(sock: &NetlinkSocket, req: &[u8]) -> Vec<Vec<u8>> {
        send(sock, req);
        recv_all(sock)
    }

    // ---- Single requests -----------------------------------------------------

    fn single_link(sock: &NetlinkSocket, seq: u32, body: &[u8]) -> Vec<Vec<u8>> {
        send(sock, &msg(RTM_GETLINK, NLM_F_REQUEST, seq, body));
        recv_all(sock)
    }

    fn link_index_of(d: &[u8], seq: u32) -> i32 {
        let msgs = parse(d);
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert_eq!(u32::from(m.ty), RTM_NEWLINK);
        assert_eq!(m.flags, 0);
        assert_eq!(m.seq, seq);
        assert_eq!(m.pid, PID);
        i32_at(&m.body, 4)
    }

    #[test]
    fn single_getlink_by_index_and_name() {
        let (_hub, _rt, sock) = setup();
        let d = single_link(&sock, 1, &ifinfo(2));
        assert_eq!(d.len(), 1, "no NLMSG_DONE");
        assert_eq!(link_index_of(&d[0], 1), 2);

        let d = single_link(&sock, 2, &with_attr(ifinfo(0), IFLA_IFNAME, b"lo\0"));
        assert_eq!(link_index_of(&d[0], 2), 1);
        // Name without its NUL, negative index, alternative name.
        let d = single_link(&sock, 3, &with_attr(ifinfo(-1), IFLA_IFNAME, b"eth0"));
        assert_eq!(link_index_of(&d[0], 3), 2);
        let d = single_link(&sock, 4, &with_attr(ifinfo(0), IFLA_ALT_IFNAME, b"eth0\0"));
        assert_eq!(link_index_of(&d[0], 4), 2);
        // A positive index wins over the name.
        let d = single_link(&sock, 5, &with_attr(ifinfo(1), IFLA_IFNAME, b"eth0\0"));
        assert_eq!(link_index_of(&d[0], 5), 1);

        // No such link: ENODEV, request echoed.
        let req = msg(RTM_GETLINK, NLM_F_REQUEST, 6, &ifinfo(99));
        send(&sock, &req);
        let d = recv_all(&sock);
        assert_eq!(check_error(&d[0], ENODEV, 6), req);
        let d = single_link(&sock, 7, &with_attr(ifinfo(0), IFLA_IFNAME, b"nope\0"));
        check_error(&d[0], ENODEV, 7);
        // Neither index nor name, or no ifinfomsg: EINVAL.
        let d = single_link(&sock, 8, &ifinfo(0));
        check_error(&d[0], EINVAL, 8);
        let req = msg(RTM_GETLINK, NLM_F_REQUEST, 9, &[0]);
        send(&sock, &req);
        let d = recv_all(&sock);
        // 17-byte request: the echo is padded to 20 bytes, so 36 + 4 + 20.
        assert_eq!(d[0].len(), 40);
        assert_eq!(check_error(&d[0], EINVAL, 9)[..17], req[..]);
    }

    #[test]
    fn single_ipv6_getaddr() {
        let (_hub, _rt, sock) = setup();
        let ifaddr = |index: u32| {
            ifaddrmsg_bytes(&ifaddrmsg {
                ifa_family: AF_INET6 as u8,
                ifa_prefixlen: 128,
                ifa_flags: 0,
                ifa_scope: 0,
                ifa_index: index,
            })
        };
        let one = Ipv6Addr::LOCALHOST.octets();
        for (seq, index) in [(1, 1), (2, 0)] {
            send(
                &sock,
                &msg(
                    RTM_GETADDR,
                    NLM_F_REQUEST,
                    seq,
                    &with_attr(ifaddr(index), IFA_ADDRESS, &one),
                ),
            );
            let d = recv_all(&sock);
            let msgs = parse(&d[0]);
            assert_eq!(u32::from(msgs[0].ty), RTM_NEWADDR);
            assert_eq!(msgs[0].flags, 0);
            assert_eq!(msgs[0].len, 80);
            assert_eq!(u32_of(&msgs[0].body[4..8]), 1);
        }
        let two = "::2".parse::<Ipv6Addr>().unwrap().octets();
        let cases: [(u32, Vec<u8>, i64); 3] = [
            (3, with_attr(ifaddr(0), IFA_ADDRESS, &two), EADDRNOTAVAIL),
            (4, with_attr(ifaddr(2), IFA_ADDRESS, &one), EADDRNOTAVAIL),
            (5, ifaddr(0), EINVAL),
        ];
        for (seq, body, err) in cases {
            send(&sock, &msg(RTM_GETADDR, NLM_F_REQUEST, seq, &body));
            check_error(&recv_all(&sock)[0], err, seq);
        }
        // Single IPv4 and route lookups are not supported.
        let mut v4 = ifaddr(1);
        v4[0] = AF_INET as u8;
        send(&sock, &msg(RTM_GETADDR, NLM_F_REQUEST, 6, &v4));
        check_error(&recv_all(&sock)[0], EOPNOTSUPP, 6);
        send(&sock, &msg(RTM_GETROUTE, NLM_F_REQUEST, 7, &[0; 12]));
        check_error(&recv_all(&sock)[0], EOPNOTSUPP, 7);
    }

    #[test]
    fn ack_follows_the_reply() {
        let (_hub, _rt, sock) = setup();
        let req = msg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, 11, &ifinfo(1));
        send(&sock, &req);
        let d = recv_all(&sock);
        assert_eq!(d.len(), 2);
        assert_eq!(link_index_of(&d[0], 11), 1);
        // NLM_F_CAPPED acknowledgement echoes only the request header.
        assert_eq!(d[1].len(), 36);
        assert_eq!(check_error(&d[1], 0, 11), req[..NLMSG_HDRLEN]);

        // Messages that are not requests, and control messages, are only
        // acknowledged.
        for (seq, ty, flags) in [
            (12, RTM_GETLINK, NLM_F_ACK),
            (13, 15, NLM_F_REQUEST | NLM_F_ACK),
        ] {
            send(&sock, &msg(ty, flags, seq, &ifinfo(1)));
            let d = recv_all(&sock);
            assert_eq!(d.len(), 1);
            check_error(&d[0], 0, seq);
        }
        // An error replaces the acknowledgement.
        send(
            &sock,
            &msg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, 14, &ifinfo(99)),
        );
        let d = recv_all(&sock);
        assert_eq!(d.len(), 1);
        check_error(&d[0], ENODEV, 14);
    }

    #[test]
    fn changes_are_refused() {
        let (_hub, rt, sock) = setup();
        let before = rt.model();
        let mut seq = 0;
        for ty in [
            RTM_NEWLINK,
            RTM_DELLINK,
            RTM_SETLINK,
            RTM_NEWADDR,
            RTM_DELADDR,
            RTM_NEWROUTE,
            RTM_DELROUTE,
        ] {
            seq += 1;
            let body = with_attr(ifinfo(1), IFLA_MTU, &1280u32.to_ne_bytes());
            let req = msg(ty, NLM_F_REQUEST | NLM_F_ACK, seq, &body);
            send(&sock, &req);
            let d = recv_all(&sock);
            assert_eq!(d.len(), 1, "no acknowledgement after an error");
            // EPERM, as for a caller without CAP_NET_ADMIN, and the whole
            // request echoed.
            assert_eq!(check_error(&d[0], EPERM, seq), req);
            assert_eq!(d[0].len(), 20 + req.len());
        }
        // Unknown types: EOPNOTSUPP.
        send(&sock, &msg(200, NLM_F_REQUEST, 20, &[0; 4]));
        check_error(&recv_all(&sock)[0], EOPNOTSUPP, 20);
        // A change without even an rtgenmsg is ignored.
        send(&sock, &msg(RTM_NEWADDR, NLM_F_REQUEST, 21, &[]));
        assert!(recv_all(&sock).is_empty());
        assert_eq!(rt.model(), before);
    }

    #[test]
    fn batched_requests() {
        let (_hub, _rt, sock) = setup();
        // Two single requests in one datagram: both answered.
        let mut batch = msg(RTM_GETLINK, NLM_F_REQUEST, 1, &ifinfo(1));
        batch.extend(msg(RTM_GETLINK, NLM_F_REQUEST, 2, &ifinfo(2)));
        send(&sock, &batch);
        let d = recv_all(&sock);
        assert_eq!(d.len(), 2);
        assert_eq!(link_index_of(&d[0], 1), 1);
        assert_eq!(link_index_of(&d[1], 2), 2);

        // A dump ends the datagram's processing.
        let mut batch = msg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 3, &ifinfo(0));
        batch.extend(msg(RTM_GETLINK, NLM_F_REQUEST, 4, &ifinfo(1)));
        send(&sock, &batch);
        assert_eq!(check_dump(&recv_all(&sock), RTM_NEWLINK, 3).len(), 2);

        // A message whose length runs past the datagram is dropped.
        let mut bad = msg(RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK, 5, &ifinfo(1));
        bad[0..4].copy_from_slice(&200u32.to_ne_bytes());
        send(&sock, &bad);
        assert!(recv_all(&sock).is_empty());
    }

    // ---- Notifications ---------------------------------------------------------

    #[test]
    fn notifications_reach_subscribed_sockets_only() {
        let (hub, rt, requester) = setup();
        // `links` joins at bind time, `v6addr` by NETLINK_ADD_MEMBERSHIP.
        let links = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        links
            .bind(nl_addr(0, RTMGRP_LINK | RTMGRP_IPV4_IFADDR), 100)
            .unwrap();
        let v6addr = hub.socket(SOCK_DGRAM, NETLINK_ROUTE).unwrap();
        v6addr.bind(nl_addr(0, 0), 101).unwrap();
        v6addr
            .setsockopt_u32(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, RTNLGRP_IPV6_IFADDR)
            .unwrap();

        let recv = recv_notes;

        // A subscriber that reads the newly published model from its readiness
        // callback must not deadlock: publication releases the model lock
        // before calling observers.
        let (observer, model_lockable) = observe_model_lock(&rt, &links);

        // Carrier loss: RTM_NEWLINK with the changed flags.
        assert!(rt.set_carrier(2, false));
        assert!(!rt.set_carrier(9, false));
        assert_eq!(
            model_lockable.try_recv().ok(),
            Some(true),
            "the readiness callback must run with the model lock released"
        );
        links.unregister_waiter(observer);
        let got = recv(&links);
        assert_eq!(got.len(), 1);
        let (groups, ty, body) = &got[0];
        assert_eq!((*groups, *ty), (RTMGRP_LINK, RTM_NEWLINK));
        assert_eq!(i32_at(body, 4), 2);
        assert_eq!(u32_of(&body[8..12]), IFF_UP | IFF_BROADCAST | IFF_MULTICAST);
        assert_eq!(u32_of(&body[12..16]), IFF_RUNNING | IFF_LOWER_UP);
        let attrs = parse_attrs(&body[16..]);
        assert_eq!(get(&attrs, IFLA_OPERSTATE), [IF_OPER_DOWN as u8]);
        assert_eq!(get(&attrs, IFLA_CARRIER), [0]);
        assert!(recv(&v6addr).is_empty());
        assert!(recv(&requester).is_empty(), "not subscribed");

        // A new IPv4 address and a removed IPv6 one.
        rt.update(|m| {
            m.addresses.push(Address::permanent(
                2,
                Ipv4Addr::new(10, 0, 3, 1).into(),
                24,
                RT_SCOPE_UNIVERSE as u8,
            ));
            m.addresses
                .retain(|a| a.address != IpAddr::V6(Ipv6Addr::LOCALHOST));
        });
        let got = recv(&links);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1), (RTMGRP_IPV4_IFADDR, RTM_NEWADDR));
        assert_eq!(got[0].2[0], AF_INET as u8);
        let got = recv(&v6addr);
        assert_eq!(got.len(), 1);
        assert_eq!(
            (got[0].0, got[0].1),
            (1 << (RTNLGRP_IPV6_IFADDR - 1), RTM_DELADDR)
        );
        assert_eq!(
            parse_attrs(&got[0].2[8..])[0].1,
            Ipv6Addr::LOCALHOST.octets()
        );

        // No change, no message; route changes go to route groups only.
        rt.update(|_| {});
        rt.update(|m| {
            m.routes.pop();
        });
        assert!(recv(&links).is_empty());
        assert!(recv(&v6addr).is_empty());

        // Removing a link: its addresses, then RTM_DELLINK.
        rt.update(|m| {
            m.links.retain(|l| l.index != 2);
            m.addresses.retain(|a| a.index != 2);
        });
        let got: Vec<(u32, u32)> = recv(&links).iter().map(|(g, t, _)| (*g, *t)).collect();
        assert_eq!(
            got,
            [
                (RTMGRP_IPV4_IFADDR, RTM_DELADDR),
                (RTMGRP_IPV4_IFADDR, RTM_DELADDR),
                (RTMGRP_LINK, RTM_DELLINK),
            ]
        );
        assert_eq!(recv(&v6addr).len(), 1);
        assert!(recv(&requester).is_empty());
    }

    /// A subscriber's readiness callback may call `set_carrier` itself. The
    /// updates it queues must wait for the batch being dispatched: the active
    /// drainer dispatches them after the callback returns, in commit order, so
    /// no recursive or concurrent drainer runs observers early.
    #[test]
    fn callbacks_do_not_dispatch_their_updates_recursively() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc::channel;
        use std::time::Duration;

        let (hub, rt, _requester) = setup();
        let links = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        links.bind(nl_addr(0, RTMGRP_LINK), 100).unwrap();

        // Counts readiness callbacks; during the first one, commit two more
        // carrier states (up, then down) before sampling the count.
        let calls = Arc::new(AtomicUsize::new(0));
        let (sample_tx, sample_rx) = channel();
        let sample_tx = Mutex::new(sample_tx);
        let callback_calls = Arc::clone(&calls);
        let callback_rt = Arc::clone(&rt);
        let observer = links
            .register_waiter(
                EPOLLIN,
                false,
                Arc::new(move |_event| {
                    if callback_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        // Queue the second and third notifications from
                        // inside the first callback; they must not dispatch
                        // before this callback returns.
                        assert!(callback_rt.set_carrier(2, true));
                        assert!(callback_rt.set_carrier(2, false));
                        let _ = sample_tx
                            .lock()
                            .unwrap()
                            .send(callback_calls.load(Ordering::SeqCst));
                    }
                }),
            )
            .expect("socket wait queue is open");

        assert!(rt.set_carrier(2, false));
        let sampled = sample_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the first readiness callback did not run");
        let total = calls.load(Ordering::SeqCst);
        // While the first update's batch is still being dispatched, only the
        // first callback has run when it samples; the two updates it queued
        // wait for the drainer, which then runs both: three callbacks in all.
        assert_eq!(
            (sampled, total),
            (1, 3),
            "updates queued from a callback must not dispatch while it runs"
        );
        links.unregister_waiter(observer);

        // The three states still arrive in commit order: down, up, down.
        let got: Vec<u8> = recv_notes(&links)
            .iter()
            .map(|(_, _, body)| get(&parse_attrs(&body[16..]), IFLA_CARRIER)[0])
            .collect();
        assert_eq!(got, [0, 1, 0]);
    }

    /// Two writers change the same link's carrier at the same time. The first
    /// writer is paused after committing its change and before it queues the
    /// publication: the window in which the review found a second writer could
    /// commit, publish and finish while the first still had a stale
    /// notification to send. Enqueueing the notification batch under the model
    /// lock makes the second writer wait for the first, so both subscribers
    /// see the updates in commit order and the last notification agrees with
    /// the model and a fresh dump. A readiness observer on one subscriber also
    /// checks the lock lifetime: the first callback waits for the second writer
    /// to commit, which can succeed only if dispatch runs outside the model
    /// lock, and reports whether `model()` is immediately lockable.
    #[test]
    fn concurrent_carrier_updates_publish_in_commit_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc::channel;
        use std::time::Duration;

        let (hub, rt, requester) = setup();
        let bound = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        bound.bind(nl_addr(0, RTMGRP_LINK), 200).unwrap();
        let joined = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        joined.bind(nl_addr(0, 0), 201).unwrap();
        joined
            .setsockopt_u32(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, RTNLGRP_LINK)
            .unwrap();

        let (paused_tx, paused_rx) = channel();
        let (attempting_tx, attempting_rx) = channel::<()>();
        let (done_tx, done_rx) = channel::<()>();
        let (commit_tx, commit_rx) = channel::<()>();
        let (observed_tx, observed_rx) = channel::<bool>();

        // Observer on the first subscriber. Its first callback runs while the
        // second writer is trying to commit; waiting for that commit would
        // time out if the drainer held the model lock or the publication queue
        // lock across the broadcast. Afterwards (and on the second callback)
        // the model lock must be immediately available.
        let commit_rx = Mutex::new(commit_rx);
        let observed_tx = Mutex::new(observed_tx);
        let observer_calls = Arc::new(AtomicUsize::new(0));
        let observer_rt = Arc::clone(&rt);
        let observer_calls_cb = Arc::clone(&observer_calls);
        let observer_key = bound
            .register_waiter(
                EPOLLIN,
                false,
                Arc::new(move |_event| {
                    let call = observer_calls_cb.fetch_add(1, Ordering::SeqCst);
                    if call == 0 {
                        commit_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(10))
                            .expect(
                                "second writer could not commit while the observer ran: \
                                 the publisher still held a lock",
                            );
                    }
                    let ok = observer_rt.model.try_lock().is_ok();
                    let _ = observed_tx.lock().unwrap().send(ok);
                }),
            )
            .expect("bound socket's wait queue is open");

        // One-shot hook, run by the first writer while it holds the model
        // lock. Tell the test to start the second writer, wait for it to
        // reach `update`, then see whether it can finish while the first has
        // not published yet.
        rt.before_publish.lock().unwrap().replace(Box::new(move || {
            paused_tx.send(()).unwrap();
            attempting_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("the second writer never started");
            if done_rx.recv_timeout(Duration::from_millis(200)).is_ok() {
                panic!(
                    "the second writer committed and published while the first still \
                         had not published"
                );
            }
        }));

        let first = {
            let rt = Arc::clone(&rt);
            std::thread::spawn(move || assert!(rt.set_carrier(2, false)))
        };
        paused_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the first writer never reached publication");
        let second = {
            let rt = Arc::clone(&rt);
            std::thread::spawn(move || {
                attempting_tx.send(()).unwrap();
                let found = rt.set_carrier(2, true);
                // If the first writer still holds the model lock, the hook
                // has already given up waiting and this send fails.
                let _ = done_tx.send(());
                // Unblocks the observer's first callback: the second writer
                // has committed, so dispatch is not holding the model lock.
                commit_tx.send(()).unwrap();
                assert!(found);
            })
        };
        first.join().unwrap();
        second.join().unwrap();
        bound.unregister_waiter(observer_key);

        // One callback per update. Each could take the model lock immediately,
        // and the first waited for the second writer's commit, so the observer
        // runs outside the model lock while commit order is preserved.
        let mut seen = Vec::new();
        for _ in 0..2 {
            seen.push(
                observed_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("the observer's readiness callback did not run"),
            );
        }
        assert_eq!(
            seen,
            [true, true],
            "the observer must run outside the model lock"
        );
        assert!(
            observed_rx.try_recv().is_err(),
            "one observer callback per committed update"
        );

        // Both subscribers see the commits in order: down, then up.
        let connected = IFF_RUNNING | IFF_LOWER_UP;
        let mut last_bodies = Vec::new();
        for sock in [&bound, &joined] {
            let notes = recv_notes(sock);
            assert_eq!(notes.len(), 2, "one notification per update");
            for (i, (groups, ty, body)) in notes.iter().enumerate() {
                let up = i == 1;
                assert_eq!(*groups, RTMGRP_LINK);
                assert_eq!(*ty, RTM_NEWLINK);
                assert_eq!(i32_at(body, 4), 2);
                assert_eq!(u32_of(&body[12..16]), connected, "ifi_change");
                let flags = u32_of(&body[8..12]);
                assert_eq!(flags & connected, if up { connected } else { 0 });
                let attrs = parse_attrs(&body[16..]);
                assert_eq!(get(&attrs, IFLA_CARRIER)[0] != 0, up);
                assert_eq!(
                    get(&attrs, IFLA_OPERSTATE)[0],
                    if up {
                        IF_OPER_UP as u8
                    } else {
                        IF_OPER_DOWN as u8
                    }
                );
            }
            last_bodies.push(notes[1].2.clone());
        }

        // The model and a fresh dump are in the state of the last
        // notification: carrier up, the second writer's change.
        let model = rt.model();
        let link = model.link(2).expect("uplink");
        assert!(link.carrier());
        assert_eq!(link.operstate, IF_OPER_UP as u8);
        assert_eq!(link.flags & connected, connected);

        send(
            &requester,
            &msg(
                RTM_GETLINK,
                NLM_F_REQUEST | NLM_F_DUMP,
                77,
                &[AF_UNSPEC as u8],
            ),
        );
        let dumped = check_dump(&recv_all(&requester), RTM_NEWLINK, 77);
        let fresh = dumped
            .iter()
            .find(|m| i32_at(&m.body, 4) == 2)
            .expect("uplink in dump");
        assert_eq!(u32_of(&fresh.body[8..12]), link.flags);
        let fresh_attrs = parse_attrs(&fresh.body[16..]);
        assert_eq!(get(&fresh_attrs, IFLA_OPERSTATE)[0], link.operstate);
        assert_eq!(get(&fresh_attrs, IFLA_CARRIER)[0], u8::from(link.carrier()));
        for last in &last_bodies {
            let last_attrs = parse_attrs(&last[16..]);
            assert_eq!(u32_of(&last[8..12]), u32_of(&fresh.body[8..12]));
            assert_eq!(
                get(&last_attrs, IFLA_IFNAME),
                get(&fresh_attrs, IFLA_IFNAME)
            );
            assert_eq!(
                get(&last_attrs, IFLA_OPERSTATE),
                get(&fresh_attrs, IFLA_OPERSTATE)
            );
            assert_eq!(
                get(&last_attrs, IFLA_CARRIER),
                get(&fresh_attrs, IFLA_CARRIER)
            );
        }
    }

    /// Renaming a link changes the implicit `IFA_LABEL` of every IPv4 address
    /// on it. Linux's `inetdev_changename` rewrites the labels and sends
    /// `rtmsg_ifa(RTM_NEWADDR, ifa, NULL, 0)` for each address, while
    /// `rtnetlink_event` sends `RTM_NEWLINK` for the rename itself. An
    /// IPv4-only subscriber gets the address again with its new label; an
    /// IPv6-only subscriber gets nothing (IPv6 addresses carry no
    /// `IFA_LABEL`); a fresh dump matches the notification. An explicit label
    /// does not follow the link name, so renaming again changes nothing for
    /// that address: no notification and the dump keeps the explicit label.
    #[test]
    fn rename_relabels_implicit_ipv4_addresses_only() {
        let (hub, rt, requester) = setup();
        let v4 = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        v4.bind(nl_addr(0, RTMGRP_IPV4_IFADDR), 200).unwrap();
        let v6 = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        v6.bind(nl_addr(0, 0), 201).unwrap();
        v6.setsockopt_u32(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, RTNLGRP_IPV6_IFADDR)
            .unwrap();
        let links = hub.socket(SOCK_RAW, NETLINK_ROUTE).unwrap();
        links.bind(nl_addr(0, RTMGRP_LINK), 202).unwrap();

        let rename = |to: &str| {
            rt.update(|m| {
                m.links
                    .iter_mut()
                    .find(|l| l.index == 2)
                    .expect("uplink")
                    .name = to.to_owned();
            });
        };
        let mut seq = 0;
        let mut dump = |req: u32, reply: u32| {
            seq += 1;
            send(
                &requester,
                &msg(req, NLM_F_REQUEST | NLM_F_DUMP, seq, &[AF_UNSPEC as u8]),
            );
            check_dump(&recv_all(&requester), reply, seq)
        };

        // eth0 -> wlan0: the implicit label of 10.0.2.15 changes.
        rename("wlan0");
        let got = recv_notes(&v4);
        assert_eq!(got.len(), 1);
        let (groups, ty, addr_body) = &got[0];
        assert_eq!((*groups, *ty), (RTMGRP_IPV4_IFADDR, RTM_NEWADDR));
        assert_eq!(addr_body[0], AF_INET as u8);
        assert_eq!(i32_at(addr_body, 4), 2);
        let attrs = parse_attrs(&addr_body[8..]);
        assert_eq!(get(&attrs, IFA_ADDRESS), [10, 0, 2, 15]);
        assert_eq!(get(&attrs, IFA_BROADCAST), [10, 0, 2, 255]);
        assert_eq!(get(&attrs, IFA_LABEL), b"wlan0\0");

        let got = recv_notes(&links);
        assert_eq!(got.len(), 1);
        let (groups, ty, link_body) = &got[0];
        assert_eq!((*groups, *ty), (RTMGRP_LINK, RTM_NEWLINK));
        assert_eq!(i32_at(link_body, 4), 2);
        assert_eq!(u32_of(&link_body[12..16]), 0, "only the name changed");
        assert_eq!(get(&parse_attrs(&link_body[16..]), IFLA_IFNAME), b"wlan0\0");
        assert!(recv_notes(&v6).is_empty(), "IPv6 carries no IFA_LABEL");
        assert!(recv_notes(&requester).is_empty(), "not subscribed");

        // The fresh dumps agree with what the subscribers were told.
        let dumps = dump(RTM_GETADDR, RTM_NEWADDR);
        let addr = dumps
            .iter()
            .find(|m| m.body[0] == AF_INET as u8 && i32_at(&m.body, 4) == 2)
            .expect("uplink IPv4 address in dump");
        assert_eq!(&addr.body, addr_body);
        let dumps = dump(RTM_GETLINK, RTM_NEWLINK);
        let link = dumps
            .iter()
            .find(|m| i32_at(&m.body, 4) == 2)
            .expect("uplink in dump");
        assert_eq!(get(&parse_attrs(&link.body[16..]), IFLA_IFNAME), b"wlan0\0");

        // Give the address an explicit label: this changes its effective
        // label once, from wlan0 to mgmt, so it is announced again.
        rt.update(|m| {
            m.addresses
                .iter_mut()
                .find(|a| a.address == IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)))
                .expect("uplink IPv4 address")
                .label = Some("mgmt".to_owned());
        });
        let got = recv_notes(&v4);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, RTM_NEWADDR);
        assert_eq!(get(&parse_attrs(&got[0].2[8..]), IFA_LABEL), b"mgmt\0");
        assert!(recv_notes(&links).is_empty());
        assert!(recv_notes(&v6).is_empty());

        // wlan0 -> usb0: the explicit label stays mgmt, so no RTM_NEWADDR.
        rename("usb0");
        assert!(recv_notes(&v4).is_empty(), "explicit label unchanged");
        assert!(recv_notes(&v6).is_empty());
        let got = recv_notes(&links);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].1, RTM_NEWLINK);
        assert_eq!(get(&parse_attrs(&got[0].2[16..]), IFLA_IFNAME), b"usb0\0");
        let dumps = dump(RTM_GETADDR, RTM_NEWADDR);
        let addr = dumps
            .iter()
            .find(|m| m.body[0] == AF_INET as u8 && i32_at(&m.body, 4) == 2)
            .expect("uplink IPv4 address in dump");
        assert_eq!(get(&parse_attrs(&addr.body[8..]), IFA_LABEL), b"mgmt\0");
        let dumps = dump(RTM_GETLINK, RTM_NEWLINK);
        let link = dumps
            .iter()
            .find(|m| i32_at(&m.body, 4) == 2)
            .expect("uplink in dump");
        assert_eq!(get(&parse_attrs(&link.body[16..]), IFLA_IFNAME), b"usb0\0");
    }

    // ---- Clients -------------------------------------------------------------

    /// Walks the dumps as bionic's `getifaddrs` does: `RTM_GETLINK` then
    /// `RTM_GETADDR`, each an `AF_UNSPEC` rtgenmsg read with an 8 KiB buffer
    /// until `NLMSG_DONE`.
    #[test]
    fn getifaddrs_walk() {
        let (_hub, _rt, sock) = setup();
        let mut seq = 0;
        let mut dump = |ty| {
            seq += 1;
            send(
                &sock,
                &msg(ty, NLM_F_REQUEST | NLM_F_DUMP, seq, &[AF_UNSPEC as u8]),
            );
            let mut buf = vec![0; 8192];
            let mut out = Vec::new();
            loop {
                let r = sock.recvmsg(&mut buf, MSG_DONTWAIT, None).unwrap();
                assert_eq!(r.flags & MSG_TRUNC, 0);
                for m in parse(&buf[..r.len]) {
                    match u32::from(m.ty) {
                        NLMSG_DONE => return out,
                        NLMSG_ERROR => panic!("error {}", i32_at(&m.body, 0)),
                        _ => out.push(m.body),
                    }
                }
            }
        };

        // (name, flags, hardware address) by index.
        let mut links = std::collections::HashMap::new();
        for b in dump(RTM_GETLINK) {
            let attrs = parse_attrs(&b[16..]);
            let name = String::from_utf8(c_str(get(&attrs, IFLA_IFNAME)).to_vec()).unwrap();
            links.insert(
                i32_at(&b, 4),
                (name, u32_of(&b[8..12]), get(&attrs, IFLA_ADDRESS).to_vec()),
            );
        }
        assert_eq!(links[&1], ("lo".to_owned(), 0x10049, vec![0; 6]));
        assert_eq!(
            links[&2],
            ("eth0".to_owned(), 0x11043, vec![2, 0, 0, 0, 0, 1])
        );

        let mut found = Vec::new();
        for b in dump(RTM_GETADDR) {
            let index = i32_at(&b, 4);
            let attrs = parse_attrs(&b[8..]);
            let addr = get(&attrs, IFA_ADDRESS);
            let ip: IpAddr = match b[0] {
                f if f == AF_INET as u8 => {
                    Ipv4Addr::from(<[u8; 4]>::try_from(addr).unwrap()).into()
                }
                _ => Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap()).into(),
            };
            let label = attrs
                .iter()
                .find(|(t, _)| u32::from(*t) == IFA_LABEL)
                .map(|(_, v)| String::from_utf8(c_str(v).to_vec()).unwrap());
            let name = label.unwrap_or_else(|| links[&index].0.clone());
            found.push((name, ip.to_string(), b[1]));
        }
        let want = [
            ("lo", "127.0.0.1", 8),
            ("eth0", "10.0.2.15", 24),
            ("lo", "::1", 128),
            ("eth0", "fec0::15", 64),
        ];
        let want: Vec<(String, String, u8)> = want
            .iter()
            .map(|(n, a, p)| (n.to_string(), a.to_string(), *p))
            .collect();
        assert_eq!(found, want);
    }

    #[test]
    fn default_model_without_uplink_addresses() {
        let mut up = uplink();
        up.ipv4 = None;
        up.ipv6 = None;
        let m = RouteModel::default_model(&up);
        assert_eq!(m.links.len(), 2);
        assert_eq!(m.addresses.len(), 2);
        // 127.0.0.0/8, 127.0.0.1, 127.255.255.255 and ::1.
        assert_eq!(m.routes.len(), 4);
        assert!(m.routes.iter().all(|r| r.oif == 1));

        // A /31 has no broadcast address or broadcast route.
        let mut up = uplink();
        up.ipv4.as_mut().unwrap().prefix_len = 31;
        up.ipv4.as_mut().unwrap().gateway = None;
        let m = RouteModel::default_model(&up);
        assert_eq!(m.addresses[1].broadcast, None);
        assert!(
            !m.routes
                .iter()
                .any(|r| r.oif == 2 && r.kind == RTN_BROADCAST as u8)
        );
        assert!(
            !m.routes
                .iter()
                .any(|r| r.gateway.is_some() && r.dst.is_ipv4())
        );
    }
}

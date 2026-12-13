// SPDX-License-Identifier: Apache-2.0
// Only for android.system.OsConstants on Darwin. These names have no native
// SDK value. Match r84 Portability.h's unsupported-vsock convention: -1, never
// silently substitute zero or a Linux numeric value for a Darwin syscall.
// Linux-only JNI operations throw; valid Darwin constants come from the SDK.
#pragma once
#ifndef __APPLE__
#error "Darwin unsupported-constant table used on another OS"
#endif
#ifndef AF_NETLINK
#define AF_NETLINK (-1)
#endif
#ifndef AF_PACKET
#define AF_PACKET (-1)
#endif
#ifndef ARPHRD_LOOPBACK
#define ARPHRD_LOOPBACK (-1)
#endif
#ifndef ENONET
#define ENONET (-1)
#endif
#ifndef ETH_P_ALL
#define ETH_P_ALL (-1)
#endif
#ifndef ETH_P_ARP
#define ETH_P_ARP (-1)
#endif
#ifndef ETH_P_IP
#define ETH_P_IP (-1)
#endif
#ifndef ETH_P_IPV6
#define ETH_P_IPV6 (-1)
#endif
#ifndef IP_MULTICAST_ALL
#define IP_MULTICAST_ALL (-1)
#endif
#ifndef MAP_POPULATE
#define MAP_POPULATE (-1)
#endif
#ifndef NETLINK_INET_DIAG
#define NETLINK_INET_DIAG (-1)
#endif
#ifndef NETLINK_NETFILTER
#define NETLINK_NETFILTER (-1)
#endif
#ifndef NETLINK_ROUTE
#define NETLINK_ROUTE (-1)
#endif
#ifndef O_DIRECT
#define O_DIRECT (-1)
#endif
#ifndef RTMGRP_IPV4_IFADDR
#define RTMGRP_IPV4_IFADDR (-1)
#endif
#ifndef RTMGRP_IPV4_MROUTE
#define RTMGRP_IPV4_MROUTE (-1)
#endif
#ifndef RTMGRP_IPV4_ROUTE
#define RTMGRP_IPV4_ROUTE (-1)
#endif
#ifndef RTMGRP_IPV4_RULE
#define RTMGRP_IPV4_RULE (-1)
#endif
#ifndef RTMGRP_IPV6_IFADDR
#define RTMGRP_IPV6_IFADDR (-1)
#endif
#ifndef RTMGRP_IPV6_IFINFO
#define RTMGRP_IPV6_IFINFO (-1)
#endif
#ifndef RTMGRP_IPV6_MROUTE
#define RTMGRP_IPV6_MROUTE (-1)
#endif
#ifndef RTMGRP_IPV6_PREFIX
#define RTMGRP_IPV6_PREFIX (-1)
#endif
#ifndef RTMGRP_IPV6_ROUTE
#define RTMGRP_IPV6_ROUTE (-1)
#endif
#ifndef RTMGRP_LINK
#define RTMGRP_LINK (-1)
#endif
#ifndef RTMGRP_NEIGH
#define RTMGRP_NEIGH (-1)
#endif
#ifndef RTMGRP_NOTIFY
#define RTMGRP_NOTIFY (-1)
#endif
#ifndef RTMGRP_TC
#define RTMGRP_TC (-1)
#endif
#ifndef RT_SCOPE_HOST
#define RT_SCOPE_HOST (-1)
#endif
#ifndef RT_SCOPE_LINK
#define RT_SCOPE_LINK (-1)
#endif
#ifndef RT_SCOPE_NOWHERE
#define RT_SCOPE_NOWHERE (-1)
#endif
#ifndef RT_SCOPE_SITE
#define RT_SCOPE_SITE (-1)
#endif
#ifndef RT_SCOPE_UNIVERSE
#define RT_SCOPE_UNIVERSE (-1)
#endif
#ifndef SOCK_CLOEXEC
#define SOCK_CLOEXEC (-1)
#endif
#ifndef SOCK_NONBLOCK
#define SOCK_NONBLOCK (-1)
#endif
#ifndef SPLICE_F_MORE
#define SPLICE_F_MORE (-1)
#endif
#ifndef SPLICE_F_MOVE
#define SPLICE_F_MOVE (-1)
#endif
#ifndef SPLICE_F_NONBLOCK
#define SPLICE_F_NONBLOCK (-1)
#endif
#ifndef ST_MANDLOCK
#define ST_MANDLOCK (-1)
#endif
#ifndef ST_NOATIME
#define ST_NOATIME (-1)
#endif
#ifndef ST_NODEV
#define ST_NODEV (-1)
#endif
#ifndef ST_NODIRATIME
#define ST_NODIRATIME (-1)
#endif
#ifndef ST_NOEXEC
#define ST_NOEXEC (-1)
#endif
#ifndef ST_RELATIME
#define ST_RELATIME (-1)
#endif
#ifndef ST_SYNCHRONOUS
#define ST_SYNCHRONOUS (-1)
#endif
#ifndef UDP_ENCAP
#define UDP_ENCAP (-1)
#endif
#ifndef UDP_ENCAP_ESPINUDP
#define UDP_ENCAP_ESPINUDP (-1)
#endif
#ifndef UDP_ENCAP_ESPINUDP_NON_IKE
#define UDP_ENCAP_ESPINUDP_NON_IKE (-1)
#endif

#ifndef ARPHRD_ETHER
#define ARPHRD_ETHER (-1)
#endif
#ifndef SIGRTMIN
#define SIGRTMIN (-1)
#endif
#ifndef _SC_2_C_VERSION
#define _SC_2_C_VERSION (-1)
#endif
#ifndef _SC_AVPHYS_PAGES
#define _SC_AVPHYS_PAGES (-1)
#endif

// Darwin's off_t is 64-bit, so its record locks are the 64-bit ones, as on
// LP64 bionic.
#ifndef F_GETLK64
#define F_GETLK64 F_GETLK
#endif
#ifndef F_SETLK64
#define F_SETLK64 F_SETLK
#endif
#ifndef F_SETLKW64
#define F_SETLKW64 F_SETLKW
#endif

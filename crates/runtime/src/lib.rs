// SPDX-License-Identifier: GPL-3.0-or-later

//! Anzu's Linux ABI runtime: it maps a translated image (see
//! `docs/loader.md`), builds the stack Linux would, enters guest code and
//! answers the system calls the guest makes.
//!
//! The host-neutral parts (stack layout, errno values, uname, CPU model,
//! descriptor tables, mapping records, futex, wait queues, eventfd and epoll)
//! build and test anywhere; the [`darwin`] backend loads and runs images on
//! Apple hosts.

pub mod attrs;
pub mod cgroupfs;
pub mod cmsg;
pub mod cpu;
pub mod cred;
pub mod epoll;
pub mod errno;
pub mod eventfd;
pub mod fdtable;
pub mod futex;
pub mod inotify;
pub mod interp;
pub mod mm;
pub mod netlink;
pub mod pidfd;
pub mod procfs;
pub mod profile;
#[cfg(any(test, target_vendor = "apple"))]
mod segment;
pub mod shmem;
pub mod signal;
pub mod signalfd;
pub mod sigqueue;
pub mod stack;
#[cfg(any(test, target_vendor = "apple"))]
mod thread_group;
pub mod timerfd;
pub mod tmpfs;
pub mod uffd;
pub mod uname;
pub mod unix;
pub mod vfs;
pub mod waitq;
pub mod xlate;

#[cfg(target_vendor = "apple")]
pub mod darwin;

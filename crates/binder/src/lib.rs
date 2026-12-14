// SPDX-License-Identifier: GPL-3.0-or-later
//! Binder without a kernel driver.
//!
//! Android's libbinder talks to `/dev/binder` through `ioctl`s, chiefly
//! `BINDER_WRITE_READ`, whose write buffer carries `BC_*` commands and whose
//! read buffer receives `BR_*` returns. This crate speaks that protocol the
//! way the Linux driver does: [`WriteCursor`] decodes commands, [`ReadBuffer`]
//! encodes returns, [`walk`] finds and checks the objects in a transaction
//! and [`Ioctl`] names the requests. Host-neutral; routing between processes
//! sits on top.

pub mod command;
pub mod ioctl;
pub mod object;
pub mod ret;
pub mod uapi;

pub use command::{Command, WriteCursor};
pub use ioctl::Ioctl;
pub use object::{Located, Object, walk};
pub use ret::{Full, ReadBuffer, Return};

/// A protocol error, reported to userspace as the errno the driver uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A read past the buffer userspace gave (`EFAULT`).
    Fault,
    /// A malformed or unsupported request (`EINVAL`).
    Invalid,
}

impl Error {
    /// The Linux errno.
    pub fn errno(self) -> i64 {
        match self {
            Error::Fault => anzu_abi::errno::EFAULT,
            Error::Invalid => anzu_abi::errno::EINVAL,
        }
    }
}

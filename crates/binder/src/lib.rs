// SPDX-License-Identifier: GPL-3.0-or-later
//! Binder without a kernel driver.
//!
//! Android's libbinder talks to `/dev/binder` through `ioctl`s, chiefly
//! `BINDER_WRITE_READ`, whose write buffer carries `BC_*` commands and whose
//! read buffer receives `BR_*` returns. This crate speaks that protocol the
//! way the Linux driver does: [`WriteCursor`] decodes commands, [`ReadBuffer`]
//! encodes returns, [`walk`] finds and checks the objects in a transaction
//! and [`Ioctl`] names the requests. [`Device`] routes transactions between
//! processes on top of `rsbinder-broker`'s routing state. Host-neutral.

pub mod command;
pub mod device;
pub mod ioctl;
pub mod object;
pub mod ret;
pub mod uapi;

pub use command::{Command, WriteCursor};
pub use device::{Device, Host, Proc, Thread};
pub use ioctl::Ioctl;
pub use object::{Located, Object, walk};
pub use ret::{Full, ReadBuffer, Return};

/// An error, reported to userspace as the errno the driver uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A read past the buffer userspace gave, or of memory it cannot read (`EFAULT`).
    Fault,
    /// A malformed or unsupported request (`EINVAL`).
    Invalid,
    /// Nothing to read on a non-blocking descriptor (`EAGAIN`).
    Again,
    /// A wait cut short for a signal (`EINTR`).
    Interrupted,
    /// The context manager is already set (`EBUSY`).
    Busy,
    /// Not allowed (`EPERM`).
    Permission,
}

impl Error {
    /// The Linux errno.
    pub fn errno(self) -> i64 {
        use anzu_abi::errno::*;
        match self {
            Error::Fault => EFAULT,
            Error::Invalid => EINVAL,
            Error::Again => EAGAIN,
            Error::Interrupted => EINTR,
            Error::Busy => EBUSY,
            Error::Permission => EPERM,
        }
    }
}

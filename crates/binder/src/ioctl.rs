// SPDX-License-Identifier: GPL-3.0-or-later
//! The `ioctl` requests `/dev/binder` answers.

use crate::Error;
use crate::uapi::*;

/// A binder `ioctl` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ioctl {
    WriteRead,
    SetIdleTimeout,
    SetMaxThreads,
    SetIdlePriority,
    SetContextMgr,
    ThreadExit,
    Version,
    GetNodeDebugInfo,
    GetNodeInfoForRef,
    SetContextMgrExt,
    Freeze,
    GetFrozenInfo,
    EnableOnewaySpamDetection,
    GetExtendedError,
}

const ALL: [Ioctl; 14] = [
    Ioctl::WriteRead,
    Ioctl::SetIdleTimeout,
    Ioctl::SetMaxThreads,
    Ioctl::SetIdlePriority,
    Ioctl::SetContextMgr,
    Ioctl::ThreadExit,
    Ioctl::Version,
    Ioctl::GetNodeDebugInfo,
    Ioctl::GetNodeInfoForRef,
    Ioctl::SetContextMgrExt,
    Ioctl::Freeze,
    Ioctl::GetFrozenInfo,
    Ioctl::EnableOnewaySpamDetection,
    Ioctl::GetExtendedError,
];

impl Ioctl {
    /// The request with number `request`; any other number is `Invalid`, as
    /// the driver answers.
    pub fn from_request(request: u32) -> Result<Ioctl, Error> {
        ALL.into_iter()
            .find(|i| i.request() == request)
            .ok_or(Error::Invalid)
    }

    /// The request number.
    pub fn request(self) -> u32 {
        match self {
            Ioctl::WriteRead => BINDER_WRITE_READ,
            Ioctl::SetIdleTimeout => BINDER_SET_IDLE_TIMEOUT,
            Ioctl::SetMaxThreads => BINDER_SET_MAX_THREADS,
            Ioctl::SetIdlePriority => BINDER_SET_IDLE_PRIORITY,
            Ioctl::SetContextMgr => BINDER_SET_CONTEXT_MGR,
            Ioctl::ThreadExit => BINDER_THREAD_EXIT,
            Ioctl::Version => BINDER_VERSION,
            Ioctl::GetNodeDebugInfo => BINDER_GET_NODE_DEBUG_INFO,
            Ioctl::GetNodeInfoForRef => BINDER_GET_NODE_INFO_FOR_REF,
            Ioctl::SetContextMgrExt => BINDER_SET_CONTEXT_MGR_EXT,
            Ioctl::Freeze => BINDER_FREEZE,
            Ioctl::GetFrozenInfo => BINDER_GET_FROZEN_INFO,
            Ioctl::EnableOnewaySpamDetection => BINDER_ENABLE_ONEWAY_SPAM_DETECTION,
            Ioctl::GetExtendedError => BINDER_GET_EXTENDED_ERROR,
        }
    }

    /// Size of the argument the request points at.
    pub fn arg_size(self) -> usize {
        ioc_size(self.request())
    }

    /// Whether the driver writes the argument back to userspace (`_IOWR`).
    pub fn writes_back(self) -> bool {
        self.request() >> 30 == 3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        for i in ALL {
            assert_eq!(Ioctl::from_request(i.request()), Ok(i));
        }
        assert_eq!(Ioctl::from_request(0x5401), Err(Error::Invalid)); // TCGETS
        assert_eq!(
            Ioctl::from_request(BINDER_WRITE_READ ^ (1 << 16)),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn argument_sizes_and_directions() {
        assert_eq!(Ioctl::WriteRead.arg_size(), WriteRead::SIZE);
        assert_eq!(Ioctl::SetContextMgrExt.arg_size(), FlatBinderObject::SIZE);
        assert_eq!(Ioctl::SetIdleTimeout.arg_size(), 8);
        assert!(Ioctl::WriteRead.writes_back());
        assert!(Ioctl::Version.writes_back());
        assert!(Ioctl::GetExtendedError.writes_back());
        assert!(!Ioctl::SetMaxThreads.writes_back());
        assert!(!Ioctl::Freeze.writes_back());
    }
}

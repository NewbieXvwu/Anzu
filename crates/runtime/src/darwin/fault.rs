// SPDX-License-Identifier: GPL-3.0-or-later
//! Memory faults in guest code, as Linux reports them.
//!
//! Darwin raises `SIGBUS` for an access that a mapping's protection
//! forbids, where Linux raises `SIGSEGV` with `SEGV_ACCERR`; Android's
//! runtime catches only `SIGSEGV` for its guard pages and implicit checks.
//! The runtime decides from the guest's own record of its mappings and the
//! kind of access the exception syndrome reports.

use crate::mm::{Backing, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::signal::{SigInfo, sig, siginfo};
use crate::uffd::Page;

// Linux si_code values (asm-generic/siginfo.h).
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
const BUS_ADRERR: i32 = 2;

/// What a faulting instruction did, from its exception syndrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Access {
    Read,
    Write,
    Fetch,
}

/// The access an `ESR_EL1` value describes, if it is an abort.
pub(super) fn access(esr: u32) -> Option<Access> {
    // Exception classes: instruction and data aborts from a lower level.
    const EC_IABT_LOWER: u32 = 0x20;
    const EC_DABT_LOWER: u32 = 0x24;
    const WNR: u32 = 1 << 6;
    const CM: u32 = 1 << 8;
    match esr >> 26 {
        EC_IABT_LOWER => Some(Access::Fetch),
        // Cache maintenance reports WnR set but checks read access.
        EC_DABT_LOWER if esr & WNR != 0 && esr & CM == 0 => Some(Access::Write),
        EC_DABT_LOWER => Some(Access::Read),
        _ => None,
    }
}

/// Whether protection `prot` lets `access` through, as arm64 Linux maps
/// it: write permission implies read.
fn allows(prot: u32, access: Access) -> bool {
    match access {
        Access::Read => prot & (PROT_READ | PROT_WRITE) != 0,
        Access::Write => prot & PROT_WRITE != 0,
        Access::Fetch => prot & PROT_EXEC != 0,
    }
}

/// The Linux signal for a fault at `addr` in guest code, given the guest
/// mapping there (its protection and whether a file backs it), or `None`
/// to report what the host reported. A permitted access to a file mapping
/// faults only past the end of the file: `SIGBUS`.
pub(super) fn classify(
    addr: u64,
    access: Option<Access>,
    region: Option<(u32, bool)>,
) -> Option<SigInfo> {
    let Some((prot, file)) = region else {
        return Some(siginfo(sig::SIGSEGV, SEGV_MAPERR, [addr, 0, 0]));
    };
    let access = access?;
    if !allows(prot, access) {
        return Some(siginfo(sig::SIGSEGV, SEGV_ACCERR, [addr, 0, 0]));
    }
    file.then(|| siginfo(sig::SIGBUS, BUS_ADRERR, [addr, 0, 0]))
}

/// What becomes of a fault in guest code.
pub(super) enum Fault {
    /// Deliver this Linux signal.
    Signal(SigInfo),
    /// A userfaultfd page that is filled now, or was being filled and the
    /// fault waited: run the instruction again.
    Retry,
    /// Report what the host reported.
    Host,
}

/// [`classify`] against the calling process's mappings, after
/// userfaultfd: a permitted access to a registered page that is missing
/// raises `SIGBUS` with `BUS_ADRERR`, as `UFFD_FEATURE_SIGBUS` does. Only
/// for faults in guest code, which holds no runtime lock.
pub(super) fn guest_fault(addr: u64, esr: u32) -> Fault {
    // Arm ESR_EL1: a data abort with DFSC 0b100001 is an alignment
    // fault even when a file backs the address (Linux arm64/mm/fault.c).
    if esr >> 26 == 0x24 && esr & 0x3f == 0x21 {
        const BUS_ADRALN: i32 = 1;
        return Fault::Signal(siginfo(sig::SIGBUS, BUS_ADRALN, [addr, 0, 0]));
    }
    let region = super::vm::maps()
        .find(addr)
        .map(|(_, r)| (r.prot, matches!(r.backing, Backing::File { .. })));
    let access = access(esr);
    if let (Some((prot, false)), Some(a)) = (region, access)
        && allows(prot, a)
    {
        let registry = &super::task::process().uffd.registry;
        match registry.state(addr) {
            Page::Missing => return Fault::Signal(siginfo(sig::SIGBUS, BUS_ADRERR, [addr, 0, 0])),
            Page::Installing | Page::Present => {
                registry.wait(addr);
                return Fault::Retry;
            }
            Page::Unregistered => {}
        }
    }
    classify(addr, access, region).map_or(Fault::Host, Fault::Signal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signo(i: &SigInfo) -> (u32, i32, u64) {
        (
            u32::from_le_bytes(i[0..4].try_into().unwrap()),
            i32::from_le_bytes(i[8..12].try_into().unwrap()),
            u64::from_le_bytes(i[16..24].try_into().unwrap()),
        )
    }

    #[test]
    fn syndromes() {
        assert_eq!(access(0x9200_0047), Some(Access::Write)); // DABT, WnR
        assert_eq!(access(0x9200_0007), Some(Access::Read));
        assert_eq!(access(0x9200_0147), Some(Access::Read)); // DC CIVAC
        assert_eq!(access(0x8200_000f), Some(Access::Fetch));
        assert_eq!(access(0x5600_0000), None); // SVC
    }

    #[test]
    fn linux_signals() {
        let a = 0x1234_4000;
        let c = |acc, region| classify(a, Some(acc), region).map(|i| signo(&i));
        assert_eq!(c(Access::Read, None), Some((sig::SIGSEGV, SEGV_MAPERR, a)));
        assert_eq!(
            c(Access::Read, Some((0, false))),
            Some((sig::SIGSEGV, SEGV_ACCERR, a))
        );
        assert_eq!(
            c(Access::Write, Some((PROT_READ, false))),
            Some((sig::SIGSEGV, SEGV_ACCERR, a))
        );
        assert_eq!(c(Access::Read, Some((PROT_WRITE, false))), None);
        assert_eq!(
            c(Access::Fetch, Some((PROT_READ, true))),
            Some((sig::SIGSEGV, SEGV_ACCERR, a))
        );
        assert_eq!(
            c(Access::Read, Some((PROT_READ, true))),
            Some((sig::SIGBUS, BUS_ADRERR, a))
        );
        assert_eq!(classify(a, None, Some((PROT_READ, false))), None);
    }
}

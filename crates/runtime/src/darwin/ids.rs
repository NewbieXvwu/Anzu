// SPDX-License-Identifier: GPL-3.0-or-later
//! The guest's credentials on Darwin: the system calls that read and change
//! them, kept in the runtime ([`crate::cred`]) rather than the host's.

use anzu_abi::errno::{EFAULT, EINVAL, EPERM, ESRCH};
use anzu_abi::nr;

use crate::cred::{CAP_LAST_CAP, Creds, NGROUPS_MAX, SECBIT_KEEP_CAPS};

/// Starts the process with `creds`, or with the host's real ids.
pub(super) fn init(creds: Option<Creds>) {
    // SAFETY: plain id calls.
    let creds = creds.unwrap_or_else(|| unsafe { Creds::new(libc::getuid(), libc::getgid()) });
    with(|c| *c = creds);
}

pub(super) fn with<R>(f: impl FnOnce(&mut Creds) -> R) -> R {
    let mut c = super::task::process()
        .creds
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    f(&mut c)
}

fn result(r: Result<(), i64>) -> i64 {
    r.map_or_else(|e| -e, |()| 0)
}

/// Whether `pid` names the calling process for `capget` and `capset`.
fn is_self(pid: i32) -> bool {
    // SAFETY: a plain id call.
    pid == 0 || pid == unsafe { libc::getpid() } || pid == super::syscall::gettid()
}

// linux/capability.h
const CAP_V1: u32 = 0x1998_0330;
const CAP_V2: u32 = 0x2007_1026;
const CAP_V3: u32 = 0x2008_0522;

/// The number of 32-bit data structs for header `hdr`, or the error after
/// writing the preferred version back, as Linux does.
///
/// # Safety
/// `hdr` is a guest pointer to a capability header.
unsafe fn cap_words(hdr: u64) -> Result<usize, i64> {
    if hdr == 0 {
        return Err(EFAULT);
    }
    let version = hdr as *mut u32;
    // SAFETY: the caller's contract.
    match unsafe { *version } {
        CAP_V1 => Ok(1),
        CAP_V2 | CAP_V3 => Ok(2),
        _ => {
            // SAFETY: as above.
            unsafe { *version = CAP_V3 };
            Err(EINVAL)
        }
    }
}

/// `capget(hdr, data)`.
fn capget(hdr: u64, data: u64) -> i64 {
    // SAFETY: guest pointers, as the call defines them.
    let words = match unsafe { cap_words(hdr) } {
        Ok(w) => w,
        Err(EINVAL) if data == 0 => return 0,
        Err(e) => return -e,
    };
    if data == 0 {
        return 0;
    }
    // SAFETY: the header's second field.
    let pid = unsafe { *((hdr + 4) as *const i32) };
    if pid < 0 {
        return -EINVAL;
    }
    if !is_self(pid) {
        return -ESRCH;
    }
    let (e, p, i) = with(|c| (c.effective, c.permitted, c.inheritable));
    let out = data as *mut u32;
    for w in 0..words {
        let shift = 32 * w;
        // SAFETY: the guest passed `words` structs of three u32s.
        unsafe {
            *out.add(3 * w) = (e >> shift) as u32;
            *out.add(3 * w + 1) = (p >> shift) as u32;
            *out.add(3 * w + 2) = (i >> shift) as u32;
        }
    }
    0
}

/// `capset(hdr, data)`.
fn capset(hdr: u64, data: u64) -> i64 {
    // SAFETY: guest pointers, as the call defines them.
    let words = match unsafe { cap_words(hdr) } {
        Ok(w) => w,
        Err(e) => return -e,
    };
    if data == 0 {
        return -EFAULT;
    }
    // SAFETY: the header's second field.
    let pid = unsafe { *((hdr + 4) as *const i32) };
    if !is_self(pid) {
        return -EPERM;
    }
    let (mut e, mut p, mut i) = (0u64, 0u64, 0u64);
    let input = data as *const u32;
    for w in 0..words {
        let shift = 32 * w;
        // SAFETY: as in capget.
        unsafe {
            e |= u64::from(*input.add(3 * w)) << shift;
            p |= u64::from(*input.add(3 * w + 1)) << shift;
            i |= u64::from(*input.add(3 * w + 2)) << shift;
        }
    }
    result(with(|c| c.capset(e, p, i)))
}

fn getgroups(size: u64, list: u64) -> i64 {
    let Ok(size) = usize::try_from(size as i32) else {
        return -EINVAL;
    };
    with(|c| {
        if size == 0 {
            return c.groups.len() as i64;
        }
        if size < c.groups.len() {
            return -EINVAL;
        }
        // SAFETY: the guest passed room for `size` ids.
        unsafe {
            std::ptr::copy_nonoverlapping(c.groups.as_ptr(), list as *mut u32, c.groups.len());
        }
        c.groups.len() as i64
    })
}

fn setgroups(size: u64, list: u64) -> i64 {
    let Ok(size) = usize::try_from(size as i32) else {
        return -EINVAL;
    };
    if size > NGROUPS_MAX {
        return -EINVAL;
    }
    let groups = if size == 0 {
        Vec::new()
    } else {
        // SAFETY: the guest passed `size` ids.
        unsafe { std::slice::from_raw_parts(list as *const u32, size) }.to_vec()
    };
    result(with(|c| c.setgroups(&groups)))
}

/// Writes three ids through guest pointers, as `getresuid` does.
fn three(ids: [u32; 3], at: [u64; 3]) -> i64 {
    for (id, p) in ids.into_iter().zip(at) {
        if p == 0 {
            return -EFAULT;
        }
        // SAFETY: a guest pointer to a uid_t or gid_t.
        unsafe { *(p as *mut u32) = id };
    }
    0
}

/// The credential system calls; `None` for any other.
pub(super) fn syscall(n: u32, a: [u64; 6]) -> Option<i64> {
    let id = |i: usize| a[i] as u32;
    Some(match n {
        nr::GETUID => with(|c| c.uid).into(),
        nr::GETEUID => with(|c| c.euid).into(),
        nr::GETGID => with(|c| c.gid).into(),
        nr::GETEGID => with(|c| c.egid).into(),
        nr::GETRESUID => three(with(|c| [c.uid, c.euid, c.suid]), [a[0], a[1], a[2]]),
        nr::GETRESGID => three(with(|c| [c.gid, c.egid, c.sgid]), [a[0], a[1], a[2]]),
        nr::SETUID => result(with(|c| c.setuid(id(0)))),
        nr::SETGID => result(with(|c| c.setgid(id(0)))),
        nr::SETREUID => result(with(|c| c.setreuid(id(0), id(1)))),
        nr::SETREGID => result(with(|c| c.setregid(id(0), id(1)))),
        nr::SETRESUID => result(with(|c| c.setresuid(id(0), id(1), id(2)))),
        nr::SETRESGID => result(with(|c| c.setresgid(id(0), id(1), id(2)))),
        nr::SETFSUID => with(|c| c.setfsuid(id(0))).into(),
        nr::SETFSGID => with(|c| c.setfsgid(id(0))).into(),
        nr::GETGROUPS => getgroups(a[0], a[1]),
        nr::SETGROUPS => setgroups(a[0], a[1]),
        nr::CAPGET => capget(a[0], a[1]),
        nr::CAPSET => capset(a[0], a[1]),
        _ => return None,
    })
}

// linux/prctl.h
const PR_GET_KEEPCAPS: u32 = 7;
const PR_SET_KEEPCAPS: u32 = 8;
const PR_CAPBSET_READ: u32 = 23;
const PR_CAPBSET_DROP: u32 = 24;
const PR_GET_SECUREBITS: u32 = 27;
const PR_SET_SECUREBITS: u32 = 28;
const PR_CAP_AMBIENT: u32 = 47;

/// The `prctl` options about credentials; `None` for any other.
pub(super) fn prctl(a: [u64; 6]) -> Option<i64> {
    // Linux `kernel/sys.c` declares `option` as `int`: only its low 32 bits
    // select the operation, while arg2..arg5 keep all 64 bits.
    let option = a[0] as u32;
    let cap = |v: u64| u32::try_from(v).ok().filter(|&c| c <= CAP_LAST_CAP);
    Some(match option {
        PR_GET_KEEPCAPS => with(|c| c.securebits & SECBIT_KEEP_CAPS != 0).into(),
        PR_SET_KEEPCAPS if a[1] > 1 => -EINVAL,
        PR_SET_KEEPCAPS => result(with(|c| c.set_keepcaps(a[1] == 1))),
        PR_CAPBSET_READ => match cap(a[1]) {
            Some(n) => with(|c| c.bounding & 1 << n != 0).into(),
            None => -EINVAL,
        },
        PR_CAPBSET_DROP => match cap(a[1]) {
            Some(n) => result(with(|c| c.drop_bounding(n))),
            None => -EINVAL,
        },
        PR_GET_SECUREBITS => with(|c| c.securebits).into(),
        PR_SET_SECUREBITS => result(with(|c| c.set_securebits(a[1] as u32))),
        PR_CAP_AMBIENT => {
            // PR_CAP_AMBIENT_IS_SET, _RAISE, _LOWER, _CLEAR_ALL
            if a[3] != 0 || a[4] != 0 {
                return Some(-EINVAL);
            }
            match (a[1], cap(a[2])) {
                (4, _) if a[2] == 0 => {
                    with(|c| c.ambient = 0);
                    0
                }
                (1, Some(n)) => with(|c| c.ambient & 1 << n != 0).into(),
                (2 | 3, Some(n)) => result(with(|c| c.set_ambient(n, a[1] == 2))),
                _ => -EINVAL,
            }
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux `kernel/sys.c` declares prctl's `option` as `int`: only the low
    /// 32 bits select the operation, while arg2..arg5 keep all 64 bits.
    #[test]
    fn prctl_option_keeps_low_32_bits() {
        const HIGH: u64 = 1 << 32;
        let chown = u64::from(crate::cred::CAP_CHOWN);

        // The high-bit option reads the same bounding-set bit as the plain one.
        assert_eq!(
            prctl([u64::from(PR_CAPBSET_READ), chown, 0, 0, 0, 0]),
            Some(1)
        );
        assert_eq!(
            prctl([HIGH | u64::from(PR_CAPBSET_READ), chown, 0, 0, 0, 0]),
            Some(1)
        );

        // A setter with upper option bits still runs; a high bit in arg2 stays
        // above the accepted range.
        assert_eq!(
            prctl([HIGH | u64::from(PR_SET_KEEPCAPS), 2, 0, 0, 0, 0]),
            Some(-EINVAL)
        );
        assert_eq!(
            prctl([HIGH | u64::from(PR_SET_KEEPCAPS), 1, 0, 0, 0, 0]),
            Some(0)
        );
        assert_eq!(prctl([u64::from(PR_GET_KEEPCAPS), 0, 0, 0, 0, 0]), Some(1));
        assert_eq!(prctl([u64::from(PR_SET_KEEPCAPS), 0, 0, 0, 0, 0]), Some(0));

        // An unknown low word stays unknown when upper bits are set.
        assert_eq!(prctl([HIGH | 0xdead, 0, 0, 0, 0, 0]), None);
    }
}

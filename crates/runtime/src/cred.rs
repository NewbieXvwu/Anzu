// SPDX-License-Identifier: GPL-3.0-or-later
//! A guest process's credentials: user and group ids, supplementary
//! groups, capabilities and securebits, with Linux's rules for changing
//! them (`credentials(7)`, `capabilities(7)`).
//!
//! The host process keeps its own ids; these are what the guest sees and
//! what Android's `init`, `servicemanager` and zygote's children set as
//! they drop privileges. File permission checks still happen on the host.

use anzu_abi::errno::{EINVAL, EPERM};

/// `CAP_LAST_CAP` of the kernels Android 17 runs on.
pub const CAP_LAST_CAP: u32 = 40;
/// Every capability.
pub const CAP_ALL: u64 = (1 << (CAP_LAST_CAP + 1)) - 1;

pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_LINUX_IMMUTABLE: u32 = 9;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_MAC_OVERRIDE: u32 = 32;

/// The capabilities that follow the filesystem user id.
const CAP_FS_MASK: u64 = 1 << CAP_CHOWN
    | 1 << CAP_DAC_OVERRIDE
    | 1 << CAP_DAC_READ_SEARCH
    | 1 << CAP_FOWNER
    | 1 << CAP_FSETID
    | 1 << CAP_LINUX_IMMUTABLE
    | 1 << CAP_MKNOD
    | 1 << CAP_MAC_OVERRIDE;

/// `linux/securebits.h`.
pub const SECBIT_NOROOT: u32 = 1 << 0;
pub const SECBIT_NO_SETUID_FIXUP: u32 = 1 << 2;
pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 1 << 6;
/// The six settable bits and their six lock bits.
const SECBITS_ALL: u32 = 0xff;
const SECBITS_LOCKS: u32 = 0xaa;

/// Linux's limit on supplementary groups.
pub const NGROUPS_MAX: usize = 65536;

/// A value meaning "unchanged" in `setreuid` and friends.
const KEEP: u32 = u32::MAX;

/// A capability set as a bit mask.
pub type CapSet = u64;

/// One process's credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Creds {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub groups: Vec<u32>,
    pub effective: CapSet,
    pub permitted: CapSet,
    pub inheritable: CapSet,
    pub bounding: CapSet,
    pub ambient: CapSet,
    pub securebits: u32,
}

/// Which id set a call changes.
#[derive(Clone, Copy)]
enum Ids {
    User,
    Group,
}

impl Creds {
    /// The credentials of a process started by a user, as a login shell or
    /// `init` has them: every capability for root, none for anyone else.
    pub fn new(uid: u32, gid: u32) -> Self {
        let caps = if uid == 0 { CAP_ALL } else { 0 };
        Self {
            uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
            groups: Vec::new(),
            effective: caps,
            permitted: caps,
            inheritable: 0,
            bounding: CAP_ALL,
            ambient: 0,
            securebits: 0,
        }
    }

    pub fn capable(&self, cap: u32) -> bool {
        self.effective & 1 << cap != 0
    }

    fn ids(&self, which: Ids) -> [u32; 4] {
        match which {
            Ids::User => [self.uid, self.euid, self.suid, self.fsuid],
            Ids::Group => [self.gid, self.egid, self.sgid, self.fsgid],
        }
    }

    fn privileged(&self, which: Ids) -> bool {
        self.capable(match which {
            Ids::User => CAP_SETUID,
            Ids::Group => CAP_SETGID,
        })
    }

    /// Sets the ids of `which` and adjusts capabilities as Linux does after
    /// a change of user ids; `fs` for `setfsuid`, which changes only the
    /// filesystem capabilities.
    fn set(&mut self, which: Ids, ids: [u32; 4], fs: bool) {
        let old = self.ids(which);
        match which {
            Ids::User => {
                [self.uid, self.euid, self.suid, self.fsuid] = ids;
                if self.securebits & SECBIT_NO_SETUID_FIXUP == 0 {
                    self.fixup(old, fs);
                }
            }
            Ids::Group => [self.gid, self.egid, self.sgid, self.fsgid] = ids,
        }
    }

    fn fixup(&mut self, [ruid, euid, suid, fsuid]: [u32; 4], fs: bool) {
        if fs {
            if fsuid == 0 && self.fsuid != 0 {
                self.effective &= !CAP_FS_MASK;
            }
            if fsuid != 0 && self.fsuid == 0 {
                self.effective |= self.permitted & CAP_FS_MASK;
            }
            return;
        }
        let had_root = ruid == 0 || euid == 0 || suid == 0;
        let has_root = self.uid == 0 || self.euid == 0 || self.suid == 0;
        if had_root && !has_root {
            if self.securebits & SECBIT_KEEP_CAPS == 0 {
                self.permitted = 0;
            }
            self.effective = 0;
            self.ambient = 0;
        }
        if euid == 0 && self.euid != 0 {
            self.effective = 0;
        }
        if euid != 0 && self.euid == 0 {
            self.effective = self.permitted;
        }
    }

    /// `setuid` / `setgid`.
    fn set_id(&mut self, which: Ids, id: u32) -> Result<(), i64> {
        let [r, _, s, _] = self.ids(which);
        if self.privileged(which) {
            self.set(which, [id; 4], false);
        } else if id == r || id == s {
            self.set(which, [r, id, s, id], false);
        } else {
            return Err(EPERM);
        }
        Ok(())
    }

    /// `setreuid` / `setregid`.
    fn set_re(&mut self, which: Ids, r: u32, e: u32) -> Result<(), i64> {
        let [or, oe, os, _] = self.ids(which);
        let privileged = self.privileged(which);
        if r != KEEP && !privileged && r != or && r != oe {
            return Err(EPERM);
        }
        if e != KEEP && !privileged && e != or && e != oe && e != os {
            return Err(EPERM);
        }
        let nr = if r == KEEP { or } else { r };
        let ne = if e == KEEP { oe } else { e };
        let ns = if r != KEEP || e != KEEP && e != or {
            ne
        } else {
            os
        };
        self.set(which, [nr, ne, ns, ne], false);
        Ok(())
    }

    /// `setresuid` / `setresgid`.
    fn set_res(&mut self, which: Ids, r: u32, e: u32, s: u32) -> Result<(), i64> {
        let old = self.ids(which);
        let ok = |id: u32| id == KEEP || old[..3].contains(&id);
        if !self.privileged(which) && !(ok(r) && ok(e) && ok(s)) {
            return Err(EPERM);
        }
        let pick = |id: u32, o: u32| if id == KEEP { o } else { id };
        let ne = pick(e, old[1]);
        self.set(which, [pick(r, old[0]), ne, pick(s, old[2]), ne], false);
        Ok(())
    }

    /// `setfsuid` / `setfsgid`: returns the old id, and changes it only if
    /// allowed.
    fn set_fs(&mut self, which: Ids, id: u32) -> u32 {
        let old = self.ids(which);
        if id != KEEP && (self.privileged(which) || old.contains(&id)) {
            let mut new = old;
            new[3] = id;
            self.set(which, new, true);
        }
        old[3]
    }

    pub fn setuid(&mut self, uid: u32) -> Result<(), i64> {
        self.set_id(Ids::User, uid)
    }
    pub fn setgid(&mut self, gid: u32) -> Result<(), i64> {
        self.set_id(Ids::Group, gid)
    }
    pub fn setreuid(&mut self, r: u32, e: u32) -> Result<(), i64> {
        self.set_re(Ids::User, r, e)
    }
    pub fn setregid(&mut self, r: u32, e: u32) -> Result<(), i64> {
        self.set_re(Ids::Group, r, e)
    }
    pub fn setresuid(&mut self, r: u32, e: u32, s: u32) -> Result<(), i64> {
        self.set_res(Ids::User, r, e, s)
    }
    pub fn setresgid(&mut self, r: u32, e: u32, s: u32) -> Result<(), i64> {
        self.set_res(Ids::Group, r, e, s)
    }
    pub fn setfsuid(&mut self, id: u32) -> u32 {
        self.set_fs(Ids::User, id)
    }
    pub fn setfsgid(&mut self, id: u32) -> u32 {
        self.set_fs(Ids::Group, id)
    }

    pub fn setgroups(&mut self, groups: &[u32]) -> Result<(), i64> {
        if groups.len() > NGROUPS_MAX {
            return Err(EINVAL);
        }
        if !self.capable(CAP_SETGID) {
            return Err(EPERM);
        }
        let mut g = groups.to_vec();
        g.sort_unstable();
        self.groups = g;
        Ok(())
    }

    /// `capset`, with the sets as the guest asked for them.
    pub fn capset(
        &mut self,
        effective: CapSet,
        permitted: CapSet,
        inheritable: CapSet,
    ) -> Result<(), i64> {
        let (effective, permitted, inheritable) = (
            effective & CAP_ALL,
            permitted & CAP_ALL,
            inheritable & CAP_ALL,
        );
        let limit = if self.capable(CAP_SETPCAP) {
            self.bounding
        } else {
            self.permitted
        };
        if inheritable & !(self.inheritable | limit) != 0
            || inheritable & !(self.inheritable | self.bounding) != 0
            || permitted & !self.permitted != 0
            || effective & !permitted != 0
        {
            return Err(EPERM);
        }
        self.effective = effective;
        self.permitted = permitted;
        self.inheritable = inheritable;
        self.ambient &= permitted & inheritable;
        Ok(())
    }

    /// `PR_CAPBSET_DROP`.
    pub fn drop_bounding(&mut self, cap: u32) -> Result<(), i64> {
        if cap > CAP_LAST_CAP {
            return Err(EINVAL);
        }
        if !self.capable(CAP_SETPCAP) {
            return Err(EPERM);
        }
        self.bounding &= !(1 << cap);
        Ok(())
    }

    /// `PR_CAP_AMBIENT_RAISE` and `PR_CAP_AMBIENT_LOWER`.
    pub fn set_ambient(&mut self, cap: u32, raise: bool) -> Result<(), i64> {
        if cap > CAP_LAST_CAP {
            return Err(EINVAL);
        }
        let bit = 1 << cap;
        if raise {
            if self.permitted & self.inheritable & bit == 0
                || self.securebits & SECBIT_NO_CAP_AMBIENT_RAISE != 0
            {
                return Err(EPERM);
            }
            self.ambient |= bit;
        } else {
            self.ambient &= !bit;
        }
        Ok(())
    }

    /// `PR_SET_SECUREBITS`.
    pub fn set_securebits(&mut self, bits: u32) -> Result<(), i64> {
        let old = self.securebits;
        let locked = (old & SECBITS_LOCKS) >> 1;
        // A locked bit keeps its value, a lock stays, and unknown bits are
        // refused, all with EPERM as on Linux.
        if locked & (old ^ bits) != 0
            || old & SECBITS_LOCKS & !bits != 0
            || bits & !SECBITS_ALL != 0
            || !self.capable(CAP_SETPCAP)
        {
            return Err(EPERM);
        }
        self.securebits = bits;
        Ok(())
    }

    /// `PR_SET_KEEPCAPS`.
    pub fn set_keepcaps(&mut self, on: bool) -> Result<(), i64> {
        // SECBIT_KEEP_CAPS_LOCKED
        if self.securebits & (SECBIT_KEEP_CAPS << 1) != 0 {
            return Err(EPERM);
        }
        if on {
            self.securebits |= SECBIT_KEEP_CAPS;
        } else {
            self.securebits &= !SECBIT_KEEP_CAPS;
        }
        Ok(())
    }

    /// What `execve` of a file without set-id bits or file capabilities
    /// leaves.
    pub fn exec(&mut self) {
        let root = self.securebits & SECBIT_NOROOT == 0 && (self.uid == 0 || self.euid == 0);
        if root {
            self.permitted = (self.inheritable | self.bounding) & CAP_ALL;
            self.effective = if self.euid == 0 {
                self.permitted
            } else {
                self.ambient
            };
        } else {
            self.permitted = self.ambient;
            self.effective = self.ambient;
        }
        self.suid = self.euid;
        self.fsuid = self.euid;
        self.sgid = self.egid;
        self.fsgid = self.egid;
        self.securebits &= !SECBIT_KEEP_CAPS;
    }

    /// The credentials as one line, for handing to a new host program.
    pub fn encode(&self) -> String {
        let groups: Vec<String> = self.groups.iter().map(u32::to_string).collect();
        format!(
            "{},{},{},{},{},{},{},{},{:x},{:x},{:x},{:x},{:x},{:x},{}",
            self.uid,
            self.euid,
            self.suid,
            self.fsuid,
            self.gid,
            self.egid,
            self.sgid,
            self.fsgid,
            self.effective,
            self.permitted,
            self.inheritable,
            self.bounding,
            self.ambient,
            self.securebits,
            groups.join(":"),
        )
    }

    /// The reverse of [`Creds::encode`].
    pub fn decode(s: &str) -> Option<Self> {
        let f: Vec<&str> = s.split(',').collect();
        if f.len() != 15 {
            return None;
        }
        let id = |i: usize| f[i].parse::<u32>().ok();
        let cap = |i: usize| u64::from_str_radix(f[i], 16).ok();
        let groups = if f[14].is_empty() {
            Vec::new()
        } else {
            f[14]
                .split(':')
                .map(|g| g.parse().ok())
                .collect::<Option<_>>()?
        };
        Some(Self {
            uid: id(0)?,
            euid: id(1)?,
            suid: id(2)?,
            fsuid: id(3)?,
            gid: id(4)?,
            egid: id(5)?,
            sgid: id(6)?,
            fsgid: id(7)?,
            effective: cap(8)?,
            permitted: cap(9)?,
            inheritable: cap(10)?,
            bounding: cap(11)?,
            ambient: cap(12)?,
            securebits: u32::from_str_radix(f[13], 16).ok()?,
            groups,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYSTEM: u32 = 1000;
    const SHELL: u32 = 2000;

    #[test]
    fn root_dropping_to_system_loses_its_capabilities() {
        let mut c = Creds::new(0, 0);
        assert!(c.capable(CAP_SETUID));
        c.setgroups(&[3003, 1004]).unwrap();
        assert_eq!(c.groups, [1004, 3003]);
        c.setresgid(SYSTEM, SYSTEM, SYSTEM).unwrap();
        c.setresuid(SYSTEM, SYSTEM, SYSTEM).unwrap();
        assert_eq!(
            (c.uid, c.euid, c.suid, c.fsuid),
            (SYSTEM, SYSTEM, SYSTEM, SYSTEM)
        );
        assert_eq!((c.effective, c.permitted), (0, 0));
        assert_eq!(c.setuid(0), Err(EPERM));
        assert_eq!(c.setgroups(&[]), Err(EPERM));
    }

    #[test]
    fn keep_caps_keeps_the_permitted_set() {
        let mut c = Creds::new(0, 0);
        c.set_keepcaps(true).unwrap();
        c.setresuid(SYSTEM, SYSTEM, SYSTEM).unwrap();
        assert_eq!((c.effective, c.permitted), (0, CAP_ALL));
        let net_bind = 1 << 10;
        c.capset(net_bind, net_bind, 0).unwrap();
        assert_eq!((c.effective, c.permitted), (net_bind, net_bind));
        assert_eq!(c.capset(1 << 11, net_bind, 0), Err(EPERM));
        assert_eq!(c.capset(0, CAP_ALL, 0), Err(EPERM));
        c.exec();
        assert_eq!((c.effective, c.permitted), (0, 0));
        assert_eq!(c.securebits & SECBIT_KEEP_CAPS, 0);
    }

    #[test]
    fn ambient_capabilities_survive_exec() {
        let mut c = Creds::new(0, 0);
        c.set_keepcaps(true).unwrap();
        c.setresuid(SHELL, SHELL, SHELL).unwrap();
        let cap = 1 << 10;
        c.capset(cap, cap, cap).unwrap();
        assert_eq!(c.set_ambient(11, true), Err(EPERM));
        c.set_ambient(10, true).unwrap();
        c.exec();
        assert_eq!((c.effective, c.permitted, c.ambient), (cap, cap, cap));
        c.capset(cap, cap, 0).unwrap();
        assert_eq!(c.ambient, 0);
    }

    #[test]
    fn effective_uid_moves_between_real_and_saved() {
        let mut c = Creds::new(0, 0);
        c.setresuid(SHELL, SHELL, 0).unwrap();
        assert_eq!(c.effective, 0);
        assert_eq!(c.permitted, CAP_ALL);
        c.setuid(0).unwrap();
        assert_eq!((c.uid, c.euid, c.suid), (SHELL, 0, 0));
        assert_eq!(c.effective, CAP_ALL);
        // The new effective id is the real one, so the saved id stays root
        // and so do the permitted capabilities.
        c.setreuid(KEEP, SHELL).unwrap();
        assert_eq!((c.uid, c.euid, c.suid), (SHELL, SHELL, 0));
        assert_eq!((c.effective, c.permitted), (0, CAP_ALL));
        assert_eq!(c.setreuid(0, KEEP), Err(EPERM));
        c.setresuid(KEEP, KEEP, SHELL).unwrap();
        assert_eq!(c.permitted, 0);
        assert_eq!(c.setuid(0), Err(EPERM));
    }

    #[test]
    fn setreuid_sets_the_saved_id_as_linux_does() {
        let mut c = Creds::new(0, 0);
        c.setresuid(SYSTEM, SHELL, 0).unwrap();
        // The real id stays and the new effective id equals the old real
        // one, so the saved id stays too.
        c.setreuid(KEEP, SYSTEM).unwrap();
        assert_eq!((c.uid, c.euid, c.suid), (SYSTEM, SYSTEM, 0));
        c.setreuid(SYSTEM, KEEP).unwrap();
        assert_eq!((c.uid, c.euid, c.suid), (SYSTEM, SYSTEM, SYSTEM));
    }

    #[test]
    fn fsuid_follows_and_carries_filesystem_capabilities() {
        let mut c = Creds::new(0, 0);
        assert_eq!(c.setfsuid(SYSTEM), 0);
        assert!(!c.capable(CAP_DAC_OVERRIDE));
        assert!(c.capable(CAP_SETUID));
        assert_eq!(c.setfsuid(0), SYSTEM);
        assert!(c.capable(CAP_DAC_OVERRIDE));
        let mut u = Creds::new(SHELL, SHELL);
        assert_eq!(u.setfsuid(0), SHELL);
        assert_eq!(u.fsuid, SHELL);
        assert_eq!(u.setfsgid(KEEP), SHELL);
    }

    #[test]
    fn securebits_need_setpcap_and_locks_hold() {
        let mut c = Creds::new(0, 0);
        let keep_locked = SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS << 1;
        c.set_securebits(keep_locked | SECBIT_NO_SETUID_FIXUP)
            .unwrap();
        assert_eq!(c.set_securebits(SECBIT_NO_SETUID_FIXUP), Err(EPERM));
        assert_eq!(c.set_keepcaps(false), Err(EPERM));
        assert_eq!(c.set_securebits(keep_locked | 0x100), Err(EPERM));
        c.set_securebits(keep_locked).unwrap();
        c.setresuid(SYSTEM, SYSTEM, SYSTEM).unwrap();
        assert_eq!(c.permitted, CAP_ALL);
        let mut u = Creds::new(SHELL, SHELL);
        assert_eq!(u.set_securebits(SECBIT_KEEP_CAPS), Err(EPERM));
    }

    #[test]
    fn root_exec_gets_the_bounding_set() {
        let mut c = Creds::new(0, 0);
        c.drop_bounding(CAP_MKNOD).unwrap();
        c.exec();
        assert_eq!(c.permitted, CAP_ALL & !(1 << CAP_MKNOD));
        assert_eq!(c.drop_bounding(CAP_LAST_CAP + 1), Err(EINVAL));
    }

    #[test]
    fn encode_round_trips() {
        let mut c = Creds::new(0, 0);
        c.setgroups(&[1, 2, 3]).unwrap();
        c.set_keepcaps(true).unwrap();
        c.setresuid(SYSTEM, SYSTEM, SHELL).unwrap();
        assert_eq!(Creds::decode(&c.encode()), Some(c));
        let n = Creds::new(5, 6);
        assert_eq!(Creds::decode(&n.encode()), Some(n));
        assert_eq!(Creds::decode("1,2"), None);
    }
}

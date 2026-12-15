// SPDX-License-Identifier: GPL-3.0-or-later
//! The mount table: which filesystem is visible where, with which per-mount
//! flags and which propagation, and how a path walks across mounts.
//!
//! Behaviour follows mount(2), umount(2), mount_setattr(2), fsopen(2),
//! fsconfig(2), fsmount(2), move_mount(2) and open_tree(2), proc(5) for
//! `/proc/self/mountinfo` and `/proc/mounts`, and the kernel's
//! `Documentation/filesystems/sharedsubtree.rst` for propagation; the
//! kernel's `fs/namespace.c` and `fs/pnode.c` were read for semantics only.
//! Errno choices that the man pages leave open were measured on Linux 7.2
//! (arm64).
//!
//! The table knows nothing about file contents. A [`Filesystems`]
//! implementation creates superblocks and answers lookups; the table keeps
//! one backend per superblock and shares it between every mount of it. There
//! is one table per mount namespace; namespaces themselves are not modelled
//! yet. A path inside a filesystem is always absolute and normalised, `/`
//! being the filesystem's own root.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;

use anzu_abi::errno::{
    E2BIG, EAGAIN, EBUSY, EINVAL, ELOOP, ENAMETOOLONG, ENODEV, ENOENT, ENOTDIR, EOPNOTSUPP, EPERM,
    EROFS,
};
use anzu_abi::uapi::{
    AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_RECURSIVE, AT_SYMLINK_NOFOLLOW, FSCONFIG_CMD_CREATE,
    FSCONFIG_CMD_CREATE_EXCL, FSCONFIG_CMD_RECONFIGURE, FSCONFIG_SET_BINARY, FSCONFIG_SET_FD,
    FSCONFIG_SET_FLAG, FSCONFIG_SET_PATH, FSCONFIG_SET_PATH_EMPTY, FSCONFIG_SET_STRING,
    FSMOUNT_CLOEXEC, FSOPEN_CLOEXEC, MNT_DETACH, MNT_EXPIRE, MNT_FORCE, MOUNT_ATTR__ATIME,
    MOUNT_ATTR_IDMAP, MOUNT_ATTR_NOATIME, MOUNT_ATTR_NODEV, MOUNT_ATTR_NODIRATIME,
    MOUNT_ATTR_NOEXEC, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NOSYMFOLLOW, MOUNT_ATTR_RDONLY,
    MOUNT_ATTR_RELATIME, MOUNT_ATTR_SIZE_VER0, MOUNT_ATTR_STRICTATIME, MOVE_MOUNT__MASK,
    MOVE_MOUNT_BENEATH, MOVE_MOUNT_SET_GROUP, MS_ACTIVE, MS_BIND, MS_BORN, MS_DIRSYNC,
    MS_KERNMOUNT, MS_LAZYTIME, MS_MGC_MSK, MS_MGC_VAL, MS_MOVE, MS_NOATIME, MS_NODEV,
    MS_NODIRATIME, MS_NOEXEC, MS_NOREMOTELOCK, MS_NOSUID, MS_NOSYMFOLLOW, MS_NOUSER, MS_PRIVATE,
    MS_RDONLY, MS_REC, MS_RELATIME, MS_REMOUNT, MS_SHARED, MS_SILENT, MS_SLAVE, MS_STRICTATIME,
    MS_SYNCHRONOUS, MS_UNBINDABLE, OPEN_TREE_CLOEXEC, OPEN_TREE_CLONE, UMOUNT_NOFOLLOW, mount_attr,
};

use crate::cred::Creds;
use crate::tmpfs::CAP_SYS_ADMIN;

/// A mount's id, as `/proc/self/mountinfo` shows it.
pub type MountId = u32;
/// A peer group's id: `shared:N` and `master:N` in mountinfo.
pub type GroupId = u32;
/// A filesystem context made by [`MountTable::fsopen`].
pub type FsContextId = usize;

/// Per-mount flags, kept as `MS_*` bits.
pub const MOUNT_FLAGS: u32 = MS_RDONLY
    | MS_NOSUID
    | MS_NODEV
    | MS_NOEXEC
    | MS_NOATIME
    | MS_NODIRATIME
    | MS_RELATIME
    | MS_NOSYMFOLLOW;
const ATIME_FLAGS: u32 = MS_NOATIME | MS_NODIRATIME | MS_RELATIME;
/// Superblock flags a new mount takes from `mount(2)`'s flags.
const SB_FLAGS: u32 = MS_RDONLY | MS_SYNCHRONOUS | MS_DIRSYNC | MS_LAZYTIME;
/// Superblock flags a remount may change (the kernel's `MS_RMT_MASK`, less
/// the obsolete mandatory locking and `i_version`).
const SB_REMOUNT_FLAGS: u32 = MS_RDONLY | MS_SYNCHRONOUS | MS_LAZYTIME;
const PROPAGATION_FLAGS: u32 = MS_SHARED | MS_SLAVE | MS_PRIVATE | MS_UNBINDABLE;
const UMOUNT_FLAGS: u32 = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;
const FSMOUNT_ATTRS: u32 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR__ATIME
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_NOSYMFOLLOW;
const SETATTR_PATH_FLAGS: u32 =
    AT_EMPTY_PATH | AT_RECURSIVE | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT;
const MAX_LINKS: u32 = 40;
const PATH_MAX: usize = 4096;
const NAME_MAX: usize = 255;
/// The largest `mount_attr` size `mount_setattr` reads (one page).
const MOUNT_ATTR_SIZE_MAX: usize = 4096;

/// What a filesystem reports about one path, for path resolution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Dir,
    /// Anything that is neither a directory nor a symbolic link.
    File,
    /// A symbolic link and its target.
    Symlink(String),
}

/// One filesystem parameter: `key` or `key=value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub key: String,
    pub value: Option<String>,
}

/// A superblock a [`Filesystems`] implementation created.
pub struct NewSuper<B> {
    pub backend: B,
    /// The device number, `None` for an anonymous `0:N` the table assigns.
    pub dev: Option<(u32, u32)>,
}

/// The filesystem types the table can mount. Path strings are absolute and
/// normalised within the filesystem.
pub trait Filesystems {
    type Backend;

    /// Whether `fstype` names a type this implementation creates.
    fn has_type(&self, fstype: &str) -> bool;
    /// Whether every mount of `fstype` shares one superblock (sysfs,
    /// selinuxfs) instead of creating a new one.
    fn single_instance(&self, fstype: &str) -> bool {
        let _ = fstype;
        false
    }
    /// Validates one parameter, as `fsconfig` and `mount(2)`'s data string
    /// pass it; `EINVAL` for an unknown key or bad value.
    fn check_param(&self, fstype: &str, param: &Param) -> Result<(), i64>;
    /// Creates a superblock. `sb_flags` holds `MS_RDONLY`, `MS_SYNCHRONOUS`,
    /// `MS_DIRSYNC` and `MS_LAZYTIME`.
    fn create(
        &mut self,
        fstype: &str,
        source: Option<&str>,
        params: &[Param],
        sb_flags: u32,
    ) -> Result<NewSuper<Self::Backend>, i64>;
    /// Applies a remount's parameters to an existing superblock.
    fn reconfigure(
        &mut self,
        sb: &mut Self::Backend,
        params: &[Param],
        sb_flags: u32,
    ) -> Result<(), i64>;
    /// Filesystem-specific options for the super options field, without
    /// the leading `ro`/`rw` (for example `size=1024k,mode=755`).
    fn show_options(&self, sb: &Self::Backend) -> String;
    /// What lies at `path` in the filesystem.
    fn lookup(&self, sb: &Self::Backend, path: &str) -> Result<NodeKind, i64>;
}

/// A position in the mount tree: a mount and a path within its filesystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loc {
    pub mnt: MountId,
    pub path: String,
}

/// Who asks: credentials for the `CAP_SYS_ADMIN` check, the process root
/// and the directory a relative path starts from (the working directory or
/// a dirfd's location).
pub struct Caller<'a> {
    pub creds: &'a Creds,
    pub root: Loc,
    pub cwd: Loc,
}

impl Caller<'_> {
    fn may_mount(&self) -> Result<(), i64> {
        if self.creds.capable(CAP_SYS_ADMIN) {
            Ok(())
        } else {
            Err(-EPERM)
        }
    }
}

/// One mounted superblock.
pub struct Super<B> {
    pub fstype: String,
    /// The mount source; `None` shows as `none`.
    pub source: Option<String>,
    /// `MS_RDONLY`, `MS_SYNCHRONOUS`, `MS_DIRSYNC`, `MS_LAZYTIME`.
    pub flags: u32,
    pub dev: (u32, u32),
    pub backend: B,
    anon: bool,
    refs: usize,
}

/// One mount.
pub struct Mount {
    pub id: MountId,
    /// The mount this one sits on; its own id for a tree root (the
    /// namespace root, or a detached tree from `open_tree` or `fsmount`).
    pub parent: MountId,
    /// Where it sits: a path in the parent's filesystem.
    pub mountpoint: String,
    /// The path within its own filesystem shown at the mount point.
    pub root: String,
    /// The superblock's index.
    pub sb: usize,
    /// Per-mount flags ([`MOUNT_FLAGS`]).
    pub flags: u32,
    /// The peer group when shared.
    pub group: Option<GroupId>,
    /// The peer group this mount receives propagation from when a slave.
    pub master: Option<GroupId>,
    pub unbindable: bool,
    /// Part of the namespace's tree, not a detached tree.
    pub attached: bool,
    /// Creation order, which is mountinfo's order.
    seq: u64,
    /// When it last became a slave: propagation reaches the newest slaves
    /// of a group first.
    slave_since: u64,
    expiry_mark: Cell<bool>,
}

enum Phase {
    Params,
    Created(usize),
    Mounted,
    Failed,
}

struct FsContext {
    fstype: String,
    source: Option<String>,
    params: Vec<Param>,
    sb_flags: u32,
    phase: Phase,
}

/// A mount namespace's table.
pub struct MountTable<F: Filesystems> {
    fs: F,
    mounts: BTreeMap<MountId, Mount>,
    supers: Vec<Option<Super<F::Backend>>>,
    contexts: Vec<Option<FsContext>>,
    root: MountId,
    seq: u64,
}

impl<F: Filesystems> MountTable<F> {
    /// A table whose root mount is a new `fstype` filesystem, as the kernel
    /// mounts rootfs: no per-mount flags.
    pub fn new(fs: F, fstype: &str, source: Option<&str>, data: Option<&str>) -> Result<Self, i64> {
        let mut t = Self {
            fs,
            mounts: BTreeMap::new(),
            supers: Vec::new(),
            contexts: Vec::new(),
            root: 0,
            seq: 0,
        };
        if !t.fs.has_type(fstype) {
            return Err(-ENODEV);
        }
        let mut sb_flags = 0;
        let params = t.parse_data(fstype, data, &mut sb_flags)?;
        let sb = t.get_super(fstype, source, &params, sb_flags, false)?;
        let id = t.new_mount(sb, "/".into(), 0);
        t.mounts.get_mut(&id).unwrap().attached = true;
        t.root = id;
        Ok(t)
    }

    pub fn filesystems(&self) -> &F {
        &self.fs
    }

    pub fn filesystems_mut(&mut self) -> &mut F {
        &mut self.fs
    }

    /// The namespace root: where a process whose root was never changed has
    /// its `/`.
    pub fn root(&self) -> Loc {
        Loc {
            mnt: self.root,
            path: "/".into(),
        }
    }

    pub fn get(&self, id: MountId) -> Option<&Mount> {
        self.mounts.get(&id)
    }

    pub fn superblock(&self, id: MountId) -> Option<&Super<F::Backend>> {
        let m = self.mounts.get(&id)?;
        self.supers[m.sb].as_ref()
    }

    pub fn backend(&self, id: MountId) -> Option<&F::Backend> {
        self.superblock(id).map(|s| &s.backend)
    }

    pub fn backend_mut(&mut self, id: MountId) -> Option<&mut F::Backend> {
        let sb = self.mounts.get(&id)?.sb;
        self.supers[sb].as_mut().map(|s| &mut s.backend)
    }

    /// Whether writes at `loc` fail: the mount or its superblock is
    /// read-only.
    pub fn is_readonly(&self, loc: &Loc) -> bool {
        let m = &self.mounts[&loc.mnt];
        m.flags & MS_RDONLY != 0 || self.sb(m).flags & MS_RDONLY != 0
    }

    /// `EROFS` when [`Self::is_readonly`].
    pub fn check_write(&self, loc: &Loc) -> Result<(), i64> {
        if self.is_readonly(loc) {
            Err(-EROFS)
        } else {
            Ok(())
        }
    }

    // ---- path resolution ----

    /// Resolves `path` from `root` (absolute) or `cwd` (relative), crossing
    /// into the topmost mount at every mount point and out of a mount's
    /// root at `..`, as path_resolution(7) describes. `follow` follows a
    /// final symbolic link; a trailing slash always does and requires a
    /// directory, and so does a trailing slash on the target of a link
    /// that ends the path. The start is taken as is: a mount stacked on
    /// the root itself is entered by the first component below it, not
    /// by `/`.
    pub fn resolve(&self, root: &Loc, cwd: &Loc, path: &str, follow: bool) -> Result<Loc, i64> {
        if path.is_empty() {
            return Err(-ENOENT);
        }
        if path.len() >= PATH_MAX {
            return Err(-ENAMETOOLONG);
        }
        let mut must_dir = path.ends_with('/');
        let follow_last = follow || must_dir;
        let mut loc = if path.starts_with('/') {
            root.clone()
        } else {
            cwd.clone()
        };
        let mut todo: Vec<String> = Vec::new();
        push_components(&mut todo, path);
        let mut links = 0;
        let mut kind = NodeKind::Dir;
        while let Some(c) = todo.pop() {
            let last = todo.is_empty();
            match c.as_str() {
                "." => kind = NodeKind::Dir,
                ".." => {
                    loc = self.dotdot(root, loc);
                    kind = NodeKind::Dir;
                }
                name => {
                    if name.len() > NAME_MAX {
                        return Err(-ENAMETOOLONG);
                    }
                    let child = join(&loc.path, name);
                    match self.lookup(loc.mnt, &child)? {
                        NodeKind::Symlink(target) if !last || follow_last => {
                            links += 1;
                            if links > MAX_LINKS {
                                return Err(-ELOOP);
                            }
                            if target.is_empty() {
                                return Err(-ENOENT);
                            }
                            if target.starts_with('/') {
                                loc = root.clone();
                            }
                            // A target ending in "/" requires its last
                            // component to be a directory, like a trailing
                            // slash on the path itself. When components
                            // follow the target, their lookup already
                            // requires that component to be a directory.
                            if todo.is_empty() && target.ends_with('/') {
                                must_dir = true;
                            }
                            push_components(&mut todo, &target);
                            kind = NodeKind::Dir;
                        }
                        k => {
                            if !last && k != NodeKind::Dir {
                                return Err(-ENOTDIR);
                            }
                            loc = self.cross(Loc {
                                mnt: loc.mnt,
                                path: child,
                            });
                            kind = k;
                        }
                    }
                }
            }
        }
        if must_dir && kind != NodeKind::Dir {
            return Err(-ENOTDIR);
        }
        Ok(loc)
    }

    /// `..` from `loc`: out of mount roots to the mount point below, then
    /// up one directory, staying at the process root.
    fn dotdot(&self, root: &Loc, mut loc: Loc) -> Loc {
        loop {
            if loc == *root {
                return loc;
            }
            let m = &self.mounts[&loc.mnt];
            if loc.path == m.root {
                if m.parent == m.id {
                    return loc;
                }
                loc = Loc {
                    mnt: m.parent,
                    path: m.mountpoint.clone(),
                };
                continue;
            }
            loc.path = parent_of(&loc.path);
            return self.cross(loc);
        }
    }

    /// Steps into the topmost mount at `loc`.
    fn cross(&self, mut loc: Loc) -> Loc {
        while let Some(c) = self.child_at(loc.mnt, &loc.path) {
            let m = &self.mounts[&c];
            m.expiry_mark.set(false);
            loc = Loc {
                mnt: c,
                path: m.root.clone(),
            };
        }
        loc
    }

    fn lookup(&self, mnt: MountId, path: &str) -> Result<NodeKind, i64> {
        let m = &self.mounts[&mnt];
        self.fs.lookup(&self.sb(m).backend, path)
    }

    /// The path of `loc` as seen from `root`, or `None` when `loc` is not
    /// below it (another tree, or outside a changed root).
    pub fn path_of(&self, loc: &Loc, root: &Loc) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        let (mut mnt, mut path) = (loc.mnt, loc.path.clone());
        loop {
            if mnt == root.mnt && is_within(&path, &root.path) {
                parts.push(relative(&path, &root.path).to_owned());
                break;
            }
            let m = self.mounts.get(&mnt)?;
            parts.push(relative(&path, &m.root).to_owned());
            if m.parent == m.id {
                return None;
            }
            path = m.mountpoint.clone();
            mnt = m.parent;
        }
        let s: String = parts.iter().rev().map(String::as_str).collect();
        Some(if s.is_empty() { "/".into() } else { s })
    }

    // ---- mount(2) ----

    /// mount(2). The operation is chosen as the kernel does: `MS_REMOUNT`
    /// (with `MS_BIND`: per-mount flags only), then `MS_BIND`, then a
    /// propagation change, then `MS_MOVE`, then a new mount. The target is
    /// looked up before the permission check, as on Linux.
    pub fn mount(
        &mut self,
        who: &Caller,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u32,
        data: Option<&str>,
    ) -> Result<(), i64> {
        let mut flags = flags;
        if flags & MS_MGC_MSK == MS_MGC_VAL {
            flags &= !MS_MGC_MSK;
        }
        let target = self.resolve(&who.root, &who.cwd, target, true)?;
        if flags & MS_NOUSER != 0 {
            return Err(-EINVAL);
        }
        who.may_mount()?;
        if flags & (MS_REMOUNT | MS_BIND) == MS_REMOUNT | MS_BIND {
            self.reconfigure_mount(&target, flags)
        } else if flags & MS_REMOUNT != 0 {
            self.remount(&target, flags, data)
        } else if flags & MS_BIND != 0 {
            let source = self.source_loc(who, source)?;
            self.bind(&source, &target, flags & MS_REC != 0)
        } else if flags & PROPAGATION_FLAGS != 0 {
            // The kernel drops the per-mount bits before it checks that
            // exactly one propagation type is asked for.
            let rest = flags
                & !(MOUNT_FLAGS & !MS_RDONLY
                    | MS_STRICTATIME
                    | MS_ACTIVE
                    | MS_BORN
                    | MS_KERNMOUNT
                    | MS_NOREMOTELOCK);
            self.change_type(&target, rest)
        } else if flags & MS_MOVE != 0 {
            let source = self.source_loc(who, source)?;
            self.move_tree(&source, &target)
        } else {
            let fstype = fstype.ok_or(-EINVAL)?;
            self.new_mount_at(&target, fstype, source, flags, data)
        }
    }

    fn source_loc(&self, who: &Caller, source: Option<&str>) -> Result<Loc, i64> {
        match source {
            Some(s) if !s.is_empty() => self.resolve(&who.root, &who.cwd, s, true),
            _ => Err(-EINVAL),
        }
    }

    fn new_mount_at(
        &mut self,
        target: &Loc,
        fstype: &str,
        source: Option<&str>,
        flags: u32,
        data: Option<&str>,
    ) -> Result<(), i64> {
        if !self.fs.has_type(fstype) {
            return Err(-ENODEV);
        }
        let mut sb_flags = flags & SB_FLAGS;
        let params = self.parse_data(fstype, data, &mut sb_flags)?;
        let sb = self.get_super(fstype, source, &params, sb_flags, false)?;
        let id = self.new_mount(sb, "/".into(), mount_flags_from(flags, None));
        // Mounting a superblock again on its own root fails (sysfs twice
        // on one directory).
        let top = &self.mounts[&target.mnt];
        if top.sb == sb && top.root == target.path {
            self.free_tree(id);
            return Err(-EBUSY);
        }
        if let Err(e) = self.graft(id, target) {
            self.free_tree(id);
            return Err(e);
        }
        Ok(())
    }

    fn reconfigure_mount(&mut self, target: &Loc, flags: u32) -> Result<(), i64> {
        self.check_mount_root(target)?;
        let m = self.mounts.get_mut(&target.mnt).unwrap();
        m.flags = mount_flags_from(flags, Some(m.flags));
        Ok(())
    }

    fn remount(&mut self, target: &Loc, flags: u32, data: Option<&str>) -> Result<(), i64> {
        self.check_mount_root(target)?;
        let sb = self.mounts[&target.mnt].sb;
        let old = self.supers[sb].as_ref().unwrap();
        let fstype = old.fstype.clone();
        let mut sb_flags = old.flags & !SB_REMOUNT_FLAGS | flags & SB_REMOUNT_FLAGS;
        let params = self.parse_data(&fstype, data, &mut sb_flags)?;
        let s = self.supers[sb].as_mut().unwrap();
        self.fs.reconfigure(&mut s.backend, &params, sb_flags)?;
        s.flags = sb_flags;
        let m = self.mounts.get_mut(&target.mnt).unwrap();
        m.flags = mount_flags_from(flags, Some(m.flags));
        Ok(())
    }

    fn bind(&mut self, source: &Loc, target: &Loc, recursive: bool) -> Result<(), i64> {
        let src = &self.mounts[&source.mnt];
        if src.unbindable || !src.attached {
            return Err(-EINVAL);
        }
        let tree = self.clone_tree(source.mnt, &source.path, recursive, false);
        if let Err(e) = self.graft(tree, target) {
            self.free_tree(tree);
            return Err(e);
        }
        Ok(())
    }

    /// Attaches a new tree at `target`, which must be of the same kind
    /// (directory or not) as the tree's root.
    fn graft(&mut self, tree: MountId, target: &Loc) -> Result<(), i64> {
        let m = &self.mounts[&tree];
        let src_dir = self.lookup(tree, &m.root)? == NodeKind::Dir;
        let dst_dir = self.lookup(target.mnt, &target.path)? == NodeKind::Dir;
        if src_dir != dst_dir {
            return Err(-ENOTDIR);
        }
        self.attach(tree, target);
        Ok(())
    }

    /// `MS_MOVE`, and `move_mount` of an attached or detached tree.
    fn move_tree(&mut self, source: &Loc, target: &Loc) -> Result<(), i64> {
        self.check_mount_root(source)?;
        let m = &self.mounts[&source.mnt];
        if source.mnt == self.root {
            return Err(-EINVAL);
        }
        if m.attached && m.parent != m.id && self.mounts[&m.parent].group.is_some() {
            return Err(-EINVAL);
        }
        if self.is_in_tree(target.mnt, source.mnt) {
            return Err(-ELOOP);
        }
        if !m.attached && !self.mounts[&target.mnt].attached {
            return Err(-EINVAL);
        }
        if self.mounts[&target.mnt].group.is_some()
            && self
                .subtree(source.mnt)
                .iter()
                .any(|i| self.mounts[i].unbindable)
        {
            return Err(-EINVAL);
        }
        let src_dir = self.lookup(source.mnt, &source.path)? == NodeKind::Dir;
        let dst_dir = self.lookup(target.mnt, &target.path)? == NodeKind::Dir;
        if src_dir != dst_dir {
            return Err(-EINVAL);
        }
        let m = self.mounts.get_mut(&source.mnt).unwrap();
        m.parent = m.id;
        self.attach(source.mnt, target);
        Ok(())
    }

    /// `MS_SHARED`, `MS_SLAVE`, `MS_PRIVATE` or `MS_UNBINDABLE`, optionally
    /// with `MS_REC`.
    fn change_type(&mut self, target: &Loc, flags: u32) -> Result<(), i64> {
        self.check_mount_root(target)?;
        let ty = flags & !(MS_REC | MS_SILENT);
        if !ty.is_power_of_two() || ty & PROPAGATION_FLAGS == 0 {
            return Err(-EINVAL);
        }
        let list = if flags & MS_REC != 0 {
            self.subtree(target.mnt)
        } else {
            vec![target.mnt]
        };
        for id in list {
            self.set_propagation(id, ty);
        }
        Ok(())
    }

    fn check_mount_root(&self, loc: &Loc) -> Result<(), i64> {
        if self.mounts[&loc.mnt].root == loc.path {
            Ok(())
        } else {
            Err(-EINVAL)
        }
    }

    // ---- umount2 ----

    /// umount2(2). `in_use` says whether a mount still has open files or
    /// working directories in it; such a mount fails with `EBUSY` unless
    /// `MNT_DETACH` is given. `MNT_EXPIRE` needs an idle mount for the
    /// first mark too: a busy attempt fails with `EBUSY` and does not set
    /// the mark, an idle attempt sets it and fails with `EAGAIN`, and a
    /// second idle attempt unmounts, as `do_umount()` in `fs/namespace.c`
    /// and umount2(2) require. `MNT_FORCE` is accepted and changes
    /// nothing: Linux does the same for filesystems with no
    /// forced-unmount hook, which is every filesystem Anzu provides. A
    /// lazily unmounted tree is gone from the table at once; the caller
    /// keeps whatever references its open files hold.
    pub fn umount(
        &mut self,
        who: &Caller,
        target: &str,
        flags: u32,
        in_use: &dyn Fn(MountId) -> bool,
    ) -> Result<(), i64> {
        if flags & !UMOUNT_FLAGS != 0 {
            return Err(-EINVAL);
        }
        // Any lookup through a mount clears its expiry mark, this one
        // included; umount itself must not count as a use (Linux drops its
        // reference with mntput_no_expire in fs/namespace.c), so the marks
        // are read from before the lookup.
        let marked: BTreeSet<MountId> = if flags & MNT_EXPIRE != 0 {
            self.mounts
                .values()
                .filter(|m| m.expiry_mark.get())
                .map(|m| m.id)
                .collect()
        } else {
            BTreeSet::new()
        };
        let loc = self.resolve(&who.root, &who.cwd, target, flags & UMOUNT_NOFOLLOW == 0)?;
        who.may_mount()?;
        self.check_mount_root(&loc)?;
        let id = loc.mnt;
        let m = &self.mounts[&id];
        if !m.attached || id == self.root {
            return Err(-EINVAL);
        }
        if flags & MNT_EXPIRE != 0 {
            if id == who.root.mnt || flags & (MNT_FORCE | MNT_DETACH) != 0 {
                return Err(-EINVAL);
            }
            // do_umount() in fs/namespace.c checks for child mounts and
            // extra references (open files, working directories) and
            // returns EBUSY before it sets the expiry mark, so a busy
            // attempt leaves the mount unmarked.
            if !self.children(id).is_empty() || in_use(id) {
                return Err(-EBUSY);
            }
            if !marked.contains(&id) {
                m.expiry_mark.set(true);
                return Err(-EAGAIN);
            }
        }
        if flags & MNT_DETACH != 0 {
            let set = self.umount_set(self.subtree(id));
            self.remove(set);
            return Ok(());
        }
        if !self.children(id).is_empty() || in_use(id) || id == who.root.mnt {
            return Err(-EBUSY);
        }
        let set = self.umount_set(vec![id]);
        if set.iter().any(|&i| in_use(i)) {
            return Err(-EBUSY);
        }
        self.remove(set);
        Ok(())
    }

    /// The mounts an unmount of `start` removes: `start` and the copies
    /// propagation made of them in the parents' peers and slaves, where
    /// such a copy has no other mounts on it. Mounts tucked onto a removed
    /// copy's root stay.
    fn umount_set(&self, start: Vec<MountId>) -> BTreeSet<MountId> {
        let mut set: BTreeSet<MountId> = start.into_iter().collect();
        loop {
            let mut grown = false;
            for id in set.clone() {
                let m = &self.mounts[&id];
                if m.parent == id {
                    continue;
                }
                for p in self.propagation_targets(m.parent) {
                    let Some(c) = self.child_at(p, &m.mountpoint) else {
                        continue;
                    };
                    if set.contains(&c) {
                        continue;
                    }
                    let croot = &self.mounts[&c].root;
                    let free = self
                        .children(c)
                        .iter()
                        .all(|k| set.contains(k) || self.mounts[k].mountpoint == *croot);
                    if free {
                        set.insert(c);
                        grown = true;
                    }
                }
            }
            if !grown {
                return set;
            }
        }
    }

    fn remove(&mut self, set: BTreeSet<MountId>) {
        for &id in &set {
            // A mount tucked onto this one's root returns to where this one
            // sat.
            let (parent, mp) = {
                let m = &self.mounts[&id];
                (m.parent, m.mountpoint.clone())
            };
            for k in self.children(id) {
                if !set.contains(&k) {
                    let km = self.mounts.get_mut(&k).unwrap();
                    km.parent = parent;
                    km.mountpoint = mp.clone();
                }
            }
        }
        for &id in &set {
            self.leave_group(id);
        }
        for id in set {
            self.free(id);
        }
    }

    // ---- new mount API ----

    /// fsopen(2): a filesystem context for `fstype`.
    pub fn fsopen(&mut self, who: &Caller, fstype: &str, flags: u32) -> Result<FsContextId, i64> {
        who.may_mount()?;
        if flags & !FSOPEN_CLOEXEC != 0 {
            return Err(-EINVAL);
        }
        if !self.fs.has_type(fstype) {
            return Err(-ENODEV);
        }
        let ctx = FsContext {
            fstype: fstype.into(),
            source: None,
            params: Vec::new(),
            sb_flags: 0,
            phase: Phase::Params,
        };
        let slot = self.contexts.iter().position(Option::is_none);
        Ok(match slot {
            Some(i) => {
                self.contexts[i] = Some(ctx);
                i
            }
            None => {
                self.contexts.push(Some(ctx));
                self.contexts.len() - 1
            }
        })
    }

    /// fsconfig(2). `FSCONFIG_SET_BINARY`, `_PATH`, `_PATH_EMPTY` and
    /// `_FD` fail with `EINVAL`: no filesystem Anzu mounts takes such a
    /// value. `FSCONFIG_CMD_RECONFIGURE` needs a context from fspick(2),
    /// which is not provided, so it fails with `EBUSY` as on an fsopen
    /// context.
    pub fn fsconfig(
        &mut self,
        ctx: FsContextId,
        cmd: u32,
        key: Option<&str>,
        value: Option<&str>,
    ) -> Result<(), i64> {
        match cmd {
            FSCONFIG_SET_FLAG if key.is_none() || value.is_some() => return Err(-EINVAL),
            FSCONFIG_SET_STRING if key.is_none() || value.is_none() => return Err(-EINVAL),
            FSCONFIG_SET_FLAG | FSCONFIG_SET_STRING => {}
            FSCONFIG_SET_BINARY | FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY | FSCONFIG_SET_FD => {
                return Err(-EINVAL);
            }
            FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL | FSCONFIG_CMD_RECONFIGURE
                if key.is_some() || value.is_some() =>
            {
                return Err(-EINVAL);
            }
            FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL | FSCONFIG_CMD_RECONFIGURE => {}
            _ => return Err(-EOPNOTSUPP),
        }
        let c = self.context(ctx)?;
        let fstype = c.fstype.clone();
        if cmd == FSCONFIG_CMD_RECONFIGURE || !matches!(c.phase, Phase::Params) {
            return Err(-EBUSY);
        }
        if cmd == FSCONFIG_CMD_CREATE || cmd == FSCONFIG_CMD_CREATE_EXCL {
            let (source, params, sb_flags) = (c.source.clone(), c.params.clone(), c.sb_flags);
            let r = self.get_super(
                &fstype,
                source.as_deref(),
                &params,
                sb_flags,
                cmd == FSCONFIG_CMD_CREATE_EXCL,
            );
            let c = self.contexts[ctx].as_mut().unwrap();
            return match r {
                Ok(sb) => {
                    c.phase = Phase::Created(sb);
                    Ok(())
                }
                Err(e) => {
                    c.phase = Phase::Failed;
                    Err(e)
                }
            };
        }
        let key = key.unwrap();
        if key == "source" {
            let value = value.ok_or(-EINVAL)?;
            let c = self.contexts[ctx].as_mut().unwrap();
            if c.source.is_some() {
                return Err(-EINVAL);
            }
            c.source = Some(value.into());
            return Ok(());
        }
        let c = self.contexts[ctx].as_mut().unwrap();
        if let Some((set, clear)) = sb_flag_param(key) {
            c.sb_flags = c.sb_flags & !clear | set;
            return Ok(());
        }
        let param = Param {
            key: key.into(),
            value: value.map(Into::into),
        };
        self.fs.check_param(&fstype, &param)?;
        self.contexts[ctx].as_mut().unwrap().params.push(param);
        Ok(())
    }

    /// Closes a filesystem context, releasing a superblock it created but
    /// never mounted.
    pub fn close_fs_context(&mut self, ctx: FsContextId) {
        if let Some(Some(c)) = self.contexts.get_mut(ctx).map(Option::take)
            && let Phase::Created(sb) = c.phase
        {
            self.put_super(sb);
        }
    }

    fn context(&self, ctx: FsContextId) -> Result<&FsContext, i64> {
        self.contexts
            .get(ctx)
            .and_then(Option::as_ref)
            .ok_or(-EINVAL)
    }

    /// fsmount(2): a detached mount of the context's superblock, with
    /// `MOUNT_ATTR_*` flags. Its id is what the returned descriptor refers
    /// to; [`Self::close_detached`] drops it if it is never attached.
    pub fn fsmount(
        &mut self,
        who: &Caller,
        ctx: FsContextId,
        flags: u32,
        attr_flags: u32,
    ) -> Result<MountId, i64> {
        who.may_mount()?;
        if flags & !FSMOUNT_CLOEXEC != 0 || attr_flags & !FSMOUNT_ATTRS != 0 {
            return Err(-EINVAL);
        }
        let atime = attr_flags & MOUNT_ATTR__ATIME;
        if atime != MOUNT_ATTR_RELATIME
            && atime != MOUNT_ATTR_NOATIME
            && atime != MOUNT_ATTR_STRICTATIME
        {
            return Err(-EINVAL);
        }
        let c = self.context(ctx)?;
        let sb = match c.phase {
            Phase::Created(sb) => sb,
            Phase::Mounted => return Err(-EBUSY),
            Phase::Params | Phase::Failed => return Err(-EINVAL),
        };
        self.contexts[ctx].as_mut().unwrap().phase = Phase::Mounted;
        // The context's superblock reference passes to the mount.
        Ok(self.new_mount(sb, "/".into(), attr_to_ms(attr_flags)))
    }

    /// open_tree(2) on `path`. Without `OPEN_TREE_CLONE` the result is the
    /// path itself; with it, a detached copy of the mount there (and of
    /// the mounts below it with `AT_RECURSIVE`).
    pub fn open_tree(&mut self, who: &Caller, path: &str, flags: u32) -> Result<Loc, i64> {
        let valid = OPEN_TREE_CLONE
            | OPEN_TREE_CLOEXEC
            | AT_EMPTY_PATH
            | AT_NO_AUTOMOUNT
            | AT_RECURSIVE
            | AT_SYMLINK_NOFOLLOW;
        if flags & !valid != 0 || flags & (AT_RECURSIVE | OPEN_TREE_CLONE) == AT_RECURSIVE {
            return Err(-EINVAL);
        }
        if flags & OPEN_TREE_CLONE != 0 {
            who.may_mount()?;
        }
        let loc = self.resolve_at(who, path, flags)?;
        if flags & OPEN_TREE_CLONE == 0 {
            return Ok(loc);
        }
        let m = &self.mounts[&loc.mnt];
        if m.unbindable || !m.attached {
            return Err(-EINVAL);
        }
        let tree = self.clone_tree(loc.mnt, &loc.path, flags & AT_RECURSIVE != 0, false);
        Ok(Loc {
            mnt: tree,
            path: self.mounts[&tree].root.clone(),
        })
    }

    /// move_mount(2) from a resolved `from` (a mount root, attached or a
    /// detached tree) to a resolved `to`. The `MOVE_MOUNT_F_*`/`_T_*` path
    /// flags are the caller's when it resolves the two paths.
    /// `MOVE_MOUNT_SET_GROUP` and `MOVE_MOUNT_BENEATH` are not provided and
    /// fail with `EINVAL`.
    pub fn move_mount(
        &mut self,
        who: &Caller,
        from: &Loc,
        to: &Loc,
        flags: u32,
    ) -> Result<(), i64> {
        who.may_mount()?;
        if flags & !MOVE_MOUNT__MASK != 0
            || flags & (MOVE_MOUNT_SET_GROUP | MOVE_MOUNT_BENEATH) != 0
        {
            return Err(-EINVAL);
        }
        self.move_tree(from, to)
    }

    /// Drops a detached tree when the descriptor for it closes. Nothing
    /// happens once it is attached.
    pub fn close_detached(&mut self, id: MountId) {
        if let Some(m) = self.mounts.get(&id)
            && !m.attached
            && m.parent == id
        {
            let set = self.subtree(id).into_iter().collect();
            self.remove(set);
        }
    }

    /// mount_setattr(2). `size` is the caller's structure size; checking
    /// that bytes past the known structure are zero (`E2BIG`) is the
    /// caller's, as it holds them. `MOUNT_ATTR_IDMAP` fails with `EINVAL`:
    /// there are no user namespaces to map from.
    pub fn mount_setattr(
        &mut self,
        who: &Caller,
        path: &str,
        flags: u32,
        attr: &mount_attr,
        size: usize,
    ) -> Result<(), i64> {
        if flags & !SETATTR_PATH_FLAGS != 0 {
            return Err(-EINVAL);
        }
        if size > MOUNT_ATTR_SIZE_MAX {
            return Err(-E2BIG);
        }
        if size < MOUNT_ATTR_SIZE_VER0 as usize {
            return Err(-EINVAL);
        }
        who.may_mount()?;
        if attr.attr_set == 0 && attr.attr_clr == 0 && attr.propagation == 0 {
            return Ok(());
        }
        let prop = attr.propagation;
        if prop & !u64::from(PROPAGATION_FLAGS) != 0 || prop.count_ones() > 1 {
            return Err(-EINVAL);
        }
        let known = u64::from(FSMOUNT_ATTRS | MOUNT_ATTR_IDMAP);
        if (attr.attr_set | attr.attr_clr) & !known != 0 {
            return Err(-EINVAL);
        }
        let (set, clr) = (attr.attr_set as u32, attr.attr_clr as u32);
        if (set | clr) & MOUNT_ATTR_IDMAP != 0 {
            return Err(-EINVAL);
        }
        let mut clr_ms = attr_to_ms(clr & !MOUNT_ATTR__ATIME) & !MS_RELATIME;
        let mut set_ms = attr_to_ms(set & !MOUNT_ATTR__ATIME) & !MS_RELATIME;
        if (set | clr) & MOUNT_ATTR__ATIME != 0 {
            if clr & MOUNT_ATTR__ATIME != MOUNT_ATTR__ATIME {
                return Err(-EINVAL);
            }
            let atime = set & MOUNT_ATTR__ATIME;
            if atime != MOUNT_ATTR_RELATIME
                && atime != MOUNT_ATTR_NOATIME
                && atime != MOUNT_ATTR_STRICTATIME
            {
                return Err(-EINVAL);
            }
            clr_ms |= MS_NOATIME | MS_RELATIME;
            set_ms |= attr_to_ms(atime);
        }
        let loc = self.resolve_at(who, path, flags)?;
        self.check_mount_root(&loc)?;
        let list = if flags & AT_RECURSIVE != 0 {
            self.subtree(loc.mnt)
        } else {
            vec![loc.mnt]
        };
        for &id in &list {
            let m = self.mounts.get_mut(&id).unwrap();
            m.flags = m.flags & !clr_ms | set_ms;
        }
        if prop != 0 {
            for id in list {
                self.set_propagation(id, prop as u32);
            }
        }
        Ok(())
    }

    fn resolve_at(&self, who: &Caller, path: &str, flags: u32) -> Result<Loc, i64> {
        if path.is_empty() && flags & AT_EMPTY_PATH != 0 {
            return Ok(who.cwd.clone());
        }
        self.resolve(&who.root, &who.cwd, path, flags & AT_SYMLINK_NOFOLLOW == 0)
    }

    // ---- renderers ----

    /// `/proc/self/mountinfo` as seen from `root`, in creation order. Mounts
    /// not reachable from `root` are left out. The `propagate_from:N` field
    /// needs mount namespaces and never appears.
    pub fn mountinfo(&self, root: &Loc) -> String {
        let mut out = String::new();
        for m in self.visible() {
            let Some(path) = self.mount_path(m, root) else {
                continue;
            };
            let sb = self.sb(m);
            let _ = write!(out, "{} {} {}:{} ", m.id, m.parent, sb.dev.0, sb.dev.1);
            escape(&mut out, &m.root);
            out.push(' ');
            escape(&mut out, &path);
            out.push(' ');
            out.push_str(if m.flags & MS_RDONLY != 0 { "ro" } else { "rw" });
            push_mount_opts(&mut out, m.flags);
            if let Some(g) = m.group {
                let _ = write!(out, " shared:{g}");
            }
            if let Some(g) = m.master {
                let _ = write!(out, " master:{g}");
            }
            if m.unbindable {
                out.push_str(" unbindable");
            }
            out.push_str(" - ");
            escape(&mut out, &sb.fstype);
            out.push(' ');
            escape(&mut out, sb.source.as_deref().unwrap_or("none"));
            out.push(' ');
            out.push_str(if sb.flags & MS_RDONLY != 0 {
                "ro"
            } else {
                "rw"
            });
            push_sb_opts(&mut out, sb.flags);
            self.push_fs_opts(&mut out, sb);
            out.push('\n');
        }
        out
    }

    /// `/proc/mounts` (`/proc/self/mounts`) as seen from `root`: `ro` when
    /// the mount or the superblock is read-only.
    pub fn mounts(&self, root: &Loc) -> String {
        let mut out = String::new();
        for m in self.visible() {
            let Some(path) = self.mount_path(m, root) else {
                continue;
            };
            let sb = self.sb(m);
            escape(&mut out, sb.source.as_deref().unwrap_or("none"));
            out.push(' ');
            escape(&mut out, &path);
            out.push(' ');
            escape(&mut out, &sb.fstype);
            out.push(' ');
            let ro = (m.flags | sb.flags) & MS_RDONLY != 0;
            out.push_str(if ro { "ro" } else { "rw" });
            push_sb_opts(&mut out, sb.flags);
            push_mount_opts(&mut out, m.flags);
            self.push_fs_opts(&mut out, sb);
            out.push_str(" 0 0\n");
        }
        out
    }

    fn visible(&self) -> Vec<&Mount> {
        let mut v: Vec<&Mount> = self.mounts.values().filter(|m| m.attached).collect();
        v.sort_by_key(|m| m.seq);
        v
    }

    fn mount_path(&self, m: &Mount, root: &Loc) -> Option<String> {
        self.path_of(
            &Loc {
                mnt: m.id,
                path: m.root.clone(),
            },
            root,
        )
    }

    fn push_fs_opts(&self, out: &mut String, sb: &Super<F::Backend>) {
        let opts = self.fs.show_options(&sb.backend);
        if !opts.is_empty() {
            out.push(',');
            out.push_str(&opts);
        }
    }

    // ---- internals ----

    fn sb(&self, m: &Mount) -> &Super<F::Backend> {
        self.supers[m.sb].as_ref().unwrap()
    }

    fn parse_data(
        &self,
        fstype: &str,
        data: Option<&str>,
        sb_flags: &mut u32,
    ) -> Result<Vec<Param>, i64> {
        let mut params = Vec::new();
        for item in data.unwrap_or("").split(',').filter(|s| !s.is_empty()) {
            let (key, value) = match item.split_once('=') {
                Some((k, v)) => (k, Some(v.to_owned())),
                None => (item, None),
            };
            if let Some((set, clear)) = sb_flag_param(key) {
                *sb_flags = *sb_flags & !clear | set;
                continue;
            }
            let p = Param {
                key: key.into(),
                value,
            };
            self.fs.check_param(fstype, &p)?;
            params.push(p);
        }
        Ok(params)
    }

    /// A superblock for a new mount: the existing one of a single-instance
    /// type (`EBUSY` when `exclusive`), or a new one.
    fn get_super(
        &mut self,
        fstype: &str,
        source: Option<&str>,
        params: &[Param],
        sb_flags: u32,
        exclusive: bool,
    ) -> Result<usize, i64> {
        if self.fs.single_instance(fstype)
            && let Some(i) = self
                .supers
                .iter()
                .position(|s| s.as_ref().is_some_and(|s| s.fstype == fstype))
        {
            if exclusive {
                return Err(-EBUSY);
            }
            self.supers[i].as_mut().unwrap().refs += 1;
            return Ok(i);
        }
        let new = self.fs.create(fstype, source, params, sb_flags)?;
        let (dev, anon) = match new.dev {
            Some(d) => (d, false),
            None => {
                let minor = (1..)
                    .find(|n| {
                        !self
                            .supers
                            .iter()
                            .flatten()
                            .any(|s| s.anon && s.dev.1 == *n)
                    })
                    .unwrap();
                ((0, minor), true)
            }
        };
        let s = Super {
            fstype: fstype.into(),
            source: source.map(Into::into),
            flags: sb_flags,
            dev,
            backend: new.backend,
            anon,
            refs: 1,
        };
        Ok(match self.supers.iter().position(Option::is_none) {
            Some(i) => {
                self.supers[i] = Some(s);
                i
            }
            None => {
                self.supers.push(Some(s));
                self.supers.len() - 1
            }
        })
    }

    fn put_super(&mut self, sb: usize) {
        let s = self.supers[sb].as_mut().unwrap();
        s.refs -= 1;
        if s.refs == 0 {
            self.supers[sb] = None;
        }
    }

    /// A new detached mount of `sb`, taking over a superblock reference the
    /// caller holds.
    fn new_mount(&mut self, sb: usize, root: String, flags: u32) -> MountId {
        let id = (1..).find(|i| !self.mounts.contains_key(i)).unwrap();
        self.seq += 1;
        self.mounts.insert(
            id,
            Mount {
                id,
                parent: id,
                mountpoint: "/".into(),
                root,
                sb,
                flags,
                group: None,
                master: None,
                unbindable: false,
                attached: false,
                seq: self.seq,
                slave_since: 0,
                expiry_mark: Cell::new(false),
            },
        );
        id
    }

    fn free(&mut self, id: MountId) {
        if let Some(m) = self.mounts.remove(&id) {
            self.put_super(m.sb);
        }
    }

    /// Drops a tree that was never attached, after a failed graft.
    fn free_tree(&mut self, id: MountId) {
        for i in self.subtree(id) {
            self.leave_group(i);
            self.free(i);
        }
    }

    fn alloc_group(&self) -> GroupId {
        (1..)
            .find(|g| {
                !self
                    .mounts
                    .values()
                    .any(|m| m.group == Some(*g) || m.master == Some(*g))
            })
            .unwrap()
    }

    fn children(&self, id: MountId) -> Vec<MountId> {
        let mut v: Vec<&Mount> = self
            .mounts
            .values()
            .filter(|m| m.parent == id && m.id != id)
            .collect();
        v.sort_by_key(|m| m.seq);
        v.into_iter().map(|m| m.id).collect()
    }

    fn child_at(&self, parent: MountId, path: &str) -> Option<MountId> {
        self.mounts
            .values()
            .find(|m| m.parent == parent && m.id != parent && m.mountpoint == path)
            .map(|m| m.id)
    }

    /// `id` and every mount below it, depth first, children in the order
    /// they were made.
    fn subtree(&self, id: MountId) -> Vec<MountId> {
        let mut out = Vec::new();
        let mut todo = vec![id];
        while let Some(i) = todo.pop() {
            out.push(i);
            todo.extend(self.children(i).into_iter().rev());
        }
        out
    }

    /// Whether `id` is `top` or below it.
    fn is_in_tree(&self, mut id: MountId, top: MountId) -> bool {
        loop {
            if id == top {
                return true;
            }
            let m = &self.mounts[&id];
            if m.parent == id {
                return false;
            }
            id = m.parent;
        }
    }

    /// Copies the mount at `src` rooted at `root` (and, `recursive`, the
    /// bindable mounts below `root`) into a new detached tree. A bind copy
    /// joins a shared source's peer group and a slave source's master; a
    /// `slave` copy (propagation into a slave) receives from the source.
    fn clone_tree(&mut self, src: MountId, root: &str, recursive: bool, slave: bool) -> MountId {
        let top = self.clone_one(src, root.into(), slave);
        if recursive {
            self.clone_children(src, root, top, slave);
        }
        top
    }

    fn clone_children(&mut self, src: MountId, root: &str, dst: MountId, slave: bool) {
        for c in self.children(src) {
            let m = &self.mounts[&c];
            if m.unbindable || !is_within(&m.mountpoint, root) {
                continue;
            }
            let (mp, croot) = (m.mountpoint.clone(), m.root.clone());
            let cc = self.clone_one(c, croot.clone(), slave);
            let n = self.mounts.get_mut(&cc).unwrap();
            n.parent = dst;
            n.mountpoint = mp;
            self.clone_children(c, &croot, cc, slave);
        }
    }

    fn clone_one(&mut self, src: MountId, root: String, slave: bool) -> MountId {
        let (sb, flags, group, master) = {
            let m = &self.mounts[&src];
            (m.sb, m.flags, m.group, m.master)
        };
        self.supers[sb].as_mut().unwrap().refs += 1;
        let id = self.new_mount(sb, root, flags);
        let n = self.mounts.get_mut(&id).unwrap();
        if slave {
            n.master = group.or(master);
            n.slave_since = n.seq;
        } else {
            n.group = group;
            n.master = master;
        }
        id
    }

    fn set_attached(&mut self, tree: MountId, attached: bool) {
        for i in self.subtree(tree) {
            self.mounts.get_mut(&i).unwrap().attached = attached;
        }
    }

    /// Gives every mount of `tree` without a peer group a new one.
    fn invent_groups(&mut self, tree: MountId) {
        for i in self.subtree(tree) {
            if self.mounts[&i].group.is_none() {
                let g = self.alloc_group();
                self.mounts.get_mut(&i).unwrap().group = Some(g);
            }
        }
    }

    /// Links `tree` at `dest` and propagates it. Under a shared parent the
    /// tree becomes shared, and every peer and slave of the parent that can
    /// see `dest` gets a copy.
    fn attach(&mut self, tree: MountId, dest: &Loc) {
        let target_attached = self.mounts[&dest.mnt].attached;
        let shared = self.mounts[&dest.mnt].group;
        if shared.is_some() {
            self.invent_groups(tree);
        }
        let m = self.mounts.get_mut(&tree).unwrap();
        m.parent = dest.mnt;
        m.mountpoint = dest.path.clone();
        self.set_attached(tree, target_attached);
        if let Some(g) = shared
            && target_attached
        {
            self.propagate(g, tree, dest);
        }
    }

    /// Propagates a mount of `tree` at `dest` (in peer group `group`) to
    /// the group's other members and its slaves, and on from slaves that
    /// are shared to their own peers and slaves.
    fn propagate(&mut self, group: GroupId, tree: MountId, dest: &Loc) {
        let mut skip: BTreeSet<MountId> = self.subtree(tree).into_iter().collect();
        let mut done = BTreeSet::new();
        let mut queue = VecDeque::from([(group, tree, dest.mnt)]);
        while let Some((g, src, at)) = queue.pop_front() {
            if !done.insert(g) {
                continue;
            }
            let src_root = self.mounts[&src].root.clone();
            let peers = self.members(|m| m.group == Some(g) && m.id != at, &skip);
            for p in peers {
                if !is_within(&dest.path, &self.mounts[&p].root) {
                    continue;
                }
                let c = self.clone_tree(src, &src_root, true, false);
                self.place(c, p, &dest.path);
                skip.extend(self.subtree(c));
            }
            let mut slaves = self.members(|m| m.master == Some(g), &skip);
            slaves.sort_by_key(|s| std::cmp::Reverse(self.mounts[s].slave_since));
            for s in slaves {
                if !is_within(&dest.path, &self.mounts[&s].root) {
                    continue;
                }
                let c = self.clone_tree(src, &src_root, true, true);
                let sg = self.mounts[&s].group;
                if sg.is_some() {
                    self.invent_groups(c);
                }
                self.place(c, s, &dest.path);
                skip.extend(self.subtree(c));
                if let Some(h) = sg {
                    queue.push_back((h, c, s));
                }
            }
        }
    }

    fn members(&self, pick: impl Fn(&Mount) -> bool, skip: &BTreeSet<MountId>) -> Vec<MountId> {
        let mut v: Vec<&Mount> = self
            .mounts
            .values()
            .filter(|m| m.attached && !skip.contains(&m.id) && pick(m))
            .collect();
        v.sort_by_key(|m| m.seq);
        v.into_iter().map(|m| m.id).collect()
    }

    /// Links a propagated copy at `path` in `parent`. A mount already there
    /// is tucked onto the copy's root, so it stays the one on top.
    fn place(&mut self, copy: MountId, parent: MountId, path: &str) {
        let existing = self.child_at(parent, path);
        let m = self.mounts.get_mut(&copy).unwrap();
        m.parent = parent;
        m.mountpoint = path.into();
        let root = m.root.clone();
        self.set_attached(copy, true);
        if let Some(q) = existing {
            let qm = self.mounts.get_mut(&q).unwrap();
            qm.parent = copy;
            qm.mountpoint = root;
        }
    }

    /// Every attached mount that receives propagation from `id`'s peer
    /// group: its peers, the group's slaves, and on through shared slaves.
    fn propagation_targets(&self, id: MountId) -> Vec<MountId> {
        let mut out = Vec::new();
        let Some(g) = self.mounts[&id].group else {
            return out;
        };
        let none = BTreeSet::new();
        let mut done = BTreeSet::new();
        let mut queue = VecDeque::from([g]);
        while let Some(g) = queue.pop_front() {
            if !done.insert(g) {
                continue;
            }
            out.extend(self.members(|m| m.group == Some(g) && m.id != id, &none));
            for s in self.members(|m| m.master == Some(g), &none) {
                out.push(s);
                if let Some(h) = self.mounts[&s].group {
                    queue.push_back(h);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Takes `id` out of its peer group. When the group empties, its slaves
    /// receive from `id`'s own master instead, or from nothing.
    fn leave_group(&mut self, id: MountId) {
        let m = self.mounts.get_mut(&id).unwrap();
        let Some(g) = m.group.take() else {
            return;
        };
        let inherit = m.master;
        if !self.mounts.values().any(|o| o.group == Some(g)) {
            for o in self.mounts.values_mut() {
                if o.master == Some(g) {
                    o.master = inherit;
                }
            }
        }
    }

    fn set_propagation(&mut self, id: MountId, ty: u32) {
        match ty {
            MS_SHARED => {
                if self.mounts[&id].group.is_none() {
                    let g = self.alloc_group();
                    self.mounts.get_mut(&id).unwrap().group = Some(g);
                }
                self.mounts.get_mut(&id).unwrap().unbindable = false;
            }
            MS_SLAVE => {
                let Some(g) = self.mounts[&id].group else {
                    return;
                };
                let peers = self
                    .mounts
                    .values()
                    .any(|o| o.group == Some(g) && o.id != id);
                if peers {
                    self.seq += 1;
                    let m = self.mounts.get_mut(&id).unwrap();
                    m.group = None;
                    m.master = Some(g);
                    m.slave_since = self.seq;
                } else {
                    self.leave_group(id);
                }
            }
            _ => {
                self.leave_group(id);
                let m = self.mounts.get_mut(&id).unwrap();
                m.master = None;
                m.unbindable = ty == MS_UNBINDABLE;
            }
        }
    }
}

/// Per-mount flags from mount(2) flags: relatime unless `MS_NOATIME` or
/// `MS_STRICTATIME`; on a remount (`old` given) with no atime flag the old
/// atime setting stays.
fn mount_flags_from(flags: u32, old: Option<u32>) -> u32 {
    let mut f = flags & (MOUNT_FLAGS & !MS_RELATIME);
    if flags & MS_NOATIME == 0 {
        f |= MS_RELATIME;
    }
    if flags & MS_STRICTATIME != 0 {
        f &= !(MS_RELATIME | MS_NOATIME);
    }
    if let Some(old) = old
        && flags & (ATIME_FLAGS | MS_STRICTATIME) == 0
    {
        f = f & !ATIME_FLAGS | old & ATIME_FLAGS;
    }
    f
}

fn attr_to_ms(attr: u32) -> u32 {
    let mut f = 0;
    for (a, m) in [
        (MOUNT_ATTR_RDONLY, MS_RDONLY),
        (MOUNT_ATTR_NOSUID, MS_NOSUID),
        (MOUNT_ATTR_NODEV, MS_NODEV),
        (MOUNT_ATTR_NOEXEC, MS_NOEXEC),
        (MOUNT_ATTR_NODIRATIME, MS_NODIRATIME),
        (MOUNT_ATTR_NOSYMFOLLOW, MS_NOSYMFOLLOW),
    ] {
        if attr & a != 0 {
            f |= m;
        }
    }
    match attr & MOUNT_ATTR__ATIME {
        MOUNT_ATTR_NOATIME => f | MS_NOATIME,
        MOUNT_ATTR_RELATIME => f | MS_RELATIME,
        _ => f,
    }
}

/// The generic superblock flag keys a filesystem context takes:
/// `(set, clear)`.
fn sb_flag_param(key: &str) -> Option<(u32, u32)> {
    Some(match key {
        "ro" => (MS_RDONLY, 0),
        "rw" => (0, MS_RDONLY),
        "sync" => (MS_SYNCHRONOUS, 0),
        "async" => (0, MS_SYNCHRONOUS),
        "dirsync" => (MS_DIRSYNC, 0),
        "lazytime" => (MS_LAZYTIME, 0),
        "nolazytime" => (0, MS_LAZYTIME),
        // Mandatory locking is gone from Linux; the keys are accepted.
        "mand" | "nomand" => (0, 0),
        _ => return None,
    })
}

fn push_mount_opts(out: &mut String, flags: u32) {
    for (f, s) in [
        (MS_NOSUID, ",nosuid"),
        (MS_NODEV, ",nodev"),
        (MS_NOEXEC, ",noexec"),
        (MS_NOATIME, ",noatime"),
        (MS_NODIRATIME, ",nodiratime"),
        (MS_RELATIME, ",relatime"),
        (MS_NOSYMFOLLOW, ",nosymfollow"),
    ] {
        if flags & f != 0 {
            out.push_str(s);
        }
    }
}

fn push_sb_opts(out: &mut String, flags: u32) {
    for (f, s) in [
        (MS_SYNCHRONOUS, ",sync"),
        (MS_DIRSYNC, ",dirsync"),
        (MS_LAZYTIME, ",lazytime"),
    ] {
        if flags & f != 0 {
            out.push_str(s);
        }
    }
}

/// proc(5)'s escaping of space, tab, newline and backslash as `\ooo`.
fn escape(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            ' ' | '\t' | '\n' | '\\' => {
                let _ = write!(out, "\\{:03o}", c as u32);
            }
            c => out.push(c),
        }
    }
}

fn push_components(todo: &mut Vec<String>, path: &str) {
    for c in path.split('/').filter(|c| !c.is_empty()).rev() {
        todo.push(c.to_owned());
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => path[..i].into(),
    }
}

/// Whether `path` is `dir` or below it.
fn is_within(path: &str, dir: &str) -> bool {
    dir == "/"
        || path == dir
        || path.starts_with(dir) && path.as_bytes().get(dir.len()) == Some(&b'/')
}

/// `path` below `dir`, as `""` or `/a/b`.
fn relative<'a>(path: &'a str, dir: &str) -> &'a str {
    if dir == "/" {
        if path == "/" { "" } else { path }
    } else {
        &path[dir.len()..]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anzu_abi::uapi::MOVE_MOUNT_F_EMPTY_PATH;

    /// A filesystem stand-in: a set of paths, and the parameters it was
    /// given, shown back as its options.
    struct Fake;

    struct Sb {
        nodes: BTreeMap<String, NodeKind>,
        opts: Vec<Param>,
    }

    const TYPES: &[&str] = &[
        "rootfs",
        "tmpfs",
        "devpts",
        "proc",
        "sysfs",
        "selinuxfs",
        "ext4",
        "tracefs",
        "binder",
        "configfs",
        "bpf",
        "pstore",
        "fuse",
    ];

    impl Filesystems for Fake {
        type Backend = Sb;

        fn has_type(&self, fstype: &str) -> bool {
            TYPES.contains(&fstype)
        }

        fn single_instance(&self, fstype: &str) -> bool {
            matches!(fstype, "sysfs" | "selinuxfs")
        }

        fn check_param(&self, fstype: &str, p: &Param) -> Result<(), i64> {
            let v = p.value.as_deref();
            let ok = match (fstype, p.key.as_str()) {
                ("tmpfs", "size") => v.is_some_and(|v| {
                    let n = v.trim_end_matches(['k', 'm', 'g']);
                    !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
                }),
                ("tmpfs", "mode" | "uid" | "gid" | "nr_inodes") => v.is_some(),
                ("proc", "hidepid" | "gid") | ("tracefs", "gid") | ("binder", "stats") => {
                    v.is_some()
                }
                ("ext4", "barrier") => v.is_some(),
                ("ext4", "discard") => v.is_none(),
                _ => false,
            };
            if ok { Ok(()) } else { Err(-EINVAL) }
        }

        fn create(
            &mut self,
            _fstype: &str,
            source: Option<&str>,
            params: &[Param],
            _sb_flags: u32,
        ) -> Result<NewSuper<Sb>, i64> {
            let dev = source
                .and_then(|s| s.strip_prefix("/dev/block/dm-"))
                .and_then(|n| n.parse().ok())
                .map(|n| (253, n));
            Ok(NewSuper {
                backend: Sb {
                    nodes: BTreeMap::from([("/".to_owned(), NodeKind::Dir)]),
                    opts: params.to_vec(),
                },
                dev,
            })
        }

        fn reconfigure(&mut self, sb: &mut Sb, params: &[Param], _: u32) -> Result<(), i64> {
            for p in params {
                match sb.opts.iter_mut().find(|o| o.key == p.key) {
                    Some(o) => o.value = p.value.clone(),
                    None => sb.opts.push(p.clone()),
                }
            }
            Ok(())
        }

        fn show_options(&self, sb: &Sb) -> String {
            let v: Vec<String> = sb
                .opts
                .iter()
                .map(|p| match &p.value {
                    Some(v) => format!("{}={v}", p.key),
                    None => p.key.clone(),
                })
                .collect();
            v.join(",")
        }

        fn lookup(&self, sb: &Sb, path: &str) -> Result<NodeKind, i64> {
            sb.nodes.get(path).cloned().ok_or(-ENOENT)
        }
    }

    struct Env {
        t: MountTable<Fake>,
        creds: Creds,
        root: Loc,
        cwd: Loc,
    }

    macro_rules! who {
        ($e:expr) => {
            &Caller {
                creds: &$e.creds,
                root: $e.root.clone(),
                cwd: $e.cwd.clone(),
            }
        };
    }

    impl Env {
        fn new() -> Self {
            let t = MountTable::new(Fake, "rootfs", Some("rootfs"), None).unwrap();
            let root = t.root();
            Self {
                t,
                creds: Creds::new(0, 0),
                cwd: root.clone(),
                root,
            }
        }

        fn node(&mut self, path: &str, kind: NodeKind) {
            let (dir, name) = path.rsplit_once('/').unwrap();
            let dir = if dir.is_empty() { "/" } else { dir };
            let loc = self.t.resolve(&self.root, &self.cwd, dir, true).unwrap();
            let p = join(&loc.path, name);
            self.t.backend_mut(loc.mnt).unwrap().nodes.insert(p, kind);
        }

        fn mkdir(&mut self, paths: &[&str]) {
            for p in paths {
                self.node(p, NodeKind::Dir);
            }
        }

        fn touch(&mut self, path: &str) {
            self.node(path, NodeKind::File);
        }

        fn mount(
            &mut self,
            src: &str,
            tgt: &str,
            ty: &str,
            flags: u32,
            data: &str,
        ) -> Result<(), i64> {
            let src = (!src.is_empty()).then_some(src);
            let ty = (!ty.is_empty()).then_some(ty);
            let data = (!data.is_empty()).then_some(data);
            self.t.mount(who!(self), src, tgt, ty, flags, data)
        }

        fn tmpfs(&mut self, tgt: &str) {
            self.mount("tmpfs", tgt, "tmpfs", 0, "").unwrap();
        }

        fn umount(&mut self, tgt: &str, flags: u32) -> Result<(), i64> {
            self.t.umount(who!(self), tgt, flags, &|_| false)
        }

        fn at(&self, path: &str) -> Loc {
            self.t.resolve(&self.root, &self.cwd, path, true).unwrap()
        }

        fn info(&self) -> String {
            self.t.mountinfo(&self.root)
        }

        /// The mountinfo line whose mount point is `path`, without the
        /// leading id fields.
        fn line(&self, path: &str) -> String {
            let info = self.info();
            let l = info
                .lines()
                .rfind(|l| l.split(' ').nth(4) == Some(path))
                .unwrap_or_else(|| panic!("no mount at {path} in\n{info}"));
            l.splitn(4, ' ').nth(3).unwrap().to_owned()
        }

        fn has(&self, path: &str) -> bool {
            self.info()
                .lines()
                .any(|l| l.split(' ').nth(4) == Some(path))
        }
    }

    fn attr(set: u32, clr: u32, propagation: u32) -> mount_attr {
        mount_attr {
            attr_set: set.into(),
            attr_clr: clr.into(),
            propagation: propagation.into(),
            userns_fd: 0,
        }
    }

    fn env_with_t() -> Env {
        let mut e = Env::new();
        e.mkdir(&["/t", "/u", "/v"]);
        e.mount(
            "none",
            "/t",
            "tmpfs",
            MS_NOSUID | MS_NODEV,
            "size=1024k,mode=755",
        )
        .unwrap();
        e
    }

    #[test]
    fn new_mount_flags_and_super_options() {
        let mut e = env_with_t();
        assert_eq!(
            e.line("/t"),
            "/ /t rw,nosuid,nodev,relatime - tmpfs none rw,size=1024k,mode=755"
        );
        e.mkdir(&["/t/a", "/t/b", "/t/c", "/t/d"]);
        let all = MS_STRICTATIME | MS_NODIRATIME | MS_NOSYMFOLLOW | MS_SYNCHRONOUS;
        e.mount("f", "/t/a", "tmpfs", all | MS_DIRSYNC | MS_LAZYTIME, "")
            .unwrap();
        assert_eq!(
            e.line("/t/a"),
            "/ /t/a rw,nodiratime,nosymfollow - tmpfs f rw,sync,dirsync,lazytime"
        );
        e.mount(
            "g",
            "/t/b",
            "tmpfs",
            MS_RDONLY | MS_RELATIME | MS_NOEXEC,
            "",
        )
        .unwrap();
        assert_eq!(e.line("/t/b"), "/ /t/b ro,noexec,relatime - tmpfs g ro");
        e.t.mount(who!(e), Some(""), "/t/c", Some("tmpfs"), MS_NOATIME, None)
            .unwrap();
        assert_eq!(e.line("/t/c"), "/ /t/c rw,noatime - tmpfs  rw");
        // A NULL source shows as "none"; the magic number is ignored.
        e.t.mount(who!(e), None, "/t/d", Some("tmpfs"), MS_MGC_VAL, None)
            .unwrap();
        assert_eq!(e.line("/t/d"), "/ /t/d rw,relatime - tmpfs none rw");
        let mounts = e.t.mounts(&e.root);
        assert!(
            mounts.contains("none /t tmpfs rw,nosuid,nodev,relatime,size=1024k,mode=755 0 0\n")
        );
        assert!(
            mounts.contains("f /t/a tmpfs rw,sync,dirsync,lazytime,nodiratime,nosymfollow 0 0\n")
        );
        assert!(mounts.contains("\n /t/c tmpfs rw,noatime 0 0\n"));
    }

    #[test]
    fn mountinfo_escapes_paths_and_sources() {
        let mut e = env_with_t();
        e.mkdir(&["/t/a b\tc\\d"]);
        e.mount("src with space", "/t/a b\tc\\d", "tmpfs", 0, "")
            .unwrap();
        assert!(
            e.info().contains(
                " / /t/a\\040b\\011c\\134d rw,relatime - tmpfs src\\040with\\040space rw\n"
            )
        );
        assert!(
            e.t.mounts(&e.root)
                .contains("src\\040with\\040space /t/a\\040b\\011c\\134d tmpfs rw,relatime 0 0\n")
        );
    }

    #[test]
    fn mount_errors() {
        let mut e = env_with_t();
        e.touch("/t/f");
        e.touch("/t/g");
        e.mkdir(&["/t/a"]);
        assert_eq!(e.mount("x", "/missing", "tmpfs", 0, ""), Err(-ENOENT));
        assert_eq!(e.mount("x", "/t/f/x", "tmpfs", 0, ""), Err(-ENOTDIR));
        assert_eq!(e.mount("x", "/t/a", "nosuchfs", 0, ""), Err(-ENODEV));
        assert_eq!(e.mount("x", "/t/a", "", 0, ""), Err(-EINVAL));
        assert_eq!(e.mount("x", "/t/a", "tmpfs", 0, "bogus=1"), Err(-EINVAL));
        assert_eq!(e.mount("x", "/t/a", "tmpfs", 0, "size=zz"), Err(-EINVAL));
        assert_eq!(e.mount("x", "/t/f", "tmpfs", 0, ""), Err(-ENOTDIR));
        // Bind: source and target must both exist and be of one kind.
        assert_eq!(e.mount("/nope", "/t/a", "", MS_BIND, ""), Err(-ENOENT));
        assert_eq!(e.mount("", "/t/a", "", MS_BIND, ""), Err(-EINVAL));
        assert_eq!(e.mount("/t/a", "/t/f", "", MS_BIND, ""), Err(-ENOTDIR));
        assert_eq!(e.mount("/t/f", "/t/a", "", MS_BIND, ""), Err(-ENOTDIR));
        assert_eq!(e.mount("/t/f", "/t/g", "", MS_BIND, ""), Ok(()));
        // Remount and propagation changes need a mount root.
        assert_eq!(e.mount("", "/t/a", "", MS_REMOUNT, ""), Err(-EINVAL));
        assert_eq!(
            e.mount("", "/t/a", "", MS_REMOUNT | MS_BIND, ""),
            Err(-EINVAL)
        );
        assert_eq!(e.mount("", "/t/a", "", MS_SHARED, ""), Err(-EINVAL));
        assert_eq!(e.mount("", "/nope", "", MS_SHARED, ""), Err(-ENOENT));
        assert_eq!(
            e.mount("", "/t", "", MS_SHARED | MS_PRIVATE, ""),
            Err(-EINVAL)
        );
        assert_eq!(
            e.mount("", "/t", "", MS_SHARED | MS_RDONLY, ""),
            Err(-EINVAL)
        );
        assert_eq!(
            e.mount("", "/t", "", MS_PRIVATE | MS_REC | MS_SILENT, ""),
            Ok(())
        );
        // MS_SHARED | MS_BIND is a bind, which needs a source.
        assert_eq!(e.mount("", "/t", "", MS_SHARED | MS_BIND, ""), Err(-EINVAL));
        assert_eq!(e.mount("x", "/t", "", MS_NOUSER, ""), Err(-EINVAL));
        // A superblock mounted again on its own root.
        e.mkdir(&["/t/s", "/t/s2"]);
        e.mount("sysfs", "/t/s", "sysfs", 0, "").unwrap();
        assert_eq!(e.mount("sysfs", "/t/s", "sysfs", 0, ""), Err(-EBUSY));
        e.mount("sysfs", "/t/s2", "sysfs", 0, "").unwrap();
        assert_eq!(e.line("/t/s").split(' ').next(), Some("/"));
        assert_eq!(
            e.t.get(e.at("/t/s").mnt).unwrap().sb,
            e.t.get(e.at("/t/s2").mnt).unwrap().sb
        );
        // Two tmpfs on one directory stack.
        e.tmpfs("/t/a");
        e.tmpfs("/t/a");
        let lower = e.t.get(e.at("/t/a").mnt).unwrap().parent;
        assert_eq!(e.t.get(lower).unwrap().mountpoint, "/a");
    }

    #[test]
    fn non_root_gets_eperm_after_lookup() {
        let mut e = env_with_t();
        e.mkdir(&["/t/a"]);
        e.creds = Creds::new(1000, 1000);
        assert_eq!(e.mount("x", "/t/a", "tmpfs", 0, ""), Err(-EPERM));
        assert_eq!(e.mount("", "/t", "", MS_PRIVATE, ""), Err(-EPERM));
        assert_eq!(e.mount("/t/a", "/nope", "", MS_BIND, ""), Err(-ENOENT));
        assert_eq!(e.umount("/t", 0), Err(-EPERM));
        assert_eq!(e.umount("/nope", 0), Err(-ENOENT));
        assert_eq!(e.t.fsopen(who!(e), "tmpfs", 0), Err(-EPERM));
        assert_eq!(e.t.open_tree(who!(e), "/t", OPEN_TREE_CLONE), Err(-EPERM));
        assert!(e.t.open_tree(who!(e), "/t", 0).is_ok());
        let attr = attr(MOUNT_ATTR_RDONLY, 0, 0);
        assert_eq!(
            e.t.mount_setattr(who!(e), "/t", 0, &attr, size_of::<mount_attr>()),
            Err(-EPERM)
        );
    }

    #[test]
    fn bind_and_recursive_bind() {
        let mut e = env_with_t();
        e.mkdir(&["/t/a", "/t/a/sub", "/t/b", "/t/c", "/t/a/unb"]);
        e.mount("proc", "/t/a/sub", "proc", 0, "").unwrap();
        e.tmpfs("/t/a/unb");
        e.mount("", "/t/a/unb", "", MS_UNBINDABLE, "").unwrap();
        e.mount("/t/a", "/t/b", "", MS_BIND, "").unwrap();
        // A bind keeps the source mount's flags and shows its root.
        assert_eq!(
            e.line("/t/b"),
            "/a /t/b rw,nosuid,nodev,relatime - tmpfs none rw,size=1024k,mode=755"
        );
        assert!(!e.has("/t/b/sub"));
        e.mount("/t/a", "/t/c", "", MS_BIND | MS_REC, "").unwrap();
        assert_eq!(e.line("/t/c/sub"), "/ /t/c/sub rw,relatime - proc proc rw");
        // Unbindable mounts are skipped by a recursive bind and refused by
        // a plain one.
        assert!(!e.has("/t/c/unb"));
        assert_eq!(e.mount("/t/a/unb", "/t/a", "", MS_BIND, ""), Err(-EINVAL));
        assert_eq!(
            e.line("/t/a/unb"),
            "/ /t/a/unb rw,relatime unbindable - tmpfs tmpfs rw"
        );
    }

    #[test]
    fn remount_read_only_bind_only() {
        let mut e = env_with_t();
        e.mkdir(&["/t/a", "/t/b"]);
        e.mount("/t/a", "/t/b", "", MS_BIND, "").unwrap();
        e.mount("", "/t/b", "", MS_REMOUNT | MS_BIND | MS_RDONLY, "")
            .unwrap();
        assert_eq!(
            e.line("/t/b"),
            "/a /t/b ro,relatime - tmpfs none rw,size=1024k,mode=755"
        );
        assert_eq!(
            e.line("/t"),
            "/ /t rw,nosuid,nodev,relatime - tmpfs none rw,size=1024k,mode=755"
        );
        assert_eq!(e.t.check_write(&e.at("/t/b")), Err(-EROFS));
        assert_eq!(e.t.check_write(&e.at("/t/a")), Ok(()));
        // A remount with no atime flag keeps the atime setting.
        e.mount(
            "",
            "/t/b",
            "",
            MS_REMOUNT | MS_BIND | MS_NOEXEC | MS_NOATIME,
            "",
        )
        .unwrap();
        assert!(e.line("/t/b").starts_with("/a /t/b rw,noexec,noatime -"));
        e.mount("", "/t/b", "", MS_REMOUNT | MS_BIND, "").unwrap();
        assert!(e.line("/t/b").starts_with("/a /t/b rw,noatime -"));
        // A full remount changes the superblock under every bind, and the
        // remounted mount's own flags.
        e.mount("", "/t", "", MS_REMOUNT | MS_RDONLY, "size=2048k")
            .unwrap();
        assert_eq!(
            e.line("/t"),
            "/ /t ro,relatime - tmpfs none ro,size=2048k,mode=755"
        );
        assert_eq!(
            e.line("/t/b"),
            "/a /t/b rw,noatime - tmpfs none ro,size=2048k,mode=755"
        );
        assert_eq!(e.t.check_write(&e.at("/t/b")), Err(-EROFS));
        assert!(
            e.t.mounts(&e.root)
                .contains("none /t/b tmpfs ro,noatime,size=2048k,mode=755 0 0")
        );
        // MS_REMOUNT wins over MS_MOVE; without MS_RDONLY it makes the
        // superblock writable again.
        e.mount("", "/t", "", MS_REMOUNT | MS_MOVE, "").unwrap();
        assert!(
            e.line("/t")
                .starts_with("/ /t rw,relatime - tmpfs none rw,")
        );
    }

    #[test]
    fn move_keeps_id_and_order() {
        let mut e = env_with_t();
        e.mkdir(&["/t/a", "/t/a/x", "/t/b", "/t/c"]);
        e.tmpfs("/t/a");
        e.mkdir(&["/t/a/x"]);
        e.tmpfs("/t/a/x");
        e.tmpfs("/t/c");
        let id = e.at("/t/a").mnt;
        e.mount("/t/a", "/t/b", "", MS_MOVE, "").unwrap();
        assert_eq!(e.at("/t/b").mnt, id);
        assert!(!e.has("/t/a"));
        let order: Vec<String> = e
            .info()
            .lines()
            .map(|l| l.split(' ').nth(4).unwrap().to_owned())
            .collect();
        assert_eq!(order, ["/", "/t", "/t/b", "/t/b/x", "/t/c"]);
        // Errors: not a mount root, missing, into itself.
        assert_eq!(e.mount("/t/b/x/..", "/t/a", "", MS_MOVE, ""), Ok(()));
        assert_eq!(e.mount("/t", "/t/a", "", MS_MOVE, "").err(), Some(-ELOOP));
        assert_eq!(e.mount("/t/a", "/t/a", "", MS_MOVE, ""), Err(-ELOOP));
        e.mkdir(&["/t/d"]);
        assert_eq!(e.mount("/t/d", "/t/c", "", MS_MOVE, ""), Err(-EINVAL));
        assert_eq!(e.mount("/nope", "/t/c", "", MS_MOVE, ""), Err(-ENOENT));
        // A mount whose parent is shared cannot move.
        e.mount("", "/t", "", MS_SHARED, "").unwrap();
        assert_eq!(e.mount("/t/c", "/t/d", "", MS_MOVE, ""), Err(-EINVAL));
    }

    /// Android's boot-time mount sequence, in the order init and apexd
    /// make the calls: first_stage_init.cpp, first_stage_mount.cpp and
    /// switch_root.cpp, then init.cpp and mount_namespace.cpp in the second
    /// stage, apexd.cpp and apexd_private.cpp, and init.rc's `mount` lines
    /// (AOSP system/core a3b721a3, system/apex 75c8ee81). One call per
    /// line; `-- dirs` lists directories the new filesystem holds; a
    /// leading errno name is the expected failure.
    const REPLAY: &str = "\
# first stage: first_stage_init.cpp
mkdir /dev
mount tmpfs /dev tmpfs nosuid mode=0755
mkdir /dev/pts
mkdir /dev/socket
mkdir /dev/dm-user
mount devpts /dev/pts devpts 0 -
mkdir /proc
mount proc /proc proc 0 hidepid=2,gid=3009
mkdir /sys
mount sysfs /sys sysfs 0 - -- /fs /fs/selinux /fs/bpf /fs/pstore /kernel /kernel/tracing
mount selinuxfs /sys/fs/selinux selinuxfs 0 -
mkdir /mnt
mount tmpfs /mnt tmpfs noexec,nosuid,nodev mode=0755,uid=0,gid=1000
mkdir /mnt/vendor
mkdir /mnt/product
mkdir /debug_ramdisk
mount tmpfs /debug_ramdisk tmpfs noexec,nosuid,nodev mode=0755,uid=0,gid=0
mkdir /second_stage_resources
mount tmpfs /second_stage_resources tmpfs nosuid,nodev mode=0755,uid=0,gid=0
# first_stage_mount.cpp: system, then switch_root.cpp
mkdir /system
mount /dev/block/dm-0 /system ext4 rdonly barrier=1 -- /dev /proc /sys /mnt /debug_ramdisk /second_stage_resources /apex /linkerconfig /vendor /product /system_ext /metadata /data /storage /config /data_mirror
move /dev /system/dev
move /proc /system/proc
move /sys /system/sys
move /mnt /system/mnt
move /debug_ramdisk /system/debug_ramdisk
move /second_stage_resources /system/second_stage_resources
chdir /system
move /system /
chroot .
mount /dev/block/dm-1 /vendor ext4 rdonly barrier=1
mount /dev/block/dm-2 /product ext4 rdonly barrier=1
mount /dev/block/dm-3 /system_ext ext4 rdonly barrier=1
mount /dev/block/by-name/metadata /metadata ext4 noatime,nosuid,nodev discard
# second stage: init.cpp, mount_namespace.cpp
umount /second_stage_resources 0
mount tmpfs /apex tmpfs noexec,nosuid,nodev mode=0755,uid=0,gid=0
mount tmpfs /linkerconfig tmpfs noexec,nosuid,nodev mode=0755,uid=0,gid=0
prop / shared,rec
prop /apex private
prop /linkerconfig private
mkdir /mnt/user
mkdir /mnt/installer
mkdir /mnt/androidwritable
bind /mnt/user /mnt/installer rec
bind /mnt/user /mnt/androidwritable rec
prop /mnt/installer slave
prop /mnt/androidwritable slave
prop /mnt/installer shared
prop /mnt/androidwritable shared
# init.rc early-init and apexd --bootstrap (apexd.cpp, apexd_private.cpp)
mkdir /linkerconfig/bootstrap
bind /linkerconfig/bootstrap /linkerconfig rec
mount tracefs /sys/kernel/tracing tracefs 0 gid=3012
mkdir /apex/com.android.runtime@1
mount /dev/block/dm-6 /apex/com.android.runtime@1 ext4 noatime,nodev,dirsync,rdonly -
mkdir /apex/com.android.runtime
EINVAL umount /apex/com.android.runtime nofollow
bind /apex/com.android.runtime@1 /apex/com.android.runtime
mkdir /apex/com.android.art@340090000
mount /dev/block/dm-7 /apex/com.android.art@340090000 ext4 noatime,nodev,dirsync,rdonly,noexec -
mkdir /apex/com.android.art
bind /apex/com.android.art@340090000 /apex/com.android.art
touch /apex/.bootstrap-apex-info-list.xml
touch /apex/apex-info-list.xml
bind /apex/.bootstrap-apex-info-list.xml /apex/apex-info-list.xml
# init.rc on init, post-fs, post-fs-data
mkdir /dev/binderfs
mount binder /dev/binderfs binder 0 stats=global
mount configfs /config configfs nodev,noexec,nosuid -
mount bpf /sys/fs/bpf bpf nodev,noexec,nosuid -
mount pstore /sys/fs/pstore pstore nodev,noexec,nosuid -
ENOENT mount tmpfs /tmp/missing tmpfs 0 -
remount / rdonly,nodev bind
mkdir /mnt/user/0
bind /mnt/user/0 /storage rec
prop /storage slave,rec
mount /dev/block/dm-5 /data ext4 noatime,nosuid,nodev discard -- /user /media
mount tmpfs /data_mirror tmpfs nodev,noexec,nosuid mode=0700,uid=0,gid=1000
mkdir /data_mirror/data_ce
mkdir /data_mirror/data_ce/null
bind /data/user /data_mirror/data_ce/null rec
mkdir /mnt/user/0/emulated
mount /dev/fuse /mnt/user/0/emulated fuse nosuid,nodev,noexec,noatime -
";

    /// `(mount id, parent id, rest of the line)` for every mountinfo line
    /// whose mount point is `path`, in render order.
    fn entries(e: &Env, path: &str) -> Vec<(u32, u32, String)> {
        e.info()
            .lines()
            .filter(|l| l.split(' ').nth(4) == Some(path))
            .map(|l| {
                let f: Vec<&str> = l.splitn(4, ' ').collect();
                (f[0].parse().unwrap(), f[1].parse().unwrap(), f[3].into())
            })
            .collect()
    }

    /// The optional-field part of the line at `path`.
    fn tags(e: &Env, path: &str) -> String {
        let l = e.line(path);
        let head = l.split(" - ").next().unwrap();
        head.splitn(3, ' ').nth(2).unwrap_or("").into()
    }

    #[test]
    fn propagation_type_changes() {
        // Measured on Linux 6.x (docker debian:13 arm64, --privileged).
        let mut e = env_with_t();
        e.mkdir(&["/t/m", "/t/m1", "/t/m2"]);
        e.tmpfs("/t/m");
        e.mount("", "/t/m", "", MS_SHARED, "").unwrap();
        e.mount("/t/m", "/t/m1", "", MS_BIND, "").unwrap();
        let g = tags(&e, "/t/m");
        assert!(g.starts_with("rw,relatime shared:"));
        assert_eq!(tags(&e, "/t/m1"), g, "a bind of a shared mount is a peer");
        e.mount("", "/t/m1", "", MS_SLAVE, "").unwrap();
        let n = g.rsplit(':').next().unwrap();
        assert_eq!(tags(&e, "/t/m1"), format!("rw,relatime master:{n}"));
        // Making the last peer a slave, with no master of its own, makes it
        // private; its slaves inherit its master (none).
        e.mount("", "/t/m", "", MS_SLAVE, "").unwrap();
        assert_eq!(tags(&e, "/t/m"), "rw,relatime");
        assert_eq!(tags(&e, "/t/m1"), "rw,relatime");
        e.mount("", "/t/m1", "", MS_SHARED, "").unwrap();
        e.mount("/t/m1", "/t/m2", "", MS_BIND, "").unwrap();
        e.mount("", "/t/m2", "", MS_SLAVE, "").unwrap();
        assert!(tags(&e, "/t/m2").starts_with("rw,relatime master:"));
        // Unbindable leaves the peer group; the emptied group's slaves
        // become private. MS_SLAVE keeps unbindable, MS_SHARED clears it.
        e.mount("", "/t/m1", "", MS_UNBINDABLE, "").unwrap();
        assert_eq!(tags(&e, "/t/m2"), "rw,relatime");
        e.mount("", "/t/m1", "", MS_SLAVE, "").unwrap();
        assert_eq!(tags(&e, "/t/m1"), "rw,relatime unbindable");
        e.mount("", "/t/m1", "", MS_SHARED, "").unwrap();
        assert!(tags(&e, "/t/m1").starts_with("rw,relatime shared:"));
        // Only one propagation type at a time, and no other flags with it
        // except MS_REC and MS_SILENT.
        assert_eq!(
            e.mount("", "/t/m", "", MS_SHARED | MS_SLAVE, ""),
            Err(-EINVAL)
        );
        assert_eq!(
            e.mount("", "/t/m", "", MS_PRIVATE | MS_RDONLY, ""),
            Err(-EINVAL)
        );
        e.mount("", "/t/m", "", MS_PRIVATE | MS_REC | MS_SILENT, "")
            .unwrap();
        // The target must be a mount root.
        e.mkdir(&["/t/m/d"]);
        assert_eq!(e.mount("", "/t/m/d", "", MS_SHARED, ""), Err(-EINVAL));
    }

    #[test]
    fn propagation_to_peers_and_slaves() {
        let mut e = env_with_t();
        e.mkdir(&["/t/u", "/t/v"]);
        e.tmpfs("/t/u");
        e.mkdir(&["/t/u/x", "/t/u/y", "/t/u/w"]);
        e.mount("", "/t/u", "", MS_SHARED, "").unwrap();
        e.mount("/t/u", "/t/v", "", MS_BIND, "").unwrap();
        e.mount("", "/t/v", "", MS_SLAVE, "").unwrap();
        // A mount on the slave does not travel back.
        e.tmpfs("/t/v/w");
        assert!(!e.has("/t/u/w"));
        // A mount already on the slave side is tucked under the copy, as
        // on Linux: "198 200 ... /t/v/x ... pre", "200 197 ... /t/v/x".
        e.mount("pre", "/t/v/x", "tmpfs", 0, "").unwrap();
        e.mount("new", "/t/u/x", "tmpfs", 0, "").unwrap();
        let x = entries(&e, "/t/v/x");
        assert_eq!(x.len(), 2);
        let (pre, copy) = (&x[0], &x[1]);
        assert!(pre.2.ends_with("- tmpfs pre rw"));
        assert!(copy.2.ends_with("- tmpfs new rw"));
        assert_eq!(pre.1, copy.0, "the old mount sits on the copy");
        let shared = tags(&e, "/t/u/x");
        let g = shared.rsplit(':').next().unwrap();
        assert!(shared.starts_with("rw,relatime shared:"));
        assert!(
            copy.2
                .starts_with(&format!("/ /t/v/x rw,relatime master:{g} -"))
        );
        let v = entries(&e, "/t/v")[0].0;
        // Unmounting the source takes the copy along and puts the tucked
        // mount back on the slave.
        e.umount("/t/u/x", 0).unwrap();
        let x = entries(&e, "/t/v/x");
        assert_eq!(x.len(), 1);
        assert_eq!(x[0].1, v);
        assert!(x[0].2.ends_with("- tmpfs pre rw"));
        // A copy that has a mount of its own stays, and loses its master.
        e.mount("y", "/t/u/y", "tmpfs", 0, "").unwrap();
        e.mkdir(&["/t/u/y/z"]);
        e.mount("z", "/t/v/y/z", "tmpfs", 0, "").unwrap();
        e.umount("/t/u/y", 0).unwrap();
        assert!(!e.has("/t/u/y"));
        assert_eq!(e.line("/t/v/y"), "/ /t/v/y rw,relatime - tmpfs y rw");
        assert!(e.has("/t/v/y/z"));
        // A bind into a shared mount propagates too; a move out of a
        // shared parent is refused.
        e.mkdir(&["/t/a", "/t/e"]);
        let c = e.t.open_tree(who!(e), "/t/a", OPEN_TREE_CLONE).unwrap();
        let to = e.at("/t/u/x");
        e.t.move_mount(who!(e), &c, &to, MOVE_MOUNT_F_EMPTY_PATH)
            .unwrap();
        let x = entries(&e, "/t/v/x");
        assert_eq!(x.len(), 2);
        assert!(
            x[1].2
                .starts_with("/a /t/v/x rw,nosuid,nodev,relatime master:")
        );
        assert_eq!(x[0].1, x[1].0);
        assert_eq!(e.mount("/t/u/x", "/t/e", "", MS_MOVE, ""), Err(-EINVAL));
    }

    #[test]
    fn shared_subtree_example_from_kernel_docs() {
        // Documentation/filesystems/sharedsubtree.rst, "rbind of a shared
        // mount": mounts under one peer appear under the other.
        let mut e = env_with_t();
        e.mkdir(&["/t/a", "/t/b"]);
        e.tmpfs("/t/a");
        e.mkdir(&["/t/a/c", "/t/a/d"]);
        e.mount("", "/t/a", "", MS_SHARED, "").unwrap();
        e.mount("/t/a", "/t/b", "", MS_BIND | MS_REC, "").unwrap();
        e.tmpfs("/t/b/c");
        assert!(e.has("/t/a/c"));
        assert_eq!(tags(&e, "/t/a/c"), tags(&e, "/t/b/c"));
        // A private mount below a peer stays put.
        e.tmpfs("/t/a/d");
        e.mount("", "/t/a/d", "", MS_PRIVATE, "").unwrap();
        e.mkdir(&["/t/a/d/q"]);
        e.tmpfs("/t/a/d/q");
        assert!(e.has("/t/b/d"));
        assert!(!e.has("/t/b/d/q"));
        // Lazy unmount of one peer's child removes its copies.
        e.umount("/t/b/c", MNT_DETACH).unwrap();
        assert!(!e.has("/t/a/c") && !e.has("/t/b/c"));
    }

    #[test]
    fn umount_rules() {
        let mut e = env_with_t();
        e.mkdir(&["/t/s", "/t/e", "/t/d", "/t/d2"]);
        // Stacked mounts come off top first.
        e.mount("x1", "/t/s", "tmpfs", 0, "").unwrap();
        e.mount("x2", "/t/s", "tmpfs", 0, "").unwrap();
        e.umount("/t/s", 0).unwrap();
        assert!(e.line("/t/s").ends_with("tmpfs x1 rw"));
        e.umount("/t/s", 0).unwrap();
        assert!(!e.has("/t/s"));
        // Not a mount root, or not a mount at all.
        assert_eq!(e.umount("/t/s", 0), Err(-EINVAL));
        assert_eq!(e.umount("/nope", 0), Err(-ENOENT));
        assert_eq!(e.umount("/t", 0x100), Err(-EINVAL));
        // MNT_EXPIRE marks an idle mount first, then unmounts it when
        // untouched; it does not combine with MNT_FORCE or MNT_DETACH.
        e.tmpfs("/t/e");
        assert_eq!(e.umount("/t/e", MNT_EXPIRE | MNT_DETACH), Err(-EINVAL));
        assert_eq!(e.umount("/t/e", MNT_EXPIRE | MNT_FORCE), Err(-EINVAL));
        assert_eq!(e.umount("/t/e", MNT_EXPIRE), Err(-EAGAIN));
        // Any access through the mount clears the mark, so the next
        // expiry call marks it again.
        e.at("/t/e");
        assert_eq!(e.umount("/t/e", MNT_EXPIRE), Err(-EAGAIN));
        e.umount("/t/e", MNT_EXPIRE).unwrap();
        // Busy with a child mount or an open file, unless lazy.
        e.tmpfs("/t/d");
        e.mkdir(&["/t/d/k"]);
        e.tmpfs("/t/d/k");
        assert_eq!(e.umount("/t/d", 0), Err(-EBUSY));
        assert_eq!(e.umount("/t", 0), Err(-EBUSY));
        let busy = entries(&e, "/t/d/k")[0].0;
        assert_eq!(
            e.t.umount(who!(e), "/t/d/k", 0, &|id| id == busy),
            Err(-EBUSY)
        );
        e.umount("/t/d", MNT_DETACH).unwrap();
        assert!(!e.has("/t/d") && !e.has("/t/d/k"));
        // MNT_FORCE is accepted and acts as a plain unmount here.
        e.tmpfs("/t/d2");
        e.umount("/t/d2", MNT_FORCE).unwrap();
        // UMOUNT_NOFOLLOW does not follow a final symlink.
        e.node("/t/ln", NodeKind::Symlink("/t/d2".into()));
        e.tmpfs("/t/d2");
        assert_eq!(e.umount("/t/ln", UMOUNT_NOFOLLOW), Err(-EINVAL));
        e.umount("/t/ln", 0).unwrap();
        // Lookup errors before permission errors.
        e.creds = Creds::new(1000, 1000);
        assert_eq!(e.umount("/nope", 0), Err(-ENOENT));
        assert_eq!(e.umount("/t", 0), Err(-EPERM));
    }

    #[test]
    fn mnt_expire_requires_idle_mount() {
        // fs/namespace.c do_umount() checks for child mounts and extra
        // references (open files, working directories) before it sets
        // mnt_expiry_mark, and returns EBUSY on a busy mount. A busy
        // first attempt therefore leaves no mark behind: the idle attempt
        // marks it and returns EAGAIN, and the next idle attempt unmounts.
        // Measured on Linux 7.2 (arm64): busy -> EBUSY (16), idle -> EAGAIN
        // (11), idle -> 0.
        let mut e = env_with_t();
        e.mkdir(&["/t/a", "/t/b"]);
        // A child mount makes its parent busy.
        e.tmpfs("/t/a");
        e.mkdir(&["/t/a/k"]);
        e.tmpfs("/t/a/k");
        assert_eq!(e.umount("/t/a", MNT_EXPIRE), Err(-EBUSY));
        e.umount("/t/a/k", 0).unwrap();
        assert_eq!(e.umount("/t/a", MNT_EXPIRE), Err(-EAGAIN));
        e.umount("/t/a", MNT_EXPIRE).unwrap();
        assert!(!e.has("/t/a"));
        // Open files or a working directory: the caller's in-use predicate.
        e.tmpfs("/t/b");
        let b = entries(&e, "/t/b")[0].0;
        assert_eq!(
            e.t.umount(who!(e), "/t/b", MNT_EXPIRE, &|id| id == b),
            Err(-EBUSY)
        );
        assert_eq!(e.umount("/t/b", MNT_EXPIRE), Err(-EAGAIN));
        e.umount("/t/b", MNT_EXPIRE).unwrap();
        assert!(!e.has("/t/b"));
    }

    #[test]
    fn new_mount_api() {
        let mut e = env_with_t();
        e.mkdir(&["/t/n", "/t/a"]);
        assert_eq!(e.t.fsopen(who!(e), "nosuchfs", 0), Err(-ENODEV));
        assert_eq!(e.t.fsopen(who!(e), "tmpfs", 0x80), Err(-EINVAL));
        let fs = e.t.fsopen(who!(e), "tmpfs", FSOPEN_CLOEXEC).unwrap();
        // Errnos measured on Linux for each malformed call.
        let cases: &[(u32, Option<&str>, Option<&str>, i64)] = &[
            (FSCONFIG_SET_FLAG, Some("ro"), Some("x"), -EINVAL),
            (FSCONFIG_SET_STRING, Some("size"), None, -EINVAL),
            (FSCONFIG_CMD_RECONFIGURE, None, None, -EBUSY),
            (99, None, None, -EOPNOTSUPP),
            (FSCONFIG_CMD_CREATE, Some("k"), None, -EINVAL),
            (FSCONFIG_SET_STRING, Some("size"), Some("zz"), -EINVAL),
        ];
        for &(cmd, k, v, err) in cases {
            assert_eq!(e.t.fsconfig(fs, cmd, k, v), Err(err), "cmd {cmd} {k:?}");
        }
        e.t.fsconfig(fs, FSCONFIG_SET_STRING, Some("source"), Some("a"))
            .unwrap();
        assert_eq!(
            e.t.fsconfig(fs, FSCONFIG_SET_STRING, Some("source"), Some("b")),
            Err(-EINVAL)
        );
        e.t.fsconfig(fs, FSCONFIG_SET_FLAG, Some("ro"), None)
            .unwrap();
        e.t.fsconfig(fs, FSCONFIG_SET_STRING, Some("size"), Some("4k"))
            .unwrap();
        // No mount before the superblock exists.
        assert_eq!(e.t.fsmount(who!(e), fs, 0, 0), Err(-EINVAL));
        e.t.fsconfig(fs, FSCONFIG_CMD_CREATE, None, None).unwrap();
        assert_eq!(
            e.t.fsconfig(fs, FSCONFIG_SET_FLAG, Some("ro"), None),
            Err(-EBUSY)
        );
        assert_eq!(e.t.fsmount(who!(e), fs, 0x10, 0), Err(-EINVAL));
        assert_eq!(e.t.fsmount(who!(e), fs, 0, 0x40), Err(-EINVAL));
        assert_eq!(e.t.fsmount(who!(e), fs, 0, MOUNT_ATTR_IDMAP), Err(-EINVAL));
        let m = e.t.fsmount(who!(e), fs, 0, MOUNT_ATTR_NOATIME).unwrap();
        assert_eq!(e.t.fsmount(who!(e), fs, 0, 0), Err(-EBUSY));
        e.t.close_fs_context(fs);
        // Detached until moved; then it renders like any mount.
        assert!(!e.has("/t/n"));
        let from = Loc {
            mnt: m,
            path: "/".into(),
        };
        let to = e.at("/t/n");
        assert_eq!(e.t.move_mount(who!(e), &from, &to, 0x8000), Err(-EINVAL));
        e.t.move_mount(who!(e), &from, &to, MOVE_MOUNT_F_EMPTY_PATH)
            .unwrap();
        assert_eq!(e.line("/t/n"), "/ /t/n rw,noatime - tmpfs a ro,size=4k");
        // open_tree without OPEN_TREE_CLONE names a place, not a mount.
        let ot = e.t.open_tree(who!(e), "/t/a", 0).unwrap();
        assert_eq!(e.t.move_mount(who!(e), &ot, &to, 0), Err(-EINVAL));
        assert_eq!(e.t.open_tree(who!(e), "/t", AT_RECURSIVE), Err(-EINVAL));
        assert_eq!(
            e.t.open_tree(who!(e), "/t", OPEN_TREE_CLONE | 0x4),
            Err(-EINVAL)
        );
        // A recursive clone keeps the subtree; closing it frees it all.
        e.mkdir(&["/t/a/s"]);
        e.mount("proc", "/t/a/s", "proc", 0, "").unwrap();
        let before = e.info();
        let c =
            e.t.open_tree(who!(e), "/t/a", OPEN_TREE_CLONE | AT_RECURSIVE)
                .unwrap();
        assert_eq!(e.info(), before, "a detached clone is not shown");
        e.t.close_detached(c.mnt);
        assert!(e.t.get(c.mnt).is_none());
        let c =
            e.t.open_tree(who!(e), "/t/a", OPEN_TREE_CLONE | AT_RECURSIVE)
                .unwrap();
        e.mkdir(&["/t/o"]);
        let to = e.at("/t/o");
        e.t.move_mount(who!(e), &c, &to, MOVE_MOUNT_F_EMPTY_PATH)
            .unwrap();
        assert_eq!(
            e.line("/t/o"),
            "/a /t/o rw,nosuid,nodev,relatime - tmpfs none rw,size=1024k,mode=755"
        );
        assert_eq!(e.line("/t/o/s"), "/ /t/o/s rw,relatime - proc proc rw");
        // Closing an attached mount's handle does nothing.
        e.t.close_detached(c.mnt);
        assert!(e.has("/t/o"));
        // Unbindable mounts cannot be cloned.
        e.mount("", "/t/n", "", MS_UNBINDABLE, "").unwrap();
        assert_eq!(
            e.t.open_tree(who!(e), "/t/n", OPEN_TREE_CLONE),
            Err(-EINVAL)
        );
        // Moving a mount into itself.
        assert_eq!(e.mount("/t/o", "/t/o/s", "", MS_MOVE, ""), Err(-ELOOP));
        // Unprivileged callers.
        e.creds = Creds::new(1000, 1000);
        assert_eq!(e.t.fsopen(who!(e), "tmpfs", 0), Err(-EPERM));
        assert_eq!(e.t.open_tree(who!(e), "/t", OPEN_TREE_CLONE), Err(-EPERM));
        assert!(e.t.open_tree(who!(e), "/t", 0).is_ok());
    }

    #[test]
    fn mount_setattr_changes() {
        let mut e = env_with_t();
        e.mkdir(&["/t/a", "/t/o"]);
        e.mkdir(&["/t/a/sub"]);
        e.mount(
            "proc",
            "/t/a/sub",
            "proc",
            MS_NOSUID | MS_NODEV | MS_NOEXEC,
            "",
        )
        .unwrap();
        e.mount("/t/a", "/t/o", "", MS_BIND | MS_REC, "").unwrap();
        let size = size_of::<mount_attr>();
        let at = attr(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOEXEC, 0, MS_SHARED);
        e.t.mount_setattr(who!(e), "/t/o", AT_RECURSIVE, &at, size)
            .unwrap();
        // As measured: "175 91 0:55 /a /t/ot ro,noexec,relatime shared:88"
        // and "176 175 0:63 / /t/ot/sub ro,nosuid,nodev,noexec,relatime
        // shared:89".
        assert!(
            e.line("/t/o")
                .starts_with("/a /t/o ro,nosuid,nodev,noexec,relatime shared:")
        );
        assert!(
            e.line("/t/o/sub")
                .starts_with("/ /t/o/sub ro,nosuid,nodev,noexec,relatime shared:")
        );
        assert_ne!(tags(&e, "/t/o"), tags(&e, "/t/o/sub"));
        e.t.mount_setattr(who!(e), "/t/o", 0, &attr(0, MOUNT_ATTR_RDONLY, 0), size)
            .unwrap();
        let at3 = attr(MOUNT_ATTR_NOATIME, MOUNT_ATTR__ATIME, 0);
        e.t.mount_setattr(who!(e), "/t/o", 0, &at3, size).unwrap();
        assert!(
            e.line("/t/o")
                .starts_with("/a /t/o rw,nosuid,nodev,noexec,noatime shared:")
        );
        assert!(e.line("/t/o/sub").starts_with("/ /t/o/sub ro,"));
        // An atime mode needs MOUNT_ATTR__ATIME in attr_clr; one
        // propagation type; known bits only; at least the first version's
        // size; an existing path; no idmapped mounts.
        let bad = [
            attr(MOUNT_ATTR_NOATIME, 0, 0),
            attr(0, 0, MS_SHARED | MS_SLAVE),
            attr(1 << 30, 0, 0),
            attr(MOUNT_ATTR_IDMAP, 0, 0),
        ];
        for a in &bad {
            assert_eq!(e.t.mount_setattr(who!(e), "/t/o", 0, a, size), Err(-EINVAL));
        }
        let clr_ro = attr(0, MOUNT_ATTR_RDONLY, 0);
        assert_eq!(
            e.t.mount_setattr(who!(e), "/t/o", 0, &clr_ro, 16),
            Err(-EINVAL)
        );
        assert_eq!(
            e.t.mount_setattr(who!(e), "/t/o/x", 0, &clr_ro, size),
            Err(-ENOENT)
        );
        // Set and clear of the same bit: set wins, as on Linux.
        let both = attr(MOUNT_ATTR_RDONLY, MOUNT_ATTR_RDONLY, 0);
        e.t.mount_setattr(who!(e), "/t/o", 0, &both, size).unwrap();
        assert!(e.line("/t/o").starts_with("/a /t/o ro,"));
        assert_eq!(
            e.t.mount_setattr(who!(e), "/t/o", 0x1, &clr_ro, size),
            Err(-EINVAL)
        );
        assert_eq!(
            e.t.mount_setattr(who!(e), "/t/o", 0, &clr_ro, 4096 + 1),
            Err(-E2BIG)
        );
        e.creds = Creds::new(1000, 1000);
        assert_eq!(
            e.t.mount_setattr(who!(e), "/t/o", 0, &clr_ro, size),
            Err(-EPERM)
        );
    }

    #[test]
    fn resolution_across_mounts() {
        let mut e = env_with_t();
        e.mkdir(&["/t/s", "/t/s/below", "/t/d"]);
        // The top of a stack hides what is below it.
        e.mount("x1", "/t/s", "tmpfs", 0, "").unwrap();
        e.mkdir(&["/t/s/mid"]);
        e.mount("x2", "/t/s", "tmpfs", 0, "").unwrap();
        e.mkdir(&["/t/s/top"]);
        let top = entries(&e, "/t/s")[1].0;
        assert_eq!(e.at("/t/s/top").mnt, top);
        let r = &e.root.clone();
        assert_eq!(e.t.resolve(r, r, "/t/s/mid", true), Err(-ENOENT));
        assert_eq!(e.t.resolve(r, r, "/t/s/below", true), Err(-ENOENT));
        // ".." leaves a mount root into the parent mount.
        let up = e.at("/t/s/top/../..");
        assert_eq!((up.mnt, up.path.as_str()), (entries(&e, "/t")[0].0, "/"));
        assert_eq!(e.t.path_of(&e.at("/t/s/.."), &e.root).unwrap(), "/t");
        // Relative paths start at the working directory.
        let cwd = e.at("/t/s");
        assert_eq!(e.t.resolve(r, &cwd, "top", true).unwrap(), e.at("/t/s/top"));
        // Symlinks cross mounts; a loop stops with ELOOP.
        e.node("/t/d/l", NodeKind::Symlink("../s/top".into()));
        assert_eq!(e.at("/t/d/l"), e.at("/t/s/top"));
        let l = e.t.resolve(r, r, "/t/d/l", false).unwrap();
        assert_eq!(l.mnt, entries(&e, "/t")[0].0);
        e.node("/t/d/loop", NodeKind::Symlink("loop".into()));
        assert_eq!(e.t.resolve(r, r, "/t/d/loop", true), Err(-ELOOP));
        // A path through a file is ENOTDIR.
        e.touch("/t/d/f");
        assert_eq!(e.t.resolve(r, r, "/t/d/f/x", true), Err(-ENOTDIR));
        // A changed root: ".." stops there, absolute paths start there,
        // and mountinfo shows only what is below it, relative to it.
        e.root = e.at("/t/s");
        assert_eq!(e.at("/../..").path, "/");
        assert_eq!(e.at("/top"), cwd_top(&e));
        let info = e.info();
        assert_eq!(info.lines().count(), 1);
        assert!(info.contains(" / / rw,relatime - tmpfs x2 rw"));
        assert_eq!(e.t.mounts(&e.root), "x2 / tmpfs rw,relatime 0 0\n");
    }

    #[test]
    fn terminal_symlink_trailing_slash_requires_directory() {
        // A link target that ends in "/" requires the target to resolve to
        // a directory: Linux stat() of such a link fails with ENOTDIR (20),
        // and the requirement holds through chained links. A trailing slash
        // on a target that has components left after it only requires that
        // target to be a directory, not the final result. Measured on
        // Linux 7.2 (arm64).
        let mut e = env_with_t();
        e.mkdir(&["/t/d", "/t/d/dir"]);
        e.touch("/t/d/leaf");
        e.touch("/t/d/dir/leaf");
        e.node("/t/d/to_leaf", NodeKind::Symlink("leaf/".into()));
        e.node("/t/d/chain", NodeKind::Symlink("to_leaf".into()));
        e.node("/t/d/chain2", NodeKind::Symlink("leaf/".into()));
        e.node("/t/d/to_dir", NodeKind::Symlink("dir/".into()));
        e.node("/t/d/inner", NodeKind::Symlink("leaf".into()));
        e.node("/t/d/outer", NodeKind::Symlink("inner/".into()));
        for p in [
            "/t/d/to_leaf",
            "/t/d/to_leaf/",
            "/t/d/chain",
            "/t/d/chain2",
            "/t/d/outer",
        ] {
            assert_eq!(e.t.resolve(&e.root, &e.cwd, p, true), Err(-ENOTDIR), "{p}");
        }
        // Controls: no-follow resolves the link itself (a trailing slash on
        // the path still follows it); a link to a directory resolves; a
        // target ending in "/" before more components does not require the
        // final component to be a directory.
        let d = e.at("/t/d");
        assert_eq!(
            e.t.resolve(&e.root, &e.cwd, "/t/d/to_leaf", false),
            Ok(Loc {
                mnt: d.mnt,
                path: "/d/to_leaf".into()
            })
        );
        assert_eq!(
            e.t.resolve(&e.root, &e.cwd, "/t/d/to_leaf/", false),
            Err(-ENOTDIR)
        );
        assert_eq!(e.at("/t/d/to_dir"), e.at("/t/d/dir"));
        assert_eq!(e.at("/t/d/to_dir/"), e.at("/t/d/dir"));
        assert_eq!(e.at("/t/d/to_dir/leaf"), e.at("/t/d/dir/leaf"));
        assert_eq!(e.at("/t/d/to_dir/.."), e.at("/t/d"));
        // "leaf/." and "leaf/.." require leaf to be a directory too.
        e.node("/t/d/dot", NodeKind::Symlink("leaf/.".into()));
        e.node("/t/d/dotdot", NodeKind::Symlink("leaf/..".into()));
        assert_eq!(
            e.t.resolve(&e.root, &e.cwd, "/t/d/dot", true),
            Err(-ENOTDIR)
        );
        assert_eq!(
            e.t.resolve(&e.root, &e.cwd, "/t/d/dotdot", true),
            Err(-ENOTDIR)
        );
        e.node("/t/d/dir_dotdot", NodeKind::Symlink("dir/..".into()));
        assert_eq!(e.at("/t/d/dir_dotdot"), e.at("/t/d"));
    }

    fn cwd_top(e: &Env) -> Loc {
        Loc {
            mnt: e.root.mnt,
            path: "/top".into(),
        }
    }

    fn flag_bits(s: &str) -> u32 {
        s.split(',')
            .map(|f| match f {
                "0" => 0,
                "nosuid" => MS_NOSUID,
                "nodev" => MS_NODEV,
                "noexec" => MS_NOEXEC,
                "rdonly" => MS_RDONLY,
                "noatime" => MS_NOATIME,
                "dirsync" => MS_DIRSYNC,
                "shared" => MS_SHARED,
                "private" => MS_PRIVATE,
                "slave" => MS_SLAVE,
                "rec" => MS_REC,
                "bind" => MS_BIND,
                "nofollow" => UMOUNT_NOFOLLOW,
                "detach" => MNT_DETACH,
                _ => panic!("unknown flag {f}"),
            })
            .fold(0, |a, b| a | b)
    }

    fn replay(e: &mut Env, script: &str) {
        for line in script.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut a: Vec<&str> = line.split(' ').collect();
            let want = match a[0] {
                "EINVAL" => -EINVAL,
                "ENOENT" => -ENOENT,
                _ => 0,
            };
            if want != 0 {
                a.remove(0);
            }
            let r = match a[0] {
                "mkdir" => {
                    e.mkdir(&[a[1]]);
                    Ok(())
                }
                "touch" => {
                    e.touch(a[1]);
                    Ok(())
                }
                "chdir" => {
                    e.cwd = e.at(a[1]);
                    Ok(())
                }
                "chroot" => {
                    e.root = e.at(a[1]);
                    Ok(())
                }
                "move" => e.mount(a[1], a[2], "", MS_MOVE, ""),
                "bind" => e.mount(
                    a[1],
                    a[2],
                    "",
                    MS_BIND | if a.len() > 3 { MS_REC } else { 0 },
                    "",
                ),
                "prop" => e.mount("none", a[1], "", flag_bits(a[2]), ""),
                "umount" => e.umount(a[1], flag_bits(a[2])),
                "remount" => {
                    let extra = a.get(3).map_or(0, |f| flag_bits(f));
                    e.mount("none", a[1], "", MS_REMOUNT | flag_bits(a[2]) | extra, "")
                }
                "mount" => {
                    let data = if a[5] == "-" { "" } else { a[5] };
                    let r = e.mount(a[1], a[2], a[3], flag_bits(a[4]), data);
                    if r.is_ok() && a.get(6) == Some(&"--") {
                        let top = e.at(a[2]);
                        let b = e.t.backend_mut(top.mnt).unwrap();
                        for d in &a[7..] {
                            b.nodes.insert((*d).to_owned(), NodeKind::Dir);
                        }
                    }
                    r
                }
                op => panic!("unknown op {op}"),
            };
            assert_eq!(r.err().unwrap_or(0), want, "{line}");
        }
    }

    /// What init sees in `/proc/self/mountinfo` afterwards. The same
    /// sequence run on Linux 7.2 (arm64), with tmpfs standing in for every
    /// filesystem, gave the same lines once mount and group ids are
    /// numbered in order of appearance and the filesystem type, device and
    /// filesystem-specific options are left out.
    const REPLAY_MOUNTINFO: &str = "\
2 10 0:2 / /dev rw,nosuid,relatime shared:2 - tmpfs tmpfs rw,mode=0755
3 2 0:3 / /dev/pts rw,relatime shared:3 - devpts devpts rw
4 10 0:4 / /proc rw,relatime shared:4 - proc proc rw,hidepid=2,gid=3009
5 10 0:5 / /sys rw,relatime shared:5 - sysfs sysfs rw
6 5 0:6 / /sys/fs/selinux rw,relatime shared:6 - selinuxfs selinuxfs rw
7 10 0:7 / /mnt rw,nosuid,nodev,noexec,relatime shared:7 - tmpfs tmpfs rw,mode=0755,uid=0,gid=1000
8 10 0:8 / /debug_ramdisk rw,nosuid,nodev,noexec,relatime shared:8 - tmpfs tmpfs rw,mode=0755,uid=0,gid=0
10 1 253:0 / / ro,nodev,relatime shared:1 - ext4 /dev/block/dm-0 ro,barrier=1
11 10 253:1 / /vendor ro,relatime shared:9 - ext4 /dev/block/dm-1 ro,barrier=1
12 10 253:2 / /product ro,relatime shared:10 - ext4 /dev/block/dm-2 ro,barrier=1
13 10 253:3 / /system_ext ro,relatime shared:11 - ext4 /dev/block/dm-3 ro,barrier=1
14 10 0:10 / /metadata rw,nosuid,nodev,noatime shared:12 - ext4 /dev/block/by-name/metadata rw,discard
9 10 0:9 / /apex rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=0755,uid=0,gid=0
15 10 0:11 / /linkerconfig rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=0755,uid=0,gid=0
16 7 0:7 /user /mnt/installer rw,nosuid,nodev,noexec,relatime shared:13 master:7 - tmpfs tmpfs rw,mode=0755,uid=0,gid=1000
17 7 0:7 /user /mnt/androidwritable rw,nosuid,nodev,noexec,relatime shared:14 master:7 - tmpfs tmpfs rw,mode=0755,uid=0,gid=1000
18 15 0:11 /bootstrap /linkerconfig rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=0755,uid=0,gid=0
19 5 0:12 / /sys/kernel/tracing rw,relatime shared:15 - tracefs tracefs rw,gid=3012
20 9 253:6 / /apex/com.android.runtime@1 ro,nodev,noatime - ext4 /dev/block/dm-6 ro,dirsync
21 9 253:6 / /apex/com.android.runtime ro,nodev,noatime - ext4 /dev/block/dm-6 ro,dirsync
22 9 253:7 / /apex/com.android.art@340090000 ro,nodev,noexec,noatime - ext4 /dev/block/dm-7 ro,dirsync
23 9 253:7 / /apex/com.android.art ro,nodev,noexec,noatime - ext4 /dev/block/dm-7 ro,dirsync
24 9 0:9 /.bootstrap-apex-info-list.xml /apex/apex-info-list.xml rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=0755,uid=0,gid=0
25 2 0:13 / /dev/binderfs rw,relatime shared:16 - binder binder rw,stats=global
26 10 0:14 / /config rw,nosuid,nodev,noexec,relatime shared:17 - configfs configfs rw
27 5 0:15 / /sys/fs/bpf rw,nosuid,nodev,noexec,relatime shared:18 - bpf bpf rw
28 5 0:16 / /sys/fs/pstore rw,nosuid,nodev,noexec,relatime shared:19 - pstore pstore rw
29 10 0:7 /user/0 /storage rw,nosuid,nodev,noexec,relatime master:7 - tmpfs tmpfs rw,mode=0755,uid=0,gid=1000
30 10 253:5 / /data rw,nosuid,nodev,noatime shared:20 - ext4 /dev/block/dm-5 rw,discard
31 10 0:17 / /data_mirror rw,nosuid,nodev,noexec,relatime shared:21 - tmpfs tmpfs rw,mode=0700,uid=0,gid=1000
32 31 253:5 /user /data_mirror/data_ce/null rw,nosuid,nodev,noatime shared:20 - ext4 /dev/block/dm-5 rw,discard
33 7 0:18 / /mnt/user/0/emulated rw,nosuid,nodev,noexec,noatime shared:22 - fuse /dev/fuse rw
34 29 0:18 / /storage/emulated rw,nosuid,nodev,noexec,noatime master:22 - fuse /dev/fuse rw
35 17 0:18 / /mnt/androidwritable/0/emulated rw,nosuid,nodev,noexec,noatime shared:23 master:22 - fuse /dev/fuse rw
36 16 0:18 / /mnt/installer/0/emulated rw,nosuid,nodev,noexec,noatime shared:24 master:22 - fuse /dev/fuse rw
";

    #[test]
    fn android_boot_replay() {
        let mut e = Env::new();
        replay(&mut e, REPLAY);
        assert_eq!(e.info(), REPLAY_MOUNTINFO);
    }
}

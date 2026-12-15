// SPDX-License-Identifier: GPL-3.0-or-later
//! The guest's view of the file system: guest paths resolve inside a host
//! directory, with symbolic links followed the way Linux follows them when
//! that directory is the root.

use std::path::{Path, PathBuf};

use anzu_abi::errno::{EIO, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR};

use crate::tmpfs::NAME_MAX;

/// Linux's limit on symbolic links followed in one lookup.
const MAX_LINKS: u32 = 40;
/// Linux's `PATH_MAX`.
const PATH_MAX: usize = 4096;

/// Host files the guest sees at the same path, whatever the root.
const HOST_DEVICES: &[&str] = &["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"];

/// Where guest paths live on the host.
#[derive(Clone, Debug)]
pub struct Root {
    host: PathBuf,
    shadow: Option<PathBuf>,
}

/// A resolved guest path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// Absolute, normalised, with every followed link replaced.
    pub guest: String,
    /// The host file that backs it.
    pub host: PathBuf,
}

impl Root {
    /// `host` becomes the guest's `/`. A file under `shadow` takes the
    /// place of the file at the same path under `host`.
    pub fn new(host: impl Into<PathBuf>, shadow: Option<PathBuf>) -> Self {
        Root {
            host: host.into(),
            shadow,
        }
    }

    /// The host path for an already normalised guest path, without
    /// following anything.
    pub fn host_path(&self, guest: &str) -> PathBuf {
        if HOST_DEVICES.contains(&guest) {
            return PathBuf::from(guest);
        }
        let rel = guest.trim_start_matches('/');
        if let Some(shadow) = &self.shadow {
            let p = shadow.join(rel);
            if p.symlink_metadata().is_ok_and(|m| m.is_file()) {
                return p;
            }
        }
        if rel.is_empty() {
            self.host.clone()
        } else {
            self.host.join(rel)
        }
    }

    /// Resolves `path` relative to the guest directory `base` (absolute).
    /// The last component is followed if it is a link and `follow` is set;
    /// it need not exist. Every earlier component must exist and resolve to
    /// a directory. Errors are Linux errno values.
    pub fn resolve(&self, base: &str, path: &str, follow: bool) -> Result<Resolved, i64> {
        if path.len() >= PATH_MAX {
            return Err(ENAMETOOLONG);
        }
        if path.is_empty() {
            return Err(ENOENT);
        }
        let trailing_slash = path.ends_with('/');
        // Components still to walk, last first, so links can push theirs.
        let mut todo: Vec<String> = Vec::new();
        push_components(&mut todo, path);
        let mut done: Vec<String> = if path.starts_with('/') {
            Vec::new()
        } else {
            base.split('/')
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let mut links = 0;
        while let Some(c) = todo.pop() {
            match c.as_str() {
                "." => continue,
                ".." => {
                    done.pop();
                    continue;
                }
                _ => {}
            }
            // Check bytes as each component is reached, including expanded
            // link targets. Earlier lookups must retain their own errors.
            if c.len() > NAME_MAX {
                return Err(ENAMETOOLONG);
            }
            let last = todo.is_empty();
            done.push(c);
            let guest = join(&done);
            let host = self.host_path(&guest);
            let meta = match host.symlink_metadata() {
                Ok(m) => m,
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    let Some(code) = err.raw_os_error() else {
                        return Err(EIO);
                    };
                    #[cfg(target_vendor = "apple")]
                    return Err(crate::errno::from_darwin(code));
                    #[cfg(not(target_vendor = "apple"))]
                    return Err(i64::from(code));
                }
                Err(_) if last => break,
                // The host devices are reachable even in a root without /dev.
                Err(_) if guest == "/dev" => continue,
                Err(_) => return Err(ENOENT),
            };
            if meta.file_type().is_symlink() && (!last || follow || trailing_slash) {
                links += 1;
                if links > MAX_LINKS {
                    return Err(ELOOP);
                }
                let target = std::fs::read_link(&host).map_err(|_| ENOENT)?;
                let target = target.to_string_lossy().into_owned();
                done.pop();
                if target.starts_with('/') {
                    done.clear();
                }
                push_components(&mut todo, &target);
                continue;
            }
            if (!last || trailing_slash) && !host.is_dir() {
                return Err(ENOTDIR);
            }
        }
        let guest = join(&done);
        let host = self.host_path(&guest);
        Ok(Resolved { guest, host })
    }

    /// The host directory that is the guest's `/`.
    pub fn host_root(&self) -> &Path {
        &self.host
    }
}

/// `path` relative to `base`, with `.` and `..` removed lexically and no
/// link followed.
pub fn normalize(base: &str, path: &str) -> String {
    let mut done: Vec<String> = Vec::new();
    let start = if path.starts_with('/') { "" } else { base };
    for c in start.split('/').chain(path.split('/')) {
        match c {
            "" | "." => {}
            ".." => {
                done.pop();
            }
            _ => done.push(c.to_owned()),
        }
    }
    join(&done)
}

fn push_components(todo: &mut Vec<String>, path: &str) {
    for c in path.split('/').filter(|c| !c.is_empty()).rev() {
        todo.push(c.to_owned());
    }
}

fn join(components: &[String]) -> String {
    if components.is_empty() {
        "/".to_owned()
    } else {
        let mut s = String::new();
        for c in components {
            s.push('/');
            s.push_str(c);
        }
        s
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn tree() -> (tempfile::TempDir, Root) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::create_dir_all(r.join("system/bin")).unwrap();
        std::fs::create_dir_all(r.join("apex/rt/bin")).unwrap();
        std::fs::write(r.join("apex/rt/bin/linker64"), b"x").unwrap();
        std::fs::write(r.join("system/bin/sh"), b"x").unwrap();
        symlink("/apex/rt/bin/linker64", r.join("system/bin/linker64")).unwrap();
        symlink("sh", r.join("system/bin/ln")).unwrap();
        symlink("/system/bin", r.join("bin")).unwrap();
        symlink("../../../..", r.join("apex/rt/bin/up")).unwrap();
        symlink("loop", r.join("loop")).unwrap();
        let root = Root::new(r, None);
        (d, root)
    }

    fn guest(root: &Root, path: &str) -> Result<String, i64> {
        root.resolve("/", path, true).map(|r| r.guest)
    }

    #[test]
    fn follows_links_inside_the_root() {
        let (d, root) = tree();
        assert_eq!(
            guest(&root, "/bin/linker64").unwrap(),
            "/apex/rt/bin/linker64"
        );
        assert_eq!(guest(&root, "/system/bin/ln").unwrap(), "/system/bin/sh");
        let r = root.resolve("/system", "bin/../bin/./sh", true).unwrap();
        assert_eq!(r.host, d.path().join("system/bin/sh"));
        // `..` never climbs above the root.
        assert_eq!(guest(&root, "/../../system").unwrap(), "/system");
        assert_eq!(guest(&root, "/apex/rt/bin/up/system").unwrap(), "/system");
    }

    #[test]
    fn normalizes_lexically() {
        assert_eq!(normalize("/a/b", "../c/./d"), "/a/c/d");
        assert_eq!(normalize("/a", "/proc/self/fd/3"), "/proc/self/fd/3");
        assert_eq!(normalize("/", "../.."), "/");
    }

    #[test]
    fn keeps_the_last_link_when_asked() {
        let (_d, root) = tree();
        let r = root.resolve("/", "/bin/linker64", false).unwrap();
        assert_eq!(r.guest, "/system/bin/linker64");
    }

    #[test]
    fn reports_linux_errors() {
        let (_d, root) = tree();
        assert_eq!(guest(&root, "/nope/sh"), Err(ENOENT));
        assert_eq!(guest(&root, "/system/bin/sh/x"), Err(ENOTDIR));
        assert_eq!(guest(&root, "/loop"), Err(ELOOP));
        assert_eq!(guest(&root, ""), Err(ENOENT));
        // A missing last component is fine: it may be about to be created.
        assert_eq!(guest(&root, "/system/new").unwrap(), "/system/new");
    }

    #[test]
    fn shadow_files_win_and_devices_are_the_hosts() {
        let (d, _) = tree();
        let shadow = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(shadow.path().join("system/bin")).unwrap();
        std::fs::write(shadow.path().join("system/bin/sh"), b"y").unwrap();
        let root = Root::new(d.path(), Some(shadow.path().to_owned()));
        let r = root.resolve("/", "/bin/ln", true).unwrap();
        assert_eq!(r.host, shadow.path().join("system/bin/sh"));
        let r = root.resolve("/", "/dev/null", true).unwrap();
        assert_eq!(r.host, PathBuf::from("/dev/null"));
    }
}

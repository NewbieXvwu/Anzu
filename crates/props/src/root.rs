// SPDX-License-Identifier: GPL-3.0-or-later
//! Reading a file of an unpacked image root, whose links point at guest
//! paths: `/odm/etc` is often a link to `/vendor/odm/etc`.

use std::io;
use std::path::{Path, PathBuf};

const MAX_LINKS: usize = 40;

/// The host path of the guest path `path` under `root`, with every link
/// resolved inside `root`.
pub fn resolve(root: &Path, path: &str) -> io::Result<PathBuf> {
    let mut todo: Vec<String> = Vec::new();
    push(&mut todo, path);
    let mut done: Vec<String> = Vec::new();
    let mut links = 0;
    while let Some(c) = todo.pop() {
        match c.as_str() {
            "." => continue,
            ".." => {
                done.pop();
                continue;
            }
            _ => done.push(c),
        }
        let host = root.join(done.join("/"));
        if host.symlink_metadata()?.file_type().is_symlink() {
            links += 1;
            if links > MAX_LINKS {
                return Err(io::Error::other(format!("{path}: too many links")));
            }
            let target = std::fs::read_link(&host)?;
            let target = target.to_string_lossy();
            done.pop();
            if target.starts_with('/') {
                done.clear();
            }
            push(&mut todo, &target);
        }
    }
    Ok(root.join(done.join("/")))
}

/// Reads the guest file `path` under `root`.
pub fn read(root: &Path, path: &str) -> io::Result<Vec<u8>> {
    std::fs::read(resolve(root, path)?)
}

/// Pushes the components of `path`, last first.
fn push(todo: &mut Vec<String>, path: &str) {
    todo.extend(
        path.split('/')
            .filter(|c| !c.is_empty())
            .rev()
            .map(String::from),
    );
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn links_stay_in_the_root() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        std::fs::create_dir_all(r.join("vendor/odm/etc")).unwrap();
        std::fs::write(r.join("vendor/odm/etc/build.prop"), "x=1\n").unwrap();
        std::fs::create_dir(r.join("odm")).unwrap();
        std::os::unix::fs::symlink("/vendor/odm/etc", r.join("odm/etc")).unwrap();
        std::os::unix::fs::symlink("../vendor", r.join("odm/up")).unwrap();
        assert_eq!(read(r, "odm/etc/build.prop").unwrap(), b"x=1\n");
        assert_eq!(read(r, "/odm/up/odm/etc/build.prop").unwrap(), b"x=1\n");
        assert!(read(r, "odm/missing").is_err());
        std::os::unix::fs::symlink("/odm/loop", r.join("odm/loop")).unwrap();
        assert!(read(r, "odm/loop").is_err());
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

//! Synthetic sysfs and `/dev/dri` entries for the virtio-gpu DRM device, plus
//! Linux/Darwin `dev_t` encoding helpers.
//!
//! Layout follows Linux `drivers/gpu/drm/drm_sysfs.c` and
//! `drivers/virtio/virtio_pci_common.c`, matching the sysfs paths that
//! libdrm's `drmGetDevice2` (`xf86drm.c`, MIT) traverses to identify a
//! virtio-gpu device on a PCI bus:
//!
//! - `/sys/dev/char/226:0` and `/sys/dev/char/226:128` ->
//!   `../../devices/pci0000:00/0000:00:02.0/virtio0/drm/{card0,renderD128}`
//! - `/sys/class/drm/{card0,renderD128}` -> the same device directories
//! - `.../drm/{card0,renderD128}/device` -> `../../../virtio0`
//! - `.../virtio0/subsystem` -> `../../../../bus/virtio`
//! - `.../0000:00:02.0/subsystem` -> `../../../bus/pci`
//! - `.../0000:00:02.0/{uevent,vendor,device,subsystem_vendor,subsystem_device,revision}`
//!
//! Symlinks are followed component-by-component before resolving `..`, as in
//! Linux `fs/namei.c` (`path_lookupat`), so lookups such as
//! `/sys/dev/char/226:128/device/../subsystem` resolve through `virtio0` to
//! the parent PCI device's `subsystem` link (`../../../bus/pci`).

/// Linux DRM character device major number (`DRM_MAJOR` in
/// `include/drm/drm_drv.h`).
pub const DRM_MAJOR: u32 = 226;

/// Primary DRM node minor (`/dev/dri/card0`).
pub const DRM_CARD0_MINOR: u32 = 0;

/// Render DRM node minor (`/dev/dri/renderD128`).
pub const DRM_RENDER128_MINOR: u32 = 128;

/// Linux `dirent64` `d_type` constants (`include/linux/fs_types.h`).
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;

/// Encodes `(major, minor)` into a Linux 64-bit `dev_t` (`new_encode_dev` /
/// `makedev` in bionic `sys/sysmacros.h` and `include/linux/kdev_t.h`).
pub const fn linux_makedev(major: u32, minor: u32) -> u64 {
    let ma = major as u64;
    let mi = minor as u64;
    (mi & 0xff) | ((ma & 0xfff) << 8) | ((mi & !0xff) << 12) | ((ma & !0xfff) << 32)
}

/// Encodes `(major, minor)` into a Darwin `dev_t` (`makedev` in XNU
/// `bsd/sys/types.h`: 8-bit major in bits 24..31, 24-bit minor in bits 0..23).
pub const fn darwin_makedev(major: u32, minor: u32) -> i32 {
    ((major << 24) | (minor & 0x00ff_ffff)) as i32
}

/// Converts a Darwin `dev_t` (`st_dev` / `st_rdev`) to Linux `dev_t`.
pub const fn darwin_to_linux_dev(dev: i32) -> u64 {
    let raw = dev as u32;
    linux_makedev(raw >> 24, raw & 0x00ff_ffff)
}

/// Returns the DRM minor number if `path` is one of the served `/dev/dri/*`
/// device nodes.
pub fn drm_minor(path: &str) -> Option<u32> {
    match path {
        "/dev/dri/card0" => Some(DRM_CARD0_MINOR),
        "/dev/dri/renderD128" => Some(DRM_RENDER128_MINOR),
        _ => None,
    }
}

/// A synthetic entry in the runtime's `/sys` or `/dev/dri` namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Directory with `(name, d_type)` entries (excluding `.` and `..`).
    Dir(Vec<(&'static str, u8)>),
    /// Symbolic link with its raw target string.
    Link(String),
    /// Read-only regular file and its contents.
    Text(Vec<u8>),
}

const MAX_SYMLINKS: usize = 40;

const PCI_DEV: &str = "/sys/devices/pci0000:00/0000:00:02.0";
const VIRTIO_DEV: &str = "/sys/devices/pci0000:00/0000:00:02.0/virtio0";
const DRM_CARD0_DIR: &str = "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/card0";
const DRM_RENDER_DIR: &str = "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/renderD128";

/// Direct lookup of a canonical (symlink-free, normalized) path in the
/// synthetic DRM sysfs / `/dev/dri` tree.
fn canonical_node(path: &str) -> Option<Entry> {
    match path {
        "/dev/dri" => Some(Entry::Dir(vec![("card0", DT_CHR), ("renderD128", DT_CHR)])),
        "/sys" => Some(Entry::Dir(vec![
            ("bus", DT_DIR),
            ("class", DT_DIR),
            ("dev", DT_DIR),
            ("devices", DT_DIR),
            ("fs", DT_DIR),
        ])),
        "/sys/bus" => Some(Entry::Dir(vec![("pci", DT_DIR), ("virtio", DT_DIR)])),
        "/sys/bus/pci" | "/sys/bus/virtio" => Some(Entry::Dir(Vec::new())),
        "/sys/class" => Some(Entry::Dir(vec![("drm", DT_DIR)])),
        "/sys/class/drm" => Some(Entry::Dir(vec![("card0", DT_LNK), ("renderD128", DT_LNK)])),
        "/sys/class/drm/card0" | "/sys/dev/char/226:0" => Some(Entry::Link(
            "../../devices/pci0000:00/0000:00:02.0/virtio0/drm/card0".to_owned(),
        )),
        "/sys/class/drm/renderD128" | "/sys/dev/char/226:128" => Some(Entry::Link(
            "../../devices/pci0000:00/0000:00:02.0/virtio0/drm/renderD128".to_owned(),
        )),
        "/sys/dev" => Some(Entry::Dir(vec![("char", DT_DIR)])),
        "/sys/dev/char" => Some(Entry::Dir(vec![("226:0", DT_LNK), ("226:128", DT_LNK)])),
        "/sys/devices" => Some(Entry::Dir(vec![("pci0000:00", DT_DIR)])),
        "/sys/devices/pci0000:00" => Some(Entry::Dir(vec![("0000:00:02.0", DT_DIR)])),
        p if p == PCI_DEV => Some(Entry::Dir(vec![
            ("device", DT_REG),
            ("revision", DT_REG),
            ("subsystem", DT_LNK),
            ("subsystem_device", DT_REG),
            ("subsystem_vendor", DT_REG),
            ("uevent", DT_REG),
            ("vendor", DT_REG),
            ("virtio0", DT_DIR),
        ])),
        "/sys/devices/pci0000:00/0000:00:02.0/subsystem" => {
            Some(Entry::Link("../../../bus/pci".to_owned()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/uevent" => Some(Entry::Text(
            b"DRIVER=virtio-pci\n\
              PCI_CLASS=38000\n\
              PCI_ID=1AF4:1050\n\
              PCI_SUBSYS_ID=1AF4:1100\n\
              PCI_SLOT_NAME=0000:00:02.0\n\
              MODALIAS=pci:v00001AF4d00001050sv00001AF4sd00001100bc03sc80i00\n"
                .to_vec(),
        )),
        "/sys/devices/pci0000:00/0000:00:02.0/vendor"
        | "/sys/devices/pci0000:00/0000:00:02.0/subsystem_vendor" => {
            Some(Entry::Text(b"0x1af4\n".to_vec()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/device" => Some(Entry::Text(b"0x1050\n".to_vec())),
        "/sys/devices/pci0000:00/0000:00:02.0/subsystem_device" => {
            Some(Entry::Text(b"0x1100\n".to_vec()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/revision" => Some(Entry::Text(b"0x01\n".to_vec())),
        p if p == VIRTIO_DEV => Some(Entry::Dir(vec![
            ("device", DT_REG),
            ("drm", DT_DIR),
            ("subsystem", DT_LNK),
            ("uevent", DT_REG),
            ("vendor", DT_REG),
        ])),
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/subsystem" => {
            Some(Entry::Link("../../../../bus/virtio".to_owned()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/uevent" => Some(Entry::Text(
            b"DRIVER=virtio_gpu\nMODALIAS=virtio:d00000010v00001AF4\n".to_vec(),
        )),
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/vendor" => {
            Some(Entry::Text(b"0x1af4\n".to_vec()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/device" => {
            Some(Entry::Text(b"0x0010\n".to_vec()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm" => {
            Some(Entry::Dir(vec![("card0", DT_DIR), ("renderD128", DT_DIR)]))
        }
        p if p == DRM_CARD0_DIR => Some(Entry::Dir(vec![
            ("dev", DT_REG),
            ("device", DT_LNK),
            ("subsystem", DT_LNK),
            ("uevent", DT_REG),
        ])),
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/card0/dev" => {
            Some(Entry::Text(b"226:0\n".to_vec()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/card0/uevent" => Some(Entry::Text(
            b"MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n".to_vec(),
        )),
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/card0/device" => {
            Some(Entry::Link("../../../virtio0".to_owned()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/card0/subsystem" => {
            Some(Entry::Link("../../../../../../class/drm".to_owned()))
        }
        p if p == DRM_RENDER_DIR => Some(Entry::Dir(vec![
            ("dev", DT_REG),
            ("device", DT_LNK),
            ("subsystem", DT_LNK),
            ("uevent", DT_REG),
        ])),
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/renderD128/dev" => {
            Some(Entry::Text(b"226:128\n".to_vec()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/renderD128/uevent" => Some(Entry::Text(
            b"MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n".to_vec(),
        )),
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/renderD128/device" => {
            Some(Entry::Link("../../../virtio0".to_owned()))
        }
        "/sys/devices/pci0000:00/0000:00:02.0/virtio0/drm/renderD128/subsystem" => {
            Some(Entry::Link("../../../../../../class/drm".to_owned()))
        }
        _ => None,
    }
}

/// Resolves an absolute guest `path` (which may contain `.`, `..`, and
/// intermediate symlinks) against the synthetic `/dev/dri` and DRM `/sys`
/// hierarchy.
///
/// Follows intermediate symlinks before handling `..` (matching Linux
/// `path_lookupat`), and follows a final symlink only when `follow` is `true`
/// or when `path` ends with `/`.
///
/// Returns `None` if the path does not belong to the synthetic DRM sysfs /
/// `/dev/dri` tree.
pub fn lookup(path: &str, follow: bool) -> Option<Entry> {
    lookup_resolved(path, follow).map(|(_, entry)| entry)
}

/// Like [`lookup`], but also returns the canonical symlink-resolved guest path
/// (for example `/sys/devices/pci0000:00/0000:00:02.0` when opening
/// `/sys/dev/char/226:128/device/..`) so `openat(dirfd, ...)` resolves
/// relative to the real target directory (`fs/namei.c`, `path_lookupat`).
pub fn lookup_resolved(path: &str, follow: bool) -> Option<(String, Entry)> {
    if !path.starts_with('/') {
        return None;
    }
    let trailing_slash = path.len() > 1 && path.ends_with('/');
    let mut pending: Vec<String> = path
        .split('/')
        .filter(|c| !c.is_empty())
        .rev()
        .map(str::to_owned)
        .collect();
    if pending.is_empty() {
        return None;
    }

    let mut cur: Vec<String> = Vec::new();
    let mut hops = 0usize;

    while let Some(part) = pending.pop() {
        if part == "." {
            continue;
        }
        if part == ".." {
            cur.pop();
            continue;
        }
        cur.push(part);
        let joined = format!("/{}", cur.join("/"));
        let is_last = pending.is_empty();

        // Allow `/dev` as a transparent prefix toward `/dev/dri`.
        if joined == "/dev" && !is_last {
            continue;
        }

        let node = canonical_node(&joined)?;
        match node {
            Entry::Link(target) if !is_last || follow || trailing_slash => {
                hops += 1;
                if hops > MAX_SYMLINKS {
                    return None;
                }
                // Resolve relative symlink against the link's parent directory.
                cur.pop();
                if target.starts_with('/') {
                    cur.clear();
                }
                for seg in target.split('/').filter(|c| !c.is_empty()).rev() {
                    pending.push(seg.to_owned());
                }
            }
            Entry::Text(_) if !is_last || trailing_slash => {
                // Regular file cannot be traversed as a directory.
                return None;
            }
            other if is_last => return Some((joined, other)),
            Entry::Dir(_) => {}
            Entry::Link(_) | Entry::Text(_) => unreachable!(),
        }
    }

    // Path ended on `.` or `..` (e.g. `/sys/dev/char/226:128/device/..`).
    let joined = format!("/{}", cur.join("/"));
    canonical_node(&joined).map(|entry| (joined, entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_t_roundtrip_matches_linux_sysmacros() {
        // Linux major/minor macros:
        //   major(d) = ((d >> 8) & 0xfff) | ((d >> 32) & !0xfff)
        //   minor(d) = (d & 0xff) | ((d >> 12) & !0xff)
        let decode = |d: u64| -> (u32, u32) {
            let maj = (((d >> 8) & 0xfff) | ((d >> 32) & !0xfff)) as u32;
            let min = ((d & 0xff) | ((d >> 12) & !0xff)) as u32;
            (maj, min)
        };

        // Darwin `dev_t` packs an 8-bit major and 24-bit minor.
        for (maj, min) in [(226, 0), (226, 128), (226, 256), (10, 63), (255, 0x1_2345)] {
            let darwin = darwin_makedev(maj, min);
            let linux = darwin_to_linux_dev(darwin);
            assert_eq!(linux, linux_makedev(maj, min));
            assert_eq!(decode(linux), (maj, min));
        }
        // Linux 64-bit `dev_t` also encodes majors above 4095 and minors above 255.
        assert_eq!(decode(linux_makedev(5000, 300)), (5000, 300));
    }

    #[test]
    fn libdrm_virtio_subsystem_and_pci_parent_paths() {
        // 1. Direct readlink libdrm performs in `drmParseSubsystemType`.
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/subsystem", false),
            Some(Entry::Link("../../../../bus/virtio".to_owned()))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:0/device/subsystem", false),
            Some(Entry::Link("../../../../bus/virtio".to_owned()))
        );

        // 2. Following the subsystem link lands on `/sys/bus/virtio`.
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/subsystem", true),
            Some(Entry::Dir(Vec::new()))
        );

        // 3. Parent bus lookup (`drmParseSubsystemType` appends `/..` to the
        //    virtio device path before reading `/subsystem`).
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/../subsystem", false),
            Some(Entry::Link("../../../bus/pci".to_owned()))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:0/device/../subsystem", false),
            Some(Entry::Link("../../../bus/pci".to_owned()))
        );

        // 4. PCI slot & device attributes read by `drmParsePciBusInfo` and
        //    `drmParsePciDeviceInfo`.
        let uevent = match lookup("/sys/dev/char/226:128/device/../uevent", true) {
            Some(Entry::Text(b)) => String::from_utf8(b).unwrap(),
            other => panic!("unexpected uevent entry: {other:?}"),
        };
        assert!(uevent.contains("PCI_SLOT_NAME=0000:00:02.0\n"));
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/../vendor", true),
            Some(Entry::Text(b"0x1af4\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/../device", true),
            Some(Entry::Text(b"0x1050\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/../subsystem_vendor", true),
            Some(Entry::Text(b"0x1af4\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/../subsystem_device", true),
            Some(Entry::Text(b"0x1100\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/../revision", true),
            Some(Entry::Text(b"0x01\n".to_vec()))
        );
    }

    #[test]
    fn sys_class_drm_and_dev_dri_directories() {
        assert_eq!(
            lookup("/dev/dri", true),
            Some(Entry::Dir(vec![("card0", DT_CHR), ("renderD128", DT_CHR),]))
        );
        assert_eq!(
            lookup("/sys/class/drm", true),
            Some(Entry::Dir(vec![("card0", DT_LNK), ("renderD128", DT_LNK),]))
        );
        assert_eq!(
            lookup("/sys/class/drm/renderD128/dev", true),
            Some(Entry::Text(b"226:128\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/class/drm/card0/dev", true),
            Some(Entry::Text(b"226:0\n".to_vec()))
        );
        assert_eq!(
            lookup("/sys/dev/char/226:128/device/drm", true),
            Some(Entry::Dir(vec![("card0", DT_DIR), ("renderD128", DT_DIR),]))
        );
        assert_eq!(lookup("/sys/dev/char/226:99", false), None);
        assert_eq!(lookup("/sys/fs/selinux/enforce", true), None);
    }

    #[test]
    fn drm_minor_lookup() {
        assert_eq!(drm_minor("/dev/dri/card0"), Some(0));
        assert_eq!(drm_minor("/dev/dri/renderD128"), Some(128));
        assert_eq!(drm_minor("/dev/dri/card1"), None);
    }
}

#[test]
fn resolved_sysdir_retains_canonical_path_for_relative_openat() {
    let (resolved, entry) =
        lookup_resolved("/sys/dev/char/226:128/device/..", true).expect("pci dir");
    assert_eq!(resolved, "/sys/devices/pci0000:00/0000:00:02.0");
    assert!(matches!(entry, Entry::Dir(_)));
    // Relative lookup from the retained resolved path reaches PCI files.
    assert_eq!(
        lookup(&format!("{resolved}/vendor"), true),
        Some(Entry::Text(b"0x1af4\n".to_vec()))
    );
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Parser and matcher for Android `service_contexts`, `hwservice_contexts` and
//! `vndservice_contexts` files.
//!
//! Follows `libselinux`'s `label_backends_android.c` and `android/android.c`
//! (public domain / Apache-2.0, Android `platform/external/selinux` revision
//! `a8c5e74f85f869bf236a01ba24181b78f5e39a52`):
//!
//! - Exact name matching across all loaded partitions (`plat`, `system_ext`,
//!   `product`, `vendor`, `odm`), with `*` always sorted last as the default
//!   fallback.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::Error;

/// Partition-ordered paths for binder `service_contexts`.
pub const SERVICE_CONTEXT_PATHS: &[&[&str]] = &[
    &[
        "system/etc/selinux/plat_service_contexts",
        "plat_service_contexts",
    ],
    &[
        "system_ext/etc/selinux/system_ext_service_contexts",
        "system_ext_service_contexts",
    ],
    &[
        "product/etc/selinux/product_service_contexts",
        "product_service_contexts",
    ],
    &[
        "vendor/etc/selinux/vendor_service_contexts",
        "vendor_service_contexts",
    ],
    &[
        "odm/etc/selinux/odm_service_contexts",
        "odm_service_contexts",
    ],
];

/// Partition-ordered paths for HIDL `hwservice_contexts`.
pub const HWSERVICE_CONTEXT_PATHS: &[&[&str]] = &[
    &[
        "system/etc/selinux/plat_hwservice_contexts",
        "plat_hwservice_contexts",
    ],
    &[
        "system_ext/etc/selinux/system_ext_hwservice_contexts",
        "system_ext_hwservice_contexts",
    ],
    &[
        "product/etc/selinux/product_hwservice_contexts",
        "product_hwservice_contexts",
    ],
    &[
        "vendor/etc/selinux/vendor_hwservice_contexts",
        "vendor_hwservice_contexts",
    ],
    &[
        "odm/etc/selinux/odm_hwservice_contexts",
        "odm_hwservice_contexts",
    ],
];

/// Paths for vendor binder `vndservice_contexts`.
pub const VNDSERVICE_CONTEXT_PATHS: &[&[&str]] = &[&[
    "vendor/etc/selinux/vndservice_contexts",
    "vndservice_contexts",
]];

/// Parsed `service_contexts` / `hwservice_contexts` lookup table.
#[derive(Debug, Default, Clone)]
pub struct ServiceContexts {
    exact: HashMap<String, String>,
    default: Option<String>,
}

impl ServiceContexts {
    /// Creates an empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses one `service_contexts` text blob.
    pub fn parse(source: &str, text: &str) -> Result<Self, Error> {
        let mut sc = Self::new();
        sc.push_str(source, text)?;
        Ok(sc)
    }

    /// Loads all existing files from `root` using the given partition path table.
    pub fn from_root_with_paths(root: &Path, path_sets: &[&[&str]]) -> Result<Self, Error> {
        let mut sc = Self::new();
        for alts in path_sets {
            for rel in *alts {
                let path = root.join(rel);
                if path.is_file() {
                    let text = fs::read_to_string(&path).map_err(|source| Error::Io {
                        path: path.clone(),
                        source,
                    })?;
                    sc.push_str(&path.display().to_string(), &text)?;
                    break;
                }
            }
        }
        Ok(sc)
    }

    /// Loads binder `service_contexts` from an unpacked image root.
    pub fn service_from_root(root: &Path) -> Result<Self, Error> {
        Self::from_root_with_paths(root, SERVICE_CONTEXT_PATHS)
    }

    /// Loads HIDL `hwservice_contexts` from an unpacked image root.
    pub fn hwservice_from_root(root: &Path) -> Result<Self, Error> {
        Self::from_root_with_paths(root, HWSERVICE_CONTEXT_PATHS)
    }

    /// Loads vendor binder `vndservice_contexts` from an unpacked image root.
    pub fn vndservice_from_root(root: &Path) -> Result<Self, Error> {
        Self::from_root_with_paths(root, VNDSERVICE_CONTEXT_PATHS)
    }

    /// Appends entries from `text`.
    pub fn push_str(&mut self, source: &str, text: &str) -> Result<(), Error> {
        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let lineno = idx + 1;
            let mut parts = line.split_whitespace();
            let name = parts.next().ok_or_else(|| Error::Parse {
                source: source.to_owned(),
                line: lineno,
                message: "missing service name".to_owned(),
            })?;
            let context = parts.next().ok_or_else(|| Error::Parse {
                source: source.to_owned(),
                line: lineno,
                message: "missing security context".to_owned(),
            })?;
            if parts.next().is_some() {
                return Err(Error::Parse {
                    source: source.to_owned(),
                    line: lineno,
                    message: "too many fields".to_owned(),
                });
            }
            if name == "*" {
                // Keep the first `*` default (matching libselinux linear search),
                // unless not yet set.
                if self.default.is_none() {
                    self.default = Some(context.to_owned());
                }
            } else {
                self.exact
                    .entry(name.to_owned())
                    .or_insert_with(|| context.to_owned());
            }
        }
        Ok(())
    }

    /// Number of entries including `*` if present.
    pub fn len(&self) -> usize {
        self.exact.len() + usize::from(self.default.is_some())
    }

    /// Returns `true` if no entries are loaded.
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.default.is_none()
    }

    /// Looks up `name` by exact match, falling back to `*` if defined.
    pub fn lookup(&self, name: &str) -> Option<&str> {
        self.exact
            .get(name)
            .map(String::as_str)
            .or(self.default.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_beats_wildcard_across_partitions() {
        let mut sc = ServiceContexts::new();
        sc.push_str(
            "plat",
            "\
# platform services
activity    u:object_r:activity_service:s0
window      u:object_r:window_service:s0
*           u:object_r:default_android_service:s0
",
        )
        .unwrap();
        sc.push_str(
            "vendor",
            "vendor.example.IFoo/default u:object_r:hal_foo_service:s0\n",
        )
        .unwrap();

        assert_eq!(
            sc.lookup("activity"),
            Some("u:object_r:activity_service:s0")
        );
        // Vendor service added after plat's `*` still matches exactly.
        assert_eq!(
            sc.lookup("vendor.example.IFoo/default"),
            Some("u:object_r:hal_foo_service:s0")
        );
        // Unknown service falls back to `*`.
        assert_eq!(
            sc.lookup("unknown_service"),
            Some("u:object_r:default_android_service:s0")
        );
        // Prefix of a known service is not an exact match.
        assert_eq!(
            sc.lookup("activit"),
            Some("u:object_r:default_android_service:s0")
        );
    }

    #[test]
    fn hwservice_lookup_without_wildcard() {
        let sc = ServiceContexts::parse(
            "hw",
            "android.hidl.manager::IServiceManager u:object_r:hidl_manager_hwservice:s0\n",
        )
        .unwrap();
        assert_eq!(
            sc.lookup("android.hidl.manager::IServiceManager"),
            Some("u:object_r:hidl_manager_hwservice:s0")
        );
        assert_eq!(sc.lookup("other::IFoo"), None);
    }
}

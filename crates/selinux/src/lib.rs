// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral SELinux context lookup from an unpacked Android system image.
//!
//! Parses Android's text SELinux labelling files — `file_contexts`,
//! `service_contexts`, `hwservice_contexts`, `vndservice_contexts` and
//! `seapp_contexts` — and resolves labels with `libselinux`'s precedence rules.
//!
//! Behaviour follows Android's `platform/external/selinux` (`libselinux`,
//! public domain / Apache-2.0) at `android17-release` revision
//! `a8c5e74f85f869bf236a01ba24181b78f5e39a52` (`label_file.c`, `label_file.h`,
//! `label_backends_android.c`, `android/android.c`, `android/android_seapp.c`).

pub mod file_contexts;
pub mod seapp_contexts;
pub mod service_contexts;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

pub use file_contexts::{FileContexts, FileType};
pub use seapp_contexts::{LevelFrom, Partition, SeappContexts, SeappMatch, SeappQuery};
pub use service_contexts::ServiceContexts;

/// Errors returned while loading or parsing SELinux context files.
#[derive(Debug)]
pub enum Error {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Parse {
        source: String,
        line: usize,
        message: String,
    },
    Regex {
        source: String,
        line: usize,
        pattern: String,
        message: String,
    },
    InvalidSeinfo {
        seinfo: String,
        message: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Parse {
                source,
                line,
                message,
            } => write!(f, "{source}:{line}: {message}"),
            Self::Regex {
                source,
                line,
                pattern,
                message,
            } => write!(f, "{source}:{line}: invalid regex {pattern:?}: {message}"),
            Self::InvalidSeinfo { seinfo, message } => {
                write!(f, "invalid seinfo {seinfo:?}: {message}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// All text SELinux context tables loaded from an unpacked Android image root.
#[derive(Debug, Default)]
pub struct Policy {
    pub files: FileContexts,
    pub services: ServiceContexts,
    pub hwservices: ServiceContexts,
    pub vndservices: ServiceContexts,
    pub seapp: SeappContexts,
}

impl Policy {
    /// Loads all available SELinux context tables from an unpacked image root
    /// (such as `work/images/<name>/rootfs`) in `libselinux`'s partition order.
    pub fn from_root(root: &Path) -> Result<Self, Error> {
        Ok(Self {
            files: FileContexts::from_root(root)?,
            services: ServiceContexts::service_from_root(root)?,
            hwservices: ServiceContexts::hwservice_from_root(root)?,
            vndservices: ServiceContexts::vndservice_from_root(root)?,
            seapp: SeappContexts::from_root(root)?,
        })
    }

    /// Looks up a file security context.
    pub fn file_context(&self, path: &str, file_type: Option<FileType>) -> Option<&str> {
        self.files.lookup(path, file_type)
    }

    /// Looks up a binder service security context.
    pub fn service_context(&self, name: &str) -> Option<&str> {
        self.services.lookup(name)
    }

    /// Looks up a HIDL hardware service security context.
    pub fn hwservice_context(&self, name: &str) -> Option<&str> {
        self.hwservices.lookup(name)
    }

    /// Looks up a vendor binder service security context.
    pub fn vndservice_context(&self, name: &str) -> Option<&str> {
        self.vndservices.lookup(name)
    }

    /// Computes an app's process domain context from `seapp_contexts`.
    pub fn app_domain(&self, query: &SeappQuery<'_>) -> Option<SeappMatch> {
        self.seapp.lookup_domain(query)
    }

    /// Computes an app's data-file context from `seapp_contexts`.
    pub fn app_data_type(&self, query: &SeappQuery<'_>) -> Option<SeappMatch> {
        self.seapp.lookup_data_type(query)
    }
}

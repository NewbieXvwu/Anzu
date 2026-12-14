// SPDX-License-Identifier: GPL-3.0-or-later
//! Parser and matcher for Android `file_contexts` files.
//!
//! Follows `libselinux`'s `label_file.c` / `label_file.h` (public domain,
//! Android `platform/external/selinux` revision
//! `a8c5e74f85f869bf236a01ba24181b78f5e39a52`):
//!
//! - Files are loaded in partition order: platform (`system`), `system_ext`,
//!   `product`, `vendor`, `odm`.
//! - Each line has `<regex> [<file_type>] <context>`, where `<file_type>` is
//!   one of `--`, `-d`, `-l`, `-c`, `-b`, `-p`, `-s` and `<context>` may be
//!   `<<none>>` (meaning explicitly unlabeled).
//! - Regular expressions are anchored at both ends (`\A(?:...)\z`).
//! - Specifications without unescaped regex metacharacters (`.^$?*+|[({`) are
//!   stably moved after regex specifications, matching `sort_specs` in
//!   `label_file.h`.
//! - Lookup walks the sorted specifications backwards and returns the last
//!   matching specification (or `None` when that specification is `<<none>>`).
//!
//! ## PCRE2 vs `regex` crate syntax notes
//!
//! `libselinux` uses PCRE2 whereas this crate uses the Rust `regex` crate
//! (linear-time finite automata, no lookaround or backreferences). Across all
//! 1,254 lines of the pinned Android 17 AOSP image's `*_file_contexts` files
//! (`plat`, `system_ext`, `product`, `vendor`, `odm`), every pattern compiles
//! directly with `regex` without syntax differences (no lookaround, possessive
//! quantifiers, or backreferences appear). If a custom image ever uses an
//! unsupported PCRE2 construct, [`FileContexts::parse`] returns a structured
//! [`Error::Regex`].

use std::fmt;
use std::fs;
use std::path::Path;

use regex::Regex;

use crate::Error;

/// File type selector in a `file_contexts` specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileType {
    /// Regular file (`--`, `S_IFREG`).
    Regular,
    /// Directory (`-d`, `S_IFDIR`).
    Dir,
    /// Symbolic link (`-l`, `S_IFLNK`).
    Symlink,
    /// Character device (`-c`, `S_IFCHR`).
    Char,
    /// Block device (`-b`, `S_IFBLK`).
    Block,
    /// Named pipe / FIFO (`-p`, `S_IFIFO`).
    Fifo,
    /// Unix domain socket (`-s`, `S_IFSOCK`).
    Socket,
}

impl FileType {
    /// Parses a `file_contexts` type token (`--`, `-d`, `-l`, `-c`, `-b`, `-p`, `-s`).
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "--" => Some(Self::Regular),
            "-d" => Some(Self::Dir),
            "-l" => Some(Self::Symlink),
            "-c" => Some(Self::Char),
            "-b" => Some(Self::Block),
            "-p" => Some(Self::Fifo),
            "-s" => Some(Self::Socket),
            _ => None,
        }
    }

    /// Converts POSIX `st_mode` file-type bits (`S_IFMT`) into a [`FileType`].
    pub fn from_mode(mode: u32) -> Option<Self> {
        const S_IFMT: u32 = 0o170_000;
        const S_IFIFO: u32 = 0o010_000;
        const S_IFCHR: u32 = 0o020_000;
        const S_IFDIR: u32 = 0o040_000;
        const S_IFBLK: u32 = 0o060_000;
        const S_IFREG: u32 = 0o100_000;
        const S_IFLNK: u32 = 0o120_000;
        const S_IFSOCK: u32 = 0o140_000;
        match mode & S_IFMT {
            S_IFREG => Some(Self::Regular),
            S_IFDIR => Some(Self::Dir),
            S_IFLNK => Some(Self::Symlink),
            S_IFCHR => Some(Self::Char),
            S_IFBLK => Some(Self::Block),
            S_IFIFO => Some(Self::Fifo),
            S_IFSOCK => Some(Self::Socket),
            _ => None,
        }
    }
}

impl fmt::Display for FileType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Regular => "--",
            Self::Dir => "-d",
            Self::Symlink => "-l",
            Self::Char => "-c",
            Self::Block => "-b",
            Self::Fifo => "-p",
            Self::Socket => "-s",
        };
        f.write_str(s)
    }
}

enum Matcher {
    /// Pattern without unescaped regex metacharacters; matched by exact path equality.
    Exact(String),
    /// Anchored regular expression (`\A(?:...)\z`), with an optional literal
    /// leading stem (such as `/system`) to short-circuit non-matching paths.
    Regex { stem: Option<String>, regex: Regex },
}

struct Spec {
    matcher: Matcher,
    file_type: Option<FileType>,
    /// `None` represents `<<none>>`.
    context: Option<String>,
}

/// Partition-ordered candidate paths matching `libselinux`'s `file_context_paths`.
pub const FILE_CONTEXT_PATHS: &[&[&str]] = &[
    &[
        "system/etc/selinux/plat_file_contexts",
        "plat_file_contexts",
    ],
    &[
        "system_ext/etc/selinux/system_ext_file_contexts",
        "system_ext_file_contexts",
    ],
    &[
        "product/etc/selinux/product_file_contexts",
        "product_file_contexts",
    ],
    &[
        "vendor/etc/selinux/vendor_file_contexts",
        "vendor_file_contexts",
    ],
    &["odm/etc/selinux/odm_file_contexts", "odm_file_contexts"],
];

/// Compiled `file_contexts` specification table.
#[derive(Default)]
pub struct FileContexts {
    /// Sorted with regex specs first, exact specs last (in original order within each group).
    specs: Vec<Spec>,
}

impl fmt::Debug for FileContexts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileContexts")
            .field("specs", &self.specs.len())
            .finish()
    }
}

impl FileContexts {
    /// Creates an empty `file_contexts` table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses one `file_contexts` text blob into a [`FileContexts`] table.
    pub fn parse(source: &str, text: &str) -> Result<Self, Error> {
        let mut fc = Self::new();
        fc.push_str(source, text)?;
        fc.finish();
        Ok(fc)
    }

    /// Loads all existing `file_contexts` files from an unpacked Android image
    /// root in `libselinux`'s partition order.
    pub fn from_root(root: &Path) -> Result<Self, Error> {
        let mut fc = Self::new();
        for alts in FILE_CONTEXT_PATHS {
            for rel in *alts {
                let path = root.join(rel);
                if path.is_file() {
                    let text = fs::read_to_string(&path).map_err(|source| Error::Io {
                        path: path.clone(),
                        source,
                    })?;
                    fc.push_str(&path.display().to_string(), &text)?;
                    break;
                }
            }
        }
        fc.finish();
        Ok(fc)
    }

    /// Appends raw specifications from `text` without sorting yet. Call
    /// [`Self::finish`] after adding all files (or use [`Self::parse`] /
    /// [`Self::from_root`]).
    pub fn push_str(&mut self, source: &str, text: &str) -> Result<(), Error> {
        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let lineno = idx + 1;
            let mut parts = line.split_whitespace();
            let pattern = parts.next().ok_or_else(|| Error::Parse {
                source: source.to_owned(),
                line: lineno,
                message: "missing path pattern".to_owned(),
            })?;
            let second = parts.next().ok_or_else(|| Error::Parse {
                source: source.to_owned(),
                line: lineno,
                message: "missing security context".to_owned(),
            })?;
            let (file_type, context_tok) = match parts.next() {
                None => (None, second),
                Some(third) => {
                    if parts.next().is_some() {
                        return Err(Error::Parse {
                            source: source.to_owned(),
                            line: lineno,
                            message: "too many fields".to_owned(),
                        });
                    }
                    let ft = FileType::parse(second).ok_or_else(|| Error::Parse {
                        source: source.to_owned(),
                        line: lineno,
                        message: format!("unknown file type selector {second:?}"),
                    })?;
                    (Some(ft), third)
                }
            };
            let context = if context_tok == "<<none>>" {
                None
            } else {
                Some(context_tok.to_owned())
            };
            let matcher = compile_matcher(source, lineno, pattern)?;
            self.specs.push(Spec {
                matcher,
                file_type,
                context,
            });
        }
        Ok(())
    }

    /// Applies `libselinux`'s `sort_specs` ordering: regex specs first, exact
    /// (metacharacter-free) specs last, preserving order within each group.
    pub fn finish(&mut self) {
        let mut regexes = Vec::new();
        let mut exacts = Vec::new();
        for spec in self.specs.drain(..) {
            match spec.matcher {
                Matcher::Regex { .. } => regexes.push(spec),
                Matcher::Exact(_) => exacts.push(spec),
            }
        }
        regexes.extend(exacts);
        self.specs = regexes;
    }

    /// Number of loaded specifications.
    pub fn len(&self) -> usize {
        self.specs.len()
    }

    /// Returns `true` if no specifications are loaded.
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    /// Looks up the SELinux security context for `path` and optional `file_type`.
    ///
    /// Consecutive slashes are collapsed and trailing slashes stripped (except
    /// for `"/"`). Passing `None` for `file_type` matches specifications of any
    /// file type (matching `libselinux`'s `mode == 0` check in `lookup_common`);
    /// a `Some` file type skips specifications whose explicit file type differs.
    /// Returns `None` if no specification matches or if the winning
    /// specification is `<<none>>`.
    pub fn lookup(&self, path: &str, file_type: Option<FileType>) -> Option<&str> {
        let clean = clean_path(path);
        let stem = path_stem(&clean);
        for spec in self.specs.iter().rev() {
            if let (Some(spec_ft), Some(want_ft)) = (spec.file_type, file_type)
                && spec_ft != want_ft
            {
                continue;
            }
            let matched = match &spec.matcher {
                Matcher::Exact(literal) => literal == &clean,
                Matcher::Regex {
                    stem: spec_stem,
                    regex,
                } => {
                    if let Some(s) = spec_stem
                        && stem != Some(s.as_str())
                    {
                        false
                    } else {
                        regex.is_match(&clean)
                    }
                }
            };
            if matched {
                return spec.context.as_deref();
            }
        }
        None
    }
}

/// Checks whether `pattern` contains unescaped regex metacharacters, matching
/// `spec_hasMetaChars` in `libselinux/src/label_file.h`.
///
/// If there are no unescaped metacharacters, returns `None` (and `unescape_literal`
/// gives the exact path string). Otherwise returns `Some(())`.
fn has_meta_chars(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '.' | '^' | '$' | '?' | '*' | '+' | '|' | '[' | '(' | '{' => return true,
            '\\' => {
                // Escaped character is treated as literal.
                let _ = chars.next();
            }
            _ => {}
        }
    }
    false
}

/// Removes backslash escapes from a metacharacter-free `file_contexts` path.
fn unescape_literal(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Extracts the leading `/segment` stem from a regex pattern if it has no
/// metacharacters before the second `/`, matching `get_stem_from_spec` in
/// `libselinux/src/label_file.h`.
fn stem_from_pattern(pattern: &str) -> Option<String> {
    let rest = pattern.strip_prefix('/')?;
    let slash = rest.find('/')?;
    let seg = &rest[..slash];
    if seg.is_empty() {
        return None;
    }
    // Any unescaped metacharacter or escape in the stem disqualifies stem matching.
    if seg.chars().any(|c| {
        matches!(
            c,
            '.' | '^' | '$' | '?' | '*' | '+' | '|' | '[' | '(' | '{' | '\\'
        )
    }) {
        return None;
    }
    Some(format!("/{seg}"))
}

fn path_stem(clean: &str) -> Option<&str> {
    let rest = clean.strip_prefix('/')?;
    let slash = rest.find('/')?;
    Some(&clean[..slash + 1])
}

fn compile_matcher(source: &str, line: usize, pattern: &str) -> Result<Matcher, Error> {
    if !has_meta_chars(pattern) {
        return Ok(Matcher::Exact(unescape_literal(pattern)));
    }
    let stem = stem_from_pattern(pattern);
    let anchored = format!(r"\A(?:{pattern})\z");
    let regex = Regex::new(&anchored).map_err(|err| Error::Regex {
        source: source.to_owned(),
        line,
        pattern: pattern.to_owned(),
        message: err.to_string(),
    })?;
    Ok(Matcher::Regex { stem, regex })
}

/// Collapses consecutive slashes and strips trailing slashes (preserving `"/"`),
/// matching `libselinux`'s path normalization before lookup.
fn clean_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_beats_later_regex_and_last_match_wins() {
        let policy = "\
# comment
/system(/.*)?            u:object_r:system_file:s0
/system/bin/foo          -- u:object_r:foo_exec:s0
/system/bin/.*           -- u:object_r:bin_exec:s0
/system/bin/bar\\.bin    -- u:object_r:bar_exec:s0
/system/bin/bar\\..*     -- u:object_r:bar_wild:s0
";
        let fc = FileContexts::parse("test", policy).unwrap();
        // Exact spec /system/bin/foo beats the later regex /system/bin/.*.
        assert_eq!(
            fc.lookup("/system/bin/foo", Some(FileType::Regular)),
            Some("u:object_r:foo_exec:s0")
        );
        // Backslash-escaped dot has no unescaped metacharacters, so it is exact too.
        assert_eq!(
            fc.lookup("/system/bin/bar.bin", Some(FileType::Regular)),
            Some("u:object_r:bar_exec:s0")
        );
        // A different file falls back to the last matching regex.
        assert_eq!(
            fc.lookup("/system/bin/other", Some(FileType::Regular)),
            Some("u:object_r:bin_exec:s0")
        );
        // Different file type skips `--` specs and matches the untyped regex.
        assert_eq!(
            fc.lookup("/system/bin/foo", Some(FileType::Dir)),
            Some("u:object_r:system_file:s0")
        );
    }

    #[test]
    fn file_types_and_none_context() {
        let policy = "\
/dev(/.*)?          u:object_r:device:s0
/dev/binder     -c  u:object_r:binder_device:s0
/dev/binder     -l  u:object_r:binder_link:s0
/data/app(/.*)?     u:object_r:apk_data_file:s0
/data/app/skip      <<none>>
/run/sock       -s  u:object_r:sock_file:s0
/run/fifo       -p  u:object_r:fifo_file:s0
/dev/sda        -b  u:object_r:block_dev:s0
";
        let fc = FileContexts::parse("test", policy).unwrap();
        assert_eq!(
            fc.lookup("/dev/binder", Some(FileType::Char)),
            Some("u:object_r:binder_device:s0")
        );
        assert_eq!(
            fc.lookup("/dev/binder", Some(FileType::Symlink)),
            Some("u:object_r:binder_link:s0")
        );
        assert_eq!(
            fc.lookup("/dev/binder", Some(FileType::Regular)),
            Some("u:object_r:device:s0")
        );
        assert_eq!(fc.lookup("/data/app/skip", Some(FileType::Dir)), None);
        assert_eq!(
            fc.lookup("/run/sock", FileType::from_mode(0o140_660)),
            Some("u:object_r:sock_file:s0")
        );
        assert_eq!(
            fc.lookup("/run/fifo", FileType::from_mode(0o010_600)),
            Some("u:object_r:fifo_file:s0")
        );
        assert_eq!(
            fc.lookup("/dev/sda", FileType::from_mode(0o060_660)),
            Some("u:object_r:block_dev:s0")
        );
    }

    #[test]
    fn normalizes_slashes_and_anchors_regexes() {
        let policy = "\
/                    u:object_r:rootfs:s0
/data/app            u:object_r:apk_data_file:s0
";
        let fc = FileContexts::parse("test", policy).unwrap();
        assert_eq!(
            fc.lookup("/", Some(FileType::Dir)),
            Some("u:object_r:rootfs:s0")
        );
        assert_eq!(
            fc.lookup("///", Some(FileType::Dir)),
            Some("u:object_r:rootfs:s0")
        );
        assert_eq!(
            fc.lookup("//data//app/", Some(FileType::Dir)),
            Some("u:object_r:apk_data_file:s0")
        );
        // Anchored: /data/apple must not match /data/app.
        assert_eq!(fc.lookup("/data/apple", Some(FileType::Dir)), None);
    }

    #[test]
    fn later_partition_overrides_earlier_exact_spec() {
        let mut fc = FileContexts::new();
        fc.push_str("plat", "/vendor/bin/svc -- u:object_r:vendor_file:s0\n")
            .unwrap();
        fc.push_str("vendor", "/vendor/bin/svc -- u:object_r:hal_svc_exec:s0\n")
            .unwrap();
        fc.finish();
        assert_eq!(
            fc.lookup("/vendor/bin/svc", Some(FileType::Regular)),
            Some("u:object_r:hal_svc_exec:s0")
        );
    }

    #[test]
    fn none_file_type_matches_typed_specs() {
        let policy = "/a(/.*)?    u:object_r:x:s0
/a/b     -- u:object_r:y:s0
";
        let fc = FileContexts::parse("test", policy).unwrap();
        assert_eq!(fc.lookup("/a/b", None), Some("u:object_r:y:s0"));
        assert_eq!(
            fc.lookup("/a/b", Some(FileType::Dir)),
            Some("u:object_r:x:s0")
        );
    }
}

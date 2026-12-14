// SPDX-License-Identifier: GPL-3.0-or-later
//! Parser and matcher for Android `seapp_contexts` files.
//!
//! Follows `libselinux`'s `android/android_seapp.c` (public domain / Apache-2.0,
//! Android `platform/external/selinux` revision
//! `a8c5e74f85f869bf236a01ba24181b78f5e39a52`):
//!
//! - Loads partition files in order (`system`, `system_ext`, `product`, `vendor`,
//!   `odm`) and sorts every entry by `seapp_context_cmp`:
//!   1. `isSystemServer=true` first
//!   2. specified `isEphemeralApp=` before unspecified
//!   3. specified `user=` before unspecified; exact before prefix; longer prefix first
//!   4. specified `seinfo=` before unspecified
//!   5. specified `name=` before unspecified; exact before prefix; longer prefix first
//!   6. specified `isPrivApp=` before unspecified
//!   7. higher `minTargetSdkVersion=` first (default 0)
//!   8. `fromRunAs=true` first
//!   9. platform partition (`system`, `system_ext`, `product`) before vendor (`vendor`, `odm`)
//! - Supports both structured [`SeappQuery`] fields and Android's colon-separated
//!   `seinfo` string (e.g. `"default:targetSdkVersion=37:complete"` or
//!   `"platform:privapp:targetSdkVersion=37:partition=system:complete"`).
//! - Computes MLS category ranges for `levelFrom=none|app|user|all`.

use std::cmp::Ordering;
use std::fs;
use std::path::Path;

use crate::Error;

/// Android multi-user UID stride (`AID_USER_OFFSET`).
pub const AID_USER_OFFSET: u32 = 100_000;
/// First regular app UID within a user (`AID_APP_START`).
pub const AID_APP_START: u32 = 10_000;
/// First SDK sandbox UID within a user (`AID_SDK_SANDBOX_PROCESS_START`).
pub const AID_SDK_SANDBOX_PROCESS_START: u32 = 20_000;
/// First PCC component UID within a user (`AID_PCC_COMPONENT_PROCESS_START`).
pub const AID_PCC_COMPONENT_PROCESS_START: u32 = 30_000;
/// Last PCC component UID within a user (`AID_PCC_COMPONENT_PROCESS_END`).
pub const AID_PCC_COMPONENT_PROCESS_END: u32 = 39_999;
/// First isolated service UID within a user (`AID_ISOLATED_START`).
pub const AID_ISOLATED_START: u32 = 90_000;

const CAT_MAPPING_MAX_ID: u32 = 65_536;

/// Partition a `seapp_contexts` file belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Partition {
    System,
    SystemExt,
    Product,
    Vendor,
    Odm,
}

impl Partition {
    /// Matches `is_platform()` in `android_seapp.c`: `system`, `system_ext` and
    /// `product` are platform partitions; `vendor` and `odm` are vendor.
    pub fn is_platform(self) -> bool {
        matches!(self, Self::System | Self::SystemExt | Self::Product)
    }
}

/// Partition-ordered candidate paths matching `seapp_context_paths` in `android_seapp.c`.
pub const SEAPP_CONTEXT_PATHS: &[(Partition, &[&str])] = &[
    (
        Partition::System,
        &[
            "system/etc/selinux/plat_seapp_contexts",
            "plat_seapp_contexts",
        ],
    ),
    (
        Partition::SystemExt,
        &[
            "system_ext/etc/selinux/system_ext_seapp_contexts",
            "system_ext_seapp_contexts",
        ],
    ),
    (
        Partition::Product,
        &[
            "product/etc/selinux/product_seapp_contexts",
            "product_seapp_contexts",
        ],
    ),
    (
        Partition::Vendor,
        &[
            "vendor/etc/selinux/vendor_seapp_contexts",
            "vendor_seapp_contexts",
        ],
    ),
    (
        Partition::Odm,
        &["odm/etc/selinux/odm_seapp_contexts", "odm_seapp_contexts"],
    ),
];

/// MLS category derivation mode (`levelFrom=...`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LevelFrom {
    #[default]
    None,
    App,
    User,
    All,
}

impl LevelFrom {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "app" => Some(Self::App),
            "user" => Some(Self::User),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    /// Formats the MLS range string (`s0...`) matching `set_range_from_level` in
    /// `android_seapp.c`.
    pub fn format_range(self, userid: u32, appid: u32) -> String {
        match self {
            Self::None => "s0".to_owned(),
            Self::App => format!("s0:c{},c{}", appid & 0xff, 256 + ((appid >> 8) & 0xff)),
            Self::User => format!(
                "s0:c{},c{}",
                512 + (userid & 0xff),
                768 + ((userid >> 8) & 0xff)
            ),
            Self::All => format!(
                "s0:c{},c{},c{},c{}",
                appid & 0xff,
                256 + ((appid >> 8) & 0xff),
                512 + (userid & 0xff),
                768 + ((userid >> 8) & 0xff)
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrefixStr {
    /// Raw string as written (including trailing `*` if `is_prefix`).
    raw: String,
    is_prefix: bool,
}

impl PrefixStr {
    fn new(s: &str) -> Self {
        let is_prefix = s.ends_with('*');
        Self {
            raw: s.to_owned(),
            is_prefix,
        }
    }

    /// Matches case-insensitively like `libselinux`'s `strcasecmp` / `strncasecmp`.
    fn matches(&self, candidate: &str) -> bool {
        if self.is_prefix {
            let prefix = &self.raw[..self.raw.len() - 1];
            candidate
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        } else {
            candidate.eq_ignore_ascii_case(&self.raw)
        }
    }
}

#[derive(Debug, Clone)]
struct SeappSpec {
    // Input selectors
    is_system_server: bool,
    is_ephemeral_app: Option<bool>,
    user: Option<PrefixStr>,
    seinfo: Option<String>,
    name: Option<PrefixStr>,
    is_priv_app: Option<bool>,
    min_target_sdk_version: i32,
    from_run_as: bool,
    is_isolated_compute_app: bool,
    is_sdk_sandbox_audit: bool,
    is_sdk_sandbox_next: bool,
    // Outputs
    domain: Option<String>,
    file_type: Option<String>,
    level: Option<String>,
    level_from: LevelFrom,
    partition: Partition,
}

impl SeappSpec {
    fn cmp_precedence(&self, other: &Self) -> Ordering {
        // 1. isSystemServer=true first
        match (self.is_system_server, other.is_system_server) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // 2. specified isEphemeralApp= first
        match (
            self.is_ephemeral_app.is_some(),
            other.is_ephemeral_app.is_some(),
        ) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // 3. user= specified > exact > longer prefix
        match (&self.user, &other.user) {
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (Some(a), Some(b)) => {
                if a.is_prefix != b.is_prefix {
                    return if b.is_prefix {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    };
                }
                if a.is_prefix && a.raw.len() != b.raw.len() {
                    return b.raw.len().cmp(&a.raw.len());
                }
            }
            (None, None) => {}
        }
        // 4. specified seinfo= first
        match (self.seinfo.is_some(), other.seinfo.is_some()) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // 5. name= specified > exact > longer prefix
        match (&self.name, &other.name) {
            (Some(_), None) => return Ordering::Less,
            (None, Some(_)) => return Ordering::Greater,
            (Some(a), Some(b)) => {
                if a.is_prefix != b.is_prefix {
                    return if b.is_prefix {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    };
                }
                if a.is_prefix && a.raw.len() != b.raw.len() {
                    return b.raw.len().cmp(&a.raw.len());
                }
            }
            (None, None) => {}
        }
        // 6. specified isPrivApp= first
        match (self.is_priv_app.is_some(), other.is_priv_app.is_some()) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // 7. higher minTargetSdkVersion= first
        match other
            .min_target_sdk_version
            .cmp(&self.min_target_sdk_version)
        {
            Ordering::Equal => {}
            ord => return ord,
        }
        // 8. fromRunAs=true first
        match (self.from_run_as, other.from_run_as) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        // 9. platform partitions before vendor partitions
        match (self.partition.is_platform(), other.partition.is_platform()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            _ => Ordering::Equal,
        }
    }
}

/// Inputs to a `seapp_contexts` lookup.
///
/// Callers can either populate the structured fields directly or pass an
/// Android `seinfo` string with colon-separated suffixes via
/// [`SeappQuery::from_seinfo`] (such as `"default:targetSdkVersion=37:complete"`).
#[derive(Debug, Clone, Default)]
pub struct SeappQuery<'a> {
    /// Full Linux/Android UID (encoding both user id and app id).
    pub uid: u32,
    /// Optional explicit username (for system UIDs below `AID_APP_START`).
    /// When `None`, well-known Android system UIDs (`system`, `radio`,
    /// `bluetooth`, `shell`, `nfc`, `network_stack`, `secure_element`,
    /// `shared_relro`, `webview_zygote`) and app/sandbox/isolated UID ranges
    /// are resolved automatically.
    pub user: Option<&'a str>,
    pub is_system_server: bool,
    /// Base `seinfo` tag (e.g. `"default"`, `"platform"`, `"media"`).
    pub seinfo: Option<&'a str>,
    /// Package or process name (e.g. `"com.example.app"`).
    pub name: Option<&'a str>,
    pub is_priv_app: bool,
    pub is_ephemeral_app: bool,
    pub target_sdk_version: i32,
    pub from_run_as: bool,
    pub is_isolated_compute_app: bool,
    pub is_sdk_sandbox_audit: bool,
    pub is_sdk_sandbox_next: bool,
}

impl<'a> SeappQuery<'a> {
    /// Parses Android's colon-separated `seinfo` string (matching `parse_seinfo`
    /// in `android_seapp.c`) into a [`SeappQuery`].
    pub fn from_seinfo(
        uid: u32,
        is_system_server: bool,
        seinfo: Option<&'a str>,
        name: Option<&'a str>,
    ) -> Result<Self, Error> {
        let mut q = Self {
            uid,
            is_system_server,
            name,
            ..Self::default()
        };
        let Some(raw) = seinfo else {
            return Ok(q);
        };
        let mut tokens = raw.split(':');
        if let Some(base) = tokens.next() {
            q.seinfo = Some(base);
        }
        for tok in tokens {
            if tok.is_empty() {
                continue;
            }
            match tok {
                "privapp" => q.is_priv_app = true,
                "ephemeralapp" => q.is_ephemeral_app = true,
                "fromRunAs" => q.from_run_as = true,
                "isolatedComputeApp" => q.is_isolated_compute_app = true,
                "sdkSandboxAudit" => q.is_sdk_sandbox_audit = true,
                "sdkSandboxNext" => q.is_sdk_sandbox_next = true,
                "complete" => {}
                _ if tok.starts_with("targetSdkVersion=") => {
                    let val = &tok["targetSdkVersion=".len()..];
                    let sdk: i32 = val.parse().map_err(|_| Error::InvalidSeinfo {
                        seinfo: raw.to_owned(),
                        message: format!("invalid targetSdkVersion {val:?}"),
                    })?;
                    if sdk < 0 {
                        return Err(Error::InvalidSeinfo {
                            seinfo: raw.to_owned(),
                            message: format!("negative targetSdkVersion {sdk}"),
                        });
                    }
                    q.target_sdk_version = sdk;
                }
                _ if tok.starts_with("partition=") => {}
                _ => {
                    return Err(Error::InvalidSeinfo {
                        seinfo: raw.to_owned(),
                        message: format!("unknown seinfo attribute {tok:?}"),
                    });
                }
            }
        }
        Ok(q)
    }
}

/// Result of a `seapp_contexts` lookup for a domain or data-file type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeappMatch {
    /// Type name (`domain=...` for process domain, `type=...` for data directory).
    pub label_type: String,
    /// MLS range (`s0` or `s0:c...`).
    pub level: String,
    /// Full SELinux security context (`u:r:<domain>:<level>` or `u:object_r:<type>:<level>`).
    pub context: String,
}

/// Compiled and sorted `seapp_contexts` table.
#[derive(Debug, Default, Clone)]
pub struct SeappContexts {
    specs: Vec<SeappSpec>,
}

impl SeappContexts {
    /// Creates an empty `seapp_contexts` table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses one `seapp_contexts` text blob for the given [`Partition`].
    pub fn parse(source: &str, partition: Partition, text: &str) -> Result<Self, Error> {
        let mut sc = Self::new();
        sc.push_str(source, partition, text)?;
        sc.finish();
        Ok(sc)
    }

    /// Loads all existing `seapp_contexts` files from an unpacked image root in
    /// `libselinux`'s partition order.
    pub fn from_root(root: &Path) -> Result<Self, Error> {
        let mut sc = Self::new();
        for &(partition, alts) in SEAPP_CONTEXT_PATHS {
            for rel in alts {
                let path = root.join(rel);
                if path.is_file() {
                    let text = fs::read_to_string(&path).map_err(|source| Error::Io {
                        path: path.clone(),
                        source,
                    })?;
                    sc.push_str(&path.display().to_string(), partition, &text)?;
                    break;
                }
            }
        }
        sc.finish();
        Ok(sc)
    }

    /// Appends raw entries from `text`. Call [`Self::finish`] once all files are loaded.
    pub fn push_str(
        &mut self,
        source: &str,
        partition: Partition,
        text: &str,
    ) -> Result<(), Error> {
        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let lineno = idx + 1;
            let mut spec = SeappSpec {
                is_system_server: false,
                is_ephemeral_app: None,
                user: None,
                seinfo: None,
                name: None,
                is_priv_app: None,
                min_target_sdk_version: 0,
                from_run_as: false,
                is_isolated_compute_app: false,
                is_sdk_sandbox_audit: false,
                is_sdk_sandbox_next: false,
                domain: None,
                file_type: None,
                level: None,
                level_from: LevelFrom::None,
                partition,
            };

            for tok in line.split_whitespace() {
                if tok.starts_with('#') {
                    break;
                }
                let (key, val) = tok.split_once('=').ok_or_else(|| Error::Parse {
                    source: source.to_owned(),
                    line: lineno,
                    message: format!("expected key=value token, got {tok:?}"),
                })?;
                match key {
                    "isSystemServer" => {
                        spec.is_system_server = parse_bool(source, lineno, key, val)?;
                    }
                    "isEphemeralApp" => {
                        spec.is_ephemeral_app = Some(parse_bool(source, lineno, key, val)?);
                    }
                    "user" => spec.user = Some(PrefixStr::new(val)),
                    "seinfo" => spec.seinfo = Some(val.to_owned()),
                    "name" => spec.name = Some(PrefixStr::new(val)),
                    "isPrivApp" => {
                        spec.is_priv_app = Some(parse_bool(source, lineno, key, val)?);
                    }
                    "minTargetSdkVersion" => {
                        let v: i32 = val.parse().map_err(|_| Error::Parse {
                            source: source.to_owned(),
                            line: lineno,
                            message: format!("invalid minTargetSdkVersion {val:?}"),
                        })?;
                        if v < 0 {
                            return Err(Error::Parse {
                                source: source.to_owned(),
                                line: lineno,
                                message: format!("negative minTargetSdkVersion {v}"),
                            });
                        }
                        spec.min_target_sdk_version = v;
                    }
                    "fromRunAs" => {
                        spec.from_run_as = parse_bool(source, lineno, key, val)?;
                    }
                    "isIsolatedComputeApp" => {
                        spec.is_isolated_compute_app = parse_bool(source, lineno, key, val)?;
                    }
                    "isSdkSandboxAudit" => {
                        spec.is_sdk_sandbox_audit = parse_bool(source, lineno, key, val)?;
                    }
                    "isSdkSandboxNext" => {
                        spec.is_sdk_sandbox_next = parse_bool(source, lineno, key, val)?;
                    }
                    "domain" => spec.domain = Some(val.to_owned()),
                    "type" => spec.file_type = Some(val.to_owned()),
                    "level" => spec.level = Some(val.to_owned()),
                    "levelFrom" => {
                        spec.level_from = LevelFrom::parse(val).ok_or_else(|| Error::Parse {
                            source: source.to_owned(),
                            line: lineno,
                            message: format!("invalid levelFrom {val:?}"),
                        })?;
                    }
                    _ => {
                        return Err(Error::Parse {
                            source: source.to_owned(),
                            line: lineno,
                            message: format!("unknown seapp_contexts key {key:?}"),
                        });
                    }
                }
            }
            self.specs.push(spec);
        }
        Ok(())
    }

    /// Sorts all loaded entries by `libselinux`'s `seapp_context_cmp`.
    pub fn finish(&mut self) {
        self.specs.sort_by(SeappSpec::cmp_precedence);
    }

    /// Number of loaded `seapp_contexts` specifications.
    pub fn len(&self) -> usize {
        self.specs.len()
    }

    /// Returns `true` if no specifications are loaded.
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    /// Computes the process domain context (`u:r:<domain>:<level>`) for `query`.
    pub fn lookup_domain(&self, query: &SeappQuery<'_>) -> Option<SeappMatch> {
        self.lookup_kind(query, true)
    }

    /// Computes the data-directory file context (`u:object_r:<type>:<level>`) for `query`.
    pub fn lookup_data_type(&self, query: &SeappQuery<'_>) -> Option<SeappMatch> {
        self.lookup_kind(query, false)
    }

    fn lookup_kind(&self, query: &SeappQuery<'_>, is_domain: bool) -> Option<SeappMatch> {
        let userid = query.uid / AID_USER_OFFSET;
        let raw_appid = query.uid % AID_USER_OFFSET;
        let (derived_user, appid) = if raw_appid < AID_APP_START {
            (well_known_android_user(raw_appid), raw_appid)
        } else if raw_appid < AID_SDK_SANDBOX_PROCESS_START {
            (Some("_app"), raw_appid - AID_APP_START)
        } else if raw_appid < AID_PCC_COMPONENT_PROCESS_START {
            (
                Some("_sdksandbox"),
                raw_appid - AID_SDK_SANDBOX_PROCESS_START,
            )
        } else if raw_appid <= AID_PCC_COMPONENT_PROCESS_END {
            (Some("_pcc_component"), raw_appid)
        } else if raw_appid >= AID_ISOLATED_START {
            (Some("_isolated"), raw_appid - AID_ISOLATED_START)
        } else {
            (None, raw_appid)
        };

        let username = query.user.or(derived_user);
        if appid >= CAT_MAPPING_MAX_ID || userid >= CAT_MAPPING_MAX_ID {
            return None;
        }

        for spec in &self.specs {
            if spec.is_system_server != query.is_system_server {
                continue;
            }
            if let Some(want) = spec.is_ephemeral_app
                && want != query.is_ephemeral_app
            {
                continue;
            }
            if let Some(spec_user) = &spec.user {
                let u = username?;
                if !spec_user.matches(u) {
                    continue;
                }
            }
            if let Some(spec_seinfo) = &spec.seinfo {
                let Some(q_seinfo) = query.seinfo else {
                    continue;
                };
                if !q_seinfo.eq_ignore_ascii_case(spec_seinfo) {
                    continue;
                }
            }
            if let Some(spec_name) = &spec.name {
                let Some(q_name) = query.name else {
                    continue;
                };
                if !spec_name.matches(q_name) {
                    continue;
                }
            }
            if let Some(want) = spec.is_priv_app
                && want != query.is_priv_app
            {
                continue;
            }
            if spec.min_target_sdk_version > query.target_sdk_version {
                continue;
            }
            if spec.from_run_as != query.from_run_as {
                continue;
            }
            if spec.is_isolated_compute_app != query.is_isolated_compute_app {
                continue;
            }
            if spec.is_sdk_sandbox_audit != query.is_sdk_sandbox_audit {
                continue;
            }
            if spec.is_sdk_sandbox_next != query.is_sdk_sandbox_next {
                continue;
            }

            let target = if is_domain {
                spec.domain.as_deref()
            } else {
                spec.file_type.as_deref()
            };
            let Some(label_type) = target else {
                continue;
            };

            let level = if spec.level_from != LevelFrom::None {
                spec.level_from.format_range(userid, appid)
            } else if let Some(lvl) = &spec.level {
                lvl.clone()
            } else {
                "s0".to_owned()
            };

            let role = if is_domain { "r" } else { "object_r" };
            let context = format!("u:{role}:{label_type}:{level}");
            return Some(SeappMatch {
                label_type: label_type.to_owned(),
                level,
                context,
            });
        }
        None
    }
}

fn parse_bool(source: &str, line: usize, key: &str, val: &str) -> Result<bool, Error> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::Parse {
            source: source.to_owned(),
            line,
            message: format!("invalid boolean {val:?} for {key}"),
        }),
    }
}

/// Well-known Android static UIDs from `android_filesystem_config.h`.
fn well_known_android_user(appid: u32) -> Option<&'static str> {
    match appid {
        0 => Some("root"),
        1000 => Some("system"),
        1001 => Some("radio"),
        1002 => Some("bluetooth"),
        1027 => Some("nfc"),
        1037 => Some("shared_relro"),
        1053 => Some("webview_zygote"),
        1068 => Some("secure_element"),
        1073 => Some("network_stack"),
        2000 => Some("shell"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
isSystemServer=true domain=system_server_startup
user=system seinfo=platform domain=system_app type=system_app_data_file
user=_app minTargetSdkVersion=37 seinfo=platform domain=platform_app type=app_data_file levelFrom=user
user=_app seinfo=platform domain=platform_app_36 type=app_data_file levelFrom=user
user=_app minTargetSdkVersion=37 isPrivApp=true domain=priv_app type=privapp_data_file levelFrom=user
user=_app isPrivApp=true domain=priv_app_36 type=privapp_data_file levelFrom=user
user=_app isPrivApp=true name=com.example.foo* domain=foo_prefix_app type=privapp_data_file levelFrom=all
user=_app isPrivApp=true name=com.example.foobar domain=foo_exact_app type=privapp_data_file levelFrom=all
user=_app minTargetSdkVersion=37 domain=untrusted_app type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=34 domain=untrusted_app_34 type=app_data_file levelFrom=all
user=_app domain=untrusted_app_25 type=app_data_file levelFrom=user
user=_app isEphemeralApp=true domain=ephemeral_app type=app_data_file levelFrom=all
user=_app minTargetSdkVersion=28 fromRunAs=true domain=runas_app levelFrom=all
user=_isolated domain=isolated_app levelFrom=user
user=_isolated isIsolatedComputeApp=true domain=isolated_compute_app levelFrom=user
";

    #[test]
    fn untrusted_app_sdk_precedence_and_level_from() {
        let sc = SeappContexts::parse("plat", Partition::System, SAMPLE).unwrap();

        // Third-party app (user 0, app 42 -> uid 10042) targeting SDK 37.
        let q = SeappQuery::from_seinfo(
            10_042,
            false,
            Some("default:targetSdkVersion=37:complete"),
            Some("com.thirdparty.demo"),
        )
        .unwrap();
        let dom = sc.lookup_domain(&q).unwrap();
        assert_eq!(dom.label_type, "untrusted_app");
        assert_eq!(dom.context, "u:r:untrusted_app:s0:c42,c256,c512,c768");
        let data = sc.lookup_data_type(&q).unwrap();
        assert_eq!(data.label_type, "app_data_file");
        assert_eq!(
            data.context,
            "u:object_r:app_data_file:s0:c42,c256,c512,c768"
        );

        // Older targetSdkVersion=35 falls through to minTargetSdkVersion=34.
        let q35 = SeappQuery::from_seinfo(
            10_042,
            false,
            Some("default:targetSdkVersion=35:complete"),
            Some("com.thirdparty.demo"),
        )
        .unwrap();
        assert_eq!(
            sc.lookup_domain(&q35).unwrap().label_type,
            "untrusted_app_34"
        );

        // Multi-user UID (user 10, app 258 -> uid 1_010_258): appid=258 (0x102), userid=10.
        let q_u10 = SeappQuery::from_seinfo(
            10 * AID_USER_OFFSET + AID_APP_START + 258,
            false,
            Some("default:targetSdkVersion=37:complete"),
            Some("com.thirdparty.demo"),
        )
        .unwrap();
        assert_eq!(
            sc.lookup_domain(&q_u10).unwrap().context,
            "u:r:untrusted_app:s0:c2,c257,c522,c768"
        );
    }

    #[test]
    fn name_exact_vs_prefix_and_privapp_and_ephemeral() {
        let sc = SeappContexts::parse("plat", Partition::System, SAMPLE).unwrap();

        // Exact name beats prefix name.
        let exact = SeappQuery::from_seinfo(
            10_005,
            false,
            Some("default:privapp:targetSdkVersion=37:complete"),
            Some("com.example.foobar"),
        )
        .unwrap();
        assert_eq!(
            sc.lookup_domain(&exact).unwrap().label_type,
            "foo_exact_app"
        );

        // Prefix name beats generic priv_app.
        let pfx = SeappQuery::from_seinfo(
            10_005,
            false,
            Some("default:privapp:targetSdkVersion=37:complete"),
            Some("com.example.foobaz"),
        )
        .unwrap();
        assert_eq!(sc.lookup_domain(&pfx).unwrap().label_type, "foo_prefix_app");

        // Generic privapp.
        let priv_app = SeappQuery::from_seinfo(
            10_005,
            false,
            Some("default:privapp:targetSdkVersion=37:complete"),
            Some("com.other.priv"),
        )
        .unwrap();
        assert_eq!(sc.lookup_domain(&priv_app).unwrap().label_type, "priv_app");
        assert_eq!(
            sc.lookup_data_type(&priv_app).unwrap().label_type,
            "privapp_data_file"
        );

        // isEphemeralApp takes precedence over user/seinfo/minTargetSdkVersion.
        let eph = SeappQuery::from_seinfo(
            10_005,
            false,
            Some("default:ephemeralapp:targetSdkVersion=37:complete"),
            Some("com.other.instant"),
        )
        .unwrap();
        assert_eq!(sc.lookup_domain(&eph).unwrap().label_type, "ephemeral_app");
    }

    #[test]
    fn system_server_and_platform_partition_precedence() {
        let mut sc = SeappContexts::new();
        sc.push_str(
            "vendor",
            Partition::Vendor,
            "user=_app seinfo=platform name=com.shared.app domain=vendor_dom type=app_data_file\n",
        )
        .unwrap();
        sc.push_str(
            "plat",
            Partition::System,
            "isSystemServer=true domain=system_server\n\
             user=_app seinfo=platform name=com.shared.app domain=plat_dom type=app_data_file\n",
        )
        .unwrap();
        sc.finish();

        // Platform entry wins over vendor entry with identical selectors.
        let q = SeappQuery {
            uid: 10_001,
            seinfo: Some("platform"),
            name: Some("com.shared.app"),
            ..SeappQuery::default()
        };
        assert_eq!(sc.lookup_domain(&q).unwrap().label_type, "plat_dom");

        // isSystemServer=true matches system_server.
        let sys = SeappQuery {
            uid: 1000,
            is_system_server: true,
            ..SeappQuery::default()
        };
        assert_eq!(
            sc.lookup_domain(&sys).unwrap().context,
            "u:r:system_server:s0"
        );
    }

    #[test]
    fn isolated_and_runas_selectors() {
        let sc = SeappContexts::parse("plat", Partition::System, SAMPLE).unwrap();

        let iso = SeappQuery {
            uid: AID_ISOLATED_START + 7,
            is_isolated_compute_app: true,
            ..SeappQuery::default()
        };
        assert_eq!(
            sc.lookup_domain(&iso).unwrap().label_type,
            "isolated_compute_app"
        );

        // fromRunAs=true skips entries with fromRunAs=false and picks runas_app,
        // while lookup_data_type skips runas_app (which has no type=).
        let runas = SeappQuery::from_seinfo(
            10_009,
            false,
            Some("default:fromRunAs:targetSdkVersion=37:complete"),
            Some("com.example.debug"),
        )
        .unwrap();
        assert_eq!(sc.lookup_domain(&runas).unwrap().label_type, "runas_app");
        assert_eq!(sc.lookup_data_type(&runas), None);
    }
}

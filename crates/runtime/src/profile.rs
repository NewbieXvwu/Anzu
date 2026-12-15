// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-app CPU feature profiles (`conservative`, `default`, `aggressive`, and
//! custom `+feat`/`-feat` adjustments), plain-text profile table parsing, and
//! process-level profile selection across threads and `execve`.
//!
//! See `docs/isa-usage.md` (Contracts) and `docs/roadmap.md` (Later).

use std::fmt;
use std::sync::{Arc, RwLock};

use crate::cpu::{CpuModel, Features, HostCpu, from_interp_features};

/// Built-in base CPU feature profiles.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BaseProfile {
    /// Armv8.0 baseline plus the contract's always-advertised CRC32 and LSE.
    Conservative,
    /// `host ∩ interpreter`, keeping always-advertised extensions (`crc32`,
    /// `lse`) when the interpreter supports them and stripping never-advertised
    /// extensions.
    #[default]
    Default,
    /// Everything the host supports (for apps running fully translated),
    /// still stripping contract-forbidden never-advertised extensions.
    Aggressive,
}

impl BaseProfile {
    /// Parses a base profile name (`conservative`, `default`, `aggressive`).
    pub fn parse(name: &str) -> Result<Self, ProfileError> {
        match name.to_ascii_lowercase().as_str() {
            "conservative" => Ok(Self::Conservative),
            "default" => Ok(Self::Default),
            "aggressive" => Ok(Self::Aggressive),
            _ => Err(ProfileError::UnknownProfile(name.to_owned())),
        }
    }

    /// Resolves this base profile against `host` and `interp` feature sets.
    #[must_use]
    pub const fn resolve(self, host: Features, interp: Features) -> Features {
        match self {
            Self::Conservative => {
                Features::ARMV8_0_BASE.union(Features::ALWAYS_ADVERTISED.intersection(interp))
            }
            Self::Default => host
                .intersection(interp)
                .union(Features::ALWAYS_ADVERTISED.intersection(interp))
                .difference(Features::NEVER_ADVERTISED),
            Self::Aggressive => host
                .union(Features::ARMV8_0_BASE)
                .union(Features::ALWAYS_ADVERTISED.intersection(interp))
                .difference(Features::NEVER_ADVERTISED),
        }
    }
}

/// CPU feature profile selectable per app or for a whole run.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Profile {
    Conservative,
    #[default]
    Default,
    Aggressive,
    Custom {
        base: BaseProfile,
        add: Features,
        remove: Features,
    },
}

/// Errors produced when parsing or validating a [`Profile`] or [`ProfileTable`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileError {
    EmptySpec,
    UnknownProfile(String),
    BadModifier(String),
    UnknownFeature(String),
    ForbiddenFeature {
        feature: String,
        reason: &'static str,
    },
    RequiredFeature {
        feature: String,
        reason: &'static str,
    },
    TableLine {
        line: usize,
        source: Box<ProfileError>,
    },
    MissingProfile {
        line: usize,
        pattern: String,
    },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySpec => write!(f, "empty CPU profile specification"),
            Self::UnknownProfile(name) => write!(
                f,
                "unknown CPU profile {name:?} (expected conservative, default, or aggressive)"
            ),
            Self::BadModifier(tok) => write!(
                f,
                "invalid feature adjustment {tok:?} (expected +<feature> or -<feature>)"
            ),
            Self::UnknownFeature(name) => write!(f, "unknown CPU feature {name:?}"),
            Self::ForbiddenFeature { feature, reason } => write!(
                f,
                "cannot add feature {feature:?}: forbidden by ISA contract ({reason})"
            ),
            Self::RequiredFeature { feature, reason } => write!(
                f,
                "cannot remove feature {feature:?}: required by ISA contract ({reason})"
            ),
            Self::TableLine { line, source } => write!(f, "line {line}: {source}"),
            Self::MissingProfile { line, pattern } => {
                write!(f, "line {line}: missing CPU profile after {pattern:?}")
            }
        }
    }
}

impl std::error::Error for ProfileError {}

/// Feature name aliases accepted in profile specs (`+name` / `-name`), covering
/// Linux `/proc/cpuinfo` names and Arm `FEAT_*` short names.
const FEATURE_ALIASES: &[(&str, Features)] = &[
    ("fp", Features::FP),
    ("asimd", Features::ASIMD),
    ("neon", Features::ASIMD),
    ("fp16", Features::FEAT_FP16),
    ("fphp", Features::FEAT_FPHP),
    ("asimdhp", Features::FEAT_ASIMDHP),
    ("aes", Features::FEAT_AES),
    ("pmull", Features::FEAT_PMULL),
    ("sha1", Features::FEAT_SHA1),
    ("sha2", Features::FEAT_SHA256),
    ("sha256", Features::FEAT_SHA256),
    ("sha512", Features::FEAT_SHA512),
    ("crc32", Features::FEAT_CRC32),
    ("lse", Features::FEAT_LSE),
    ("atomics", Features::FEAT_LSE),
    ("rdm", Features::FEAT_RDM),
    ("asimdrdm", Features::FEAT_RDM),
    ("sha3", Features::FEAT_SHA3),
    ("dotprod", Features::FEAT_DOTPROD),
    ("asimddp", Features::FEAT_DOTPROD),
    ("fhm", Features::FEAT_FHM),
    ("asimdfhm", Features::FEAT_FHM),
    ("flagm", Features::FEAT_FLAGM),
    ("flagm2", Features::FEAT_FLAGM2),
    ("dit", Features::FEAT_DIT),
    ("dpb", Features::FEAT_DPB),
    ("dcpop", Features::FEAT_DPB),
    ("dpb2", Features::FEAT_DPB2),
    ("dcpodp", Features::FEAT_DPB2),
    ("jscvt", Features::FEAT_JSCVT),
    ("fcma", Features::FEAT_FCMA),
    ("lrcpc", Features::FEAT_LRCPC),
    ("lrcpc2", Features::FEAT_LRCPC2),
    ("ilrcpc", Features::FEAT_LRCPC2),
    ("frint", Features::FEAT_FRINTTS),
    ("frintts", Features::FEAT_FRINTTS),
    ("sb", Features::FEAT_SB),
    ("lse2", Features::FEAT_LSE2),
    ("uscat", Features::FEAT_LSE2),
    ("bf16", Features::FEAT_BF16),
    ("i8mm", Features::FEAT_I8MM),
    ("ssbs", Features::FEAT_SSBS),
    ("pauth", Features::FEAT_PAUTH),
    ("cssc", Features::FEAT_CSSC),
    ("hbc", Features::FEAT_HBC),
    ("wfxt", Features::FEAT_WFXT),
    ("ebf16", Features::FEAT_EBF16),
    ("ecv", Features::FEAT_ECV),
    ("afp", Features::FEAT_AFP),
    ("rpres", Features::FEAT_RPRES),
    // Never-advertised features (recognized so adding one reports ForbiddenFeature).
    ("cpuid", Features::CPUID),
    ("sve", Features::FEAT_SVE),
    ("sve2", Features::FEAT_SVE2),
    ("sme", Features::FEAT_SME),
    ("sme2", Features::FEAT_SME2),
    ("sme2p1", Features::FEAT_SME2P1),
    ("mte", Features::FEAT_MTE),
    ("mte3", Features::FEAT_MTE3),
    ("mops", Features::FEAT_MOPS),
    ("gcs", Features::FEAT_GCS),
    ("bti", Features::FEAT_BTI),
];

/// Contract reason why a never-advertised feature cannot be enabled.
fn forbidden_reason(feature: Features) -> Option<(&'static str, &'static str)> {
    const REASONS: &[(Features, &str, &str)] = &[
        (
            Features::CPUID,
            "cpuid",
            "ID-register reads trap on Darwin and are rewritten by the loader",
        ),
        (
            Features::FEAT_SVE,
            "sve",
            "Apple Silicon does not implement SVE",
        ),
        (
            Features::FEAT_SVE2,
            "sve2",
            "Apple Silicon does not implement SVE2",
        ),
        (
            Features::FEAT_SME,
            "sme",
            "guest SME code would clobber Anzu's TPIDR2_EL0 thread-pointer state",
        ),
        (
            Features::FEAT_SME2,
            "sme2",
            "guest SME2 code would clobber Anzu's TPIDR2_EL0 thread-pointer state",
        ),
        (
            Features::FEAT_SME2P1,
            "sme2p1",
            "guest SME2p1 code would clobber Anzu's TPIDR2_EL0 thread-pointer state",
        ),
        (
            Features::FEAT_MTE,
            "mte",
            "Darwin does not expose kernel MTE support to arm64 processes",
        ),
        (
            Features::FEAT_MTE3,
            "mte3",
            "Darwin does not expose kernel MTE3 support to arm64 processes",
        ),
        (
            Features::FEAT_MOPS,
            "mops",
            "Apple Silicon does not implement MOPS",
        ),
        (
            Features::FEAT_GCS,
            "gcs",
            "Darwin does not expose kernel GCS support to arm64 processes",
        ),
        (
            Features::FEAT_BTI,
            "bti",
            "advertising BTI causes guests to request PROT_BTI mappings",
        ),
    ];
    for &(bit, name, reason) in REASONS {
        if feature.intersects(bit) {
            return Some((name, reason));
        }
    }
    None
}

/// Returns the first always-advertised feature bit present in `features`
/// together with the contract reason it cannot be removed.
fn required_reason(features: Features) -> Option<(&'static str, &'static str)> {
    const REASONS: &[(Features, &str, &str)] = &[
        (
            Features::FEAT_CRC32,
            "crc32",
            "Anzu always advertises CRC32, which ART's boot image requires (docs/isa-usage.md)",
        ),
        (
            Features::FEAT_LSE,
            "lse",
            "Anzu always advertises LSE to keep outline atomics off exclusives (docs/isa-usage.md)",
        ),
        (
            Features::FP,
            "fp",
            "Armv8.0 FP is always advertised (docs/isa-usage.md)",
        ),
        (
            Features::ASIMD,
            "asimd",
            "Armv8.0 AdvSIMD is always advertised (docs/isa-usage.md)",
        ),
    ];
    for &(bit, name, reason) in REASONS {
        if features.intersects(bit) {
            return Some((name, reason));
        }
    }
    None
}

/// Looks up a [`Features`] flag by name (case-insensitive, accepting optional
/// `feat_` prefix).
#[must_use]
pub fn feature_by_name(name: &str) -> Option<Features> {
    let lower = name.to_ascii_lowercase();
    let trimmed = lower.strip_prefix("feat_").unwrap_or(&lower);
    FEATURE_ALIASES
        .iter()
        .find(|&&(alias, _)| alias == trimmed)
        .map(|&(_, bit)| bit)
}

impl Profile {
    /// Constructs a custom profile, rejecting any contract-forbidden feature in
    /// `add` and any always-advertised feature in `remove`.
    pub fn custom(
        base: BaseProfile,
        add: Features,
        remove: Features,
    ) -> Result<Self, ProfileError> {
        if let Some((name, reason)) = forbidden_reason(add) {
            return Err(ProfileError::ForbiddenFeature {
                feature: name.to_owned(),
                reason,
            });
        }
        if let Some((name, reason)) = required_reason(remove) {
            return Err(ProfileError::RequiredFeature {
                feature: name.to_owned(),
                reason,
            });
        }
        Ok(Self::Custom { base, add, remove })
    }

    /// Parses a profile string such as `"conservative"`, `"default"`,
    /// `"aggressive"`, or `"default +i8mm -bf16"`.
    pub fn parse(spec: &str) -> Result<Self, ProfileError> {
        let mut parts = spec.split_whitespace();
        let Some(first) = parts.next() else {
            return Err(ProfileError::EmptySpec);
        };
        let base = BaseProfile::parse(first)?;
        let mut add = Features::EMPTY;
        let mut remove = Features::EMPTY;
        let mut has_mods = false;

        for tok in parts {
            has_mods = true;
            if let Some(name) = tok.strip_prefix('+') {
                if name.is_empty() {
                    return Err(ProfileError::BadModifier(tok.to_owned()));
                }
                let feat = feature_by_name(name)
                    .ok_or_else(|| ProfileError::UnknownFeature(name.to_owned()))?;
                if let Some((_, reason)) = forbidden_reason(feat) {
                    return Err(ProfileError::ForbiddenFeature {
                        feature: name.to_owned(),
                        reason,
                    });
                }
                add.insert(feat);
                remove = remove.difference(feat);
            } else if let Some(name) = tok.strip_prefix('-') {
                if name.is_empty() {
                    return Err(ProfileError::BadModifier(tok.to_owned()));
                }
                let feat = feature_by_name(name)
                    .ok_or_else(|| ProfileError::UnknownFeature(name.to_owned()))?;
                if let Some((_, reason)) = required_reason(feat) {
                    return Err(ProfileError::RequiredFeature {
                        feature: name.to_owned(),
                        reason,
                    });
                }
                remove.insert(feat);
                add = add.difference(feat);
            } else {
                return Err(ProfileError::BadModifier(tok.to_owned()));
            }
        }

        if !has_mods {
            return Ok(match base {
                BaseProfile::Conservative => Self::Conservative,
                BaseProfile::Default => Self::Default,
                BaseProfile::Aggressive => Self::Aggressive,
            });
        }
        Self::custom(base, add, remove)
    }

    /// Resolves this profile into the effective [`Features`] set for `host` and
    /// `interp`.
    ///
    /// Custom `+feature` additions are bounded by `host` so native translated
    /// code is never advertised an instruction the host CPU lacks, and
    /// contract-forbidden never-advertised features stay off in every profile.
    pub fn resolve(&self, host: Features, interp: Features) -> Result<Features, ProfileError> {
        let effective = match *self {
            Self::Conservative => BaseProfile::Conservative.resolve(host, interp),
            Self::Default => BaseProfile::Default.resolve(host, interp),
            Self::Aggressive => BaseProfile::Aggressive.resolve(host, interp),
            Self::Custom { base, add, remove } => {
                if let Some((name, reason)) = forbidden_reason(add) {
                    return Err(ProfileError::ForbiddenFeature {
                        feature: name.to_owned(),
                        reason,
                    });
                }
                if let Some((name, reason)) = required_reason(remove) {
                    return Err(ProfileError::RequiredFeature {
                        feature: name.to_owned(),
                        reason,
                    });
                }
                base.resolve(host, interp)
                    .union(add.intersection(host))
                    .difference(remove)
                    .difference(Features::NEVER_ADVERTISED)
            }
        };
        Ok(effective)
    }
}

/// A single entry in a [`ProfileTable`].
#[derive(Clone, Debug, Eq, PartialEq)]
struct Rule {
    pattern: String,
    profile: Profile,
}

/// Plain-text per-app/per-process CPU feature profile table.
///
/// Format: one rule per line, `<pattern> <profile-spec>`, with `#` comments and
/// blank lines ignored:
/// ```text
/// # Comments start with '#'
/// com.example.game aggressive
/// com.example.legacy conservative +aes
/// toybox default -bf16
/// * default
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProfileTable {
    rules: Vec<Rule>,
}

impl ProfileTable {
    /// Creates an empty table (every process selects [`Profile::Default`]).
    #[must_use]
    pub const fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Parses a plain-text profile table.
    pub fn parse(text: &str) -> Result<Self, ProfileError> {
        let mut rules = Vec::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let without_comment = match raw_line.find('#') {
                Some(pos) => &raw_line[..pos],
                None => raw_line,
            };
            let trimmed = without_comment.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(split_at) = trimmed.find(char::is_whitespace) else {
                return Err(ProfileError::MissingProfile {
                    line: line_no,
                    pattern: trimmed.to_owned(),
                });
            };
            let pattern = trimmed[..split_at].to_owned();
            let spec = trimmed[split_at..].trim();
            let profile = Profile::parse(spec).map_err(|source| ProfileError::TableLine {
                line: line_no,
                source: Box::new(source),
            })?;
            rules.push(Rule { pattern, profile });
        }
        Ok(Self { rules })
    }

    /// Number of rules in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Returns `true` if the table has no rules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Selects the profile for a package name or process name (`argv[0]` or
    /// executable path).
    ///
    /// Lookup order:
    /// 1. Exact match on `name` (last matching rule wins).
    /// 2. If `name` contains `/`, exact match on its basename.
    /// 3. Wildcard `*` rule (last matching rule wins).
    /// 4. [`Profile::Default`].
    #[must_use]
    pub fn select(&self, name: &str) -> &Profile {
        if let Some(rule) = self.rules.iter().rev().find(|r| r.pattern == name) {
            return &rule.profile;
        }
        if let Some(base) = basename(name)
            && base != name
            && let Some(rule) = self.rules.iter().rev().find(|r| r.pattern == base)
        {
            return &rule.profile;
        }
        if let Some(rule) = self.rules.iter().rev().find(|r| r.pattern == "*") {
            return &rule.profile;
        }
        &Profile::Default
    }

    /// Selects the profile for a process from an optional package name,
    /// `argv[0]`, and executable path.
    #[must_use]
    pub fn select_process(
        &self,
        package: Option<&str>,
        argv0: Option<&str>,
        exe_path: &str,
    ) -> &Profile {
        let key = process_selector_name(package, argv0, exe_path);
        self.select(key)
    }
}

/// Chooses the identifier used to match a process against a [`ProfileTable`]:
/// explicit package name if non-empty, else `argv[0]` if non-empty, else
/// `exe_path`.
#[must_use]
pub fn process_selector_name<'a>(
    package: Option<&'a str>,
    argv0: Option<&'a str>,
    exe_path: &'a str,
) -> &'a str {
    if let Some(pkg) = package
        && !pkg.is_empty()
    {
        return pkg;
    }
    if let Some(a0) = argv0
        && !a0.is_empty()
    {
        return a0;
    }
    exe_path
}

fn basename(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    let name = match trimmed.rfind('/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    };
    if name.is_empty() { None } else { Some(name) }
}

/// Host-neutral runtime policy for selecting a [`CpuModel`] at startup and on
/// `execve`.
#[derive(Clone, Debug)]
pub struct ProfilePolicy {
    host: HostCpu,
    interp: Features,
    table: ProfileTable,
    override_profile: Option<Profile>,
}

impl ProfilePolicy {
    /// Creates a policy backed by `host`, `interp`, an optional `table`, and an
    /// optional run-wide `override_profile` (from `--cpu-profile`).
    #[must_use]
    pub fn new(
        host: HostCpu,
        interp: Features,
        table: ProfileTable,
        override_profile: Option<Profile>,
    ) -> Self {
        Self {
            host,
            interp,
            table,
            override_profile,
        }
    }

    /// Creates a policy using the default interpreter feature set.
    #[must_use]
    pub fn from_host(
        host: HostCpu,
        table: ProfileTable,
        override_profile: Option<Profile>,
    ) -> Self {
        Self::new(
            host,
            from_interp_features(anzu_interp::INTERP_FEATURES),
            table,
            override_profile,
        )
    }

    /// Returns the active [`Profile`] for a process start (respecting
    /// `override_profile` first, then `table`).
    #[must_use]
    pub fn profile_for_start(
        &self,
        package: Option<&str>,
        argv0: Option<&str>,
        exe_path: &str,
    ) -> &Profile {
        if let Some(p) = &self.override_profile {
            return p;
        }
        self.table.select_process(package, argv0, exe_path)
    }

    /// Returns the active [`Profile`] after `execve` (respecting a run-wide
    /// `override_profile` if set, otherwise re-selecting from `table` using the
    /// new program's `argv[0]` / `exe_path`).
    #[must_use]
    pub fn profile_for_exec(&self, argv0: Option<&str>, exe_path: &str) -> &Profile {
        if let Some(p) = &self.override_profile {
            return p;
        }
        self.table.select_process(None, argv0, exe_path)
    }

    /// Builds the [`CpuModel`] for an initial process launch.
    #[must_use]
    pub fn cpu_for_start(
        &self,
        package: Option<&str>,
        argv0: Option<&str>,
        exe_path: &str,
    ) -> CpuModel {
        let profile = self.profile_for_start(package, argv0, exe_path);
        CpuModel::with_profile(self.host, self.interp, profile)
            .expect("validated profile in ProfilePolicy")
    }

    /// Builds the [`CpuModel`] after `execve`.
    #[must_use]
    pub fn cpu_for_exec(&self, argv0: Option<&str>, exe_path: &str) -> CpuModel {
        let profile = self.profile_for_exec(argv0, exe_path);
        CpuModel::with_profile(self.host, self.interp, profile)
            .expect("validated profile in ProfilePolicy")
    }
}

/// Shared per-process CPU model handle kept across threads and updated on
/// `execve`.
#[derive(Clone, Debug)]
pub struct ProcessCpu {
    current: Arc<RwLock<Arc<CpuModel>>>,
}

impl ProcessCpu {
    /// Initializes a process's CPU model from `policy`.
    #[must_use]
    pub fn start(
        policy: &ProfilePolicy,
        package: Option<&str>,
        argv0: Option<&str>,
        exe_path: &str,
    ) -> Self {
        let model = Arc::new(policy.cpu_for_start(package, argv0, exe_path));
        Self {
            current: Arc::new(RwLock::new(model)),
        }
    }

    /// Returns the process's current [`CpuModel`] (shared by all threads).
    #[must_use]
    pub fn get(&self) -> Arc<CpuModel> {
        Arc::clone(&self.current.read().unwrap())
    }

    /// Produces an independent copy for a forked child process.
    #[must_use]
    pub fn fork(&self) -> Self {
        Self {
            current: Arc::new(RwLock::new(self.get())),
        }
    }

    /// Re-selects the process's [`CpuModel`] on `execve`.
    pub fn exec(
        &self,
        policy: &ProfilePolicy,
        argv0: Option<&str>,
        exe_path: &str,
    ) -> Arc<CpuModel> {
        let next = Arc::new(policy.cpu_for_exec(argv0, exe_path));
        *self.current.write().unwrap() = Arc::clone(&next);
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anzu_abi::auxv::*;

    fn fixed_m5_host() -> HostCpu {
        HostCpu {
            features: from_interp_features(anzu_interp::INTERP_FEATURES)
                .union(Features::FEAT_PAUTH)
                .union(Features::FEAT_SSBS)
                .union(Features::FEAT_BTI)
                .union(Features::FEAT_SME)
                .union(Features::FEAT_SME2)
                .union(Features::FEAT_SME2P1)
                .union(Features::FEAT_MTE)
                .union(Features::FEAT_MTE3)
                .union(Features::FEAT_CSSC)
                .union(Features::FEAT_HBC)
                .union(Features::FEAT_WFXT)
                .union(Features::FEAT_EBF16)
                .union(Features::FEAT_ECV)
                .union(Features::FEAT_AFP)
                .union(Features::FEAT_RPRES),
            icache_line: 64,
            dcache_line: 64,
            cpus: 4,
            cpu_family: 0,
        }
    }

    fn cpuinfo_features(model: &CpuModel) -> String {
        model
            .cpuinfo()
            .lines()
            .find_map(|l| l.strip_prefix("Features\t: "))
            .unwrap()
            .to_owned()
    }

    #[test]
    fn conservative_default_and_aggressive_profiles_on_fixed_host() {
        let host = fixed_m5_host();

        let cons = CpuModel::from_host_with_profile(host, &Profile::Conservative).unwrap();
        assert_eq!(
            cons.hwcap(),
            HWCAP_FP | HWCAP_ASIMD | HWCAP_CRC32 | HWCAP_ATOMICS
        );
        assert_eq!(cons.hwcap2(), 0);
        assert_eq!(cpuinfo_features(&cons), "fp asimd crc32 atomics");

        let def = CpuModel::from_host_with_profile(host, &Profile::Default).unwrap();
        assert_eq!(def, CpuModel::from_host(host));
        assert_ne!(def.hwcap() & HWCAP_CRC32, 0);
        assert_ne!(def.hwcap() & HWCAP_ATOMICS, 0);
        assert_ne!(def.hwcap2() & HWCAP2_I8MM, 0);
        assert_ne!(def.hwcap2() & HWCAP2_BF16, 0);
        assert_ne!(def.hwcap2() & HWCAP2_CSSC, 0);
        assert_ne!(def.hwcap2() & HWCAP2_HBC, 0);
        assert_ne!(def.hwcap2() & HWCAP2_WFXT, 0);
        // The interpreter implements SSBS and ECV, so a host with them advertises them.
        assert_ne!(def.hwcap() & HWCAP_SSBS, 0);
        assert_ne!(def.hwcap2() & HWCAP2_ECV, 0);
        // Host-only features absent from the interpreter stay off in default.
        assert_eq!(def.hwcap2() & (HWCAP2_EBF16 | HWCAP2_AFP | HWCAP2_RPRES), 0);

        let agg = CpuModel::from_host_with_profile(host, &Profile::Aggressive).unwrap();
        // Aggressive exposes host-only extensions outside NEVER_ADVERTISED.
        assert_ne!(agg.hwcap2() & HWCAP2_CSSC, 0);
        assert_ne!(agg.hwcap2() & HWCAP2_HBC, 0);
        assert_ne!(agg.hwcap2() & HWCAP2_WFXT, 0);
        assert_ne!(agg.hwcap2() & HWCAP2_EBF16, 0);
        assert_ne!(agg.hwcap2() & HWCAP2_ECV, 0);
        assert_ne!(agg.hwcap2() & HWCAP2_AFP, 0);
        assert_ne!(agg.hwcap2() & HWCAP2_RPRES, 0);
        assert_ne!(agg.hwcap() & HWCAP_SSBS, 0);
        let agg_feats = cpuinfo_features(&agg);
        for tok in [
            "cssc", "hbc", "wfxt", "ebf16", "ecv", "afp", "rpres", "ssbs",
        ] {
            assert!(
                agg_feats.split_whitespace().any(|t| t == tok),
                "expected {tok} in aggressive cpuinfo: {agg_feats}"
            );
        }
        // Contract never-advertised features stay off even in aggressive.
        assert_eq!(agg.hwcap() & crate::cpu::NEVER_ADVERTISED_HWCAP, 0);
        assert_eq!(agg.hwcap2() & crate::cpu::NEVER_ADVERTISED_HWCAP2, 0);
    }

    #[test]
    fn custom_profile_adds_and_removes_features() {
        let host = fixed_m5_host();
        // Start from default with an interpreter missing I8MM, then add +i8mm and remove -bf16.
        let interp_no_i8mm =
            from_interp_features(anzu_interp::INTERP_FEATURES).difference(Features::FEAT_I8MM);
        let p = Profile::parse("default +i8mm -bf16").unwrap();
        let m = CpuModel::with_profile(host, interp_no_i8mm, &p).unwrap();
        assert_ne!(m.hwcap2() & HWCAP2_I8MM, 0);
        assert_eq!(m.hwcap2() & HWCAP2_BF16, 0);
        let feats = cpuinfo_features(&m);
        assert!(feats.split_whitespace().any(|t| t == "i8mm"));
        assert!(!feats.split_whitespace().any(|t| t == "bf16"));

        // Conservative +aes adds AES on top of Armv8.0 + CRC32 + LSE.
        let p2 = Profile::parse("conservative +aes").unwrap();
        let m2 = CpuModel::from_host_with_profile(host, &p2).unwrap();
        assert_eq!(
            m2.hwcap(),
            HWCAP_FP | HWCAP_ASIMD | HWCAP_AES | HWCAP_CRC32 | HWCAP_ATOMICS
        );
        assert_eq!(m2.hwcap2(), 0);
        assert_eq!(cpuinfo_features(&m2), "fp asimd aes crc32 atomics");

        // Adding a feature the host lacks does not advertise it.
        let mut m1_host = host;
        m1_host.features = m1_host.features.difference(Features::FEAT_I8MM);
        let m3 = CpuModel::with_profile(m1_host, interp_no_i8mm, &p).unwrap();
        assert_eq!(m3.hwcap2() & HWCAP2_I8MM, 0);
    }

    #[test]
    fn contract_exclusions_are_refused_with_clear_error() {
        for forbidden in [
            "cpuid", "sve", "sve2", "sme", "sme2", "sme2p1", "mte", "mte3", "mops", "gcs", "bti",
        ] {
            let spec = format!("default +{forbidden}");
            let err = Profile::parse(&spec).unwrap_err();
            assert!(
                matches!(err, ProfileError::ForbiddenFeature { .. }),
                "expected ForbiddenFeature for {spec}, got {err:?}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("forbidden by ISA contract"),
                "unexpected message: {msg}"
            );
        }

        // Programmatic Profile::custom also refuses forbidden additions.
        assert!(matches!(
            Profile::custom(BaseProfile::Default, Features::FEAT_SME, Features::EMPTY),
            Err(ProfileError::ForbiddenFeature { .. })
        ));
        assert!(matches!(
            Profile::custom(BaseProfile::Aggressive, Features::FEAT_BTI, Features::EMPTY),
            Err(ProfileError::ForbiddenFeature { .. })
        ));

        // Removing always-advertised features (-crc32, -lse, -atomics, -fp, -asimd)
        // is refused by the contract in every profile.
        for base in ["conservative", "default", "aggressive"] {
            for required in ["crc32", "lse", "atomics", "fp", "asimd"] {
                let spec = format!("{base} -{required}");
                let err = Profile::parse(&spec).unwrap_err();
                assert!(
                    matches!(err, ProfileError::RequiredFeature { .. }),
                    "expected RequiredFeature for {spec}, got {err:?}"
                );
                let msg = err.to_string();
                assert!(
                    msg.contains("required by ISA contract"),
                    "unexpected message: {msg}"
                );
            }
        }
        assert!(matches!(
            Profile::custom(BaseProfile::Default, Features::EMPTY, Features::FEAT_CRC32),
            Err(ProfileError::RequiredFeature { .. })
        ));
        assert!(matches!(
            Profile::custom(BaseProfile::Default, Features::EMPTY, Features::FEAT_LSE),
            Err(ProfileError::RequiredFeature { .. })
        ));
    }

    #[test]
    fn table_parsing_errors_and_matching() {
        let table = ProfileTable::parse(
            "\
# Per-app CPU profiles
com.example.game   aggressive
com.example.old    conservative +aes    # inline comment
/system/bin/toybox default -bf16
sh                 conservative
*                  default
",
        )
        .unwrap();
        assert_eq!(table.len(), 5);
        assert_eq!(*table.select("com.example.game"), Profile::Aggressive);
        assert_eq!(
            *table.select("com.example.old"),
            Profile::parse("conservative +aes").unwrap()
        );
        // Full path matches exact rule.
        assert_eq!(
            *table.select("/system/bin/toybox"),
            Profile::parse("default -bf16").unwrap()
        );
        // Path falls back to basename rule.
        assert_eq!(*table.select("/system/bin/sh"), Profile::Conservative);
        // Unknown process falls back to wildcard '*'.
        assert_eq!(*table.select("com.example.other"), Profile::Default);

        // Errors report line number clearly.
        let err = ProfileTable::parse("com.foo\n").unwrap_err();
        assert!(matches!(err, ProfileError::MissingProfile { line: 1, .. }));

        let err = ProfileTable::parse("\ncom.foo turbo\n").unwrap_err();
        assert!(matches!(
            err,
            ProfileError::TableLine {
                line: 2,
                source,
            } if matches!(*source, ProfileError::UnknownProfile(_))
        ));

        let err = ProfileTable::parse("com.foo default +nope\n").unwrap_err();
        assert!(matches!(
            err,
            ProfileError::TableLine {
                line: 1,
                source,
            } if matches!(*source, ProfileError::UnknownFeature(_))
        ));

        let err = ProfileTable::parse("com.foo default +sme\n").unwrap_err();
        assert!(matches!(
            err,
            ProfileError::TableLine {
                line: 1,
                source,
            } if matches!(*source, ProfileError::ForbiddenFeature { .. })
        ));
    }

    #[test]
    fn selection_persists_across_threads_and_reselects_on_execve() {
        let host = fixed_m5_host();
        let table = ProfileTable::parse(
            "\
com.example.game aggressive
legacy_tool      conservative
*                default
",
        )
        .unwrap();
        let policy = ProfilePolicy::from_host(host, table.clone(), None);

        // Process starts with package com.example.game -> aggressive.
        let proc_cpu = ProcessCpu::start(
            &policy,
            Some("com.example.game"),
            Some("app_process64"),
            "/system/bin/app_process64",
        );
        let thread_view = proc_cpu.clone();
        assert_ne!(thread_view.get().hwcap2() & HWCAP2_CSSC, 0);

        // Fork inherits parent's CPU model independently.
        let child_cpu = proc_cpu.fork();
        assert_eq!(child_cpu.get(), proc_cpu.get());

        // Child execve's /system/bin/legacy_tool -> re-selects conservative without affecting parent.
        let after_exec = child_cpu.exec(&policy, Some("legacy_tool"), "/system/bin/legacy_tool");
        assert_eq!(
            after_exec.hwcap(),
            HWCAP_FP | HWCAP_ASIMD | HWCAP_CRC32 | HWCAP_ATOMICS
        );
        assert_eq!(after_exec.hwcap2(), 0);
        assert_eq!(child_cpu.get(), after_exec);
        // Parent (and its other threads) keep aggressive.
        assert_ne!(proc_cpu.get().hwcap2() & HWCAP2_CSSC, 0);
        assert_ne!(thread_view.get().hwcap2() & HWCAP2_CSSC, 0);

        // Run-wide --cpu-profile override wins over the table at start and after execve.
        let override_policy = ProfilePolicy::from_host(host, table, Some(Profile::Conservative));
        let overridden = ProcessCpu::start(
            &override_policy,
            Some("com.example.game"),
            Some("com.example.game"),
            "/system/bin/app_process64",
        );
        assert_eq!(
            overridden.get().hwcap(),
            HWCAP_FP | HWCAP_ASIMD | HWCAP_CRC32 | HWCAP_ATOMICS
        );
        let after_override_exec = overridden.exec(
            &override_policy,
            Some("com.example.game"),
            "/system/bin/app_process64",
        );
        assert_eq!(
            after_override_exec.hwcap(),
            HWCAP_FP | HWCAP_ASIMD | HWCAP_CRC32 | HWCAP_ATOMICS
        );
    }
}

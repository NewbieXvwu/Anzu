// SPDX-License-Identifier: GPL-3.0-or-later
//! `logcat`-compatible `threadtime` formatting and priority filter specs.
//!
//! Matches `liblog/logprint.cpp` from `platform/system/logging` (Apache-2.0) at
//! revision `c9c510f8657ae7a57295409d3c24301122c4105b`.

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use crate::LogEntry;
use crate::wire::{EventValue, LogTime, Payload, Priority};

/// Priority filter matching `logcat` filter expressions such as `"*:I"` or
/// `"*:S ActivityManager:V MyTag:D"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    default_priority: Priority,
    tags: HashMap<String, Priority>,
}

impl Default for Filter {
    fn default() -> Self {
        Self::allow_all()
    }
}

/// Error returned when parsing a `logcat` filter specification fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterParseError {
    pub token: String,
    pub message: String,
}

impl fmt::Display for FilterParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid log filter {:?}: {}", self.token, self.message)
    }
}

impl std::error::Error for FilterParseError {}

impl Filter {
    /// Creates a filter that accepts all entries (`*:V`).
    pub fn allow_all() -> Self {
        Self {
            default_priority: Priority::Verbose,
            tags: HashMap::new(),
        }
    }

    /// Creates a filter with a single wildcard minimum priority (e.g. `*:I`).
    pub fn with_default(priority: Priority) -> Self {
        Self {
            default_priority: priority,
            tags: HashMap::new(),
        }
    }

    /// Parses a whitespace- or comma-separated `logcat` filter spec such as
    /// `"*:I"`, `"*:S ActivityManager:V MyTag:D"`, or `"MyTag"` (defaults to
    /// `Verbose`). Later rules for the same tag override earlier ones.
    pub fn parse(spec: &str) -> Result<Self, FilterParseError> {
        let mut filter = Self::allow_all();
        for token in spec.split(|c: char| c.is_whitespace() || c == ',') {
            if token.is_empty() {
                continue;
            }
            let (tag, prio) = match token.rsplit_once(':') {
                Some((t, p)) => {
                    if t.is_empty() {
                        return Err(FilterParseError {
                            token: token.to_owned(),
                            message: "empty tag before ':'".to_owned(),
                        });
                    }
                    let mut chars = p.chars();
                    let prio = match (chars.next(), chars.next()) {
                        (Some(c), None) => Priority::from_char(c),
                        _ => None,
                    }
                    .ok_or_else(|| FilterParseError {
                        token: token.to_owned(),
                        message: format!("unknown priority {p:?}"),
                    })?;
                    (t, prio)
                }
                None => (token, Priority::Verbose),
            };
            if tag == "*" {
                filter.default_priority = prio;
            } else {
                filter.tags.insert(tag.to_owned(), prio);
            }
        }
        Ok(filter)
    }

    /// Sets the minimum priority for a specific tag (or `"*"` for the default).
    pub fn set_rule(&mut self, tag: &str, priority: Priority) {
        if tag == "*" {
            self.default_priority = priority;
        } else {
            self.tags.insert(tag.to_owned(), priority);
        }
    }

    /// Returns the effective minimum priority for `tag`.
    pub fn min_priority(&self, tag: &str) -> Priority {
        self.tags.get(tag).copied().unwrap_or(self.default_priority)
    }

    /// Returns `true` if `entry` passes this priority filter.
    ///
    /// Binary entries (`events`, `stats`, `security`) are checked at
    /// [`Priority::Info`] against their numeric tag string (and `*`).
    pub fn matches(&self, entry: &LogEntry) -> bool {
        match &entry.payload {
            Payload::Text { priority, tag, .. } => {
                let min = self.min_priority(tag);
                min != Priority::Silent && *priority >= min
            }
            Payload::Binary { tag, .. } => {
                let tag_str = tag.to_string();
                let min = self.min_priority(&tag_str);
                min != Priority::Silent && Priority::Info >= min
            }
        }
    }
}

/// Formats `entry` in `logcat -v threadtime` UTC format:
///
/// `MM-DD HH:MM:SS.mmm   PID   TID P TAG     : MESSAGE\n`
///
/// Multi-line text messages emit one prefixed line per line. Binary entries
/// render with priority `I`, their numeric tag id, and either the decoded
/// `AndroidEventLogType` value(s) or lowercase hex (`hex:...`) when raw.
pub fn format_threadtime(entry: &LogEntry) -> String {
    let ts = format_utc_timestamp(entry.realtime);
    let mut out = String::new();
    match &entry.payload {
        Payload::Text {
            priority,
            tag,
            message,
        } => {
            let pchar = priority.as_char();
            if message.is_empty() {
                let _ = writeln!(
                    out,
                    "{ts} {:5} {:5} {pchar} {tag:<8}: ",
                    entry.pid, entry.tid
                );
            } else {
                for line in message.split('\n') {
                    let _ = writeln!(
                        out,
                        "{ts} {:5} {:5} {pchar} {tag:<8}: {line}",
                        entry.pid, entry.tid
                    );
                }
            }
        }
        Payload::Binary { tag, data } => {
            let tag_str = tag.to_string();
            let body = format_binary_payload(data);
            let _ = writeln!(
                out,
                "{ts} {:5} {:5} I {tag_str:<8}: {body}",
                entry.pid, entry.tid
            );
        }
    }
    out
}

/// Formats a binary event payload as decoded `EventValue` if valid, or lowercase
/// hexadecimal (`hex:...`) otherwise.
pub fn format_binary_payload(data: &[u8]) -> String {
    if let Some(val) = EventValue::decode(data) {
        return val.to_string();
    }
    let mut hex = String::with_capacity(4 + data.len() * 2);
    hex.push_str("hex:");
    for b in data {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Formats a Unix UTC [`LogTime`] as `MM-DD HH:MM:SS.mmm` without host timezone
/// APIs (Howard Hinnant's civil-from-days conversion).
pub fn format_utc_timestamp(t: LogTime) -> String {
    let secs = i64::from(t.sec);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let msec = (t.nsec / 1_000_000).min(999);
    let (_year, month, day) = civil_from_days(days);
    format!("{month:02}-{day:02} {hour:02}:{min:02}:{sec:02}.{msec:03}")
}

/// Converts days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

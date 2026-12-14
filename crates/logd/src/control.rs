// SPDX-License-Identifier: Apache-2.0
//! Control socket protocol (`/dev/socket/logd`) for `anzu-logd`.
//!
//! Derived from Android `platform/system/logging` (`logd/CommandListener.cpp`,
//! `logd/LogPermissions.cpp`, and `logd/PruneList.cpp`) at revision
//! `c9c510f8657ae7a57295409d3c24301122c4105b`.

use std::fmt::Write as _;

use crate::{Credentials, LogId, Logd};

/// Root user ID (`AID_ROOT`).
pub const AID_ROOT: u32 = 0;
/// Android `log` group ID (`AID_LOG`).
pub const AID_LOG: u32 = 1007;
/// Android `logd` user ID (`AID_LOGD`).
pub const AID_LOGD: u32 = 1036;

/// Default prune list initialized by `PruneList::Init(nullptr)`.
pub const DEFAULT_PRUNE_LIST: &str = "~! ~1000/!";

/// Peer credentials supplied by `SO_PEERCRED` / `SCM_CREDENTIALS` on `/dev/socket/logd`
/// or `/dev/socket/logdr`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub supplementary_gids: Vec<u32>,
}

impl CallerCredentials {
    /// Root caller credentials (`uid = 0, gid = 0`).
    #[must_use]
    pub fn root(pid: u32) -> Self {
        Self {
            pid,
            uid: AID_ROOT,
            gid: 0,
            supplementary_gids: Vec::new(),
        }
    }

    /// Caller credentials with primary `pid`, `uid`, and `gid`.
    #[must_use]
    pub fn new(pid: u32, uid: u32, gid: u32) -> Self {
        Self {
            pid,
            uid,
            gid,
            supplementary_gids: Vec::new(),
        }
    }

    /// Appends a supplementary group ID.
    #[must_use]
    pub fn with_group(mut self, gid: u32) -> Self {
        self.supplementary_gids.push(gid);
        self
    }

    /// Matches AOSP `clientHasLogCredentials` (`uid == 0 || uid == AID_LOGD ||
    /// gid == AID_LOG || supplementary group AID_LOG`).
    #[must_use]
    pub fn has_log_credentials(&self) -> bool {
        self.uid == AID_ROOT
            || self.uid == AID_LOGD
            || self.gid == AID_LOG
            || self.supplementary_gids.contains(&AID_LOG)
    }
}

impl From<Credentials> for CallerCredentials {
    fn from(c: Credentials) -> Self {
        Self {
            pid: c.pid,
            uid: c.uid,
            gid: c.uid,
            supplementary_gids: Vec::new(),
        }
    }
}

/// Privileged control/reader operations checked by [`PermissionChecker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlAction {
    Clear(LogId),
    SetLogSize(LogId),
    SetPruneList,
    Reinit,
    ReadSecurityLog,
}

/// Pluggable permission check hook receiving the caller's [`CallerCredentials`].
pub trait PermissionChecker: Send + Sync {
    fn allow(&self, cred: &CallerCredentials, action: ControlAction) -> bool;
}

/// Default `logd` permission policy: allows root (`uid == 0`), `logd` (`uid == 1036`),
/// and members of the `log` group (`gid == 1007`) for privileged actions.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPermissions;

impl PermissionChecker for DefaultPermissions {
    fn allow(&self, cred: &CallerCredentials, _action: ControlAction) -> bool {
        cred.has_log_credentials()
    }
}

/// Wraps a closure as a [`PermissionChecker`].
pub struct FnPermissionChecker<F>(pub F);

impl<F> PermissionChecker for FnPermissionChecker<F>
where
    F: Fn(&CallerCredentials, ControlAction) -> bool + Send + Sync,
{
    fn allow(&self, cred: &CallerCredentials, action: ControlAction) -> bool {
        (self.0)(cred, action)
    }
}

/// Frames a `CommandListener` multi-line response with `<total_size>\n<data>\n\f`
/// matching `PackageString` in `logd/CommandListener.cpp`.
#[must_use]
pub fn package_string(data: &str) -> String {
    let mut overhead = 3usize; // '\n' + '\n' + '\x0c'
    let digits_base = (data.len() + overhead).ilog10() as usize + 1;
    let digits_total = (data.len() + overhead + digits_base).ilog10() as usize + 1;
    if digits_total != digits_base {
        overhead += 1;
    }
    let total_size = data.len() + overhead + digits_base;
    format!("{total_size}\n{data}\n\x0c")
}

/// Handles a single `/dev/socket/logd` control request (NUL-terminated or raw
/// UTF-8 command line) and returns the NUL-terminated response bytes (`SocketClient::sendMsg`).
pub fn handle_control_bytes(logd: &mut Logd, cred: &CallerCredentials, req: &[u8]) -> Vec<u8> {
    let end = req.iter().position(|&b| b == 0).unwrap_or(req.len());
    let Ok(cmd) = std::str::from_utf8(&req[..end]) else {
        let mut out = b"Invalid Command".to_vec();
        out.push(0);
        return out;
    };
    let mut reply = handle_control_command(logd, cred, cmd).into_bytes();
    reply.push(0);
    reply
}

/// Handles a single `/dev/socket/logd` text command and returns the reply string
/// (without trailing NUL).
pub fn handle_control_command(logd: &mut Logd, cred: &CallerCredentials, raw_cmd: &str) -> String {
    let tokens: Vec<&str> = raw_cmd
        .trim_end_matches('\0')
        .split_ascii_whitespace()
        .collect();
    let Some((&cmd, args)) = tokens.split_first() else {
        return "Missing Argument".to_owned();
    };

    match cmd {
        "clear" => handle_log_id_cmd(args, |id| {
            if !logd.check_permission(cred, ControlAction::Clear(id)) {
                return "Permission Denied".to_owned();
            }
            logd.clear(id);
            "success".to_owned()
        }),
        "getLogSize" => handle_log_id_cmd(args, |id| logd.buffer(id).capacity().to_string()),
        "getLogSizeUsed" | "getLogSizeReadable" => {
            handle_log_id_cmd(args, |id| logd.buffer(id).used_bytes().to_string())
        }
        "setLogSize" => {
            if args.len() < 2 {
                if !args.is_empty() && parse_log_id_arg(args[0]).is_err() {
                    return "Range Error".to_owned();
                }
                return "Missing Argument".to_owned();
            }
            let Ok(id) = parse_log_id_arg(args[0]) else {
                return "Range Error".to_owned();
            };
            if !logd.check_permission(cred, ControlAction::SetLogSize(id)) {
                return "Permission Denied".to_owned();
            }
            let Ok(size) = args[1].parse::<usize>() else {
                return "busy".to_owned();
            };
            if logd.set_buffer_size(id, size) {
                "success".to_owned()
            } else {
                "busy".to_owned()
            }
        }
        "getStatistics" => handle_get_statistics(logd, args),
        "getPruneList" => package_string(logd.prune_list()),
        "setPruneList" => {
            if !logd.check_permission(cred, ControlAction::SetPruneList) {
                return "Permission Denied".to_owned();
            }
            let joined = args.join(" ");
            let stored = match joined.as_str() {
                "" | "default" => DEFAULT_PRUNE_LIST.to_owned(),
                "disable" => String::new(),
                _ => joined,
            };
            logd.set_prune_list(stored);
            "success".to_owned()
        }
        "getEventTag" => "unsupported".to_owned(),
        "reinit" => {
            if !logd.check_permission(cred, ControlAction::Reinit) {
                return "Permission Denied".to_owned();
            }
            logd.set_prune_list(DEFAULT_PRUNE_LIST);
            "success".to_owned()
        }
        "exit" => "success".to_owned(),
        _ => "Unsupported command".to_owned(),
    }
}

fn parse_log_id_arg(arg: &str) -> Result<LogId, ()> {
    let raw: i32 = arg.parse().map_err(|_| ())?;
    let id = u8::try_from(raw).map_err(|_| ())?;
    LogId::from_u8(id).ok_or(())
}

fn handle_log_id_cmd(args: &[&str], f: impl FnOnce(LogId) -> String) -> String {
    let Some(&first) = args.first() else {
        return "Missing Argument".to_owned();
    };
    let Ok(id) = parse_log_id_arg(first) else {
        return "Range Error".to_owned();
    };
    f(id)
}

fn handle_get_statistics(logd: &Logd, args: &[&str]) -> String {
    let mut mask = if args.is_empty() {
        crate::reader::all_logs_mask()
    } else {
        0u32
    };
    let mut saw_id = false;
    let mut pid_filter: Option<u32> = None;

    for &arg in args {
        if let Some(pid_str) = arg.strip_prefix("pid=") {
            let Ok(pid) = pid_str.parse::<u32>() else {
                return "PID Error".to_owned();
            };
            if pid == 0 {
                return "PID Error".to_owned();
            }
            pid_filter = Some(pid);
            continue;
        }
        let Ok(id) = parse_log_id_arg(arg) else {
            return "Range Error".to_owned();
        };
        mask |= 1u32 << id.index();
        saw_id = true;
    }

    if !saw_id && pid_filter.is_some() {
        mask = crate::reader::all_logs_mask();
    }

    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "size/num: dropped_malformed={}",
        logd.dropped_malformed()
    );
    for id in LogId::ALL {
        if (mask & (1u32 << id.index())) == 0 {
            continue;
        }
        let buf = logd.buffer(id);
        let (count, pid_bytes) = if let Some(pid) = pid_filter {
            let mut n = 0usize;
            let mut b = 0usize;
            for e in buf.iter().filter(|e| e.pid == pid) {
                n += 1;
                b += e.byte_size();
            }
            (n, b)
        } else {
            (buf.len(), buf.used_bytes())
        };
        let _ = writeln!(
            summary,
            "{}: used={}/{} entries={} pruned={}",
            id.name(),
            pid_bytes,
            buf.capacity(),
            count,
            buf.pruned()
        );
    }
    package_string(summary.trim_end_matches('\n'))
}

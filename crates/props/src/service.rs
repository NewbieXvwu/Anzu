// SPDX-License-Identifier: GPL-3.0-or-later
//! The property service: what `init` answers on
//! `/dev/socket/property_service` when bionic's `__system_property_set`
//! asks it to change a property.
//!
//! A connection carries one request. The current form,
//! `PROP_MSG_SETPROP2`, is a `u32` command, then the name and the value,
//! each a `u32` length and that many bytes; the service answers with a
//! `u32` result code and closes. The legacy form, `PROP_MSG_SETPROP`, is
//! the command, then a 32-byte name and a 92-byte value, each
//! NUL-padded; it gets no answer, only the close. bionic picks the
//! current form when `ro.property_service.version` is 2 or more. All
//! numbers are in the host's byte order, as both ends share a machine.
//!
//! The code works on byte buffers, so any stream can carry it.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicU32;

use crate::{Properties, SetError, VALUE_MAX, legal_name};

/// `PROP_MSG_SETPROP`, the legacy fixed-size request.
pub const MSG_SETPROP: u32 = 1;
/// `PROP_MSG_SETPROP2`, the current request.
pub const MSG_SETPROP2: u32 = 0x0002_0001;
/// `PROP_NAME_MAX`: the legacy request's name field.
pub const NAME_MAX: usize = 32;
/// The longest name or value `init` reads from a `SETPROP2` request.
pub const STRING_MAX: usize = 0xffff;

/// The property bionic reads to choose the request form, and its value.
pub const VERSION_PROPERTY: &str = "ro.property_service.version";
pub const VERSION: &str = "2";

/// Result codes, from bionic's `sys/system_properties.h`.
pub const SUCCESS: u32 = 0;
pub const ERROR_READ_CMD: u32 = 0x0004;
pub const ERROR_READ_DATA: u32 = 0x0008;
pub const ERROR_READ_ONLY_PROPERTY: u32 = 0x000b;
pub const ERROR_INVALID_NAME: u32 = 0x0010;
pub const ERROR_INVALID_VALUE: u32 = 0x0014;
pub const ERROR_PERMISSION_DENIED: u32 = 0x0018;
pub const ERROR_INVALID_CMD: u32 = 0x001b;
pub const ERROR_HANDLE_CONTROL_MESSAGE: u32 = 0x0020;
pub const ERROR_SET_FAILED: u32 = 0x0024;

/// The property `init` reads as a request to relabel a path.
const RESTORECON: &str = "selinux.restorecon_recursive";

/// Who sent a request: the peer credentials of the connection and the
/// SELinux context of the sender, when known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caller {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub context: Option<String>,
}

/// A decoded request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    /// The legacy form, which gets no answer.
    pub legacy: bool,
}

/// What reading a connection's bytes gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    /// More bytes are needed.
    More,
    /// A whole request, using that many bytes.
    Request(Request, usize),
    /// A request `init` refuses before looking at it: answer the code,
    /// or nothing for `None`, and close.
    Refuse(Option<u32>),
}

/// Decodes the request at the start of `bytes`. `eof` says the sender
/// will send nothing more, so a short request is refused, as `init`
/// refuses one when its read fails.
pub fn decode(bytes: &[u8], eof: bool) -> Decoded {
    let short = |code| {
        if eof {
            Decoded::Refuse(code)
        } else {
            Decoded::More
        }
    };
    let Some(cmd) = word(bytes, 0) else {
        return short(Some(ERROR_READ_CMD));
    };
    match cmd {
        MSG_SETPROP => {
            let end = 4 + NAME_MAX + VALUE_MAX;
            if bytes.len() < end {
                return short(None);
            }
            let field = |from: usize, len: usize| {
                // init forces the last byte of each field to NUL.
                let field = &bytes[from..from + len - 1];
                let n = field.iter().position(|&b| b == 0).unwrap_or(field.len());
                field[..n].to_vec()
            };
            let request = Request {
                name: field(4, NAME_MAX),
                value: field(4 + NAME_MAX, VALUE_MAX),
                legacy: true,
            };
            Decoded::Request(request, end)
        }
        MSG_SETPROP2 => {
            let mut at = 4;
            let mut strings = Vec::new();
            for _ in 0..2 {
                let Some(len) = word(bytes, at) else {
                    return short(Some(ERROR_READ_DATA));
                };
                let len = len as usize;
                if len > STRING_MAX {
                    return Decoded::Refuse(Some(ERROR_READ_DATA));
                }
                let Some(s) = bytes.get(at + 4..at + 4 + len) else {
                    return short(Some(ERROR_READ_DATA));
                };
                strings.push(s.to_vec());
                at += 4 + len;
            }
            let value = strings.pop().unwrap_or_default();
            let name = strings.pop().unwrap_or_default();
            Decoded::Request(
                Request {
                    name,
                    value,
                    legacy: false,
                },
                at,
            )
        }
        _ => Decoded::Refuse(Some(ERROR_INVALID_CMD)),
    }
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The answer to a request: its result code as the client reads it.
pub fn reply(code: u32) -> [u8; 4] {
    code.to_ne_bytes()
}

/// A `SETPROP2` request, as bionic writes it.
pub fn encode(name: &str, value: &str) -> Vec<u8> {
    let mut out = MSG_SETPROP2.to_ne_bytes().to_vec();
    for s in [name, value] {
        out.extend_from_slice(&(s.len() as u32).to_ne_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out
}

/// A legacy `SETPROP` request, as old bionic writes it (fields cut short
/// the way `strlcpy` does).
pub fn encode_legacy(name: &str, value: &str) -> Vec<u8> {
    let mut out = MSG_SETPROP.to_ne_bytes().to_vec();
    for (s, len) in [(name, NAME_MAX), (value, VALUE_MAX)] {
        let mut field = vec![0; len];
        let n = s.len().min(len - 1);
        field[..n].copy_from_slice(&s.as_bytes()[..n]);
        out.extend_from_slice(&field);
    }
    out
}

/// What the service does beyond storing values. Every method has a
/// default: allow everything, accept control messages and do nothing.
pub trait Handler {
    /// Whether `caller` may set `name`, which belongs to `context`. For
    /// `ctl.` names this is the control permission check.
    fn allow(&mut self, caller: &Caller, name: &str, context: Option<&str>) -> bool {
        let _ = (caller, name, context);
        true
    }

    /// A `ctl.ACTION` request, such as `ctl.start` with a service name;
    /// the result code goes back to the caller.
    fn control(&mut self, caller: &Caller, action: &str, value: &str) -> u32 {
        let _ = (caller, action, value);
        SUCCESS
    }

    /// A `sys.powerctl` request, which is acted on, never stored.
    fn powerctl(&mut self, caller: &Caller, value: &str) {
        let _ = (caller, value);
    }
}

/// The default [`Handler`].
pub struct AllowAll;

impl Handler for AllowAll {}

/// Storage for `persist.` (and `next_boot.`) properties, written through
/// on every change.
pub trait Persist {
    fn write(&mut self, name: &str, value: &str);
}

impl Persist for BTreeMap<String, String> {
    fn write(&mut self, name: &str, value: &str) {
        self.insert(name.into(), value.into());
    }
}

/// Sets the property bionic checks to use the current request form; the
/// service calls this once before it answers anyone, as `init` does.
pub fn announce(props: &Properties) -> Result<(), SetError> {
    props.set(VERSION_PROPERTY, VERSION)
}

/// Handles one request with `init`'s rules and returns its result code.
/// `wake` is called with each serial word that changed.
pub fn handle(
    props: &Properties,
    handler: &mut dyn Handler,
    persist: &mut dyn Persist,
    caller: &Caller,
    request: &Request,
    wake: &mut dyn FnMut(&AtomicU32),
) -> u32 {
    let Ok(name) = std::str::from_utf8(&request.name) else {
        return ERROR_INVALID_NAME;
    };
    if !legal_name(name) {
        return ERROR_INVALID_NAME;
    }
    if let Some(action) = name.strip_prefix("ctl.") {
        let value = String::from_utf8_lossy(&request.value);
        if !handler.allow(caller, name, props.context(name)) {
            return ERROR_HANDLE_CONTROL_MESSAGE;
        }
        return handler.control(caller, action, &value);
    }
    if !handler.allow(caller, name, props.context(name)) {
        return ERROR_PERMISSION_DENIED;
    }
    // init checks the type, then the value's length and encoding.
    let Ok(value) = std::str::from_utf8(&request.value) else {
        return ERROR_INVALID_VALUE;
    };
    if let Some(kind) = props.kind(name)
        && !crate::has_type(kind, value)
    {
        return ERROR_INVALID_VALUE;
    }
    if value.len() >= VALUE_MAX && !name.starts_with("ro.") {
        return ERROR_INVALID_VALUE;
    }
    if name == "sys.powerctl" {
        if value == "reboot,userspace" {
            return ERROR_INVALID_VALUE;
        }
        handler.powerctl(caller, value);
        return SUCCESS;
    }
    if name == RESTORECON && caller.pid != 1 && !value.is_empty() {
        // A request to relabel files, which Anzu has no labels for.
        return SUCCESS;
    }
    match props.set_with(name, value, wake) {
        Ok(()) => {}
        Err(SetError::ReadOnly) => return ERROR_READ_ONLY_PROPERTY,
        Err(SetError::Name) => return ERROR_INVALID_NAME,
        Err(SetError::TooLong | SetError::Type(_)) => return ERROR_INVALID_VALUE,
        Err(SetError::Full) => return ERROR_SET_FAILED,
    }
    if name.starts_with("persist.") || name.starts_with("next_boot.") {
        persist.write(name, value);
    }
    SUCCESS
}

/// What a connection should do after its bytes so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Read more bytes.
    More,
    /// Send these bytes, if any, then close.
    Answer(Option<[u8; 4]>),
}

/// Serves a connection whose received bytes are `bytes`: decodes the
/// request when it is whole, handles it, and says what to send back.
pub fn serve(
    props: &Properties,
    handler: &mut dyn Handler,
    persist: &mut dyn Persist,
    caller: &Caller,
    bytes: &[u8],
    eof: bool,
    wake: &mut dyn FnMut(&AtomicU32),
) -> Step {
    match decode(bytes, eof) {
        Decoded::More => Step::More,
        Decoded::Refuse(code) => Step::Answer(code.map(reply)),
        Decoded::Request(request, _) => {
            let code = handle(props, handler, persist, caller, &request, wake);
            Step::Answer((!request.legacy).then(|| reply(code)))
        }
    }
}

#[cfg(test)]
mod tests;

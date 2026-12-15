// SPDX-License-Identifier: GPL-3.0-or-later
//! Wire format for Android's `/dev/socket/logdw` datagrams.
//!
//! Matches `platform/system/logging` (Apache-2.0) at Android 17 revision
//! `c9c510f8657ae7a57295409d3c24301122c4105b`:
//! - `liblog/include/private/android_logger.h` (`android_log_header_t`,
//!   `android_event_header_t`, event payload structs)
//! - `liblog/include/android/log.h` (`log_id_t`, `android_LogPriority`)
//! - `liblog/include/log/log.h` (`LOGGER_ENTRY_MAX_PAYLOAD`, `EVENT_TYPE_*`)
//! - `liblog/logd_writer.cpp` and `logd/LogListener.cpp`

use std::fmt;

/// Size in bytes of packed `android_log_header_t` (`id: u8`, `tid: u16`,
/// `realtime.tv_sec: u32`, `realtime.tv_nsec: u32`).
pub const LOG_HEADER_SIZE: usize = 11;

/// Size in bytes of packed version-4 `struct logger_entry` in
/// `liblog/include/log/log_read.h`.
pub const LOGGER_ENTRY_HEADER_SIZE: usize = 28;

/// Maximum payload length accepted by Android's logger (`LOGGER_ENTRY_MAX_PAYLOAD`).
pub const LOGGER_ENTRY_MAX_PAYLOAD: usize = 4068;

/// Maximum total size of a `logger_entry` datagram read from `/dev/socket/logdr`
/// (`LOGGER_ENTRY_MAX_LEN` in `liblog/include/log/log_read.h`).
pub const LOGGER_ENTRY_MAX_LEN: usize = 5 * 1024;

/// Android log buffer identifier (`log_id_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum LogId {
    Main = 0,
    Radio = 1,
    Events = 2,
    System = 3,
    Crash = 4,
    Stats = 5,
    Security = 6,
    Kernel = 7,
}

impl LogId {
    /// All valid log buffer identifiers in numeric order (`0..8`).
    pub const ALL: [Self; 8] = [
        Self::Main,
        Self::Radio,
        Self::Events,
        Self::System,
        Self::Crash,
        Self::Stats,
        Self::Security,
        Self::Kernel,
    ];

    /// Total number of distinct log buffers (`LOG_ID_MAX`).
    pub const COUNT: usize = 8;

    /// Converts a wire byte into a [`LogId`].
    pub const fn from_u8(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Main),
            1 => Some(Self::Radio),
            2 => Some(Self::Events),
            3 => Some(Self::System),
            4 => Some(Self::Crash),
            5 => Some(Self::Stats),
            6 => Some(Self::Security),
            7 => Some(Self::Kernel),
            _ => None,
        }
    }

    /// Parses a buffer name (`"main"`, `"radio"`, `"events"`, `"system"`,
    /// `"crash"`, `"stats"`, `"security"`, `"kernel"`).
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "main" => Some(Self::Main),
            "radio" => Some(Self::Radio),
            "events" => Some(Self::Events),
            "system" => Some(Self::System),
            "crash" => Some(Self::Crash),
            "stats" => Some(Self::Stats),
            "security" => Some(Self::Security),
            "kernel" => Some(Self::Kernel),
            _ => None,
        }
    }

    /// Canonical Android buffer name matching `android_log_id_to_name`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Main => "main",
            Self::Radio => "radio",
            Self::Events => "events",
            Self::System => "system",
            Self::Crash => "crash",
            Self::Stats => "stats",
            Self::Security => "security",
            Self::Kernel => "kernel",
        }
    }

    /// Returns `true` for binary event buffers (`events`, `stats`, `security`).
    pub const fn is_binary(self) -> bool {
        matches!(self, Self::Events | Self::Stats | Self::Security)
    }

    /// Zero-based array index (`0..LogId::COUNT`).
    pub const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for LogId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Android log priority (`android_LogPriority`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Priority {
    Unknown = 0,
    Default = 1,
    Verbose = 2,
    Debug = 3,
    Info = 4,
    Warn = 5,
    Error = 6,
    Fatal = 7,
    Silent = 8,
}

impl Priority {
    /// Converts a wire priority byte into a [`Priority`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unknown),
            1 => Some(Self::Default),
            2 => Some(Self::Verbose),
            3 => Some(Self::Debug),
            4 => Some(Self::Info),
            5 => Some(Self::Warn),
            6 => Some(Self::Error),
            7 => Some(Self::Fatal),
            8 => Some(Self::Silent),
            _ => None,
        }
    }

    /// Parses a single-letter `logcat` priority character (`V`, `D`, `I`, `W`,
    /// `E`, `F`, `S`, case-insensitive, plus `*` for `Verbose`).
    pub const fn from_char(c: char) -> Option<Self> {
        match c {
            'v' | 'V' | '*' => Some(Self::Verbose),
            'd' | 'D' => Some(Self::Debug),
            'i' | 'I' => Some(Self::Info),
            'w' | 'W' => Some(Self::Warn),
            'e' | 'E' => Some(Self::Error),
            'f' | 'F' => Some(Self::Fatal),
            's' | 'S' => Some(Self::Silent),
            _ => None,
        }
    }

    /// Single-letter priority code used in `logcat` output.
    pub const fn as_char(self) -> char {
        match self {
            Self::Verbose => 'V',
            Self::Debug => 'D',
            Self::Info => 'I',
            Self::Warn => 'W',
            Self::Error => 'E',
            Self::Fatal => 'F',
            Self::Silent => 'S',
            Self::Unknown | Self::Default => '?',
        }
    }
}

/// Realtime timestamp from `android_log_header_t` (`struct log_time`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct LogTime {
    pub sec: u32,
    pub nsec: u32,
}

/// Sender credentials supplied by the socket layer (`SCM_CREDENTIALS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Credentials {
    pub pid: u32,
    pub uid: u32,
}

/// Decoded payload of a log datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// Text buffer payload (`main`, `radio`, `system`, `crash`, `kernel`).
    Text {
        priority: Priority,
        tag: String,
        message: String,
    },
    /// Binary buffer payload (`events`, `stats`, `security`).
    Binary {
        /// Numeric event tag (`android_event_header_t.tag`).
        tag: i32,
        /// Raw event body bytes following the 4-byte tag.
        data: Vec<u8>,
    },
}

/// A decoded event-log item (`AndroidEventLogType`).
#[derive(Debug, Clone, PartialEq)]
pub enum EventValue {
    Int(i32),
    Long(i64),
    String(String),
    Float(f32),
    List(Vec<EventValue>),
}

impl EventValue {
    /// Decodes a binary event payload (`data` after the 4-byte tag) if it is a
    /// well-formed `AndroidEventLogType` sequence. Returns `None` on unknown
    /// type tags, truncated payloads, or trailing bytes.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let (val, rest) = decode_event_value(data, 0)?;
        // Android's liblog sometimes appends a trailing '\n' to binary events.
        if rest.is_empty() || rest == b"\n" {
            Some(val)
        } else {
            None
        }
    }
}

const EVENT_TYPE_INT: u8 = 0;
const EVENT_TYPE_LONG: u8 = 1;
const EVENT_TYPE_STRING: u8 = 2;
const EVENT_TYPE_LIST: u8 = 3;
const EVENT_TYPE_FLOAT: u8 = 4;

fn decode_event_value(input: &[u8], depth: usize) -> Option<(EventValue, &[u8])> {
    if depth > 16 {
        return None;
    }
    let (&ty, rest) = input.split_first()?;
    match ty {
        EVENT_TYPE_INT => {
            if rest.len() < 4 {
                return None;
            }
            let v = i32::from_le_bytes(rest[..4].try_into().ok()?);
            Some((EventValue::Int(v), &rest[4..]))
        }
        EVENT_TYPE_LONG => {
            if rest.len() < 8 {
                return None;
            }
            let v = i64::from_le_bytes(rest[..8].try_into().ok()?);
            Some((EventValue::Long(v), &rest[8..]))
        }
        EVENT_TYPE_STRING => {
            if rest.len() < 4 {
                return None;
            }
            let len = u32::from_le_bytes(rest[..4].try_into().ok()?) as usize;
            let body = &rest[4..];
            if body.len() < len {
                return None;
            }
            let s = String::from_utf8_lossy(&body[..len]).into_owned();
            Some((EventValue::String(s), &body[len..]))
        }
        EVENT_TYPE_FLOAT => {
            if rest.len() < 4 {
                return None;
            }
            let v = f32::from_le_bytes(rest[..4].try_into().ok()?);
            Some((EventValue::Float(v), &rest[4..]))
        }
        EVENT_TYPE_LIST => {
            let (&count, mut cur) = rest.split_first()?;
            let mut items = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let (item, next) = decode_event_value(cur, depth + 1)?;
                items.push(item);
                cur = next;
            }
            Some((EventValue::List(items), cur))
        }
        _ => None,
    }
}

impl fmt::Display for EventValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(v) => write!(f, "{v}"),
            Self::Long(v) => write!(f, "{v}"),
            Self::String(s) => f.write_str(s),
            Self::Float(v) => write!(f, "{v}"),
            Self::List(items) => {
                f.write_str("[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str("]")
            }
        }
    }
}

/// Errors returned when decoding a malformed `logdw` datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Datagram is shorter than `android_log_header_t` (11 bytes) or has no payload.
    TruncatedHeader { len: usize },
    /// `android_log_header_t.id` is outside `0..LogId::COUNT`.
    InvalidLogId(u8),
    /// Text payload has an out-of-range priority byte.
    InvalidPriority(u8),
    /// Text payload is missing the NUL terminator separating tag and message.
    MissingTagTerminator,
    /// Binary payload is shorter than the 4-byte `android_event_header_t` tag.
    TruncatedBinaryTag { payload_len: usize },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { len } => {
                write!(f, "logdw datagram too short ({len} bytes)")
            }
            Self::InvalidLogId(id) => write!(f, "invalid log_id {id}"),
            Self::InvalidPriority(p) => write!(f, "invalid log priority {p}"),
            Self::MissingTagTerminator => write!(f, "text log payload missing tag NUL terminator"),
            Self::TruncatedBinaryTag { payload_len } => {
                write!(
                    f,
                    "binary log payload too short for 4-byte tag ({payload_len} bytes)"
                )
            }
        }
    }
}

impl std::error::Error for DecodeError {}

/// A decoded `logdw` datagram prior to sequence-number assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDatagram {
    pub log_id: LogId,
    pub tid: u16,
    pub realtime: LogTime,
    pub raw_payload: Vec<u8>,
    pub payload: Payload,
}

/// Decodes a raw `/dev/socket/logdw` datagram.
///
/// Payloads longer than [`LOGGER_ENTRY_MAX_PAYLOAD`] are truncated to
/// `LOGGER_ENTRY_MAX_PAYLOAD`, matching `logd_writer.cpp`.
pub fn decode_datagram(bytes: &[u8]) -> Result<DecodedDatagram, DecodeError> {
    if bytes.len() <= LOG_HEADER_SIZE {
        return Err(DecodeError::TruncatedHeader { len: bytes.len() });
    }
    let log_id = LogId::from_u8(bytes[0]).ok_or(DecodeError::InvalidLogId(bytes[0]))?;
    let tid = u16::from_le_bytes([bytes[1], bytes[2]]);
    let sec = u32::from_le_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]);
    let nsec = u32::from_le_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
    let realtime = LogTime { sec, nsec };

    let payload_slice = &bytes[LOG_HEADER_SIZE..];
    let payload_slice = if payload_slice.len() > LOGGER_ENTRY_MAX_PAYLOAD {
        &payload_slice[..LOGGER_ENTRY_MAX_PAYLOAD]
    } else {
        payload_slice
    };

    let payload = if log_id.is_binary() {
        if payload_slice.len() < 4 {
            return Err(DecodeError::TruncatedBinaryTag {
                payload_len: payload_slice.len(),
            });
        }
        let tag = i32::from_le_bytes([
            payload_slice[0],
            payload_slice[1],
            payload_slice[2],
            payload_slice[3],
        ]);
        Payload::Binary {
            tag,
            data: payload_slice[4..].to_vec(),
        }
    } else {
        let prio_byte = payload_slice[0];
        let priority =
            Priority::from_u8(prio_byte).ok_or(DecodeError::InvalidPriority(prio_byte))?;
        let rest = &payload_slice[1..];
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::MissingTagTerminator)?;
        let tag = String::from_utf8_lossy(&rest[..nul]).into_owned();
        let mut msg_bytes = &rest[nul + 1..];
        // Strip trailing NUL bytes sent by liblog's C-string message iovec.
        while let Some((&0, head)) = msg_bytes.split_last() {
            msg_bytes = head;
        }
        // Also strip a single trailing '\n' so formatting never doubles newlines.
        if let Some((&b'\n', head)) = msg_bytes.split_last() {
            msg_bytes = head;
        }
        let message = String::from_utf8_lossy(msg_bytes).into_owned();
        Payload::Text {
            priority,
            tag,
            message,
        }
    };

    Ok(DecodedDatagram {
        log_id,
        tid,
        realtime,
        raw_payload: payload_slice.to_vec(),
        payload,
    })
}

/// Decoded header and payload of a version-4 `struct logger_entry` packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggerEntryPacket {
    pub pid: i32,
    pub tid: u32,
    pub realtime: LogTime,
    pub log_id: u32,
    pub uid: u32,
    pub payload: Vec<u8>,
}

/// Encodes a [`crate::LogEntry`] into a version-4 `struct logger_entry` record
/// (`len: u16, hdr_size: u16 (28), pid: i32, tid: u32, sec: u32, nsec: u32,
/// lid: u32, uid: u32`) followed by its raw payload bytes.
///
/// Payloads exceeding [`LOGGER_ENTRY_MAX_PAYLOAD`] are clamped so encoded
/// records never exceed `LOGGER_ENTRY_HEADER_SIZE + LOGGER_ENTRY_MAX_PAYLOAD`.
#[must_use]
pub fn encode_logger_entry(entry: &crate::LogEntry) -> Vec<u8> {
    let payload_len = entry.raw_payload.len().min(LOGGER_ENTRY_MAX_PAYLOAD);
    let mut out = Vec::with_capacity(LOGGER_ENTRY_HEADER_SIZE + payload_len);
    out.extend_from_slice(&(payload_len as u16).to_le_bytes());
    out.extend_from_slice(&(LOGGER_ENTRY_HEADER_SIZE as u16).to_le_bytes());
    out.extend_from_slice(&(entry.pid as i32).to_le_bytes());
    out.extend_from_slice(&entry.tid.to_le_bytes());
    out.extend_from_slice(&entry.realtime.sec.to_le_bytes());
    out.extend_from_slice(&entry.realtime.nsec.to_le_bytes());
    out.extend_from_slice(&u32::from(entry.log_id as u8).to_le_bytes());
    out.extend_from_slice(&entry.uid.to_le_bytes());
    out.extend_from_slice(&entry.raw_payload[..payload_len]);
    out
}

/// Decodes a version-4 `struct logger_entry` wire packet, returning `None` if
/// truncated, malformed, or larger than [`LOGGER_ENTRY_MAX_PAYLOAD`].
#[must_use]
pub fn decode_logger_entry(bytes: &[u8]) -> Option<LoggerEntryPacket> {
    if bytes.len() < LOGGER_ENTRY_HEADER_SIZE {
        return None;
    }
    let len = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    let hdr_size = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    if hdr_size < LOGGER_ENTRY_HEADER_SIZE || len > LOGGER_ENTRY_MAX_PAYLOAD {
        return None;
    }
    if bytes.len() < hdr_size + len {
        return None;
    }
    let pid = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let tid = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let sec = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let nsec = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let log_id = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let uid = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    Some(LoggerEntryPacket {
        pid,
        tid,
        realtime: LogTime { sec, nsec },
        log_id,
        uid,
        payload: bytes[hdr_size..hdr_size + len].to_vec(),
    })
}

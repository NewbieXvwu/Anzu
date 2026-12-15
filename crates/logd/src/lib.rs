// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-neutral stand-in for Android's `logd` writer side and ring buffers.
//!
//! Follows `platform/system/logging` (Apache-2.0) at Android 17 revision
//! `c9c510f8657ae7a57295409d3c24301122c4105b`:
//! - Decodes `/dev/socket/logdw` datagrams (`android_log_header_t` + text or
//!   binary payload) paired with caller-supplied `SCM_CREDENTIALS` `(pid, uid)`.
//! - Maintains per-[`LogId`] ring buffers with `logd`'s default 256 KiB size
//!   (`kDefaultLogBufferSize`), oldest-first pruning, and monotonic sequence
//!   numbers for readers.
//! - Formats entries in `logcat`'s `threadtime` format, filters by `logcat`
//!   priority specs (such as `*:I`), and forwards entries to a pluggable
//!   [`Sink`].

pub mod control;
pub mod format;
pub mod reader;
pub mod wire;

use std::collections::VecDeque;
use std::io::Write;
use std::sync::Arc;

pub use control::{
    AID_LOG, AID_LOGD, AID_ROOT, CallerCredentials, ControlAction, DEFAULT_PRUNE_LIST,
    DefaultPermissions, FnPermissionChecker, PermissionChecker, handle_control_bytes,
    handle_control_command, package_string,
};
pub use format::{Filter, FilterParseError, format_binary_payload, format_threadtime};
pub use reader::{
    ParseReaderError, ReaderMode, ReaderOptions, ReaderPoll, ReaderSession, ReaderSignal,
    all_logs_mask, parse_reader_command,
};
pub use wire::{
    Credentials, DecodeError, DecodedDatagram, EventValue, LOG_HEADER_SIZE,
    LOGGER_ENTRY_HEADER_SIZE, LOGGER_ENTRY_MAX_LEN, LOGGER_ENTRY_MAX_PAYLOAD, LogId, LogTime,
    LoggerEntryPacket, Payload, Priority, decode_datagram, decode_logger_entry,
    encode_logger_entry,
};

/// Default per-buffer ring size (`kDefaultLogBufferSize` in `logd/LogSize.h`).
pub const DEFAULT_BUFFER_SIZE: usize = 256 * 1024;
/// Minimum configurable buffer size (`kLogBufferMinSize` in `logd/LogSize.h`).
pub const MIN_BUFFER_SIZE: usize = 64 * 1024;
/// Maximum configurable buffer size (`kLogBufferMaxSize` in `logd/LogSize.h`).
pub const MAX_BUFFER_SIZE: usize = 256 * 1024 * 1024;

/// A stored log entry with caller credentials and a monotonic sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Monotonically increasing sequence number across all ingested entries
    /// (starting at 1).
    pub sequence: u64,
    pub log_id: LogId,
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    pub realtime: LogTime,
    /// Raw payload bytes as received after `android_log_header_t` (for future
    /// `logdr` readers).
    pub raw_payload: Vec<u8>,
    /// Decoded text or binary payload.
    pub payload: Payload,
}

impl LogEntry {
    /// Approximate stored size in bytes used for ring-buffer capacity accounting.
    ///
    /// Matches `sizeof(struct logger_entry)` (28 bytes) + payload length.
    pub fn byte_size(&self) -> usize {
        28 + self.raw_payload.len()
    }
}

/// Sink notified whenever a valid log entry is ingested.
pub trait Sink: Send {
    fn log(&mut self, entry: &LogEntry);
}

/// A [`Sink`] that formats entries passing a [`Filter`] in `threadtime` format
/// and writes them to any [`Write`] destination.
pub struct WriteSink<W: Write + Send> {
    writer: W,
    filter: Filter,
}

impl<W: Write + Send> WriteSink<W> {
    /// Creates a new [`WriteSink`] with the given destination and priority filter.
    pub fn new(writer: W, filter: Filter) -> Self {
        Self { writer, filter }
    }

    /// Replaces the active priority filter.
    pub fn set_filter(&mut self, filter: Filter) {
        self.filter = filter;
    }

    /// Returns a reference to the active priority filter.
    pub fn filter(&self) -> &Filter {
        &self.filter
    }

    /// Returns a reference to the underlying writer.
    pub fn writer(&self) -> &W {
        &self.writer
    }

    /// Consumes the sink and returns the underlying writer.
    pub fn into_inner(self) -> W {
        self.writer
    }
}

impl<W: Write + Send> Sink for WriteSink<W> {
    fn log(&mut self, entry: &LogEntry) {
        if self.filter.matches(entry) {
            let line = format_threadtime(entry);
            let _ = self.writer.write_all(line.as_bytes());
        }
    }
}

/// FIFO ring buffer for a single [`LogId`].
#[derive(Debug)]
pub struct RingBuffer {
    capacity_bytes: usize,
    used_bytes: usize,
    pruned: u64,
    entries: VecDeque<LogEntry>,
}

impl RingBuffer {
    /// Creates a ring buffer with `capacity_bytes`.
    pub fn new(capacity_bytes: usize) -> Self {
        Self {
            capacity_bytes,
            used_bytes: 0,
            pruned: 0,
            entries: VecDeque::new(),
        }
    }

    /// Configured maximum size in bytes.
    pub fn capacity(&self) -> usize {
        self.capacity_bytes
    }

    /// Current occupied size in bytes.
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Number of stored entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total number of entries evicted oldest-first due to capacity limits.
    pub fn pruned(&self) -> u64 {
        self.pruned
    }

    /// Updates the buffer capacity and immediately prunes oldest entries if
    /// needed to stay within the new limit.
    pub fn set_capacity(&mut self, capacity_bytes: usize) {
        self.capacity_bytes = capacity_bytes;
        self.prune_to_fit(0);
    }

    /// Clears all stored entries without changing capacity.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.used_bytes = 0;
    }

    /// Pushes an entry, pruning oldest entries first when over capacity, and
    /// returns a reference to the stored entry.
    pub fn push(&mut self, entry: LogEntry) -> &LogEntry {
        let size = entry.byte_size();
        self.prune_to_fit(size);
        self.used_bytes += size;
        self.entries.push_back(entry);
        self.entries.back().expect("just pushed")
    }

    /// Iterates over stored entries from oldest to newest.
    pub fn iter(&self) -> impl Iterator<Item = &LogEntry> {
        self.entries.iter()
    }

    /// Iterates over entries with `entry.sequence > after_sequence`.
    pub fn since(&self, after_sequence: u64) -> impl Iterator<Item = &LogEntry> {
        self.entries
            .iter()
            .filter(move |e| e.sequence > after_sequence)
    }

    fn prune_to_fit(&mut self, incoming: usize) {
        while let Some(front) = self.entries.front() {
            if self.used_bytes + incoming <= self.capacity_bytes {
                break;
            }
            let sz = front.byte_size();
            self.entries.pop_front();
            self.used_bytes = self.used_bytes.saturating_sub(sz);
            self.pruned += 1;
        }
    }
}

/// Opaque handle returned by [`Logd::subscribe_listener`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ListenerId(u64);

/// Callback invoked whenever a new entry is ingested or reader state changes.
pub type ReaderListener = Arc<dyn Fn() + Send + Sync>;

/// Stand-in `logd` instance holding per-buffer ring stores, sequence counter,
/// malformed-datagram counter, prune-list string, reader listeners, permission
/// checker, and an optional [`Sink`].
pub struct Logd {
    buffers: [RingBuffer; LogId::COUNT],
    next_sequence: u64,
    dropped_malformed: u64,
    prune_list: String,
    sink: Option<Box<dyn Sink>>,
    permissions: Box<dyn PermissionChecker>,
    listeners: Vec<(ListenerId, ReaderListener)>,
    next_listener_id: u64,
}

impl Default for Logd {
    fn default() -> Self {
        Self::new()
    }
}

impl Logd {
    /// Creates a [`Logd`] with [`DEFAULT_BUFFER_SIZE`] (256 KiB) per buffer and
    /// no sink attached.
    pub fn new() -> Self {
        Self::with_buffer_size(DEFAULT_BUFFER_SIZE)
    }

    /// Creates a [`Logd`] with `buffer_size` bytes per buffer.
    pub fn with_buffer_size(buffer_size: usize) -> Self {
        Self {
            buffers: std::array::from_fn(|_| RingBuffer::new(buffer_size)),
            next_sequence: 1,
            dropped_malformed: 0,
            prune_list: DEFAULT_PRUNE_LIST.to_owned(),
            sink: None,
            permissions: Box::new(DefaultPermissions),
            listeners: Vec::new(),
            next_listener_id: 1,
        }
    }

    /// Attaches or replaces the sink notified on every valid ingested entry.
    pub fn set_sink(&mut self, sink: Option<Box<dyn Sink>>) {
        self.sink = sink;
    }

    /// Replaces the [`PermissionChecker`] used for `/dev/socket/logd` control
    /// commands and security-log access checks.
    pub fn set_permission_checker(&mut self, checker: Box<dyn PermissionChecker>) {
        self.permissions = checker;
    }

    /// Checks whether `cred` is permitted to perform `action`.
    #[must_use]
    pub fn check_permission(&self, cred: &CallerCredentials, action: ControlAction) -> bool {
        self.permissions.allow(cred, action)
    }

    /// Returns the currently stored prune list string.
    #[must_use]
    pub fn prune_list(&self) -> &str {
        &self.prune_list
    }

    /// Replaces the stored prune list string (stored for `getPruneList` /
    /// `setPruneList`; does not retroactively prune entries).
    pub fn set_prune_list(&mut self, list: impl Into<String>) {
        self.prune_list = list.into();
    }

    /// Subscribes a reader wakeup callback invoked on every newly ingested entry.
    pub fn subscribe_listener(&mut self, listener: ReaderListener) -> ListenerId {
        let id = ListenerId(self.next_listener_id);
        self.next_listener_id += 1;
        self.listeners.push((id, listener));
        id
    }

    /// Unsubscribes a previously registered reader listener.
    pub fn unsubscribe_listener(&mut self, id: ListenerId) {
        self.listeners.retain(|(existing, _)| *existing != id);
    }

    /// Wakes all subscribed reader listeners.
    pub fn notify_readers(&self) {
        for (_, listener) in &self.listeners {
            listener();
        }
    }

    /// Opens a `/dev/socket/logdr` [`ReaderSession`] from raw command bytes,
    /// stripping `LOG_ID_SECURITY` unless permitted by the active
    /// [`PermissionChecker`].
    pub fn open_reader(
        &self,
        cred: &CallerCredentials,
        command: &[u8],
    ) -> Result<ReaderSession, ParseReaderError> {
        let mut session = ReaderSession::from_command(command)?;
        let allow_sec = self.check_permission(cred, ControlAction::ReadSecurityLog);
        session.strip_security_if_denied(allow_sec);
        Ok(session)
    }

    /// Executes a `/dev/socket/logd` control command using this instance's
    /// [`PermissionChecker`] and returns the reply string.
    pub fn handle_control(&mut self, cred: &CallerCredentials, cmd: &str) -> String {
        handle_control_command(self, cred, cmd)
    }

    /// Sets the ring-buffer size for `log_id`, enforcing `logd`'s
    /// [`MIN_BUFFER_SIZE`]..=[`MAX_BUFFER_SIZE`] bounds (`IsValidBufferSize` in
    /// `logd/LogSize.cpp`). Returns `false` if `size` is out of bounds.
    pub fn set_buffer_size(&mut self, log_id: LogId, size: usize) -> bool {
        if !(MIN_BUFFER_SIZE..=MAX_BUFFER_SIZE).contains(&size) {
            return false;
        }
        self.buffers[log_id.index()].set_capacity(size);
        true
    }

    /// Sets the ring-buffer size for `log_id` without enforcing `logd`'s 64 KiB
    /// minimum (useful for small custom configurations or tests).
    pub fn set_buffer_size_unchecked(&mut self, log_id: LogId, size: usize) {
        self.buffers[log_id.index()].set_capacity(size);
    }

    /// Returns a reference to the ring buffer for `log_id`.
    pub fn buffer(&self, log_id: LogId) -> &RingBuffer {
        &self.buffers[log_id.index()]
    }

    /// Clears the ring buffer for `log_id`.
    pub fn clear(&mut self, log_id: LogId) {
        self.buffers[log_id.index()].clear();
    }

    /// Number of malformed `logdw` datagrams dropped so far.
    pub fn dropped_malformed(&self) -> u64 {
        self.dropped_malformed
    }

    /// Returns the last assigned sequence number (0 if no entry has been logged).
    pub fn last_sequence(&self) -> u64 {
        self.next_sequence - 1
    }

    /// Decodes a `logdw` datagram, stores it in its ring buffer with the next
    /// monotonic sequence number, and forwards it to the attached [`Sink`].
    ///
    /// Malformed datagrams increment [`Self::dropped_malformed`] and are
    /// dropped without advancing the sequence counter.
    pub fn ingest(&mut self, cred: Credentials, datagram: &[u8]) -> Result<&LogEntry, DecodeError> {
        let decoded = match decode_datagram(datagram) {
            Ok(d) => d,
            Err(err) => {
                self.dropped_malformed += 1;
                return Err(err);
            }
        };
        let sequence = self.next_sequence;
        self.next_sequence += 1;

        let entry = LogEntry {
            sequence,
            log_id: decoded.log_id,
            pid: cred.pid,
            tid: u32::from(decoded.tid),
            uid: cred.uid,
            realtime: decoded.realtime,
            raw_payload: decoded.raw_payload,
            payload: decoded.payload,
        };
        if let Some(sink) = self.sink.as_deref_mut() {
            sink.log(&entry);
        }
        let idx = decoded.log_id.index();
        self.buffers[idx].push(entry);
        self.notify_readers();
        Ok(self.buffers[idx].entries.back().expect("just pushed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Encodes a text `logdw` datagram matching `liblog/logd_writer.cpp`.
    fn make_text_datagram(
        log_id: u8,
        tid: u16,
        sec: u32,
        nsec: u32,
        prio: u8,
        tag: &str,
        msg: &str,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(log_id);
        buf.extend_from_slice(&tid.to_le_bytes());
        buf.extend_from_slice(&sec.to_le_bytes());
        buf.extend_from_slice(&nsec.to_le_bytes());
        buf.push(prio);
        buf.extend_from_slice(tag.as_bytes());
        buf.push(0);
        buf.extend_from_slice(msg.as_bytes());
        buf.push(0);
        buf
    }

    /// Encodes a binary `logdw` datagram matching `android_event_header_t`.
    fn make_binary_datagram(
        log_id: u8,
        tid: u16,
        sec: u32,
        nsec: u32,
        tag: i32,
        event_payload: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(log_id);
        buf.extend_from_slice(&tid.to_le_bytes());
        buf.extend_from_slice(&sec.to_le_bytes());
        buf.extend_from_slice(&nsec.to_le_bytes());
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(event_payload);
        buf
    }

    #[test]
    fn decodes_text_and_binary_datagrams() {
        // Text datagram to LOG_ID_MAIN (0).
        let dg = make_text_datagram(
            LogId::Main as u8,
            456,
            1_700_000_000,
            123_456_789,
            Priority::Info as u8,
            "ActivityManager",
            "Start proc com.example\n",
        );
        let decoded = decode_datagram(&dg).unwrap();
        assert_eq!(decoded.log_id, LogId::Main);
        assert_eq!(decoded.tid, 456);
        assert_eq!(
            decoded.realtime,
            LogTime {
                sec: 1_700_000_000,
                nsec: 123_456_789
            }
        );
        assert_eq!(
            decoded.payload,
            Payload::Text {
                priority: Priority::Info,
                tag: "ActivityManager".to_owned(),
                message: "Start proc com.example".to_owned(),
            }
        );

        // Binary event datagram to LOG_ID_EVENTS (2) with EVENT_TYPE_LIST([int, string]).
        let mut ev = vec![3u8, 2u8]; // EVENT_TYPE_LIST, 2 items
        ev.push(0u8); // EVENT_TYPE_INT
        ev.extend_from_slice(&42i32.to_le_bytes());
        ev.push(2u8); // EVENT_TYPE_STRING
        ev.extend_from_slice(&5u32.to_le_bytes());
        ev.extend_from_slice(b"hello");
        let bdg = make_binary_datagram(LogId::Events as u8, 77, 100, 5_000_000, 30047, &ev);
        let bdec = decode_datagram(&bdg).unwrap();
        assert_eq!(bdec.log_id, LogId::Events);
        assert_eq!(
            bdec.payload,
            Payload::Binary {
                tag: 30047,
                data: ev.clone(),
            }
        );
        assert_eq!(format_binary_payload(&ev), "[42,hello]");

        // Undecodable binary payload falls back to lowercase hex.
        assert_eq!(
            format_binary_payload(&[0xde, 0xad, 0xbe, 0xef]),
            "hex:deadbeef"
        );
    }

    #[test]
    fn counts_and_drops_malformed_and_truncated_datagrams() {
        let mut logd = Logd::new();
        let cred = Credentials {
            pid: 100,
            uid: 1000,
        };

        // Shorter than 11-byte header.
        assert!(matches!(
            logd.ingest(cred, &[0u8; 5]),
            Err(DecodeError::TruncatedHeader { len: 5 })
        ));
        // Header only (no payload).
        assert!(matches!(
            logd.ingest(cred, &[0u8; LOG_HEADER_SIZE]),
            Err(DecodeError::TruncatedHeader { len: 11 })
        ));
        // Invalid log id.
        let mut bad_id = [0u8; 16];
        bad_id[0] = 99;
        assert_eq!(
            logd.ingest(cred, &bad_id),
            Err(DecodeError::InvalidLogId(99))
        );
        // Invalid priority byte on text buffer.
        let mut bad_prio = [0u8; 16];
        bad_prio[11] = 42;
        assert_eq!(
            logd.ingest(cred, &bad_prio),
            Err(DecodeError::InvalidPriority(42))
        );
        // Missing NUL terminator after tag in text buffer.
        let mut no_nul = [0u8; 15];
        no_nul[11] = Priority::Info as u8;
        no_nul[12] = b'A';
        no_nul[13] = b'B';
        no_nul[14] = b'C';
        assert_eq!(
            logd.ingest(cred, &no_nul),
            Err(DecodeError::MissingTagTerminator)
        );
        // Truncated binary event tag (< 4 payload bytes).
        let mut short_bin = [0u8; 14];
        short_bin[0] = LogId::Events as u8;
        assert_eq!(
            logd.ingest(cred, &short_bin),
            Err(DecodeError::TruncatedBinaryTag { payload_len: 3 })
        );

        assert_eq!(logd.dropped_malformed(), 6);
        assert_eq!(logd.last_sequence(), 0);
        assert!(logd.buffer(LogId::Main).is_empty());
    }

    #[test]
    fn ring_buffer_prunes_oldest_and_tracks_monotonic_sequences() {
        let mut logd = Logd::new();
        assert_eq!(logd.buffer(LogId::Main).capacity(), DEFAULT_BUFFER_SIZE);
        assert!(!logd.set_buffer_size(LogId::Main, 1024)); // below 64 KiB min
        assert!(logd.set_buffer_size(LogId::Main, 128 * 1024));
        assert_eq!(logd.buffer(LogId::Main).capacity(), 128 * 1024);

        // Shrink capacity for pruning test: fit at most 2 entries (~45 bytes each).
        logd.set_buffer_size_unchecked(LogId::Main, 100);
        let cred = Credentials { pid: 10, uid: 1000 };

        for i in 1..=5u32 {
            let dg = make_text_datagram(
                LogId::Main as u8,
                10,
                i,
                0,
                Priority::Info as u8,
                "Tag",
                &format!("msg-{i:02}"),
            );
            let e = logd.ingest(cred, &dg).unwrap();
            assert_eq!(e.sequence, u64::from(i));
        }

        // Send one to System buffer to verify sequence numbers are monotonic across buffers.
        let sys_dg = make_text_datagram(
            LogId::System as u8,
            10,
            6,
            0,
            Priority::Warn as u8,
            "Sys",
            "boot",
        );
        assert_eq!(logd.ingest(cred, &sys_dg).unwrap().sequence, 6);

        let main = logd.buffer(LogId::Main);
        assert_eq!(main.len(), 2);
        assert_eq!(main.pruned(), 3);
        let seqs: Vec<u64> = main.iter().map(|e| e.sequence).collect();
        assert_eq!(seqs, vec![4, 5]);
        let since4: Vec<u64> = main.since(4).map(|e| e.sequence).collect();
        assert_eq!(since4, vec![5]);
    }

    #[test]
    fn threadtime_formatting_and_priority_filter_sink() {
        #[derive(Clone, Default)]
        struct SharedBuf(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buf = SharedBuf::default();
        let filter = Filter::parse("*:I LoudTag:S DebugTag:D").unwrap();
        let mut logd = Logd::new();
        logd.set_sink(Some(Box::new(WriteSink::new(buf.clone(), filter))));

        let cred = Credentials {
            pid: 123,
            uid: 10_042,
        };
        // Filtered out: Debug on default tag (min is Info).
        let d1 = make_text_datagram(
            0,
            456,
            86_400 + 3661,
            234_999_999,
            Priority::Debug as u8,
            "App",
            "skip",
        );
        logd.ingest(cred, &d1).unwrap();

        // Filtered out: Error on LoudTag (Silent).
        let d2 = make_text_datagram(
            0,
            456,
            86_400 + 3661,
            234_999_999,
            Priority::Error as u8,
            "LoudTag",
            "muted",
        );
        logd.ingest(cred, &d2).unwrap();

        // Accepted: Debug on DebugTag.
        let d3 = make_text_datagram(
            0,
            456,
            86_400 + 3661,
            234_999_999,
            Priority::Debug as u8,
            "DebugTag",
            "line1\nline2",
        );
        logd.ingest(cred, &d3).unwrap();

        // Accepted: binary int event (tag 1004, value 99) at Info.
        let mut ev_int = vec![0u8]; // EVENT_TYPE_INT
        ev_int.extend_from_slice(&99i32.to_le_bytes());
        let d4 = make_binary_datagram(
            LogId::Events as u8,
            456,
            86_400 + 3661,
            5_000_000,
            1004,
            &ev_int,
        );
        logd.ingest(cred, &d4).unwrap();

        let rendered = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            rendered,
            "01-02 01:01:01.234   123   456 D DebugTag: line1\n\
             01-02 01:01:01.234   123   456 D DebugTag: line2\n\
             01-02 01:01:01.005   123   456 I 1004    : 99\n"
        );
    }

    #[test]
    fn filter_parsing_edge_cases() {
        let f = Filter::parse("*:W Foo:D Bar").unwrap();
        assert_eq!(f.min_priority("Anything"), Priority::Warn);
        assert_eq!(f.min_priority("Foo"), Priority::Debug);
        assert_eq!(f.min_priority("Bar"), Priority::Verbose);

        assert!(Filter::parse(":I").is_err());
        assert!(Filter::parse("Tag:Z").is_err());
    }
}

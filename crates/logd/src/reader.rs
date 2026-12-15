// SPDX-License-Identifier: Apache-2.0
//! Reader protocol (`/dev/socket/logdr`) for `anzu-logd`.
//!
//! Derived from Android `platform/system/logging` (`logd/LogReader.cpp` and
//! `liblog/logd_reader.cpp`) at revision
//! `c9c510f8657ae7a57295409d3c24301122c4105b`.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::wire::{LogId, LogTime, encode_logger_entry};
use crate::{LogEntry, Logd};

/// Reader delivery mode selected by the `/dev/socket/logdr` command header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReaderMode {
    /// Stream matching historical logs and then wait for newly ingested logs.
    #[default]
    Stream,
    /// Dump matching buffered logs in sequence order and close immediately.
    DumpAndClose,
}

/// Parsed options from a `/dev/socket/logdr` `SOCK_SEQPACKET` command string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderOptions {
    pub mode: ReaderMode,
    /// Bitmask indexed by `LogId::index()`. Defaults to all valid buffers.
    pub log_mask: u32,
    /// Optional limit to the last `N` matching entries (`None` when omitted or `0`).
    pub tail: Option<u64>,
    /// Optional inclusive realtime lower bound (`None` when omitted or epoch `0.0`).
    pub start: Option<LogTime>,
    /// Optional generating process filter (`None` when omitted or `0`).
    pub pid: Option<u32>,
    /// Optional deadline duration parsed from `timeout=<seconds>`.
    pub timeout: Option<Duration>,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        Self {
            mode: ReaderMode::Stream,
            log_mask: all_logs_mask(),
            tail: None,
            start: None,
            pid: None,
            timeout: None,
        }
    }
}

/// Bitmask selecting every valid [`LogId`].
#[must_use]
pub const fn all_logs_mask() -> u32 {
    (1u32 << LogId::COUNT) - 1
}

/// Errors returned when parsing a `/dev/socket/logdr` command string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseReaderError {
    EmptyCommand,
    InvalidMode(String),
    InvalidOption(String),
    InvalidNumber { option: &'static str, value: String },
    InvalidStartTime(String),
}

impl fmt::Display for ParseReaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCommand => f.write_str("empty logdr reader command"),
            Self::InvalidMode(m) => write!(f, "invalid logdr mode: {m}"),
            Self::InvalidOption(opt) => write!(f, "unknown logdr option: {opt}"),
            Self::InvalidNumber { option, value } => {
                write!(f, "invalid integer for {option}: {value}")
            }
            Self::InvalidStartTime(s) => write!(f, "invalid start timestamp: {s}"),
        }
    }
}

impl std::error::Error for ParseReaderError {}

/// Parses a `/dev/socket/logdr` command packet (`stream ...` or `dumpAndClose ...`).
///
/// Mirrors `LogReader::onDataAvailable` in `logd/LogReader.cpp` at revision
/// `c9c510f8657ae7a57295409d3c24301122c4105b`.
pub fn parse_reader_command(raw: &[u8]) -> Result<ReaderOptions, ParseReaderError> {
    let trimmed_bytes = match raw.iter().position(|&b| b == 0) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    let text = std::str::from_utf8(trimmed_bytes)
        .map_err(|_| ParseReaderError::InvalidMode("<non-utf8>".to_owned()))?
        .trim();
    if text.is_empty() {
        return Err(ParseReaderError::EmptyCommand);
    }

    let mut tokens = text.split_ascii_whitespace();
    let mode_tok = tokens.next().ok_or(ParseReaderError::EmptyCommand)?;
    let mode = match mode_tok {
        "stream" => ReaderMode::Stream,
        "dumpAndClose" => ReaderMode::DumpAndClose,
        other => return Err(ParseReaderError::InvalidMode(other.to_owned())),
    };

    let mut opts = ReaderOptions {
        mode,
        ..ReaderOptions::default()
    };

    for tok in tokens {
        if let Some(val) = tok.strip_prefix("lids=") {
            opts.log_mask = parse_lids(val)?;
        } else if let Some(val) = tok.strip_prefix("tail=") {
            let n: u64 = val.parse().map_err(|_| ParseReaderError::InvalidNumber {
                option: "tail=",
                value: val.to_owned(),
            })?;
            opts.tail = if n == 0 { None } else { Some(n) };
        } else if let Some(val) = tok.strip_prefix("start=") {
            let t = parse_start_time(val)?;
            opts.start = if t.sec == 0 && t.nsec == 0 {
                None
            } else {
                Some(t)
            };
        } else if let Some(val) = tok.strip_prefix("pid=") {
            let pid: u32 = val.parse().map_err(|_| ParseReaderError::InvalidNumber {
                option: "pid=",
                value: val.to_owned(),
            })?;
            opts.pid = if pid == 0 { None } else { Some(pid) };
        } else if let Some(val) = tok.strip_prefix("timeout=") {
            let secs: u64 = val.parse().map_err(|_| ParseReaderError::InvalidNumber {
                option: "timeout=",
                value: val.to_owned(),
            })?;
            opts.timeout = Some(Duration::from_secs(secs));
        } else {
            return Err(ParseReaderError::InvalidOption(tok.to_owned()));
        }
    }

    Ok(opts)
}

fn parse_lids(spec: &str) -> Result<u32, ParseReaderError> {
    if spec.is_empty() {
        return Ok(0);
    }
    let mut mask = 0u32;
    for part in spec.split(',') {
        let id: u32 = part.parse().map_err(|_| ParseReaderError::InvalidNumber {
            option: "lids=",
            value: part.to_owned(),
        })?;
        if (id as usize) < LogId::COUNT {
            mask |= 1u32 << id;
        }
    }
    Ok(mask)
}

fn parse_start_time(spec: &str) -> Result<LogTime, ParseReaderError> {
    if spec.is_empty() {
        return Err(ParseReaderError::InvalidStartTime(spec.to_owned()));
    }
    if let Some((sec_str, frac_str)) = spec.split_once('.') {
        let sec: u32 = sec_str
            .parse()
            .map_err(|_| ParseReaderError::InvalidStartTime(spec.to_owned()))?;
        if frac_str.is_empty()
            || frac_str.len() > 9
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ParseReaderError::InvalidStartTime(spec.to_owned()));
        }
        // `log_time::strptime(..., "%s.%q")` pads fractional digits on the right
        // to nanoseconds (e.g. `.5` -> 500_000_000 ns, `.000000005` -> 5 ns).
        let mut nsec: u32 = frac_str
            .parse()
            .map_err(|_| ParseReaderError::InvalidStartTime(spec.to_owned()))?;
        for _ in frac_str.len()..9 {
            nsec *= 10;
        }
        Ok(LogTime { sec, nsec })
    } else {
        let sec: u32 = spec
            .parse()
            .map_err(|_| ParseReaderError::InvalidStartTime(spec.to_owned()))?;
        Ok(LogTime { sec, nsec: 0 })
    }
}

/// Result of a non-blocking poll on [`ReaderSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReaderPoll<T> {
    /// Next matching record in global sequence order.
    Record(T),
    /// Stream mode has caught up with all ingested logs; wait for new records.
    WouldBlock,
    /// Stream ended (`dumpAndClose` finished, `timeout=` elapsed, or closed).
    EndOfStream,
}

/// Lightweight thread-safe notification primitive subscribed to [`Logd`].
///
/// Runtime sockets backed by `WaitQueue` / `Waiter` can either invoke their own
/// `Arc<dyn Fn() + Send + Sync>` callback registered via
/// [`Logd::subscribe_listener`], or use [`ReaderSignal::notify`] inside a
/// listener and wait via [`ReaderSession::next_packet_blocking`].
#[derive(Debug, Default)]
pub struct ReaderSignal {
    epoch: AtomicU64,
    lock: Mutex<()>,
    cv: Condvar,
}

impl ReaderSignal {
    /// Creates a new [`ReaderSignal`].
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Returns a listener closure suitable for [`Logd::subscribe_listener`].
    #[must_use]
    pub fn listener(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let sig = Arc::clone(self);
        Arc::new(move || sig.notify())
    }

    /// Wakes all threads waiting on this signal.
    pub fn notify(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let _guard = self.lock.lock().expect("signal mutex poisoned");
        self.cv.notify_all();
    }

    /// Captures the current notification counter before polling [`Logd`].
    pub fn snapshot(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Blocks until `notify()` advances `epoch` past `seen` or `deadline` passes.
    /// Returns `false` if the deadline elapsed before a wakeup.
    pub fn wait_since(&self, seen: u64, deadline: Option<Instant>) -> bool {
        let mut guard = self.lock.lock().expect("signal mutex poisoned");
        while self.epoch.load(Ordering::SeqCst) == seen {
            if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                    return false;
                };
                if rem.is_zero() {
                    return false;
                }
                let (next_guard, res) = self
                    .cv
                    .wait_timeout(guard, rem)
                    .expect("signal mutex poisoned");
                guard = next_guard;
                if res.timed_out() && self.epoch.load(Ordering::SeqCst) == seen {
                    return false;
                }
            } else {
                guard = self.cv.wait(guard).expect("signal mutex poisoned");
            }
        }
        true
    }
}

/// Per-client reader state for `/dev/socket/logdr`.
#[derive(Debug)]
pub struct ReaderSession {
    options: ReaderOptions,
    initialized: bool,
    finished: bool,
    cursor_sequence: u64,
    pending: VecDeque<LogEntry>,
    deadline: Option<Instant>,
}

impl ReaderSession {
    /// Creates a new reader session from parsed [`ReaderOptions`].
    #[must_use]
    pub fn new(options: ReaderOptions) -> Self {
        let deadline = options.timeout.map(|d| Instant::now() + d);
        Self {
            options,
            initialized: false,
            finished: false,
            cursor_sequence: 0,
            pending: VecDeque::new(),
            deadline,
        }
    }

    /// Parses a raw `/dev/socket/logdr` command and initializes a session.
    pub fn from_command(raw: &[u8]) -> Result<Self, ParseReaderError> {
        Ok(Self::new(parse_reader_command(raw)?))
    }

    /// Restricts `log_mask` to strip `LOG_ID_SECURITY` when the caller lacks
    /// permission to read security logs.
    pub fn strip_security_if_denied(&mut self, can_read_security: bool) {
        if !can_read_security {
            self.options.log_mask &= !(1u32 << LogId::Security.index());
        }
    }

    /// Returns the parsed [`ReaderOptions`].
    #[must_use]
    pub fn options(&self) -> &ReaderOptions {
        &self.options
    }

    /// Returns `true` once the session has reached EOF (`dumpAndClose` drained,
    /// timeout expired, or closed).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Marks the session closed.
    pub fn close(&mut self) {
        self.finished = true;
        self.pending.clear();
    }

    /// Polls for the next matching [`LogEntry`] in monotonic sequence order.
    pub fn poll_entry(&mut self, logd: &Logd) -> ReaderPoll<LogEntry> {
        if self.finished {
            return ReaderPoll::EndOfStream;
        }
        if let Some(entry) = self.pending.pop_front() {
            return ReaderPoll::Record(entry);
        }

        if !self.initialized {
            self.initialized = true;
            let mut initial = self.collect_matching(logd, 0);
            self.cursor_sequence = logd.last_sequence();

            if self.options.start.is_some() && initial.is_empty() {
                if self.options.mode == ReaderMode::DumpAndClose {
                    self.finished = true;
                    return ReaderPoll::EndOfStream;
                }
                return self.check_timeout_or_block();
            }

            if let Some(tail) = self.options.tail
                && initial.len() as u64 > tail
            {
                let keep_from = initial.len() - tail as usize;
                initial.drain(..keep_from);
            }

            self.pending.extend(initial);
            if let Some(entry) = self.pending.pop_front() {
                return ReaderPoll::Record(entry);
            }
            if self.options.mode == ReaderMode::DumpAndClose {
                self.finished = true;
                return ReaderPoll::EndOfStream;
            }
            return self.check_timeout_or_block();
        }

        if self.options.mode == ReaderMode::DumpAndClose {
            self.finished = true;
            return ReaderPoll::EndOfStream;
        }

        let next = self.collect_matching(logd, self.cursor_sequence);
        if let Some(last) = next.last() {
            self.cursor_sequence = last.sequence;
        }
        self.pending.extend(next);
        if let Some(entry) = self.pending.pop_front() {
            ReaderPoll::Record(entry)
        } else {
            self.check_timeout_or_block()
        }
    }

    /// Polls for the next matching `logger_entry` v4 datagram ready to send on
    /// `/dev/socket/logdr`.
    pub fn poll_packet(&mut self, logd: &Logd) -> ReaderPoll<Vec<u8>> {
        match self.poll_entry(logd) {
            ReaderPoll::Record(entry) => ReaderPoll::Record(encode_logger_entry(&entry)),
            ReaderPoll::WouldBlock => ReaderPoll::WouldBlock,
            ReaderPoll::EndOfStream => ReaderPoll::EndOfStream,
        }
    }

    /// Polls in stream mode, blocking via `wait_fn(deadline)` whenever caught up
    /// until either a matching record arrives or `EndOfStream` is reached.
    ///
    /// Returns `None` on `EndOfStream` (or if `wait_fn` returns `false`,
    /// indicating timeout or closure).
    pub fn next_entry_with_waiter<F>(
        &mut self,
        shared: &Mutex<Logd>,
        mut wait_fn: F,
    ) -> Option<LogEntry>
    where
        F: FnMut(Option<Instant>) -> bool,
    {
        loop {
            let poll = {
                let guard = shared.lock().expect("logd mutex poisoned");
                self.poll_entry(&guard)
            };
            match poll {
                ReaderPoll::Record(entry) => return Some(entry),
                ReaderPoll::EndOfStream => return None,
                ReaderPoll::WouldBlock => {
                    if !wait_fn(self.deadline) {
                        self.finished = true;
                        return None;
                    }
                }
            }
        }
    }

    /// Convenience blocking helper using a [`ReaderSignal`] subscribed to
    /// [`Logd`], returning the next encoded `logger_entry` packet or `None` on
    /// `EndOfStream` / timeout.
    pub fn next_packet_blocking(
        &mut self,
        shared: &Mutex<Logd>,
        signal: &ReaderSignal,
    ) -> Option<Vec<u8>> {
        loop {
            let seen = signal.snapshot();
            let poll = {
                let guard = shared.lock().expect("logd mutex poisoned");
                self.poll_packet(&guard)
            };
            match poll {
                ReaderPoll::Record(pkt) => return Some(pkt),
                ReaderPoll::EndOfStream => return None,
                ReaderPoll::WouldBlock => {
                    if !signal.wait_since(seen, self.deadline) {
                        self.finished = true;
                        return None;
                    }
                }
            }
        }
    }

    fn check_timeout_or_block<T>(&mut self) -> ReaderPoll<T> {
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            self.finished = true;
            return ReaderPoll::EndOfStream;
        }
        ReaderPoll::WouldBlock
    }

    fn collect_matching(&self, logd: &Logd, after_seq: u64) -> Vec<LogEntry> {
        let mut out = Vec::new();
        for id in LogId::ALL {
            if (self.options.log_mask & (1u32 << id.index())) == 0 {
                continue;
            }
            for entry in logd.buffer(id).since(after_seq) {
                if let Some(pid) = self.options.pid
                    && entry.pid != pid
                {
                    continue;
                }
                if let Some(start) = self.options.start
                    && entry.realtime < start
                {
                    continue;
                }
                out.push(entry.clone());
            }
        }
        out.sort_by_key(|e| e.sequence);
        out
    }
}

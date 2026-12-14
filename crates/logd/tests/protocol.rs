// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit and protocol tests for `anzu-logd` reader (`/dev/socket/logdr`),
//! control (`/dev/socket/logd`), `logger_entry` v4 wire encoding, and
//! permission hooks.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anzu_logd::{
    AID_LOG, AID_LOGD, CallerCredentials, ControlAction, Credentials, DEFAULT_BUFFER_SIZE,
    DEFAULT_PRUNE_LIST, FnPermissionChecker, LOGGER_ENTRY_HEADER_SIZE, LOGGER_ENTRY_MAX_LEN,
    LOGGER_ENTRY_MAX_PAYLOAD, LogEntry, LogId, LogTime, Logd, MIN_BUFFER_SIZE, Payload, Priority,
    ReaderMode, ReaderPoll, ReaderSession, ReaderSignal, decode_logger_entry, encode_logger_entry,
    handle_control_bytes, handle_control_command, package_string, parse_reader_command,
};

fn text_dg(
    log_id: LogId,
    tid: u16,
    sec: u32,
    nsec: u32,
    prio: Priority,
    tag: &str,
    msg: &str,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(log_id as u8);
    buf.extend_from_slice(&tid.to_le_bytes());
    buf.extend_from_slice(&sec.to_le_bytes());
    buf.extend_from_slice(&nsec.to_le_bytes());
    buf.push(prio as u8);
    buf.extend_from_slice(tag.as_bytes());
    buf.push(0);
    buf.extend_from_slice(msg.as_bytes());
    buf.push(0);
    buf
}

fn unwrap_package_string(framed: &str) -> String {
    let (len_str, rest) = framed.split_once('\n').expect("missing length newline");
    let expected_len: usize = len_str.parse().expect("invalid framed length");
    assert_eq!(
        framed.len(),
        expected_len,
        "PackageString length mismatch: {framed:?}"
    );
    let body = rest.strip_suffix("\n\x0c").expect("missing \\n\\f suffix");
    body.to_owned()
}

#[test]
fn logger_entry_v4_exact_bytes_and_max_payload_cap() {
    let mut logd = Logd::new();
    let dg = text_dg(
        LogId::System,
        0x1234,
        0x6500_0001,
        0x000F_4240,
        Priority::Warn,
        "Init",
        "ready",
    );
    let entry = logd
        .ingest(
            Credentials {
                pid: 4242,
                uid: 1000,
            },
            &dg,
        )
        .unwrap()
        .clone();

    let raw = encode_logger_entry(&entry);
    // Expected payload: [Warn=5] + "Init\0ready\0" = 1 + 4 + 1 + 5 + 1 = 12 bytes.
    let expected_payload = b"\x05Init\0ready\0";
    assert_eq!(raw.len(), LOGGER_ENTRY_HEADER_SIZE + expected_payload.len());
    assert_eq!(LOGGER_ENTRY_HEADER_SIZE, 28);
    assert_eq!(&raw[0..2], &(expected_payload.len() as u16).to_le_bytes()); // len
    assert_eq!(&raw[2..4], &28u16.to_le_bytes()); // hdr_size
    assert_eq!(&raw[4..8], &4242i32.to_le_bytes()); // pid
    assert_eq!(&raw[8..12], &0x1234u32.to_le_bytes()); // tid
    assert_eq!(&raw[12..16], &0x6500_0001u32.to_le_bytes()); // sec
    assert_eq!(&raw[16..20], &0x000F_4240u32.to_le_bytes()); // nsec
    assert_eq!(&raw[20..24], &(LogId::System as u32).to_le_bytes()); // lid
    assert_eq!(&raw[24..28], &1000u32.to_le_bytes()); // uid
    assert_eq!(&raw[28..], expected_payload);

    let decoded = decode_logger_entry(&raw).unwrap();
    assert_eq!(decoded.pid, 4242);
    assert_eq!(decoded.tid, 0x1234);
    assert_eq!(
        decoded.realtime,
        LogTime {
            sec: 0x6500_0001,
            nsec: 0x000F_4240
        }
    );
    assert_eq!(decoded.log_id, LogId::System as u32);
    assert_eq!(decoded.uid, 1000);
    assert_eq!(decoded.payload, expected_payload);

    // Oversized datagram (> LOGGER_ENTRY_MAX_PAYLOAD) is clamped during ingest and encoding.
    let huge_msg = "A".repeat(LOGGER_ENTRY_MAX_PAYLOAD + 500);
    let huge_dg = text_dg(LogId::Main, 1, 10, 0, Priority::Info, "Big", &huge_msg);
    let huge_entry = logd
        .ingest(Credentials { pid: 1, uid: 0 }, &huge_dg)
        .unwrap()
        .clone();
    let huge_pkt = encode_logger_entry(&huge_entry);
    assert_eq!(
        huge_pkt.len(),
        LOGGER_ENTRY_HEADER_SIZE + LOGGER_ENTRY_MAX_PAYLOAD
    );
    assert!(huge_pkt.len() <= LOGGER_ENTRY_MAX_LEN);

    // Even a manually constructed LogEntry with > LOGGER_ENTRY_MAX_PAYLOAD is clamped.
    let manual = LogEntry {
        sequence: 99,
        log_id: LogId::Main,
        pid: 1,
        tid: 1,
        uid: 0,
        realtime: LogTime::default(),
        raw_payload: vec![b'x'; LOGGER_ENTRY_MAX_PAYLOAD + 200],
        payload: Payload::Text {
            priority: Priority::Info,
            tag: "T".to_owned(),
            message: "M".to_owned(),
        },
    };
    let manual_pkt = encode_logger_entry(&manual);
    assert_eq!(
        u16::from_le_bytes([manual_pkt[0], manual_pkt[1]]) as usize,
        LOGGER_ENTRY_MAX_PAYLOAD
    );
    assert_eq!(
        manual_pkt.len(),
        LOGGER_ENTRY_HEADER_SIZE + LOGGER_ENTRY_MAX_PAYLOAD
    );
}

#[test]
fn parses_all_reader_options_and_rejects_invalid_commands() {
    let opts = parse_reader_command(
        b"dumpAndClose lids=0,3,4 tail=25 start=1700000000.5 pid=1234 timeout=7200\0",
    )
    .unwrap();
    assert_eq!(opts.mode, ReaderMode::DumpAndClose);
    assert_eq!(
        opts.log_mask,
        (1 << LogId::Main.index()) | (1 << LogId::System.index()) | (1 << LogId::Crash.index())
    );
    assert_eq!(opts.tail, Some(25));
    assert_eq!(
        opts.start,
        Some(LogTime {
            sec: 1_700_000_000,
            nsec: 500_000_000
        })
    );
    assert_eq!(opts.pid, Some(1234));
    assert_eq!(opts.timeout, Some(Duration::from_secs(7200)));

    let stream_opts = parse_reader_command(b"stream lids=2 tail=0 start=0.0 pid=0").unwrap();
    assert_eq!(stream_opts.mode, ReaderMode::Stream);
    assert_eq!(stream_opts.log_mask, 1 << LogId::Events.index());
    assert_eq!(stream_opts.tail, None);
    assert_eq!(stream_opts.start, None);
    assert_eq!(stream_opts.pid, None);

    let subsec = parse_reader_command(b"stream start=42.000000009").unwrap();
    assert_eq!(subsec.start, Some(LogTime { sec: 42, nsec: 9 }));

    let sec_only = parse_reader_command(b"stream start=42").unwrap();
    assert_eq!(sec_only.start, Some(LogTime { sec: 42, nsec: 0 }));

    assert!(parse_reader_command(b"").is_err());
    assert!(parse_reader_command(b"unknown lids=0").is_err());
    assert!(parse_reader_command(b"stream bogus=1").is_err());
    assert!(parse_reader_command(b"stream start=1.1234567890").is_err());
}

#[test]
fn dump_and_close_sequence_order_tail_start_and_pid_edges() {
    let mut logd = Logd::new();
    // Ingest interleaved records across Main (0), System (3), Radio (1):
    // seq 1: Main, pid=10, t=100.0
    // seq 2: System, pid=20, t=200.0
    // seq 3: Main, pid=20, t=300.0
    // seq 4: Radio, pid=10, t=400.0
    // seq 5: System, pid=10, t=500.0
    logd.ingest(
        Credentials { pid: 10, uid: 1000 },
        &text_dg(LogId::Main, 1, 100, 0, Priority::Info, "T", "m1"),
    )
    .unwrap();
    logd.ingest(
        Credentials { pid: 20, uid: 1000 },
        &text_dg(LogId::System, 2, 200, 0, Priority::Info, "T", "s2"),
    )
    .unwrap();
    logd.ingest(
        Credentials { pid: 20, uid: 1000 },
        &text_dg(LogId::Main, 3, 300, 0, Priority::Info, "T", "m3"),
    )
    .unwrap();
    logd.ingest(
        Credentials { pid: 10, uid: 1000 },
        &text_dg(LogId::Radio, 4, 400, 0, Priority::Info, "T", "r4"),
    )
    .unwrap();
    logd.ingest(
        Credentials { pid: 10, uid: 1000 },
        &text_dg(LogId::System, 5, 500, 0, Priority::Info, "T", "s5"),
    )
    .unwrap();

    // Multi-buffer dumpAndClose returns strictly monotonic sequences, then EndOfStream.
    let mut s_all = ReaderSession::from_command(b"dumpAndClose lids=0,3").unwrap();
    let mut seqs = Vec::new();
    while let ReaderPoll::Record(pkt) = s_all.poll_packet(&logd) {
        let dec = decode_logger_entry(&pkt).unwrap();
        seqs.push((dec.log_id, dec.pid, dec.realtime.sec));
    }
    assert_eq!(s_all.poll_packet(&logd), ReaderPoll::EndOfStream);
    assert!(s_all.is_finished());
    assert_eq!(
        seqs,
        vec![
            (LogId::Main as u32, 10, 100),
            (LogId::System as u32, 20, 200),
            (LogId::Main as u32, 20, 300),
            (LogId::System as u32, 10, 500),
        ]
    );

    // tail=2 on Main+System returns seq 3 and seq 5.
    let mut s_tail = ReaderSession::from_command(b"dumpAndClose lids=0,3 tail=2").unwrap();
    let mut tail_seqs = Vec::new();
    while let ReaderPoll::Record(e) = s_tail.poll_entry(&logd) {
        tail_seqs.push(e.sequence);
    }
    assert_eq!(tail_seqs, vec![3, 5]);
    assert_eq!(s_tail.poll_entry(&logd), ReaderPoll::EndOfStream);

    // tail larger than matching count returns all matching entries.
    let mut s_big_tail = ReaderSession::from_command(b"dumpAndClose lids=1 tail=50").unwrap();
    assert_eq!(s_big_tail.poll_entry(&logd).unwrap_sequence(), Some(4));
    assert_eq!(s_big_tail.poll_entry(&logd), ReaderPoll::EndOfStream);

    // pid=10 with lids=0,3 yields seq 1 and seq 5.
    let mut s_pid = ReaderSession::from_command(b"dumpAndClose lids=0,3 pid=10").unwrap();
    let mut pid_seqs = Vec::new();
    while let ReaderPoll::Record(e) = s_pid.poll_entry(&logd) {
        pid_seqs.push(e.sequence);
    }
    assert_eq!(pid_seqs, vec![1, 5]);

    // start= exact boundary (200.0) includes seq 2 and later.
    let mut s_start_exact =
        ReaderSession::from_command(b"dumpAndClose lids=0,3 start=200.0").unwrap();
    let mut exact_seqs = Vec::new();
    while let ReaderPoll::Record(e) = s_start_exact.poll_entry(&logd) {
        exact_seqs.push(e.sequence);
    }
    assert_eq!(exact_seqs, vec![2, 3, 5]);

    // start= between timestamps (250.5) starts at seq 3.
    let mut s_start_between =
        ReaderSession::from_command(b"dumpAndClose lids=0,3 start=250.5").unwrap();
    let mut between_seqs = Vec::new();
    while let ReaderPoll::Record(e) = s_start_between.poll_entry(&logd) {
        between_seqs.push(e.sequence);
    }
    assert_eq!(between_seqs, vec![3, 5]);

    // start= after all records on dumpAndClose ends immediately with 0 entries.
    let mut s_start_future =
        ReaderSession::from_command(b"dumpAndClose lids=0,3 start=999.0").unwrap();
    assert_eq!(s_start_future.poll_entry(&logd), ReaderPoll::EndOfStream);

    // Empty buffer with tail=5 ends immediately on dumpAndClose and blocks on stream.
    let empty_logd = Logd::new();
    let mut empty_dump = ReaderSession::from_command(b"dumpAndClose lids=0 tail=5").unwrap();
    assert_eq!(empty_dump.poll_entry(&empty_logd), ReaderPoll::EndOfStream);
    let mut empty_stream = ReaderSession::from_command(b"stream lids=0 tail=5").unwrap();
    assert_eq!(empty_stream.poll_entry(&empty_logd), ReaderPoll::WouldBlock);
}

trait PollExt {
    fn unwrap_sequence(self) -> Option<u64>;
}

impl PollExt for ReaderPoll<LogEntry> {
    fn unwrap_sequence(self) -> Option<u64> {
        match self {
            ReaderPoll::Record(e) => Some(e.sequence),
            _ => None,
        }
    }
}

#[test]
fn stream_mode_wakes_on_new_record_and_honors_start_and_timeout() {
    let signal = ReaderSignal::new();
    let logd = Arc::new(Mutex::new(Logd::new()));
    {
        let mut g = logd.lock().unwrap();
        g.subscribe_listener(signal.listener());
        g.ingest(
            Credentials { pid: 1, uid: 1000 },
            &text_dg(LogId::Main, 1, 10, 0, Priority::Info, "Boot", "old"),
        )
        .unwrap();
    }

    // Stream with start=50.0 should skip `t=10` (WouldBlock), then wake when `t=60` arrives.
    let mut session = ReaderSession::from_command(b"stream lids=0 start=50.0").unwrap();
    {
        let g = logd.lock().unwrap();
        assert_eq!(session.poll_entry(&g), ReaderPoll::WouldBlock);
    }

    let logd_writer = Arc::clone(&logd);
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(25));
        let mut g = logd_writer.lock().unwrap();
        // Earlier timestamp than start=50.0 is ignored, then matching t=60 wakes stream.
        g.ingest(
            Credentials { pid: 1, uid: 1000 },
            &text_dg(LogId::Main, 1, 20, 0, Priority::Info, "Boot", "too-old"),
        )
        .unwrap();
        g.ingest(
            Credentials { pid: 1, uid: 1000 },
            &text_dg(LogId::Main, 1, 60, 0, Priority::Info, "Boot", "fresh"),
        )
        .unwrap();
    });

    let pkt = session
        .next_packet_blocking(&logd, &signal)
        .expect("stream should wake with matching record");
    writer.join().unwrap();

    let dec = decode_logger_entry(&pkt).unwrap();
    assert_eq!(dec.realtime.sec, 60);
    assert_eq!(dec.log_id, LogId::Main as u32);

    // Timeout=0 expires immediately when caught up.
    let mut timed = ReaderSession::from_command(b"stream lids=0 timeout=0").unwrap();
    // Drain existing 3 records first, then timeout finishes the stream.
    let mut count = 0;
    while timed.next_packet_blocking(&logd, &signal).is_some() {
        count += 1;
    }
    assert_eq!(count, 3);
    assert!(timed.is_finished());

    // Custom callback waiter receives notification when new log arrives.
    let notified = Arc::new(AtomicBool::new(false));
    let notified_cb = Arc::clone(&notified);
    let mut g = logd.lock().unwrap();
    let sub_id = g.subscribe_listener(Arc::new(move || {
        notified_cb.store(true, Ordering::SeqCst);
    }));
    g.ingest(
        Credentials { pid: 2, uid: 0 },
        &text_dg(LogId::System, 2, 70, 0, Priority::Info, "Sys", "ping"),
    )
    .unwrap();
    assert!(notified.load(Ordering::SeqCst));
    g.unsubscribe_listener(sub_id);
}

#[test]
fn reader_strips_security_log_unless_permitted() {
    let mut logd = Logd::new();
    logd.ingest(
        Credentials { pid: 1, uid: 0 },
        &text_dg(LogId::Main, 1, 1, 0, Priority::Info, "M", "main"),
    )
    .unwrap();
    let mut ev = vec![0u8];
    ev.extend_from_slice(&7i32.to_le_bytes());
    let mut sec_dg = Vec::new();
    sec_dg.push(LogId::Security as u8);
    sec_dg.extend_from_slice(&1u16.to_le_bytes());
    sec_dg.extend_from_slice(&2u32.to_le_bytes());
    sec_dg.extend_from_slice(&0u32.to_le_bytes());
    sec_dg.extend_from_slice(&210001i32.to_le_bytes());
    sec_dg.extend_from_slice(&ev);
    logd.ingest(Credentials { pid: 1, uid: 0 }, &sec_dg)
        .unwrap();

    let app_cred = CallerCredentials::new(100, 10_042, 10_042);
    let mut s_app = logd.open_reader(&app_cred, b"dumpAndClose").unwrap();
    let mut ids_app = Vec::new();
    while let ReaderPoll::Record(e) = s_app.poll_entry(&logd) {
        ids_app.push(e.log_id);
    }
    assert_eq!(ids_app, vec![LogId::Main]);

    let root_cred = CallerCredentials::root(1);
    let mut s_root = logd.open_reader(&root_cred, b"dumpAndClose").unwrap();
    let mut ids_root = Vec::new();
    while let ReaderPoll::Record(e) = s_root.poll_entry(&logd) {
        ids_root.push(e.log_id);
    }
    assert_eq!(ids_root, vec![LogId::Main, LogId::Security]);
}

#[test]
fn control_commands_replies_framing_and_permission_hook() {
    let mut logd = Logd::new();
    let root = CallerCredentials::root(1);
    let log_group = CallerCredentials::new(50, 2000, AID_LOG);
    let supp_log = CallerCredentials::new(51, 2000, 2000).with_group(AID_LOG);
    let logd_uid = CallerCredentials::new(52, AID_LOGD, 2000);
    let unpriv = CallerCredentials::new(99, 10_042, 10_042);

    // Log 2 entries so used/readable sizes are non-zero.
    logd.ingest(
        Credentials {
            pid: 400,
            uid: 1000,
        },
        &text_dg(LogId::Main, 1, 10, 0, Priority::Info, "App", "hello"),
    )
    .unwrap();
    logd.ingest(
        Credentials {
            pid: 401,
            uid: 1000,
        },
        &text_dg(LogId::System, 2, 20, 0, Priority::Warn, "Sys", "warn"),
    )
    .unwrap();

    // getLogSize, getLogSizeUsed, getLogSizeReadable
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getLogSize 0"),
        DEFAULT_BUFFER_SIZE.to_string()
    );
    let expected_main_used = logd.buffer(LogId::Main).used_bytes().to_string();
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getLogSizeUsed 0"),
        expected_main_used
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getLogSizeReadable 0"),
        expected_main_used
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getLogSize"),
        "Missing Argument"
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getLogSize 99"),
        "Range Error"
    );

    // Unprivileged caller denied for setLogSize, clear, setPruneList, reinit.
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "setLogSize 0 131072"),
        "Permission Denied"
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "clear 0"),
        "Permission Denied"
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "setPruneList ~1000/!"),
        "Permission Denied"
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "reinit"),
        "Permission Denied"
    );

    // Root, log group (primary & supplementary), and AID_LOGD are allowed.
    assert_eq!(
        handle_control_command(&mut logd, &log_group, "setLogSize 0 131072"),
        "success"
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getLogSize 0"),
        "131072"
    );
    // Below MIN_BUFFER_SIZE fails with "busy".
    assert_eq!(
        handle_control_command(
            &mut logd,
            &root,
            &format!("setLogSize 0 {}", MIN_BUFFER_SIZE - 1)
        ),
        "busy"
    );

    // getPruneList / setPruneList (stored, not applied to existing buffers).
    let default_prune =
        unwrap_package_string(&handle_control_command(&mut logd, &unpriv, "getPruneList"));
    assert_eq!(default_prune, DEFAULT_PRUNE_LIST);
    assert_eq!(
        handle_control_command(&mut logd, &supp_log, "setPruneList ~1000/123 ~2000"),
        "success"
    );
    assert_eq!(
        unwrap_package_string(&handle_control_command(&mut logd, &unpriv, "getPruneList")),
        "~1000/123 ~2000"
    );
    assert_eq!(logd.buffer(LogId::Main).len(), 1);
    assert_eq!(
        handle_control_command(&mut logd, &root, "setPruneList disable"),
        "success"
    );
    assert_eq!(
        unwrap_package_string(&handle_control_command(&mut logd, &unpriv, "getPruneList")),
        ""
    );
    assert_eq!(
        handle_control_command(&mut logd, &root, "setPruneList default"),
        "success"
    );
    assert_eq!(
        unwrap_package_string(&handle_control_command(&mut logd, &unpriv, "getPruneList")),
        DEFAULT_PRUNE_LIST
    );

    // getStatistics with PackageString framing and filters.
    let stats_all =
        unwrap_package_string(&handle_control_command(&mut logd, &unpriv, "getStatistics"));
    assert!(stats_all.contains("main: used="));
    assert!(stats_all.contains("system: used="));
    let stats_pid = unwrap_package_string(&handle_control_command(
        &mut logd,
        &unpriv,
        "getStatistics 0 3 pid=400",
    ));
    assert!(stats_pid.contains("main: used=") && stats_pid.contains("entries=1"));
    assert!(stats_pid.contains("system: used=0/") && stats_pid.contains("entries=0"));
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getStatistics pid=0"),
        "PID Error"
    );
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getStatistics 99"),
        "Range Error"
    );

    // getEventTag returns unsupported reply.
    assert_eq!(
        handle_control_command(&mut logd, &unpriv, "getEventTag id=1004"),
        "unsupported"
    );

    // clear empties only the targeted buffer and returns success; NUL-terminated bytes match.
    let clear_bytes = handle_control_bytes(&mut logd, &logd_uid, b"clear 0\0");
    assert_eq!(clear_bytes, b"success\0");
    assert!(logd.buffer(LogId::Main).is_empty());
    assert_eq!(logd.buffer(LogId::System).len(), 1);

    // Custom permission hook: grant clear(System) to pid=777 regardless of uid/gid.
    let seen_creds = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_creds);
    logd.set_permission_checker(Box::new(FnPermissionChecker(
        move |cred: &CallerCredentials, action| {
            seen_clone.lock().unwrap().push((cred.pid, action));
            cred.pid == 777 && matches!(action, ControlAction::Clear(LogId::System))
        },
    )));
    assert_eq!(
        handle_control_command(&mut logd, &root, "clear 3"),
        "Permission Denied"
    );
    let pid777 = CallerCredentials::new(777, 10_099, 10_099);
    assert_eq!(
        handle_control_command(&mut logd, &pid777, "clear 3"),
        "success"
    );
    assert!(logd.buffer(LogId::System).is_empty());
    assert_eq!(
        *seen_creds.lock().unwrap(),
        vec![
            (1, ControlAction::Clear(LogId::System)),
            (777, ControlAction::Clear(LogId::System)),
        ]
    );

    // Check package_string across digit rollover (len 7 -> 11, 9 -> 12).
    for len in 0..=120 {
        let s = "x".repeat(len);
        let framed = package_string(&s);
        assert_eq!(unwrap_package_string(&framed), s);
    }
}

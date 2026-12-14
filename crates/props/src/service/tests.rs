// SPDX-License-Identifier: GPL-3.0-or-later
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::contexts;

fn store() -> Properties {
    let text = "ro. u:object_r:build_prop:s0\n\
                persist. u:object_r:persist_prop:s0\n\
                sys. u:object_r:system_prop:s0\n\
                sys.flag u:object_r:system_prop:s0 exact bool\n\
                secret. u:object_r:secret_prop:s0\n";
    let (entries, errors) = contexts::parse(text, true);
    assert!(errors.is_empty());
    let props = Properties::new(&entries).unwrap();
    announce(&props).unwrap();
    props
}

fn caller() -> Caller {
    Caller {
        pid: 100,
        uid: 2000,
        gid: 2000,
        context: Some("u:r:shell:s0".into()),
    }
}

/// Records what the service hands out, and refuses `secret.` names.
#[derive(Default)]
struct Recorder {
    controls: Vec<(String, String)>,
    powerctl: Vec<String>,
}

impl Handler for Recorder {
    fn allow(&mut self, _: &Caller, name: &str, context: Option<&str>) -> bool {
        context != Some("u:object_r:secret_prop:s0") && name != "ctl.forbidden"
    }

    fn control(&mut self, _: &Caller, action: &str, value: &str) -> u32 {
        self.controls.push((action.into(), value.into()));
        if action == "broken" {
            ERROR_HANDLE_CONTROL_MESSAGE
        } else {
            SUCCESS
        }
    }

    fn powerctl(&mut self, _: &Caller, value: &str) {
        self.powerctl.push(value.into());
    }
}

fn set(
    props: &Properties,
    handler: &mut Recorder,
    persist: &mut BTreeMap<String, String>,
    name: &[u8],
    value: &[u8],
) -> u32 {
    let request = Request {
        name: name.to_vec(),
        value: value.to_vec(),
        legacy: false,
    };
    handle(props, handler, persist, &caller(), &request, &mut |_| {})
}

#[test]
fn both_request_forms() {
    let bytes = encode("sys.a", "hello");
    assert_eq!(bytes.len(), 4 + 4 + 5 + 4 + 5);
    let request = Request {
        name: b"sys.a".to_vec(),
        value: b"hello".to_vec(),
        legacy: false,
    };
    assert_eq!(
        decode(&bytes, false),
        Decoded::Request(request, bytes.len())
    );
    // Every shorter prefix wants more, and is refused at the end of input.
    for cut in 0..bytes.len() {
        assert_eq!(decode(&bytes[..cut], false), Decoded::More, "{cut}");
        let code = if cut < 4 {
            ERROR_READ_CMD
        } else {
            ERROR_READ_DATA
        };
        assert_eq!(
            decode(&bytes[..cut], true),
            Decoded::Refuse(Some(code)),
            "{cut}"
        );
    }
    // An empty value is two zero lengths' worth of nothing.
    let empty = encode("sys.a", "");
    assert!(matches!(decode(&empty, true), Decoded::Request(r, 17) if r.value.is_empty()));

    let legacy = encode_legacy("sys.legacy", "value");
    assert_eq!(legacy.len(), 4 + 32 + 92);
    let request = Request {
        name: b"sys.legacy".to_vec(),
        value: b"value".to_vec(),
        legacy: true,
    };
    assert_eq!(decode(&legacy, false), Decoded::Request(request, 128));
    assert_eq!(decode(&legacy[..127], false), Decoded::More);
    // A short legacy request gets no answer, as in init.
    assert_eq!(decode(&legacy[..127], true), Decoded::Refuse(None));
}

#[test]
fn malformed_requests() {
    assert_eq!(
        decode(&7u32.to_ne_bytes(), false),
        Decoded::Refuse(Some(ERROR_INVALID_CMD))
    );
    // init will not read a string longer than 0xffff bytes.
    let mut huge = MSG_SETPROP2.to_ne_bytes().to_vec();
    huge.extend_from_slice(&0x1_0000u32.to_ne_bytes());
    assert_eq!(decode(&huge, false), Decoded::Refuse(Some(ERROR_READ_DATA)));
    // The legacy fields' last bytes are forced to NUL, so a field with no
    // NUL is cut one byte short.
    let mut legacy = MSG_SETPROP.to_ne_bytes().to_vec();
    legacy.extend_from_slice(&[b'n'; 32]);
    legacy.extend_from_slice(&[b'v'; 92]);
    let Decoded::Request(r, _) = decode(&legacy, true) else {
        panic!()
    };
    assert_eq!((r.name.len(), r.value.len()), (31, 91));
    // encode_legacy cuts the same way, and writes the NULs itself.
    let long = encode_legacy(&"n".repeat(40), &"v".repeat(100));
    assert_eq!((long[35], long[127]), (0, 0));
    assert_eq!(decode(&long, true), decode(&legacy, true));
}

#[test]
fn every_result_code() {
    let props = store();
    let mut h = Recorder::default();
    let mut p = BTreeMap::new();
    let mut s = |name: &[u8], value: &[u8]| set(&props, &mut h, &mut p, name, value);

    assert_eq!(s(b"sys.ok", b"1"), SUCCESS);
    assert_eq!(s(b"ro.once", b"1"), SUCCESS);
    assert_eq!(s(b"ro.once", b"2"), ERROR_READ_ONLY_PROPERTY);
    for bad in [&b""[..], b".a", b"a.", b"a..b", b"a b", b"\xff"] {
        assert_eq!(s(bad, b"x"), ERROR_INVALID_NAME, "{bad:?}");
    }
    assert_eq!(s(b"sys.flag", b"maybe"), ERROR_INVALID_VALUE);
    assert_eq!(
        s(b"sys.long", "x".repeat(92).as_bytes()),
        ERROR_INVALID_VALUE
    );
    assert_eq!(s(b"sys.bytes", b"\xff\xfe"), ERROR_INVALID_VALUE);
    assert_eq!(s(b"sys.powerctl", b"reboot,userspace"), ERROR_INVALID_VALUE);
    assert_eq!(s(b"secret.key", b"x"), ERROR_PERMISSION_DENIED);
    assert_eq!(s(b"ctl.forbidden", b"x"), ERROR_HANDLE_CONTROL_MESSAGE);
    assert_eq!(s(b"ctl.broken", b"svc"), ERROR_HANDLE_CONTROL_MESSAGE);

    // A full area: names in their own area, until there is no room.
    let full = (0..2000)
        .map(|i| s(format!("sys.fill{i}").as_bytes(), b"0123456789"))
        .find(|&code| code != SUCCESS);
    assert_eq!(full, Some(ERROR_SET_FAILED));
    // Other areas still take values.
    assert_eq!(s(b"persist.after", b"1"), SUCCESS);

    assert_eq!(props.get("sys.ok").as_deref(), Some("1"));
    assert_eq!(props.get("ro.once").as_deref(), Some("1"));
    assert_eq!(props.get("secret.key"), None);
    assert_eq!(props.get("sys.flag"), None);
    assert_eq!(props.get(VERSION_PROPERTY).as_deref(), Some("2"));
}

#[test]
fn long_values_only_for_ro() {
    let props = store();
    let mut h = Recorder::default();
    let mut p = BTreeMap::new();
    let long = "v".repeat(300);
    let request = decode(&encode("ro.long", &long), true);
    let Decoded::Request(r, _) = request else {
        panic!()
    };
    assert_eq!(
        handle(&props, &mut h, &mut p, &caller(), &r, &mut |_| {}),
        SUCCESS
    );
    assert_eq!(props.get("ro.long"), Some(long.clone()));
    assert_eq!(
        set(&props, &mut h, &mut p, b"sys.long", long.as_bytes()),
        ERROR_INVALID_VALUE
    );
}

#[test]
fn control_and_powerctl_are_handed_out() {
    let props = store();
    let mut h = Recorder::default();
    let mut p = BTreeMap::new();
    assert_eq!(set(&props, &mut h, &mut p, b"ctl.start", b"adbd"), SUCCESS);
    assert_eq!(
        set(&props, &mut h, &mut p, b"sys.powerctl", b"shutdown"),
        SUCCESS
    );
    assert_eq!(h.controls, [("start".to_string(), "adbd".to_string())]);
    assert_eq!(h.powerctl, ["shutdown"]);
    // Neither is stored.
    assert_eq!(props.get("ctl.start"), None);
    assert_eq!(props.get("sys.powerctl"), None);
    // Nor is a relabel request from anyone but init.
    assert_eq!(
        set(
            &props,
            &mut h,
            &mut p,
            b"selinux.restorecon_recursive",
            b"/data"
        ),
        SUCCESS
    );
    assert_eq!(props.get("selinux.restorecon_recursive"), None);
}

#[test]
fn persist_writes_through() {
    let props = store();
    let mut h = Recorder::default();
    let mut p = BTreeMap::new();
    set(&props, &mut h, &mut p, b"persist.sys.locale", b"en-US");
    set(&props, &mut h, &mut p, b"persist.sys.locale", b"zh-CN");
    set(&props, &mut h, &mut p, b"next_boot.x", b"1");
    set(&props, &mut h, &mut p, b"sys.temp", b"1");
    // A refused value is not written.
    set(
        &props,
        &mut h,
        &mut p,
        b"persist.bad",
        "x".repeat(100).as_bytes(),
    );
    let written: Vec<(&str, &str)> = p.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    assert_eq!(
        written,
        [("next_boot.x", "1"), ("persist.sys.locale", "zh-CN")]
    );
}

#[test]
fn wakes_after_each_update() {
    let props = store();
    let mut h = Recorder::default();
    let mut p = BTreeMap::new();
    let global = props.global_serial() as *const AtomicU32;
    let mut woken: Vec<*const AtomicU32> = Vec::new();
    let mut s = |name: &str, value: &str, woken: &mut Vec<*const AtomicU32>| {
        let r = Request {
            name: name.into(),
            value: value.into(),
            legacy: false,
        };
        handle(&props, &mut h, &mut p, &caller(), &r, &mut |w| {
            woken.push(w)
        })
    };
    s("sys.w", "1", &mut woken);
    // A new property wakes only the global serial.
    assert_eq!(woken, [global]);
    woken.clear();
    s("sys.w", "2", &mut woken);
    let own = props.serial_of("sys.w").unwrap() as *const AtomicU32;
    assert_eq!(woken, [own, global]);
    woken.clear();
    // A refused set wakes nobody.
    s("ro.x", "1", &mut woken);
    woken.clear();
    s("ro.x", "2", &mut woken);
    assert!(woken.is_empty());
}

#[test]
fn serve_answers_each_form() {
    let props = store();
    let mut h = Recorder::default();
    let mut p = BTreeMap::new();
    let mut serve_all = |bytes: &[u8]| {
        let mut at = 0;
        loop {
            // Bytes arrive a few at a time.
            at = (at + 3).min(bytes.len());
            let eof = at == bytes.len();
            match serve(
                &props,
                &mut h,
                &mut p,
                &caller(),
                &bytes[..at],
                eof,
                &mut |_| {},
            ) {
                Step::More => assert!(!eof),
                Step::Answer(a) => return a,
            }
        }
    };
    assert_eq!(serve_all(&encode("sys.s", "1")), Some(reply(SUCCESS)));
    assert_eq!(
        serve_all(&encode("ro.property_service.version", "3")),
        Some(reply(ERROR_READ_ONLY_PROPERTY))
    );
    assert_eq!(serve_all(&encode_legacy("sys.old", "1")), None);
    assert_eq!(serve_all(&[1, 2]), Some(reply(ERROR_READ_CMD)));
    assert_eq!(props.get("sys.old").as_deref(), Some("1"));
}

/// A reader thread waits for a change as `__system_property_wait` does:
/// it keeps the serial it saw, sleeps until the serial word moves (here on
/// a condition variable the wake callback signals, where bionic uses a
/// futex), then reads the new value.
#[test]
fn a_waiting_reader_sees_the_new_value() {
    let props = Arc::new(store());
    props.set("sys.watched", "before").unwrap();
    let bell = Arc::new((Mutex::new(()), Condvar::new()));

    let wait = |props: &Properties, bell: &(Mutex<()>, Condvar), word: &AtomicU32, old: u32| {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut guard = bell.0.lock().unwrap();
        while word.load(Ordering::Acquire) == old {
            let left = deadline
                .checked_duration_since(Instant::now())
                .expect("no change in 10 s");
            guard = bell.1.wait_timeout(guard, left).unwrap().0;
        }
        drop(guard);
        let _ = props;
    };

    let reader = {
        let props = Arc::clone(&props);
        let bell = Arc::clone(&bell);
        let own_old = props
            .serial_of("sys.watched")
            .unwrap()
            .load(Ordering::Acquire);
        let global_old = props.global_serial().load(Ordering::Acquire);
        std::thread::spawn(move || {
            // First any change, then this property's own.
            wait(&props, &bell, props.global_serial(), global_old);
            wait(
                &props,
                &bell,
                props.serial_of("sys.watched").unwrap(),
                own_old,
            );
            props.get("sys.watched").unwrap()
        })
    };
    std::thread::sleep(Duration::from_millis(20));
    let mut h = Recorder::default();
    let mut p = BTreeMap::new();
    let request = Request {
        name: b"sys.watched".to_vec(),
        value: b"after".to_vec(),
        legacy: false,
    };
    let code = handle(&props, &mut h, &mut p, &caller(), &request, &mut |_| {
        let _guard = bell.0.lock().unwrap();
        bell.1.notify_all();
    });
    assert_eq!(code, SUCCESS);
    assert_eq!(reader.join().unwrap(), "after");
}

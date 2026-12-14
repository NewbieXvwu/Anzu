// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

fn store() -> Properties {
    let text = "ro. u:object_r:build_prop:s0\n\
                sys. u:object_r:system_prop:s0\n\
                sys.flag u:object_r:system_prop:s0 exact bool\n\
                sys.size u:object_r:system_prop:s0 exact size\n\
                sys.num u:object_r:system_prop:s0 exact uint\n";
    let (entries, errors) = contexts::parse(text, true);
    assert!(errors.is_empty());
    Properties::new(&entries).unwrap()
}

#[test]
fn set_and_get() {
    let props = store();
    props.set("ro.a", "1").unwrap();
    props.set("sys.b", "x").unwrap();
    props.set("other", "y").unwrap();
    assert_eq!(props.get("ro.a").as_deref(), Some("1"));
    assert_eq!(props.get("sys.b").as_deref(), Some("x"));
    assert_eq!(props.get("other").as_deref(), Some("y"));
    assert_eq!(props.get("missing"), None);
    // Each lands in its context's area.
    assert_eq!(props.context("other"), Some(DEFAULT_CONTEXT));
    let area = props.area_index("sys.b").unwrap();
    assert!(props.areas[area].find("sys.b").is_some());
    assert!(props.areas[area].find("ro.a").is_none());
}

#[test]
fn rules_of_init() {
    let props = store();
    props.set("ro.once", "1").unwrap();
    assert_eq!(props.set("ro.once", "2"), Err(SetError::ReadOnly));
    assert_eq!(props.get("ro.once").as_deref(), Some("1"));
    props.set("sys.twice", "1").unwrap();
    props.set("sys.twice", "2").unwrap();
    assert_eq!(props.get("sys.twice").as_deref(), Some("2"));

    let long = "v".repeat(92);
    props.set("ro.long", &long).unwrap();
    assert_eq!(props.get("ro.long"), Some(long.clone()));
    assert_eq!(props.set("sys.long", &long), Err(SetError::TooLong));

    for bad in ["", ".a", "a.", "a..b", "a b", "a/b", "é"] {
        assert_eq!(props.set(bad, "x"), Err(SetError::Name), "{bad:?}");
    }
    props.set("a-b@c:d_E.9", "ok").unwrap();

    assert_eq!(
        props.set("sys.flag", "yes"),
        Err(SetError::Type("bool".into()))
    );
    props.set("sys.flag", "true").unwrap();
    props.set("sys.flag", "").unwrap();
    props.set("sys.size", "512m").unwrap();
    assert!(props.set("sys.size", "512").is_err());
    props.set("sys.num", "0x10").unwrap();
    assert!(props.set("sys.num", "-1").is_err());
}

#[test]
fn every_change_counts_in_the_serial_area() {
    let props = store();
    let mut woken = 0;
    props.set_with("sys.a", "1", &mut |_| woken += 1).unwrap();
    assert_eq!(woken, 1);
    props.set_with("sys.a", "2", &mut |_| woken += 1).unwrap();
    // The property's own serial, then the serial area's.
    assert_eq!(woken, 3);
    assert_eq!(props.serial.serial().load(Ordering::Relaxed), 2);
}

#[test]
fn types() {
    for (kind, yes, no) in [
        ("bool", &["true", "false", "1", "0"][..], &["TRUE", "2"][..]),
        (
            "int",
            &["-5", "+7", "0x1f", "010", "9223372036854775807"],
            &["1.5", "x", "9223372036854775808"],
        ),
        (
            "uint",
            &["5", "18446744073709551615"],
            &["-5", "18446744073709551616"],
        ),
        ("double", &["1.5", "-2", "1e3"], &["one"]),
        ("size", &["4k", "16m", "1g"], &["4", "k", "4K", "4kb"]),
        ("enum a b", &["a", "b"], &["c", "a b"]),
        ("string", &["anything"], &[]),
    ] {
        for v in yes {
            assert!(has_type(kind, v), "{kind} {v}");
        }
        for v in no {
            assert!(!has_type(kind, v), "{kind} {v}");
        }
    }
}

#[test]
fn written_files() {
    let props = store();
    props.set("ro.x", "1").unwrap();
    let dir = tempfile::tempdir().unwrap();
    props.write_dir(dir.path()).unwrap();
    // Writing again replaces the read-only files.
    props.write_dir(dir.path()).unwrap();
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names.len(), 2 + 3, "{names:?}");
    let info = std::fs::read(dir.path().join(INFO_FILE)).unwrap();
    assert_eq!(info, props.info);
    let area = std::fs::read(dir.path().join("u:object_r:build_prop:s0")).unwrap();
    assert_eq!(area.len(), area::AREA_SIZE);
    let index = props.area_index("ro.x").unwrap();
    assert_eq!(area, props.areas[index].snapshot());
    assert!(
        std::fs::metadata(dir.path().join(SERIAL_FILE))
            .unwrap()
            .permissions()
            .readonly()
    );
}

#[test]
fn from_a_root() {
    let root = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        contexts::FILES[0],
        "ro. u:object_r:build_prop:s0\nsys.n u:object_r:x:s0 exact int\n",
    );
    write(
        contexts::FILES[2],
        "vendor. u:object_r:vendor_prop:s0\nbroken\n",
    );
    write(
        "system/build.prop",
        "ro.a=system\nro.b=system\nsys.n=nope\n",
    );
    write("vendor/build.prop", "ro.b=vendor\nvendor.v=1\n");
    // product's etc/build.prop wins over its legacy file.
    write("product/etc/build.prop", "ro.c=product\n");
    write("product/build.prop", "ro.c=legacy\n");

    let (props, warnings) = Properties::from_root(root.path()).unwrap();
    assert_eq!(props.get("ro.a").as_deref(), Some("system"));
    // A later file overrides an ro. value before it is set.
    assert_eq!(props.get("ro.b").as_deref(), Some("vendor"));
    assert_eq!(props.get("ro.c").as_deref(), Some("product"));
    assert_eq!(props.get("vendor.v").as_deref(), Some("1"));
    assert_eq!(props.context("vendor.v"), Some("u:object_r:vendor_prop:s0"));
    assert_eq!(props.get("sys.n"), None);
    assert_eq!(warnings.len(), 2, "{warnings:?}");

    let empty = tempfile::tempdir().unwrap();
    assert!(Properties::from_root(empty.path()).is_err());
}

#[test]
fn shared_areas_see_later_changes() {
    let mut props = store();
    props.set("sys.before", "1").unwrap();
    let mut placed: Vec<(String, &'static [AtomicU32])> = Vec::new();
    props
        .share(|name, bytes| {
            assert_eq!(bytes.len(), area::AREA_SIZE);
            let words: Box<[AtomicU32]> = (0..area::AREA_SIZE / 4)
                .map(|_| AtomicU32::new(0))
                .collect();
            let words: &'static [AtomicU32] = Box::leak(words);
            placed.push((name.to_owned(), words));
            Ok(words)
        })
        .unwrap();
    // Every area and properties_serial went somewhere.
    assert_eq!(placed.len(), props.contexts.len() + 1);
    assert_eq!(placed[0].0, SERIAL_FILE);
    props.set("sys.after", "2").unwrap();
    props.set("sys.before", "3").unwrap();
    assert_eq!(props.get("sys.before").as_deref(), Some("3"));

    // The store reads and writes the shared words now.
    let context = props.context("sys.after").unwrap().to_owned();
    let (_, words) = placed.iter().find(|(n, _)| *n == context).unwrap();
    let bytes: Vec<u8> = words
        .iter()
        .flat_map(|w| w.load(Ordering::Acquire).to_ne_bytes())
        .collect();
    let index = props.area_index("sys.after").unwrap();
    assert_eq!(bytes, props.areas[index].snapshot());
    let has = |v: &[u8]| bytes.windows(v.len()).any(|w| w == v);
    assert!(has(b"sys.after\0") && has(b"2\0"));
    // properties_serial counted all three sets.
    assert_eq!(placed[0].1[1].load(Ordering::Relaxed), 3);
}

// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::contexts::parse;

const CONTEXTS: &str = "\
ro.                    u:object_r:build_prop:s0
ro.build.version.sdk   u:object_r:sdk_prop:s0 exact int
net.                   u:object_r:net_prop:s0
net.rmnet              u:object_r:rmnet_prop:s0 prefix
net.r                  u:object_r:r_prop:s0 prefix bool
persist.sys.           u:object_r:persist_sys_prop:s0
persist.sys.ab         u:object_r:ab_prop:s0 exact enum a b
sys.usb.config         u:object_r:usb_prop:s0 exact
";

fn built() -> Vec<u8> {
    let (entries, errors) = parse(CONTEXTS, true);
    assert!(errors.is_empty(), "{errors:?}");
    let mut builder = Builder::new("u:object_r:default_prop:s0", "string");
    for entry in &entries {
        builder.add(entry).unwrap();
    }
    builder.serialize()
}

#[test]
fn header_and_lists() {
    let bytes = built();
    let word = |at: usize| u32_at(&bytes, at).unwrap();
    assert_eq!((word(0), word(4)), (1, 1));
    assert_eq!(word(8) as usize, bytes.len());
    assert_eq!(word(12), 24);
    assert!(bytes.len().is_multiple_of(4));

    let info = Info::new(&bytes).unwrap();
    // Contexts are sorted, each once.
    assert_eq!(
        info.contexts(),
        [
            "u:object_r:ab_prop:s0",
            "u:object_r:build_prop:s0",
            "u:object_r:default_prop:s0",
            "u:object_r:net_prop:s0",
            "u:object_r:persist_sys_prop:s0",
            "u:object_r:r_prop:s0",
            "u:object_r:rmnet_prop:s0",
            "u:object_r:sdk_prop:s0",
            "u:object_r:usb_prop:s0",
        ]
    );
    // Lines without a type put an empty type in the list, as the
    // serializer does; no entry points at it.
    let kinds = (0..5).filter_map(|i| info.list(16, i)).collect::<Vec<_>>();
    assert_eq!(kinds, ["", "bool", "enum a b", "int", "string"]);

    // A damaged size or a newer minimum version is refused.
    let mut bad = bytes.clone();
    bad[8] ^= 4;
    assert!(Info::new(&bad).is_none());
    let mut bad = bytes.clone();
    bad[4] = 2;
    assert!(Info::new(&bad).is_none());
    assert!(Info::new(&bytes[..bytes.len() - 4]).is_none());
}

#[test]
fn lookups_follow_bionic() {
    let bytes = built();
    let info = Info::new(&bytes).unwrap();
    let both = |name: &str| (info.context(name).unwrap(), info.kind(name).unwrap());
    let ctx = |s: &str| format!("u:object_r:{s}:s0");

    assert_eq!(both("unknown"), (ctx("default_prop").as_str(), "string"));
    // "ro" alone is not under "ro.".
    assert_eq!(both("ro").0, ctx("default_prop"));
    // Inherits the root's type: the line gives none.
    assert_eq!(both("ro.foo"), (ctx("build_prop").as_str(), "string"));
    assert_eq!(
        both("ro.build.version.sdk"),
        (ctx("sdk_prop").as_str(), "int")
    );
    assert_eq!(both("ro.build.version.sdkx").0, ctx("build_prop"));
    assert_eq!(both("ro.build.version").0, ctx("build_prop"));
    // Prefixes without a dot match by the start of the last pieces;
    // the longest one wins.
    assert_eq!(both("net.rmnet0"), (ctx("rmnet_prop").as_str(), "string"));
    assert_eq!(both("net.rmnet.data").0, ctx("rmnet_prop"));
    assert_eq!(both("net.rx"), (ctx("r_prop").as_str(), "bool"));
    assert_eq!(both("net.dns1").0, ctx("net_prop"));
    assert_eq!(
        both("persist.sys.ab"),
        (ctx("ab_prop").as_str(), "enum a b")
    );
    assert_eq!(both("persist.sys.abc").0, ctx("persist_sys_prop"));
    assert_eq!(both("persist.other").0, ctx("default_prop"));
    assert_eq!(both("sys.usb.config").0, ctx("usb_prop"));
    assert_eq!(both("sys.usb.configx").0, ctx("default_prop"));
}

#[test]
fn duplicates_are_refused() {
    let mut builder = Builder::new("u:object_r:default_prop:s0", "string");
    for line in ["a.b c exact", "a.c c prefix", "a. c"] {
        let (entries, _) = parse(line, true);
        builder.add(&entries[0]).unwrap();
        assert!(builder.add(&entries[0]).is_err(), "{line}");
    }
}

/// Child nodes must be in byte order for the binary search; build more
/// than a handful so the search takes several steps.
#[test]
fn many_children() {
    let mut builder = Builder::new("u:object_r:default_prop:s0", "string");
    let names: Vec<String> = (0..40).map(|i| format!("p{}.", 1000 - i * 7)).collect();
    for (i, name) in names.iter().enumerate() {
        let entry = crate::contexts::Entry {
            name: name.clone(),
            context: format!("u:object_r:c{i}:s0"),
            kind: String::new(),
            exact: false,
        };
        builder.add(&entry).unwrap();
    }
    let bytes = builder.serialize();
    let info = Info::new(&bytes).unwrap();
    for (i, name) in names.iter().enumerate() {
        assert_eq!(
            info.context(&format!("{name}x")),
            Some(format!("u:object_r:c{i}:s0").as_str())
        );
    }
}

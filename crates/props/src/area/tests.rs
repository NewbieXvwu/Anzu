// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

/// Offsets as `prop_area.h` and `prop_info.h` lay the structures out.
#[test]
fn layout_matches_bionic() {
    // prop_area: uint32 bytes_used, atomic serial, magic, version,
    // reserved[28], then data_.
    assert_eq!((H_BYTES_USED, H_SERIAL, H_MAGIC, H_VERSION), (0, 4, 8, 12));
    assert_eq!(HEADER, 4 * 4 + 28 * 4);
    // prop_trie_node: namelen, prop, left, right, children, name[].
    assert_eq!(
        (N_NAMELEN, N_PROP, N_LEFT, N_RIGHT, N_CHILDREN, N_NAME),
        (0, 4, 8, 12, 16, 20)
    );
    // prop_info: serial, value[PROP_VALUE_MAX] or
    // { error_message[56], offset }, name[]; sizeof == 96.
    assert_eq!((I_SERIAL, I_VALUE, I_LONG_OFFSET, I_NAME), (0, 4, 60, 96));
    assert_eq!(I_VALUE + VALUE_MAX, 96);
    assert_eq!(LONG_MESSAGE.len(), 50);

    let area = Area::new();
    let bytes = &area.snapshot();
    assert_eq!(bytes.len(), 128 * 1024);
    assert_eq!(u32_at(bytes, 8), Some(0x504f_5250));
    assert_eq!(u32_at(bytes, 12), Some(0xfc6e_d0ab));
    // Root node plus the 92-byte dirty backup area.
    assert_eq!(u32_at(bytes, 0), Some(20 + 92));
}

/// The bytes of one short property, field by field.
#[test]
fn one_property_bytes() {
    let area = Area::new();
    area.add("a", "xy").unwrap();
    let snap = area.snapshot();
    let data = &snap[HEADER..];
    // The root's children point at the first allocation, after the
    // backup area.
    assert_eq!(u32_at(data, N_CHILDREN), Some(112));
    assert_eq!(u32_at(data, 112 + N_NAMELEN), Some(1));
    assert_eq!(&data[112 + N_NAME..112 + N_NAME + 2], b"a\0");
    // The node takes 20 + 2 bytes, padded to 24; the prop_info follows.
    assert_eq!(u32_at(data, 112 + N_PROP), Some(136));
    assert_eq!(u32_at(data, 136), Some(2 << 24));
    assert_eq!(&data[136 + I_VALUE..136 + I_VALUE + 3], b"xy\0");
    assert_eq!(&data[136 + I_NAME..136 + I_NAME + 2], b"a\0");
    assert_eq!(u32_at(&area.snapshot(), 0), Some(136 + 96 + 4));
}

#[test]
fn levels_are_search_trees() {
    let area = Area::new();
    for name in ["ro.b", "ro.a", "ro.ccc", "ro.bb", "sys.x", "ro"] {
        area.add(name, name).unwrap();
    }
    for name in ["ro.b", "ro.a", "ro.ccc", "ro.bb", "sys.x", "ro"] {
        let info = area.find(name).unwrap();
        assert_eq!(area.read(info).1, name);
    }
    assert_eq!(area.find("ro.c"), None);
    assert_eq!(area.find("ro.b.c"), None);
    assert_eq!(area.find("ro..b"), None);
    assert_eq!(area.add("ro..b", "x"), Err(AreaError::BadName));

    // Shorter names sort first: under "ro", "b" is the level's root,
    // "a" (same length, smaller) is its left and "ccc" its right; "bb"
    // goes right of "b", then left of "ccc".
    let snap = area.snapshot();
    let data = &snap[HEADER..];
    let word = |off: usize| u32_at(data, off).unwrap() as usize;
    let name = |node: usize| &data[node + N_NAME..node + N_NAME + word(node)];
    let ro = word(N_CHILDREN);
    assert_eq!(name(ro), b"ro");
    let b = word(ro + N_CHILDREN);
    assert_eq!(name(b), b"b");
    assert_eq!(name(word(b + N_LEFT)), b"a");
    let ccc = word(b + N_RIGHT);
    assert_eq!(name(ccc), b"ccc");
    assert_eq!(name(word(ccc + N_LEFT)), b"bb");
    assert_eq!(name(word(ro + N_RIGHT)), b"sys");
}

#[test]
fn long_values() {
    let area = Area::new();
    let value = "v".repeat(200);
    let info = area.add("ro.long", &value).unwrap();
    let snap = area.snapshot();
    let data = &snap[HEADER..];
    let serial = u32_at(data, info).unwrap();
    assert_eq!(serial, (50 << 24) | LONG_FLAG);
    assert_eq!(
        &data[info + I_VALUE..info + I_VALUE + 51],
        b"Must use __system_property_read_callback() to read\0"
    );
    let offset = u32_at(data, info + I_LONG_OFFSET).unwrap() as usize;
    // The value is allocated right after the record and its name.
    assert_eq!(offset, align4(I_NAME + "ro.long".len() + 1));
    assert_eq!(
        &data[info + offset..info + offset + 201],
        format!("{value}\0").as_bytes()
    );
    assert_eq!(area.read(info).1, value);
    assert_eq!(
        area.update(info, "short", &mut |_| {}),
        Err(AreaError::TooLong)
    );
}

/// The serial a reader sees through `Update`: the dirty bit while the
/// value changes, then the new length and a counter that moves by two.
#[test]
fn update_follows_the_writer_protocol() {
    let area = Area::new();
    let info = area.add("sys.x", "old").unwrap();
    assert_eq!(area.read(info).2, 3 << 24);

    let mut woken = Vec::new();
    area.update(info, "newer", &mut |w| {
        woken.push(w.load(Ordering::Relaxed))
    })
    .unwrap();
    assert_eq!(woken, [(5 << 24) | 2]);
    let snap = area.snapshot();
    let data = &snap[HEADER..];
    // The old value, with its NUL, stays in the backup area.
    assert_eq!(&data[BACKUP..BACKUP + 4], b"old\0");
    assert_eq!(
        area.read(info),
        ("sys.x".into(), "newer".into(), (5 << 24) | 2)
    );

    area.update(info, "", &mut |_| {}).unwrap();
    assert_eq!(area.read(info).2, 4);
    assert_eq!(
        &area.snapshot()[HEADER + BACKUP..HEADER + BACKUP + 6],
        b"newer\0"
    );
    assert_eq!(
        area.update(info, &"x".repeat(92), &mut |_| {}),
        Err(AreaError::TooLong)
    );
}

#[test]
fn a_full_area_says_so() {
    let area = Area::new();
    let mut added = 0;
    loop {
        match area.add(&format!("p.n{added}"), "value") {
            Ok(_) => added += 1,
            Err(e) => {
                assert_eq!(e, AreaError::Full);
                break;
            }
        }
    }
    assert!(added > 500, "{added}");
    assert!(area.find("p.n0").is_some());
}

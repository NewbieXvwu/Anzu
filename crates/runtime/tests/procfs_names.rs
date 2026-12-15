// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_runtime::procfs::{Mapping, MappingName, Status, maps, status};

#[test]
fn mapping_name_stays_on_one_line() {
    let m = Mapping {
        start: 0x4000,
        end: 0x8000,
        name: MappingName::Path("/lab/a\nb".into()),
        ..Default::default()
    };
    let s = maps(&[m]);
    assert_eq!(s.lines().count(), 1);
    assert!(s.ends_with("/lab/a\\012b\n"));
}

#[test]
fn status_name_uses_linux_escapes() {
    let name = Status {
        name: "ab\ncd\\ef".into(),
        ..Default::default()
    };
    assert_eq!(status(&name).lines().next(), Some("Name:\tab\\ncd\\\\ef"));
}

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

#[test]
fn maps_preserves_literal_backslashes_and_labels() {
    let render = |name| {
        maps(&[Mapping {
            name,
            ..Default::default()
        }])
    };
    let path = render(MappingName::Path("/a b\\012\n\nc\\".into()));
    assert_eq!(path.lines().count(), 1);
    assert!(path.ends_with("/a b\\012\\012\\012c\\\n"));
    let label = render(MappingName::Anon("dalvik main".into()));
    assert!(label.ends_with("[anon:dalvik main]\n"));
    let literal = render(MappingName::Verbatim("[stack:42]".into()));
    assert!(literal.ends_with("[stack:42]\n"));
    let anon = render(MappingName::Anonymous);
    assert!(anon.ends_with(" 0 \n"));
}

#[test]
fn stat_retains_raw_comm_while_status_escapes_it() {
    use anzu_runtime::procfs::{Stat, stat};
    let comm = "my (a)\nb\\c";
    let raw = stat(&Stat {
        pid: 42,
        comm: comm.into(),
        ..Default::default()
    });
    assert!(raw.starts_with("42 (my (a)\nb\\c) "));
    let rendered = status(&Status {
        name: comm.into(),
        ..Default::default()
    });
    assert!(rendered.starts_with("Name:\tmy (a)\\nb\\\\c\nUmask:"));
    assert_eq!(
        rendered.lines().count(),
        status(&Status::default()).lines().count()
    );
}

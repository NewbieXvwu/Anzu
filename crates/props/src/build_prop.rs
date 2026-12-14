// SPDX-License-Identifier: GPL-3.0-or-later
//! `build.prop` files: the properties `init` sets at boot.
//!
//! A line is `NAME=VALUE`, with spaces around either trimmed; `#` starts
//! a comment line. `import` lines name further files by property
//! expansion, which Anzu does not do yet, so they are skipped.

/// The files `init` reads, in its order; a later file overrides an
/// earlier one, `ro.` properties included. For a partition whose
/// `etc/build.prop` is missing, `init` falls back to its old
/// `default.prop` and `build.prop`.
pub const FILES: [&[&str]; 9] = [
    &["system/build.prop"],
    &[
        "system_ext/etc/build.prop",
        "system_ext/default.prop",
        "system_ext/build.prop",
    ],
    &["system_dlkm/etc/build.prop"],
    &["vendor/default.prop"],
    &["vendor/build.prop"],
    &["vendor_dlkm/etc/build.prop"],
    &["odm_dlkm/etc/build.prop"],
    &["odm/etc/build.prop", "odm/default.prop", "odm/build.prop"],
    &[
        "product/etc/build.prop",
        "product/default.prop",
        "product/build.prop",
    ],
];

/// The `NAME=VALUE` pairs of one file, in order. Lines without `=` and
/// the names `init` refuses to take from a file are dropped.
pub fn parse(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with("import ") {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim_end();
        if name.starts_with("ctl.")
            || name == "sys.powerctl"
            || name == "selinux.restorecon_recursive"
        {
            continue;
        }
        out.push((name.to_owned(), value.trim_start().to_owned()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let text = "# build\nro.a=1\n  ro.b = two words  \nimport /x.prop\nnoequals\n\
                    ctl.start=x\nsys.powerctl=reboot\nempty=\nro.c=a=b\n";
        let parsed = parse(text);
        let pairs: Vec<(&str, &str)> = parsed
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("ro.a", "1"),
                ("ro.b", "two words"),
                ("empty", ""),
                ("ro.c", "a=b")
            ]
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! `property_contexts` files: which SELinux context, and so which
//! property area, each property name belongs to, and its type.
//!
//! A line is `NAME CONTEXT [prefix|exact] [TYPE...]`; `#` starts a
//! comment line. A name without `exact` is a prefix.

/// The files `init` reads, in its order. The platform file must exist;
/// the others are optional.
pub const FILES: [&str; 5] = [
    "system/etc/selinux/plat_property_contexts",
    "system_ext/etc/selinux/system_ext_property_contexts",
    "vendor/etc/selinux/vendor_property_contexts",
    "product/etc/selinux/product_property_contexts",
    "odm/etc/selinux/odm_property_contexts",
];

/// One parsed line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub context: String,
    /// The type, its words joined by single spaces; empty when the line
    /// names none.
    pub kind: String,
    pub exact: bool,
}

/// Parses a file's lines. A bad line is reported and skipped, as `init`
/// does. `strict` requires the match word to be `prefix` or `exact`
/// when one is given, as for vendor images from Android 11 on.
pub fn parse(text: &str, strict: bool) -> (Vec<Entry>, Vec<String>) {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_line(line, strict) {
            Ok(entry) => entries.push(entry),
            Err(e) => errors.push(e),
        }
    }
    (entries, errors)
}

fn parse_line(line: &str, strict: bool) -> Result<Entry, String> {
    let mut words = line.split_ascii_whitespace();
    let name = words
        .next()
        .ok_or_else(|| format!("no property in '{line}'"))?;
    let context = words
        .next()
        .ok_or_else(|| format!("no context in '{line}'"))?;
    let matching = words.next().unwrap_or("");
    let kind: Vec<&str> = words.collect();
    let exact = match matching {
        "exact" => true,
        "prefix" | "" => false,
        _ if strict => return Err(format!("match '{matching}' is not prefix or exact")),
        _ => false,
    };
    if !kind.is_empty() && !valid_type(&kind) {
        return Err(format!("type '{}' is not valid", kind.join(" ")));
    }
    Ok(Entry {
        name: name.into(),
        context: context.into(),
        kind: kind.join(" "),
        exact,
    })
}

fn valid_type(words: &[&str]) -> bool {
    match words {
        ["enum", _, ..] => true,
        [one] => ["string", "bool", "int", "uint", "double", "size"].contains(one),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let text = "# comment\n\n  net.rmnet   u:object_r:net_radio_prop:s0  \n\
                    ro.build.version.sdk u:object_r:build_prop:s0 exact int\n\
                    persist.sys.x u:object_r:system_prop:s0 prefix enum a b\n\
                    bad u:object_r:x:s0 sometimes\n\
                    worse\n\
                    typed u:object_r:x:s0 exact float\n";
        let (entries, errors) = parse(text, true);
        assert_eq!(
            entries,
            [
                Entry {
                    name: "net.rmnet".into(),
                    context: "u:object_r:net_radio_prop:s0".into(),
                    kind: "".into(),
                    exact: false
                },
                Entry {
                    name: "ro.build.version.sdk".into(),
                    context: "u:object_r:build_prop:s0".into(),
                    kind: "int".into(),
                    exact: true
                },
                Entry {
                    name: "persist.sys.x".into(),
                    context: "u:object_r:system_prop:s0".into(),
                    kind: "enum a b".into(),
                    exact: false
                },
            ]
        );
        assert_eq!(errors.len(), 3, "{errors:?}");
        // An old file may use another match word, read as a prefix.
        let (entries, errors) = parse("bad u:object_r:x:s0 sometimes", false);
        assert!(errors.is_empty() && !entries[0].exact);
        // "enum" needs a value.
        assert_eq!(parse("e u:object_r:x:s0 exact enum", true).1.len(), 1);
    }
}

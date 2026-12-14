// SPDX-License-Identifier: GPL-3.0-or-later
//! Builds `/dev/__properties__` for the unpacked development image, when
//! `tools/fetch-system-image.py` has put one under `work/images`.

use std::path::PathBuf;

use anzu_props::Properties;
use anzu_props::info::Info;

fn roots() -> Vec<PathBuf> {
    let images = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../work/images");
    let Ok(dirs) = std::fs::read_dir(images) else {
        return Vec::new();
    };
    dirs.filter_map(|d| Some(d.ok()?.path().join("rootfs")))
        .filter(|r| r.join("system/etc/selinux/plat_property_contexts").exists())
        .collect()
}

#[test]
fn image_properties() {
    let roots = roots();
    if roots.is_empty() {
        eprintln!("no unpacked image under work/images; skipping");
        return;
    }
    for root in roots {
        let (props, warnings) = Properties::from_root(&root).unwrap();
        for w in &warnings {
            eprintln!("{}: {w}", root.display());
        }
        let sdk = props
            .get("ro.build.version.sdk")
            .expect("ro.build.version.sdk");
        assert!(sdk.parse::<u32>().unwrap() >= 36, "{sdk}");
        assert_eq!(
            props.context("ro.build.version.sdk"),
            Some("u:object_r:build_prop:s0")
        );
        // A value from the vendor partition, in the vendor's area.
        let vendor_sdk = props
            .get("ro.vendor.build.version.sdk")
            .expect("vendor sdk");
        assert_eq!(vendor_sdk, sdk);
        assert_eq!(
            props.context("ro.vendor.build.version.sdk"),
            Some("u:object_r:build_vendor_prop:s0")
        );
        // A name only the vendor's own property_contexts covers.
        if root
            .join("vendor/etc/selinux/vendor_property_contexts")
            .exists()
        {
            let context = props.context("vendor.dlkm.modules.ready").unwrap();
            assert_ne!(context, anzu_props::DEFAULT_CONTEXT);
        }

        let dir = tempfile::tempdir().unwrap();
        props.write_dir(dir.path()).unwrap();
        let bytes = std::fs::read(dir.path().join("property_info")).unwrap();
        let info = Info::new(&bytes).unwrap();
        for context in info.contexts() {
            assert!(dir.path().join(context).exists(), "{context}");
        }
        eprintln!(
            "{}: {} contexts, {} skipped lines or values",
            root.display(),
            info.contexts().len(),
            warnings.len()
        );
    }
}

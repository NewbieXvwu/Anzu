// SPDX-License-Identifier: GPL-3.0-or-later
//! Checks SELinux context lookups against an unpacked development image when
//! `tools/fetch-system-image.py` has put one under `work/images` (or when
//! `ANZU_TEST_IMAGE_ROOT` points to a rootfs). Skips cleanly without one.

use std::path::PathBuf;

use anzu_selinux::{FileType, Policy, SeappQuery};

fn roots() -> Vec<PathBuf> {
    if let Ok(p) = std::env::var("ANZU_TEST_IMAGE_ROOT") {
        let root = PathBuf::from(p);
        if root.join("system/etc/selinux/plat_file_contexts").exists() {
            return vec![root];
        }
    }
    let images = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../work/images");
    let Ok(dirs) = std::fs::read_dir(images) else {
        return Vec::new();
    };
    dirs.filter_map(|d| Some(d.ok()?.path().join("rootfs")))
        .filter(|r| r.join("system/etc/selinux/plat_file_contexts").exists())
        .collect()
}

#[test]
fn image_selinux_contexts() {
    let roots = roots();
    if roots.is_empty() {
        eprintln!("no unpacked image under work/images; skipping");
        return;
    }

    for root in roots {
        let policy = Policy::from_root(&root).unwrap();
        assert!(!policy.files.is_empty());
        assert!(!policy.services.is_empty());
        assert!(!policy.hwservices.is_empty());
        assert!(!policy.seapp.is_empty());

        // /system/bin/surfaceflinger
        assert_eq!(
            policy.file_context("/system/bin/surfaceflinger", Some(FileType::Regular)),
            Some("u:object_r:surfaceflinger_exec:s0")
        );

        // /data/app
        assert_eq!(
            policy.file_context("/data/app", Some(FileType::Dir)),
            Some("u:object_r:apk_data_file:s0")
        );

        // /dev/binder
        assert_eq!(
            policy.file_context("/dev/binder", Some(FileType::Char)),
            Some("u:object_r:binder_device:s0")
        );

        // service `activity`
        assert_eq!(
            policy.service_context("activity"),
            Some("u:object_r:activity_service:s0")
        );
        // unknown service falls back to `*`
        assert_eq!(
            policy.service_context("com.example.nonexistent.service"),
            Some("u:object_r:default_android_service:s0")
        );

        // Untrusted third-party app targeting the current SDK (37).
        let q = SeappQuery::from_seinfo(
            10_123,
            false,
            Some("default:targetSdkVersion=37:complete"),
            Some("com.example.thirdparty"),
        )
        .unwrap();
        let dom = policy.app_domain(&q).expect("untrusted app domain");
        assert_eq!(dom.label_type, "untrusted_app");
        assert_eq!(dom.context, "u:r:untrusted_app:s0:c123,c256,c512,c768");

        let data = policy.app_data_type(&q).expect("untrusted app data type");
        assert_eq!(data.label_type, "app_data_file");
        assert_eq!(
            data.context,
            "u:object_r:app_data_file:s0:c123,c256,c512,c768"
        );

        eprintln!(
            "{}: {} file specs, {} service specs, {} hwservice specs, {} seapp specs",
            root.display(),
            policy.files.len(),
            policy.services.len(),
            policy.hwservices.len(),
            policy.seapp.len(),
        );
    }
}

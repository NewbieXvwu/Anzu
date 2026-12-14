// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::process::Command;

#[test]
fn both_tree_modes_skip_only_versioned_vndk_apexes() {
    let tmp = std::env::temp_dir().join(format!("anzu-vndk-{}", std::process::id()));
    fs::create_dir(&tmp).unwrap();
    let root = tmp.join("root");
    let out = tmp.join("out");
    // Recognizable arm64 ELF header, deliberately truncated to fail translation.
    let elf = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\xb7\0";
    let add = |dir: &str| {
        let path = root.join(dir);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("lib.so"), elf).unwrap();
        fs::write(path.join("notice"), b"text").unwrap();
    };
    let run = |survey: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_anzu"));
        cmd.args(["translate", "--tree"]).arg(&root);
        if survey {
            cmd.arg("--survey");
        } else {
            cmd.arg("-o").arg(&out);
        }
        cmd.output().unwrap()
    };
    add("apex/com.android.vndk.v31/lib64");
    add("apex/com.android.vndk.v34/lib64");
    for survey in [true, false] {
        let result = run(survey);
        let log = String::from_utf8(result.stderr).unwrap();
        assert!(result.status.success(), "{log}");
        assert!(log.contains("2 legacy VNDK skipped"), "{log}");
        assert!(!out.exists());
    }
    add("apex/com.android.vndk.v31.extra/lib64");
    add("system/com.android.vndk.v31/lib64");
    add("apex/com.android.runtime/lib64");
    for survey in [true, false] {
        let result = run(survey);
        let log = String::from_utf8(result.stderr).unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(log.contains("3 failed"), "{log}");
    }
    fs::remove_dir_all(tmp).unwrap();
}

// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use std::process::Command;

#[test]
fn cli_rejects_unknown_source_with_nonzero_exit() {
    let bin = env!("CARGO_BIN_EXE_renku-console");
    let tmp = std::env::temp_dir().join(format!(
        "renku_console_cli_bogus_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let txt_out = tmp.join("should_not_exist.txt");

    let out = Command::new(bin)
        .args([
            "--source",
            "bogus",
            "--demo",
            "--export-text",
            txt_out.to_str().unwrap(),
        ])
        .output()
        .expect("run renku-console");
    assert!(
        !out.status.success(),
        "unknown --source bogus must exit non-zero, got {:?}",
        out.status
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("bogus") && stderr.contains("--source"),
        "stderr must mention invalid --source and value, got: {stderr}"
    );
    assert!(
        !txt_out.exists(),
        "must not export anything when --source is invalid"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_rejects_missing_source_value() {
    let bin = env!("CARGO_BIN_EXE_renku-console");
    let tmp = std::env::temp_dir().join(format!(
        "renku_console_cli_missing_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let txt_out = tmp.join("should_not_exist.txt");

    let out = Command::new(bin)
        .args([
            "--demo",
            "--export-text",
            txt_out.to_str().unwrap(),
            "--source",
        ])
        .output()
        .expect("run renku-console");
    assert!(
        !out.status.success(),
        "missing --source argument must exit non-zero, got {:?}",
        out.status
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--source"),
        "stderr must mention missing --source value, got: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_demo_export_text_and_jsonl() {
    let bin = env!("CARGO_BIN_EXE_renku-console");
    let tmp = std::env::temp_dir().join(format!("renku_console_cli_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let txt_out = tmp.join("demo.txt");
    let jsonl_out = tmp.join("demo.jsonl");

    let out = Command::new(bin)
        .args([
            "--demo",
            "--export-text",
            txt_out.to_str().unwrap(),
            "--export-jsonl",
            jsonl_out.to_str().unwrap(),
        ])
        .output()
        .expect("run renku-console --demo export");
    assert!(
        out.status.success(),
        "demo export must succeed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let txt = std::fs::read_to_string(&txt_out).unwrap();
    assert!(txt.contains("RenkuOS kernel_x86_64 booted"));
    let jsonl = std::fs::read_to_string(&jsonl_out).unwrap();
    assert!(jsonl.contains("\"severity\":\"fault\""));
    assert!(jsonl.contains("WebPositive"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_rejects_unknown_flags_with_nonzero_exit() {
    let bin = env!("CARGO_BIN_EXE_renku-console");
    for bad in ["--bogus-flag", "-z", "--unknown=1"] {
        let out = Command::new(bin)
            .args([bad, "--help"])
            .output()
            .expect("run renku-console with unknown flag");
        assert!(
            !out.status.success(),
            "unknown flag '{bad}' must exit non-zero, got {:?}",
            out.status
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(bad),
            "stderr must report unknown flag '{bad}', got: {stderr}"
        );
    }
}

#[test]
fn cli_rejects_missing_value_for_value_flags() {
    let bin = env!("CARGO_BIN_EXE_renku-console");
    for flag in ["--locale", "--query", "--file", "--export-text", "--export-jsonl"] {
        let out = Command::new(bin)
            .arg(flag)
            .output()
            .expect("run renku-console with missing flag value");
        assert!(
            !out.status.success(),
            "missing value for '{flag}' must exit non-zero, got {:?}",
            out.status
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(flag),
            "stderr must mention '{flag}', got: {stderr}"
        );
    }
}

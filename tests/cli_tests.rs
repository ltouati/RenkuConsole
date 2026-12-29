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

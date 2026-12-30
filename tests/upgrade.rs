// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! CLI fail-closed checks independent of any running PostgreSQL instance.
use std::{fs, process::Command};
#[test]
fn old_paths_are_never_opened_by_a_running_server() {
    let home = tempfile::tempdir().unwrap();
    let old = home.path().join("reign.sqlite3");
    fs::write(&old, b"legacy bytes").unwrap();
    fs::write(
        home.path().join("reign.toml"),
        include_bytes!("../reign.toml"),
    )
    .unwrap();
    let refuse = Command::new(env!("CARGO_BIN_EXE_reign"))
        .current_dir(home.path())
        .env_clear()
        .env("REIGN_DATABASE", &old)
        .arg("serve")
        .output()
        .unwrap();
    assert!(!refuse.status.success());
    assert!(String::from_utf8_lossy(&refuse.stderr).contains("离线迁移"));
    assert_eq!(fs::read(old).unwrap(), b"legacy bytes");
}
#[test]
fn incomplete_export_cannot_be_verified() {
    let home = tempfile::tempdir().unwrap();
    fs::write(
        home.path().join("reign.toml"),
        include_bytes!("../reign.toml"),
    )
    .unwrap();
    let backup = home.path().join("corrupt");
    fs::create_dir_all(backup.join("payload")).unwrap();
    fs::write(backup.join("SHA256"), "0".repeat(64)).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_reign"))
        .current_dir(home.path())
        .env_clear()
        .args(["verify-backup", "--input", "corrupt"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!home.path().join("data").exists());
}

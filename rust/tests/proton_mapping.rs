// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Synthetic, offline CLI fixtures only.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

const EXP: &str = "proton-experimental-arm64";

fn log(app: &str, tool: &str) -> String {
    format!(
        "[2000-01-01 00:00:00] Recording non-user mapping for {app} at priority 10 to tool {tool}\r\n"
    )
}

fn config(body: &str) -> String {
    format!(r#""InstallConfigStore"{{"sOftware"{{"Valve"{{"STEAM"{{{body}}}}}}}}}"#)
}

fn stage() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("frico-proton-stage");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::write(dir.join("secret.vdf"), config("")).unwrap();
    fs::write(dir.join("old"), log("1234567", EXP)).unwrap();
    fs::write(dir.join("new"), "unrelated\n").unwrap();
    tmp
}

fn run(dir: &Path, input: &str, logs: &[&str], output: &str, success: bool) -> serde_json::Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_frico-rs"));
    cmd.env_clear()
        .args(["--format=json", "steam-proton-mapping", "--stage"])
        .arg(dir)
        .args(["--config", input, "--output", output]);
    for log in logs {
        cmd.args(["--log", log]);
    }
    let result = cmd.output().unwrap();
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(result.stderr.is_empty());
    assert_eq!(
        result.status.code(),
        Some(if success { 0 } else { 2 }),
        "{text}"
    );
    for private in [
        "secret",
        "1234567",
        "sensitive",
        "frico-proton-stage",
        "custom-value",
    ] {
        assert!(!text.contains(private));
    }
    serde_json::from_str(&text).unwrap()
}

#[test]
fn preserves_bytes_choices_newlines_and_latest_recommendations() {
    let tmp = stage();
    let dir = tmp.path().join("frico-proton-stage");
    let original = config(
        r#"// "CompatToolMapping" { }
"sensitive\"key" "custom-value" "repeat" "1" "repeat" "2"
"compatTOOLmapping"{
"0" {"name" "my-default"}
"20" {"name" "my-tool" "priority" "1"}
"21" "opaque"
}"#,
    )
    .replace('\n', "\r\n");
    let old = ["0", "20", "21", "22", "23", "1234567", "4294967295"]
        .map(|id| log(id, EXP))
        .concat();
    let new = [
        log("22", "other"),
        log("23", "proton-experimental"),
        log("1234567", EXP),
    ]
    .concat();
    for (name, value) in [("secret.vdf", &original), ("old", &old), ("new", &new)] {
        fs::write(dir.join(name), value).unwrap();
    }
    let report = run(&dir, "secret.vdf", &["old", "new"], "result", true);
    assert_eq!(report["added"], 1);
    assert_eq!(report["already_mapped"], 2);
    assert_eq!(report["recommended_apps"], 5);
    assert_eq!(report["staged_only"], true);
    assert_eq!(report["max_logs"], 4);
    let result = fs::read_to_string(dir.join("result")).unwrap();
    let insertion = "\r\n\t\t\t\t\t\"1234567\" { \"name\" \"proton-stable\" \"config\" \"\" \"priority\" \"250\" }\r\n";
    assert_eq!(result.matches(insertion).count(), 1);
    assert_eq!(result.replace(insertion, ""), original);
    assert_eq!(
        fs::metadata(dir.join("result"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        run(&dir, "result", &["old", "new"], "again", true)["added"],
        0
    );
    assert_eq!(fs::read_to_string(dir.join("again")).unwrap(), result);
    for (name, value) in [("secret.vdf", original), ("old", old), ("new", new)] {
        assert_eq!(fs::read_to_string(dir.join(name)).unwrap(), value);
    }
}

#[test]
fn creates_missing_block_only_for_eligible_apps_in_explicit_order() {
    let tmp = stage();
    let dir = tmp.path().join("frico-proton-stage");
    fs::write(dir.join("new"), log("1234567", "other")).unwrap();
    assert_eq!(
        run(&dir, "secret.vdf", &["old", "new"], "same", true)["added"],
        0
    );
    assert_eq!(fs::read_to_string(dir.join("same")).unwrap(), config(""));
    assert_eq!(
        run(&dir, "secret.vdf", &["new", "old"], "added", true)["added"],
        1
    );
    assert!(
        fs::read_to_string(dir.join("added"))
            .unwrap()
            .contains("\"CompatToolMapping\"")
    );
    assert_eq!(run(&dir, "added", &["old"], "next", true)["added"], 0);
}

#[test]
fn refuses_ambiguous_paths_and_malformed_config_even_without_candidates() {
    let tmp = stage();
    let dir = tmp.path().join("frico-proton-stage");
    for bad in [
        config(r#""CompatToolMapping"{}"COMPATTOOLMAPPING"{}"#),
        config(r#""CompatToolMapping" "scalar""#),
        config(r#""CompatToolMapping"{"20"{}"20"{}}"#),
        config(r#""CompatToolMapping"{"020"{}}"#),
        config(r#""CompatToolMapping"{"1\23"{}}"#),
        config(r#""unterminated"#),
        config(r#""bad" /* comment */ {}"#),
        config("").replace("\"STEAM\"", "\"Steam\"{}\"STEAM\""),
        config("").repeat(2),
        config(&format!("{}{}", "\"x\"{".repeat(65), "}".repeat(65))),
    ] {
        fs::write(dir.join("secret.vdf"), bad).unwrap();
        run(&dir, "secret.vdf", &["new"], "result", false);
        assert!(!dir.join("result").exists());
    }
}

#[test]
fn refuses_bad_newer_record_instead_of_using_stale_choice() {
    let tmp = stage();
    let dir = tmp.path().join("frico-proton-stage");
    for bad in [
        log("-1", EXP),
        log("012", EXP),
        log("4294967296", EXP),
        log("1234567", "other extra"),
        "Recording non-user mapping for 1234567".into(),
    ] {
        fs::write(dir.join("new"), bad).unwrap();
        run(&dir, "secret.vdf", &["old", "new"], "result", false);
        assert!(!dir.join("result").exists());
    }
}

#[test]
fn confines_files_rejects_aliases_and_never_clobbers() {
    let tmp = stage();
    let dir = tmp.path().join("frico-proton-stage");
    fs::write(dir.join("result"), "retained").unwrap();
    symlink("result", dir.join("alias")).unwrap();
    symlink(tmp.path(), tmp.path().join("shortcut")).unwrap();
    for name in [
        "result",
        "alias",
        "old",
        "secret.vdf",
        "../escape",
        "/absolute",
    ] {
        run(&dir, "secret.vdf", &["old"], name, false);
    }
    for logs in [
        &[][..],
        &["alias"],
        &["old", "old"],
        &["missing"],
        &["old", "new", "a", "b", "c"],
    ] {
        run(&dir, "secret.vdf", logs, "fresh", false);
    }
    run(
        &tmp.path().join("shortcut/frico-proton-stage"),
        "secret.vdf",
        &["old"],
        "fresh",
        false,
    );
    assert_eq!(fs::read_to_string(dir.join("result")).unwrap(), "retained");
    fs::hard_link(dir.join("old"), dir.join("second")).unwrap();
    run(&dir, "secret.vdf", &["old"], "fresh", false);
    fs::File::create(dir.join("big"))
        .unwrap()
        .set_len(8 * 1024 * 1024 + 1)
        .unwrap();
    run(&dir, "secret.vdf", &["big"], "fresh", false);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    run(&dir, "secret.vdf", &["new"], "fresh", false);
    assert!(!dir.join("fresh").exists());
    assert!(!tmp.path().join("escape").exists());
}

#[test]
fn text_report_omits_identifiers_and_does_not_use_home() {
    let tmp = stage();
    let dir = tmp.path().join("frico-proton-stage");
    let home = tmp.path().join("unused");
    let result = Command::new(env!("CARGO_BIN_EXE_frico-rs"))
        .env_clear()
        .env("HOME", &home)
        .args(["steam-proton-mapping", "--stage"])
        .arg(&dir)
        .args([
            "--config",
            "secret.vdf",
            "--log",
            "old",
            "--output",
            "fresh",
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("added: 1") && text.contains("Limits:"));
    assert!(
        !text.contains("secret")
            && !text.contains("1234567")
            && !text.contains("frico-proton-stage")
    );
    assert!(!home.exists());
}

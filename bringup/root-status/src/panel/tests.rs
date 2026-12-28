// SPDX-License-Identifier: MIT
use super::*;

const BOOT: &str = "aabbccddeeff00112233445566778899";
const PREP: &str = "panel 0 power mode 0x1c (0)";
const WAKE: &str = "wake: panel 1 errors 0x00 mode 0x1c signal 0x80 diag 0x00 dsc 0x01 (1)";

fn record(message: &str) -> String {
    format!(
        "__MONOTONIC_TIMESTAMP=150\n_BOOT_ID={BOOT}\n_TRANSPORT=kernel\nSYSLOG_FACILITY=0\n\
         PRIORITY=6\n_KERNEL_SUBSYSTEM=mipi-dsi\n_KERNEL_DEVICE={DEVICE}\n\
         _SOURCE_MONOTONIC_TIMESTAMP=120\n_SOURCE_BOOTTIME_TIMESTAMP=120\nMESSAGE={PREFIX}{message}\n\n"
    )
}

fn parse(text: &str) -> Option<String> {
    history(text.as_bytes(), BOOT, 200)
}

#[test]
fn distinct_callbacks_and_partial_readback() {
    let prep = record(PREP);
    let failed = record("panel 1 power mode 0x00 (-110)");
    let wake = record(WAKE);
    assert_eq!(parse("").unwrap(), "empty ? ? ? ?");
    assert_eq!(parse(&failed).unwrap(), "tail ? 120/150/error ? ?");
    assert_eq!(
        parse(&format!("{prep}{failed}{wake}")).unwrap(),
        "tail 120/150/read 120/150/error ? 120/150/read"
    );
    assert_eq!(
        parse(&wake.replace("panel 1", "panel 0").replace("(1)", "(0)")).unwrap(),
        "tail ? ? 120/150/short ?"
    );
    assert_eq!(
        parse(&prep.repeat(128)).unwrap(),
        "limited 120/150/read ? ? ?"
    );
    assert!(parse(&prep.repeat(129)).is_none());
    assert_eq!(
        parse(&(prep.clone() + &prep.replace("120", "145"))).unwrap(),
        "tail 145/150/read ? ? ?"
    );
}

#[test]
fn reject_untrusted_ambiguous_and_impossible_records() {
    let prep = record(PREP);
    for (from, to) in [
        ("kernel", "stdout"),
        ("FACILITY=0", "FACILITY=1"),
        ("PRIORITY=6", "PRIORITY=7"),
        ("ae94000", "ae96000"),
        (DEVICE, "+mipi-dsi:ae94000.dsi.1"),
        ("SUBSYSTEM=mipi-dsi", "SUBSYSTEM=platform"),
        ("panel-pico4-", "other-"),
        ("panel 0", "panel 2"),
        ("(0)", "(1)"),
        ("(0)", "(0) trailing"),
        ("0x1c", "0xgg"),
        ("0x1c", "0x1"),
        ("120", "151"),
        ("150", "201"),
        ("120", "0"),
        ("120", "18446744073709551616"),
        ("120", "0120"),
        ("BOOTTIME_TIMESTAMP=120", "BOOTTIME_TIMESTAMP=119"),
        ("_SOURCE_MONOTONIC_TIMESTAMP", "SOURCE_MONOTONIC_TIMESTAMP"),
        ("_KERNEL_DEVICE=", "DEVICE="),
        ("MESSAGE=", "MESSAGE\n"),
        ("MESSAGE=", "MESSAGE=other\nMESSAGE="),
        ("_TRANSPORT=", "_TRANSPORT=kernel\n_TRANSPORT="),
        (BOOT, "aabbccddeeff00112233445566778898"),
        ("\n\n", "\n"),
    ] {
        assert!(parse(&prep.replace(from, to)).is_none(), "{from} -> {to}");
    }
    assert!(parse(&(prep.clone() + &prep.replace("120", "119"))).is_none());
    assert!(parse(&record(&WAKE.replace("diag", "mode"))).is_none());
}

#[test]
fn bounded_dsi_sample_survives_query_failure_and_ambiguity() {
    use std::{fs, os::unix::fs::symlink};
    let drm = std::env::temp_dir().join(format!("frico-sharp-{}", std::process::id()));
    fs::create_dir(&drm).unwrap();
    fs::create_dir_all(drm.join("card3/device")).unwrap();
    symlink("../../msm_dpu", drm.join("card3/device/driver")).unwrap();
    fs::create_dir(drm.join("card3-DSI-1")).unwrap();
    fs::write(drm.join("card3-DSI-1/enabled"), "disabled\n").unwrap();
    let probe = |data, bounds: [u64; 2]| {
        let mut times = bounds.into_iter();
        sample(&drm, Some(BOOT), data, || times.next())
    };
    let row = record(PREP);
    let data = Some(row.as_bytes());
    assert_eq!(probe(None, [90, 98]), "90 98 0 unavailable ? ? ? ?");
    assert_eq!(probe(data, [200, 204]), "200 204 0 tail 120/150/read ? ? ?");
    assert_eq!(probe(data, [204, 200]), "? ? 0 unavailable ? ? ? ?");
    fs::create_dir(drm.join("card3-DSI-2")).unwrap();
    assert_eq!(probe(data, [210, 214]), "210 214 ? tail 120/150/read ? ? ?");
    fs::remove_dir_all(drm).unwrap();
}

#[test]
fn isolated_journal_export() {
    // No ambient journal access. Only an explicit synthetic fixture file.
    let Some(file) = std::env::var_os("FRICO_TEST_PANEL_JOURNAL") else {
        return;
    };
    let mut cmd = std::process::Command::new("/usr/bin/journalctl");
    let out = cmd
        .arg("--file")
        .arg(file)
        .args(SELECT)
        .arg(format!("_BOOT_ID={BOOT}"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        history(&out.stdout, BOOT, 200).unwrap(),
        "tail 120/150/read ? ? 120/150/read"
    );
}

// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixListener;

#[test]
fn worn_age_across_wall_clock_steps() {
    use std::time::{Duration, UNIX_EPOCH};
    let written = UNIX_EPOCH + Duration::from_secs(1000);
    let at = |seconds| written + Duration::from_secs(seconds);
    assert_eq!(worn_age(written, at(233), Some(281)), Some(233));
    assert_eq!(worn_age(written, at(26_633_445), Some(311)), None);
    assert_eq!(worn_age(written, UNIX_EPOCH, Some(311)), None);
    assert_eq!(worn_age(written, at(233), None), None);
    assert_eq!(worn_age(written, at(311), Some(311)), Some(311));
    assert_eq!(worn_age(at(26_633_445), at(26_633_446), Some(312)), Some(1));
}

#[test]
fn previous_abort_and_later_vulkan_error() {
    let log = |time: &str, text: &str| {
        json!({"_TRANSPORT":"stdout","_SYSTEMD_USER_UNIT":UNITS[0],"MESSAGE":text.as_bytes(),"__MONOTONIC_TIMESTAMP":time}).to_string()
    };
    let rows = [
        log("10","Xwayland exited"),
        log("11","\x1b[31mprivate: X11 I/O error! This is fatal. Aborting..."),
        json!({"_TRANSPORT":"journal","_COMM":"systemd","USER_UNIT":UNITS[0],"MESSAGE":"gamescope-session.service: Main process exited, code=dumped, status=6/ABRT","__MONOTONIC_TIMESTAMP":"12"}).to_string(),
        log("20","X11 I/O error while shutting down, exiting."),
        log("21","m_device->vk.EndCommandBuffer(m_cmdBuffer) failed! (VkResult: -4)"),
    ];
    let report = history(rows.join("\n").as_bytes()).unwrap();
    assert!(report.ends_with(" 12 11 10 30 21 -4"));
    assert!(!report.contains("private"));
    assert_eq!(
        history(rows[3].as_bytes())
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap(),
        format!("{}1{}", "?".repeat(31), "?".repeat(6))
    );
    for invalid in [
        rows[1].replace(UNITS[0], "other.service"),
        rows[1].replace("stdout", "journal"),
        log("3", "private\nSteamVR runtime version mismatch!"),
    ] {
        assert!(history(invalid.as_bytes()).unwrap().starts_with("empty "));
    }
    assert!(history(b"broken").is_none());
}

#[test]
fn crash_class_and_changed_invocation() {
    let row=json!({"COREDUMP_USER_UNIT":UNITS[0],"COREDUMP_UID":"1000","COREDUMP_EXE":"/usr/bin/gamescope","COREDUMP_PID":"77","COREDUMP_SIGNAL":"6","__MONOTONIC_TIMESTAMP":"124"}).to_string();
    assert_eq!(crashes(row.as_bytes()).unwrap(), "77/6/124 ?/?/?");
    assert_eq!(
        crashes(row.replace("/usr/bin", "/private").as_bytes()).unwrap(),
        "?/?/? ?/?/?"
    );
    assert!(details("Names=gamescope-session.service\nMainPID=81\nNRestarts=2\nExecMainCode=0\nExecMainStartTimestampMonotonic=200").starts_with("81/2/0/200/? "));
}

#[test]
fn synthetic_panel_station_and_memory() {
    let root = std::env::temp_dir().join(format!("frico-display-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let uid = root.metadata().unwrap().uid();
    let dsi = root.join("drm/card7-DSI-1");
    fs::create_dir_all(&dsi).unwrap();
    fs::create_dir_all(root.join("drm/card7/device")).unwrap();
    symlink("msm_dpu", root.join("drm/card7/device/driver")).unwrap();
    fs::write(dsi.join("status"), "connected\n").unwrap();
    fs::write(dsi.join("enabled"), "disabled\n").unwrap();
    fs::write(dsi.join("modes"), "4320x2160\n").unwrap();
    fs::create_dir_all(root.join("backlight/pico4-panel")).unwrap();
    fs::write(root.join("backlight/pico4-panel/bl_power"), "4").unwrap();
    fs::write(root.join("pico4-worn"), "0\n").unwrap();
    let station = root.join("pico4-station");
    let _listener = UnixListener::bind(&station).unwrap();
    fs::set_permissions(&station, fs::Permissions::from_mode(0o600)).unwrap();
    let p = root.join("123");
    fs::create_dir(&p).unwrap();
    fs::write(p.join("comm"), "vrserver\n").unwrap();
    fs::write(p.join("stat"), "123 (vrserver) S ").unwrap();
    fs::write(p.join("maps"), "private/driver_monado.so\n").unwrap();
    let report = snapshot_at(&root, &root, &root, uid, Some(true));
    assert!(report.starts_with("101101011 4 "), "{report}");
    let marker = root.join("pico4-worn");
    File::open(&marker)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH)
        .unwrap();
    assert_eq!(worn(&marker, uid), Some(('0', "?".into())));
    assert_eq!(
        memory(
            "SwapFree: 5 kB\nMemAvailable: 42 kB\nSwapTotal: 10 kB",
            "oom_kill 2\n"
        ),
        "42 10 5 2"
    );
    fs::remove_dir_all(root).unwrap();
}

// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;
use std::{fs, os::unix::fs::MetadataExt};

const NOW: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OLD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn visible(id: &str) -> Vec<u8> {
    format!("{}\n", json!({"_BOOT_ID": id})).into_bytes()
}

#[test]
fn query_keeps_callers_group_and_timeout() {
    let stat = run(
        &[
            "/usr/bin/timeout",
            "-k",
            "1",
            "4",
            "/usr/bin/prlimit",
            "--as=268435456",
            "--",
            "/usr/bin/cat",
            "/proc/self/stat",
        ],
        4096,
    )
    .unwrap();
    let text = std::str::from_utf8(&stat).unwrap();
    let group = text.split_whitespace().nth(4).unwrap();
    // SAFETY: getpgrp takes no arguments and only reads our process group.
    assert_eq!(group, unsafe { libc::getpgrp() }.to_string());
    assert!(
        run(
            &["/usr/bin/timeout", "-k", "1", "0.1", "/usr/bin/sleep", "2"],
            32
        )
        .is_none()
    );
}

#[test]
fn denial_is_distinct_from_empty_or_partial() {
    assert!(report(&|_, _| None, NOW, false).contains("unavailable"));
    let only_current = |args: &[&str], _| args.contains(&"--boot=0").then(|| visible(NOW));
    assert!(report(&only_current, NOW, true).contains("no distinct"));
    assert!(report(&only_current, NOW, false).contains("atomupd: unavailable"));
    assert!(report(&|_, _| Some(visible(NOW)), NOW, true).contains("no distinct"));
    let empty = report(
        &|args, size| only_current(args, size).or(Some(vec![])),
        NOW,
        false,
    );
    assert!(empty.contains("atomupd: no usable data"));
    assert!(empty.contains("SIGXCPU: no data"));
    assert!(volume::current(&|_, _| None).matches("unavailable").count() == 2);
}

#[test]
fn status_only_reports_boot_state_even_with_partial_configuration() {
    for previous in [false, true] {
        let boot = if previous { OLD } else { NOW };
        let row = |message: &str| {
            json!({"_BOOT_ID":boot,"_UID":"0","_SYSTEMD_UNIT":"rauc.service",
            "_TRANSPORT":"stdout","MESSAGE":message})
        };
        let status = row("Failed to determine slot states: Did not find booted slot (matching '')");
        let mut config = row("configuration\ncontinued");
        config["_TRANSPORT"] = json!("journal");
        let output = report(
            &|args, _| {
                if args.contains(&"--boot=0") {
                    Some(visible(NOW))
                } else if args.contains(&"--boot=-1") {
                    Some(visible(OLD))
                } else if args.contains(&"--lines=128") {
                    Some(format!("{status}\n{config}\n").into_bytes())
                } else {
                    Some(vec![])
                }
            },
            NOW,
            previous,
        );
        assert!(
            output
                .lines()
                .any(|line| line == "RAUC: boot-state-error (partial)")
        );
        assert!(output.contains("atomupd: no usable data (partial)"));
    }
}

#[test]
fn previous_pins_both_queries_and_preserves_retries() {
    let atom = |message| {
        json!({"_BOOT_ID":OLD,"_UID":"0","_SYSTEMD_UNIT":"atomupd.service",
        "_TRANSPORT":"stdout","MESSAGE":message})
    };
    let fail = atom("WARNING:client.py:7: Unable to get JSON from server: private");
    let retry = atom("DEBUG:client.py:9: Installing the bundle");
    let installed = json!({"_BOOT_ID":OLD,"_UID":"0","_SYSTEMD_UNIT":"rauc.service",
        "_TRANSPORT":"journal","MESSAGE":"private","MESSAGE_ID":"0163db5468ac4237b090d28490c301ed"});
    let stale = installed.to_string().replace(OLD, NOW).replace(
        "0163db5468ac4237b090d28490c301ed",
        "c48141f7fd49443aafff862b4809168f",
    );
    let core = json!({"_BOOT_ID":OLD,"MESSAGE_ID":"fc2e22bc6ee647b6b90729ab34a250b1",
        "_TRANSPORT":"journal","_SYSTEMD_UNIT":"systemd-coredump@0-17-0.service",
        "_EXE":"/usr/lib/systemd/systemd-coredump","COREDUMP_USER_UNIT":"steamvr.service",
        "COREDUMP_UID":"1000","COREDUMP_SIGNAL":"24","COREDUMP_COMM":"vrcompositor",
        "COREDUMP_EXE":"/opt/steamvr/bin/linuxarm64/vrcompositor","__MONOTONIC_TIMESTAMP":"123"});
    let output = report(
        &|args, limit| {
            assert!(args.contains(&"--system"));
            if args.contains(&"--boot=0") {
                return Some(visible(NOW));
            }
            if args.contains(&"--boot=-1") {
                return Some(visible(OLD));
            }
            assert!(args.contains(&format!("_BOOT_ID={OLD}").as_str()));
            assert!(!args.contains(&"--boot"));
            if args.contains(&"--lines=128") {
                assert_eq!(limit, 256 * 1024);
                Some(format!("{fail}\n{retry}\n{installed}\n{stale}\n").into_bytes())
            } else {
                assert_eq!(limit, 64 * 1024);
                Some(format!("{core}\n").into_bytes())
            }
        },
        NOW,
        true,
    );
    assert!(output.contains("fetch-failed, installing (partial)"));
    assert!(output.contains("RAUC: installed (partial)"));
    assert!(output.contains("verified; report-us=123"));
    let mut undated = core.clone();
    undated
        .as_object_mut()
        .unwrap()
        .remove("__MONOTONIC_TIMESTAMP");
    assert_eq!(
        crash(format!("{undated}\n").as_bytes(), OLD).as_deref(),
        Some("verified; report-us=unknown CPU-seconds=absent RT-us=absent (soft/hard)")
    );
    for forbidden in ["private", OLD, NOW, "bootstrap", "sink", "VOLUME_HANDLER"] {
        assert!(!output.contains(forbidden));
    }
    assert!(crash(format!("{core}\n").as_bytes(), NOW).is_none());
    let capped = format!("{core}\n").repeat(8);
    assert!(
        crash(capped.as_bytes(), OLD)
            .unwrap()
            .contains("partial: capped")
    );
}

#[test]
fn history_is_unattributed_and_never_follows_rotation() {
    let dir = std::env::temp_dir().join(format!("setup-history-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let home = || File::open(&dir);
    let uid = home().unwrap().metadata().unwrap().uid();
    let logs = dir.join("steamos/.local/share/Steam/logs");
    fs::create_dir_all(&logs).unwrap();
    let path = logs.join("bootstrap_log.txt");
    let old = logs.join("bootstrap_log.previous.txt");
    fs::write(&old, "[2010-01-01 00:00:00] Download complete.\n").unwrap();
    assert_eq!(history(&home, uid).unwrap(), "absent");
    let rows = format!(
        "{}\n[2000-01-01 00:00:00] Failed to load manifest\n[1999-01-01 00:00:00] Update complete, launching Steam private\n",
        "x".repeat(65536)
    );
    fs::write(&path, rows).unwrap();
    assert_eq!(
        history(&home, uid).unwrap(),
        "updated, manifest-failed (partial)"
    );
    let calls = std::cell::Cell::new(false);
    let rotating = || {
        if calls.replace(true) {
            fs::rename(&old, &path)?;
        }
        home()
    };
    assert!(history(&rotating, uid).unwrap().contains("changed"));
    assert!(history(&home, uid + 1).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_an_active_pipewire_service_allows_wpctl() {
    for state in [
        None,
        Some("inactive\n"),
        Some("unknown\n"),
        Some("activating\n"),
        Some("active\n"),
    ] {
        let called = std::cell::Cell::new(false);
        let result = volume::current(&|args, _| {
            if args.contains(&"steam.service") {
                return Some(b"0\n".to_vec());
            }
            if args.contains(&"/usr/bin/wpctl") {
                called.set(true);
                return Some(b"Volume: 0.50\n".to_vec());
            }
            assert!(args.ends_with(&[
                "show",
                "pipewire.service",
                "--property=ActiveState",
                "--value"
            ]));
            state.map(|s| s.as_bytes().to_vec())
        });
        assert_eq!(called.get(), state == Some("active\n"));
        assert_eq!(result.ends_with("sink: unavailable"), !called.get());
    }
}

#[test]
fn volume_is_strict_and_output_is_bounded() {
    use volume::{handler, mixer};
    assert_eq!(
        handler(b"SECRET=private\0STEAM_ENABLE_VOLUME_HANDLER=1\0"),
        Some("1")
    );
    assert_eq!(handler(b"STEAM_ENABLE_VOLUME_HANDLER=0\0"), Some("0"));
    assert_eq!(handler(b"A=private\0"), Some("unset"));
    assert_eq!(
        handler(b"STEAM_ENABLE_VOLUME_HANDLER=private\0"),
        Some("other")
    );
    assert_eq!(
        handler(b"STEAM_ENABLE_VOLUME_HANDLER=1\0STEAM_ENABLE_VOLUME_HANDLER=0\0"),
        None
    );
    assert_eq!(handler(b"STEAM_ENABLE_VOLUME_HANDLER=1"), None);
    assert_eq!(mixer(b"Volume: 0.55 [MUTED]\n").unwrap(), "0.55 muted=true");
    assert_eq!(mixer(b"Volume: 1.20\n").unwrap(), "1.20 muted=false");
    assert!(mixer(b"Volume: 0.00\nprivate\n").is_none());
    assert!(mixer(b"Volume: NaN\n").is_none());
    assert!(bounded(&b"1234"[..], 3).is_none());
    assert_eq!(bounded(&b"123"[..], 3).unwrap(), b"123");
}

#[test]
fn current_fits_controls_even_with_all_markers_and_full_limits() {
    let all = |names: &[&str]| {
        markers(
            update::Feed {
                bits: u8::MAX,
                partial: true,
                seen: true,
            },
            names,
        )
    };
    let n = u64::MAX;
    let manager = manager::longest();
    let text = format!(
        "Boot: current\nSystem journal: limited to visible retained tails\natomupd: {}\nRAUC: {}\n\
         vrcompositor SIGXCPU: verified; report-us={n} CPU-seconds={n}/{n} RT-us={n}/{n} (soft/hard)\n\
         Steam bootstrap history (boot unknown): appeared during read (partial): {}\n\
         Current steam.service MainPID STEAM_ENABLE_VOLUME_HANDLER: unavailable\n\
         Current default sink: 999.99 muted=false\n{manager}\n\
         Current fan: failsafe duty=100 target=100 rpm=unknown sensors=14 peak=unknown\n",
        all(ATOM),
        all(RAUC),
        all(STEAM)
    );
    assert!(text.is_ascii() && text.len() <= 2048);
}

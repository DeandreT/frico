// SPDX-License-Identifier: MIT
use super::*;
use serde_json::json;
use std::os::unix::fs::symlink;

const IPC: &str = "VR_Init error, exiting: Shared IPC Compositor Invalid Connect Response (307)";

#[test]
fn packaged_steam_health_attempts_are_service_only() {
    let missing = "Failed to find .install-complete sentinel file, repairing...";
    let backup = "Backing up precious Steam files to /synthetic/private...";
    let reset = "Attempting to reset unpacked '/synthetic/Steam'";
    let failed =
        "Failed to reset unpacked installation '/synthetic/Steam'! This is a huge problem!";
    let row = |ms: u32, message: &str| {
        json!({"_SYSTEMD_USER_UNIT":"steam.service", "_TRANSPORT":"stdout",
               "__MONOTONIC_TIMESTAMP":(ms*1000).to_string(),"MESSAGE":message})
        .to_string()
    };
    let vr = |ms, message: &str| row(ms, message).replace("steam.service", "steamvr.service");
    for (body, code) in [(missing, 5), (backup, 5), (reset, 6), (failed, 6)] {
        let record = row(10, body);
        // Adjacent identical events from distinct units must not coalesce.
        let both = format!("{record}\n{}", vr(11, body));
        assert_eq!(
            system::events(both.as_bytes(), false).unwrap(),
            format!("0-{code}-10/1-{code}-11")
        );
        for source in ["steam", "vrstartup", "vrserver", "vrcompositor"] {
            assert_eq!(logs::marker(source, body), None);
        }
        for wrong in [
            record.replace("steam.service", "gamescope-session.service"),
            record.replace("stdout", "journal"),
            vr(10, body).replace("stdout", "journal"),
        ] {
            assert_eq!(system::events(wrong.as_bytes(), false).unwrap(), "0");
        }
        for ident in ["vrstartup", "vrserver", "vrcompositor"] {
            let forwarded = json!({"_SYSTEMD_USER_UNIT":"steamvr-logs.service",
                "_TRANSPORT":"journal","SYSLOG_IDENTIFIER":ident,
                "__MONOTONIC_TIMESTAMP":"10000","MESSAGE":body});
            assert_eq!(
                system::events(forwarded.to_string().as_bytes(), false).unwrap(),
                "0"
            );
        }
    }
    assert_eq!(
        system::events(vr(12, IPC).as_bytes(), false).unwrap(),
        "1-1307-12"
    );
    let mixed = [
        json!({"_SYSTEMD_USER_UNIT":"steamvr-logs.service","_TRANSPORT":"journal",
            "SYSLOG_IDENTIFIER":"vrstartup","__MONOTONIC_TIMESTAMP":"366141000",
            "MESSAGE":IPC})
        .to_string(),
        row(372016, backup),
        row(372296, reset),
        vr(553085, backup),
        vr(553593, reset),
    ]
    .join("\n");
    assert_eq!(
        system::events(mixed.as_bytes(), false).unwrap(),
        "2-1307-366141/0-5-372016/0-6-372296"
    );
    assert_eq!(
        system::events(mixed.as_bytes(), true).unwrap(),
        "0-6-372296/1-5-553085/1-6-553593"
    );
    // Steam's broader text markers do not apply to the VR service.
    for body in [
        "Repairing Steam",
        "Unpacking Steam",
        "Extracting Steam",
        "XOpenDisplay failed",
    ] {
        assert_eq!(system::events(vr(10, body).as_bytes(), false).unwrap(), "0");
    }
    // A missing sentinel on first launch is sufficient to produce both
    // classes. A later reset failure is still only evidence of an attempt.
    let records = [
        row(10, missing),
        row(11, backup),
        row(12, reset),
        row(20, "XOpenDisplay failed"),
        row(27010, backup),
        row(27011, reset),
        row(27012, failed),
    ]
    .join("\n");
    assert_eq!(
        system::events(records.as_bytes(), false).unwrap(),
        "0-5-10/0-6-12/0-2-20"
    );
    assert_eq!(
        system::events(records.as_bytes(), true).unwrap(),
        "0-2-20/0-5-27010/0-6-27012"
    );
    for body in [
        "Failed to find .install-complete sentinel file",
        "Steam .install-complete sentinel file missing, repairing....",
        "Refusing to repair sideloaded steam",
        "Backing up precious Steam files to ...",
        "Attempting to reset unpacked ''",
        "Failed to reset overlay installation '/synthetic'! This is a huge problem!",
        "Failed to reset unpacked installation '/synthetic'",
        "Marking Steam installation as successful...",
        &format!("quoted: {reset}"),
        &format!("{reset} extra"),
        &format!("{backup}\n{failed}"),
    ] {
        assert_eq!(
            system::events(
                format!("{}\n{}", row(10, body), vr(11, body)).as_bytes(),
                false
            )
            .unwrap(),
            "0"
        );
    }
}

#[test]
fn queued_steam_repair_preserves_requester_and_preparation() {
    let request = "Frico: Steam repair requested";
    let unpack = "Frico: unpacking Steam repair";
    let notice = "Failed to find .install-complete sentinel file, requesting repair...";
    let complete = "Frico: Steam repair complete";
    let row = |unit: &str, ms: u32, body: &str| {
        json!({"_SYSTEMD_USER_UNIT":unit,"_TRANSPORT":"stdout",
               "__MONOTONIC_TIMESTAMP":(ms*1000).to_string(),"MESSAGE":body})
        .to_string()
    };
    let steam = "steam.service";
    let vr = "steamvr.service";
    let records = [
        row(vr, 10, request),
        row(steam, 11, notice),
        row(steam, 12, request),
        row(steam, 13, unpack),
        row(steam, 14, complete),
        row(vr, 15, IPC),
    ]
    .join("\n");
    assert_eq!(
        system::events(records.as_bytes(), false).unwrap(),
        "1-5-10/0-5-12/0-6-13"
    );
    assert_eq!(
        system::events(records.as_bytes(), true).unwrap(),
        "0-5-12/0-6-13/1-1307-15"
    );
    let absent =
        |record: String| assert_eq!(system::events(record.as_bytes(), false).unwrap(), "0");
    absent(row(vr, 1, unpack));
    for body in [request, unpack] {
        absent(row("gamescope-session.service", 1, body));
        for source in ["steam", "vrstartup", "vrserver", "vrcompositor"] {
            assert_eq!(logs::marker(source, body), None);
            absent(
                json!({"_SYSTEMD_USER_UNIT":"steamvr-logs.service","_TRANSPORT":"journal",
                "SYSLOG_IDENTIFIER":source,"__MONOTONIC_TIMESTAMP":"1000","MESSAGE":body})
                .to_string(),
            );
        }
        for unit in [steam, vr] {
            absent(row(unit, 1, body).replace("stdout", "journal"));
            for wrong in [
                format!(" {body}"),
                format!("{body} "),
                format!("{body}\n{complete}"),
                format!("/synthetic/{body}.log"),
                format!("{body} successfully"),
            ] {
                absent(row(unit, 1, &wrong));
            }
        }
    }
    for body in [
        notice,
        complete,
        "Frico: Unpacking Steam repair",
        "Frico: Steam repair request",
    ] {
        for unit in [steam, vr] {
            absent(row(unit, 1, body));
        }
    }
}

#[test]
fn previous_attempt_survives_rotation_without_path_escape() {
    let base = std::env::temp_dir().join(format!("frico-rotation-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let home = fs::File::open(&base).unwrap();
    let uid = home.metadata().unwrap().uid();
    let dir = base.join("steamos/.local/share/Steam/logs");
    fs::create_dir_all(&dir).unwrap();
    let read = |name| logs::file(&home, name, "vrstartup", uid);
    let name = "vrstartup.txt";
    let previous = "vrstartup.previous.txt";
    let path = dir.join(name);
    fs::write(
        &path,
        format!(
            "private prefix - {IPC}\n{}\nXOpenDisplay failed\n{IPC}\n",
            "x".repeat(145000)
        ),
    )
    .unwrap();
    assert!(read(name).unwrap().ends_with("/1/1307"));
    fs::rename(&path, dir.join(previous)).unwrap();
    fs::write(&path, "Startup Complete\n").unwrap();
    assert!(read(name).unwrap().ends_with("/0/14"));
    assert!(read(previous).unwrap().ends_with("/1/1307"));
    fs::remove_file(&path).unwrap();
    symlink(previous, &path).unwrap();
    assert!(read(name).is_none());
    fs::remove_file(&path).unwrap();
    fs::hard_link(dir.join(previous), &path).unwrap();
    assert!(read(name).is_none());
    fs::rename(&dir, base.join("elsewhere")).unwrap();
    symlink(base.join("elsewhere"), &dir).unwrap();
    assert!(read(name).is_none());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn fixed_sources_nonzero_surface_and_numeric_errors() {
    for code in [100, 105, 108, 307] {
        assert_eq!(
            logs::marker(
                "vrstartup",
                &format!("prefix VR_Init error, exiting: private ({code})")
            ),
            Some(1000 + code)
        );
    }
    for (body, code) in [
        ("Direct mode: enabled", 8),
        ("Direct mode surface: 0x123", 9),
        ("HMD swapchain mode:2 count:2", 10),
        ("No direct mode display!", 11),
        (
            "CHmdWindowVulkanWSI: Failed to create direct mode surface",
            12,
        ),
        ("failed to wait for present", 13),
        ("Startup Complete", 14),
        ("ASSERT", 15),
    ] {
        assert_eq!(
            logs::marker("vrcompositor", &format!("timestamp - {body}")),
            Some(code)
        );
    }
    for s in [
        "Direct mode surface: 0x0",
        "HMD swapchain mode:2 count:0",
        "private (307)",
        "VR_Init error, exiting: private (12345)",
    ] {
        assert_eq!(logs::marker("vrcompositor", s), None);
    }
    assert_eq!(logs::marker("steam", "XOpenDisplay failed"), Some(2));
    assert_eq!(logs::marker("steam", "glXChooseVisual failed"), Some(4));
    assert_eq!(logs::marker("steam", IPC), None);
}

#[test]
fn first_and_last_reports_keep_times_and_discard_private_text() {
    let row = |pid: &str, sig: &str, t: &str| {
        json!({"COREDUMP_USER_UNIT":"steam.service","COREDUMP_UID":"1000","COREDUMP_EXE":"/private/steam","COREDUMP_PID":pid,"COREDUMP_SIGNAL":sig,"__MONOTONIC_TIMESTAMP":t}).to_string()
    };
    let data = [
        row("50", "11", "12000000"),
        row("64", "7", "39000000"),
        row("90", "11", "66000000"),
    ]
    .join("\n");
    assert_eq!(
        system::cores(data.as_bytes()).unwrap(),
        "? ? ? 50-11-12000/90-11-66000 ?"
    );
    let event = |t: usize| {
        json!({"_SYSTEMD_USER_UNIT":"steamvr-logs.service","_TRANSPORT":"journal","SYSLOG_IDENTIFIER":"vrstartup","MESSAGE":IPC,"__MONOTONIC_TIMESTAMP":t.to_string()}).to_string()
    };
    let events = [event(1000000), event(28000000)].join("\n");
    assert_eq!(
        system::events(events.as_bytes(), false).unwrap(),
        "2-1307-1000"
    );
    assert_eq!(
        system::events(events.as_bytes(), true).unwrap(),
        "2-1307-28000"
    );
    assert_eq!(
        system::events(events.replace("steamvr-logs", "other").as_bytes(), true).unwrap(),
        "0"
    );
    assert!(system::events(b"invalid", true).is_none());
}

#[test]
fn gamescope_wayland_task_maps_native_client() {
    let root = std::env::temp_dir().join(format!("frico-wl-{}", std::process::id()));
    let dir = root.join("930");
    fs::create_dir_all(&dir).unwrap();
    let uid = dir.metadata().unwrap().uid();
    let task = |comm: &str, state: char| {
        fs::write(
            dir.join("stat"),
            format!("930 ({comm}) {state} {}900", "0 ".repeat(18)),
        )
        .unwrap();
    };
    task("gamescope-wl", 'S');
    symlink("/usr/bin/gamescope", dir.join("exe")).unwrap();
    let maps = dir.join("maps");
    let mapped = "1000-2000 r-xp 00000000 00:01 1 /opt/steamvr/bin/linuxarm64/vrclient.so\n";
    let live = || system::live(&root, uid).unwrap();
    assert_eq!(live(), "???"); // Missing maps.
    fs::create_dir(&maps).unwrap();
    assert_eq!(live(), "???"); // Read error even for root.
    fs::remove_dir(&maps).unwrap();
    fs::write(&maps, mapped.replace("linuxarm64", "linux64")).unwrap();
    assert_eq!(live(), "0??");
    fs::write(&maps, mapped).unwrap();
    assert_eq!(live(), "1??");
    fs::OpenOptions::new()
        .write(true)
        .open(&maps)
        .unwrap()
        .set_len((2 << 20) + 1)
        .unwrap();
    assert_eq!(live(), "???");
    fs::write(&maps, mapped).unwrap();
    assert_eq!(system::live(&root, uid ^ 1).unwrap(), "???");
    for state in ['Z', 'X'] {
        task("gamescope-wl", state);
        assert_eq!(live(), "???");
    }
    for comm in [
        "gamescope-xwm",
        "Xwayland",
        "vrcompositor",
        "x (gamescope) y",
    ] {
        task(comm, 'S');
        assert_eq!(live(), "???");
    }
    task("gamescope-wl", 'R');
    for exe in ["/usr/bin/Xwayland", "/other/gamescope"] {
        fs::remove_file(dir.join("exe")).unwrap();
        symlink(exe, dir.join("exe")).unwrap();
        assert_eq!(live(), "???");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn live_generations_and_exact_native_client() {
    let root = std::env::temp_dir().join(format!("frico-generations-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for (pid, comm, start) in [
        (33, "Xwayland", 1300),
        (24, "Xwayland", 1000),
        (23, "gamescope", 900),
    ] {
        let dir = root.join(pid.to_string());
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("stat"),
            format!("{pid} ({comm}) S {}{start}", "0 ".repeat(18)),
        )
        .unwrap();
        symlink(format!("/usr/bin/{comm}"), dir.join("exe")).unwrap();
    }
    let uid = root.metadata().unwrap().uid();
    let live = || system::live(&root, uid).unwrap();
    let mapped = "1000-2000 r-xp 00000000 00:01 1 /opt/steamvr/bin/linuxarm64/vrclient.so\n";
    let other = "1000-2000 r-xp 00000000 00:01 2 /usr/bin/gamescope\n";
    let maps = root.join("23/maps");
    fs::write(&maps, mapped).unwrap();
    let single = live();
    assert!(single.starts_with("1??/24-") && single.contains("/33-"));
    let unknown = format!("?{}", &single[1..]);
    fs::write(&maps, "").unwrap();
    let empty = live();

    let second = root.join("42");
    fs::create_dir(&second).unwrap();
    fs::write(
        second.join("stat"),
        format!("42 (gamescope-wl) R {}1400", "0 ".repeat(18)),
    )
    .unwrap();
    symlink("/usr/bin/gamescope", second.join("exe")).unwrap();
    // Swap mappings without depending on filesystem enumeration order.
    let pairs = [
        (mapped, other),
        (other, mapped),
        (mapped, mapped),
        ("", mapped),
        (mapped, ""),
    ];
    let ambiguous = pairs.map(|(a, b)| {
        fs::write(&maps, a).unwrap();
        fs::write(second.join("maps"), b).unwrap();
        live()
    });
    fs::remove_dir_all(root).unwrap();
    assert_eq!(empty, unknown);
    for (pair, result) in pairs.into_iter().zip(ambiguous) {
        assert_eq!(result, unknown, "{pair:?}");
    }
}

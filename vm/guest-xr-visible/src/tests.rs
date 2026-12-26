// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use std::{
    cell::Cell,
    env, fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{
    checksum, display, gamescope, init, isolation, monado,
    process::{self, Process},
    wire,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = env::temp_dir().join(format!(
            "guest-xr-visible-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn dir(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(args: &[&str]) -> Command {
    let bin = env::var_os("FRICO_VISIBLE_FIXTURE").expect("prebuilt inert lifecycle fixture");
    let mut cmd = if let Some(runner) = env::var_os("FRICO_VISIBLE_FIXTURE_RUNNER") {
        let mut c = Command::new(runner);
        c.arg(bin);
        c
    } else {
        Command::new(bin)
    };
    cmd.env_clear().args(args).stdin(Stdio::null());
    cmd
}

fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !path.is_file() {
        assert!(Instant::now() < deadline, "timed out waiting for {path:?}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn process_absent(pid: u32) {
    let path = PathBuf::from(format!("/proc/{pid}"));
    let deadline = Instant::now() + Duration::from_secs(2);
    while path.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(!path.exists(), "process {pid} still exists");
}

#[test]
fn wire_packet_encoding_and_bounds() {
    let scratch = Scratch::new("wire");
    let data_path = scratch.0.join("sample.bin");
    let payload: Vec<u8> = (0u8..200).collect();
    fs::write(&data_path, &payload).unwrap();

    let mut out = Vec::new();
    wire::emit_packet(&mut out, "BASELINE", &data_path, 280_000).unwrap();
    let text = std::str::from_utf8(&out).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines[0].starts_with(&format!(
        "FRICO_VISIBLE_BASELINE {} {}",
        payload.len(),
        wire::sha256_hex(&payload)
    )));
    assert_eq!(*lines.last().unwrap(), "FRICO_VISIBLE_END");
    let body = &lines[1..lines.len() - 1];
    assert!(!body.is_empty());
    assert!(body[..body.len() - 1].iter().all(|l| l.len() == 76));
    assert!(
        body.iter()
            .all(|l| !l.is_empty() && l.len() <= 76 && l.len() % 4 == 0)
    );

    // Reject empty, oversize, and symlink inputs.
    let empty = scratch.0.join("empty.bin");
    fs::write(&empty, b"").unwrap();
    assert!(wire::emit_packet(&mut Vec::new(), "BASELINE", &empty, 280_000).is_err());
    assert!(wire::emit_packet(&mut Vec::new(), "BASELINE", &data_path, 100).is_err());
    let link = scratch.0.join("link.bin");
    symlink(&data_path, &link).unwrap();
    assert!(wire::emit_packet(&mut Vec::new(), "BASELINE", &link, 280_000).is_err());

    // PNG IEND check rejects truncated or trailing-garbage PNGs.
    let good_png = scratch.0.join("good.png");
    let mut png_bytes = vec![0x89, b'P', b'N', b'G', 0, 0, 0, 0];
    png_bytes.extend_from_slice(&wire::PNG_IEND_TAIL);
    fs::write(&good_png, &png_bytes).unwrap();
    assert!(wire::is_complete_png(&good_png, 280_000));
    assert!(!wire::is_complete_png(&good_png, png_bytes.len() - 1));
    let bad_png = scratch.0.join("bad.png");
    png_bytes.push(0);
    fs::write(&bad_png, &png_bytes).unwrap();
    assert!(!wire::is_complete_png(&bad_png, 280_000));
}

#[test]
fn continued_submission_checks_after_final_poll_and_rejects_stalled_or_dead() {
    let scratch = Scratch::new("continued");
    let count_path = scratch.0.join("count");

    // Reaches 64 (> complete=63 and >= before+3=46) ONLY after the 25th sleep.
    wire::atomic_write(&count_path, b"63\n").unwrap();
    let sleeps = Cell::new(0usize);
    let got = wire::continued_submission(
        || true,
        43,
        63,
        &count_path,
        wire::CONTINUED_POLLS,
        Duration::ZERO,
        |_| {
            let n = sleeps.get() + 1;
            sleeps.set(n);
            if n == 25 {
                wire::atomic_write(&count_path, b"64\n").unwrap();
            }
        },
    );
    assert_eq!(got, Some(64));
    assert_eq!(sleeps.get(), 25);

    // Stalled at 63 fails.
    wire::atomic_write(&count_path, b"63\n").unwrap();
    assert_eq!(
        wire::continued_submission(|| true, 43, 63, &count_path, 25, Duration::ZERO, |_| {}),
        None
    );

    // Must also satisfy >= before + 3 (e.g. before=43, complete=43, count=45 fails; 46 passes).
    wire::atomic_write(&count_path, b"45\n").unwrap();
    assert_eq!(
        wire::continued_submission(|| true, 43, 43, &count_path, 3, Duration::ZERO, |_| {}),
        None
    );
    wire::atomic_write(&count_path, b"46\n").unwrap();
    assert_eq!(
        wire::continued_submission(|| true, 43, 43, &count_path, 3, Duration::ZERO, |_| {}),
        Some(46)
    );

    // Dead worker immediately fails even if count advanced.
    assert_eq!(
        wire::continued_submission(|| false, 43, 63, &count_path, 3, Duration::ZERO, |_| {}),
        None
    );
}

#[test]
fn display_checksum_and_isolation_predicates() {
    for good in [":0", ":1", ":9", ":10", ":99"] {
        assert!(wire::is_valid_display(good), "expected valid: {good}");
    }
    for bad in ["", "0", ":", ":100", ":a", ":0.0", ":-1", " :0"] {
        assert!(!wire::is_valid_display(bad), "expected invalid: {bad}");
    }

    let scratch = Scratch::new("isolation");
    let root = scratch.dir("root");
    let bin_dir = root.join("usr/bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let payload = b"pinned-guest-binary";
    fs::write(bin_dir.join("demo"), payload).unwrap();
    let digest = wire::sha256_hex(payload);
    let manifest = scratch.0.join("check.sha256");
    fs::write(&manifest, format!("{digest}  /usr/bin/demo\n")).unwrap();
    assert_eq!(
        checksum::verify_manifest_under(&manifest, &root).unwrap(),
        1
    );

    // Tampered file, symlink target, duplicate entry, and traversal path all fail.
    fs::write(bin_dir.join("demo"), b"tampered").unwrap();
    assert!(checksum::verify_manifest_under(&manifest, &root).is_err());
    fs::write(bin_dir.join("demo"), payload).unwrap();
    symlink(bin_dir.join("demo"), bin_dir.join("alias")).unwrap();
    let bad_link = scratch.0.join("link.sha256");
    fs::write(&bad_link, format!("{digest}  /usr/bin/alias\n")).unwrap();
    assert!(checksum::verify_manifest_under(&bad_link, &root).is_err());
    let dup = scratch.0.join("dup.sha256");
    fs::write(
        &dup,
        format!("{digest}  /usr/bin/demo\n{digest}  /usr/bin/demo\n"),
    )
    .unwrap();
    assert!(checksum::verify_manifest_under(&dup, &root).is_err());
    let esc = scratch.0.join("esc.sha256");
    fs::write(&esc, format!("{digest}  /usr/bin/../bin/demo\n")).unwrap();
    assert!(checksum::verify_manifest_under(&esc, &root).is_err());

    // Swap header-only vs active swap.
    let swaps = scratch.0.join("swaps");
    fs::write(&swaps, "Filename\tType\tSize\tUsed\tPriority\n").unwrap();
    assert!(isolation::check_swaps_empty(&swaps));
    fs::write(
        &swaps,
        "Filename\tType\tSize\tUsed\tPriority\n/dev/zram0 partition 1024 0 5\n",
    )
    .unwrap();
    assert!(!isolation::check_swaps_empty(&swaps));

    // Unprivileged status parsing.
    let ok_status = "Uid:\t12345\t12345\t12345\t12345\nGid:\t992\t992\t992\t992\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n";
    assert!(isolation::parse_unprivileged_status(ok_status, 12345, 992));
    assert!(!isolation::parse_unprivileged_status(
        &ok_status.replace("0000000000000000", "0000000000000001"),
        12345,
        992
    ));
    assert!(!isolation::parse_unprivileged_status(ok_status, 12345, 991));

    // Exact mapped path check refuses forged path prefixes.
    let maps = "7f00-7f01 r-xp 0000 00:01 12 /opt/lvp/libvulkan_lvp.so\n7f01-7f02 r-xp 0000 00:01 13 /usr/lib/libvulkan.so.1.4.328\n";
    assert!(isolation::maps_text_contains_all(
        maps,
        &["/opt/lvp/libvulkan_lvp.so", "/usr/lib/libvulkan.so.1.4.328"]
    ));
    let forged = "7f00-7f01 r-xp 0000 00:01 12 /tmp/fake/opt/lvp/libvulkan_lvp.so\n";
    assert!(!isolation::maps_text_contains_all(
        forged,
        &["/opt/lvp/libvulkan_lvp.so"]
    ));

    // Fake proc lingering process detector.
    let fake_proc = scratch.dir("proc");
    fs::create_dir(fake_proc.join("42")).unwrap();
    fs::write(fake_proc.join("42/comm"), b"init\n").unwrap();
    assert!(!isolation::has_lingering_guest_process(&fake_proc).unwrap());
    fs::create_dir(fake_proc.join("99")).unwrap();
    fs::write(fake_proc.join("99/comm"), b"Xwayland\n").unwrap();
    assert!(isolation::has_lingering_guest_process(&fake_proc).unwrap());
}

#[test]
fn netlink_parser_detects_active_links_configured_ips_and_errors() {
    fn nl_msg(msg_type: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = (16 + payload.len()) as u32;
        let mut buf = Vec::new();
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(payload);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
        buf
    }

    // Link DOWN + NLMSG_DONE -> Done(false)
    let mut down_link = [0u8; 16];
    down_link[8..12].copy_from_slice(&0u32.to_ne_bytes());
    let mut dgram = nl_msg(16, 1, &down_link);
    dgram.extend(nl_msg(3, 1, &[0; 4]));
    assert_eq!(
        isolation::inspect_netlink_datagram(&dgram, 1, false),
        isolation::NetlinkParseOutcome::Done(false)
    );

    // Link UP -> Done(true)
    let mut up_link = [0u8; 16];
    up_link[8..12].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
    let mut dgram_up = nl_msg(16, 1, &up_link);
    dgram_up.extend(nl_msg(3, 1, &[0; 4]));
    assert_eq!(
        isolation::inspect_netlink_datagram(&dgram_up, 1, false),
        isolation::NetlinkParseOutcome::Done(true)
    );

    // IPv4 / IPv6 configured -> Done(true); empty addr list -> Done(false)
    for fam in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        let mut addr = [0u8; 8];
        addr[0] = fam;
        let mut d = nl_msg(20, 2, &addr);
        d.extend(nl_msg(3, 2, &[0; 4]));
        assert_eq!(
            isolation::inspect_netlink_datagram(&d, 2, true),
            isolation::NetlinkParseOutcome::Done(true)
        );
    }
    let done_only = nl_msg(3, 2, &[0; 4]);
    assert_eq!(
        isolation::inspect_netlink_datagram(&done_only, 2, true),
        isolation::NetlinkParseOutcome::Done(false)
    );

    // Non-zero NLMSG_ERROR -> Error; truncated -> Error
    let err_msg = nl_msg(2, 1, &(-libc::EPERM).to_ne_bytes());
    assert_eq!(
        isolation::inspect_netlink_datagram(&err_msg, 1, false),
        isolation::NetlinkParseOutcome::Error
    );
    assert_eq!(
        isolation::inspect_netlink_datagram(&[1, 2, 3], 1, false),
        isolation::NetlinkParseOutcome::Error
    );
}

// Keep process-spawning & subreaper lifecycle tests in one serial test so
// `waitpid(-1)` subreaper reaping never contends with parallel tests.
#[test]
fn synthetic_process_lifecycles_and_serial_parity() {
    process::enable_subreaper().unwrap();
    process::handle_signals().unwrap();
    let scratch = Scratch::new("lifecycles");

    // 1. reap_gamescope exact status semantics (matching legacy shell test matrix).
    for (mode, arg, expect_status, expect_accepted, expect_forced) in [
        ("exit-code", "0", 0, true, false),
        ("sleep-term", "", 143, true, false),
        ("exit-code", "1", 1, false, false),
        ("exit-code", "137", 137, false, false),
        ("exit-code", "139", 139, false, false),
        ("exit-code", "143", 143, false, false),
        ("ignore-term", "", 137, false, true),
    ] {
        let mut cmd = if arg.is_empty() {
            fixture(&[mode])
        } else {
            fixture(&[mode, arg])
        };
        if mode == "ignore-term" {
            let ready = scratch.0.join("ignore-ready");
            let _ = fs::remove_file(&ready);
            cmd.arg(&ready);
            let mut proc = Process::spawn(&mut cmd).unwrap();
            wait_for_file(&ready, Duration::from_secs(5));
            let mut out = Vec::new();
            let reaped =
                wire::reap_gamescope(&mut proc, Duration::from_millis(200), &mut out).unwrap();
            assert_eq!(reaped.status, expect_status);
            assert_eq!(reaped.accepted, expect_accepted);
            assert_eq!(reaped.forced_kill, expect_forced);
            assert!(
                String::from_utf8_lossy(&out).contains("FRICO_VISIBLE_ERROR=gamescope_forced_kill")
            );
        } else {
            let mut proc = Process::spawn(&mut cmd).unwrap();
            if mode == "exit-code" {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !proc.exited().unwrap() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(10));
                }
                assert!(proc.exited().unwrap());
            }
            let mut out = Vec::new();
            let reaped = wire::reap_gamescope(&mut proc, Duration::from_secs(2), &mut out).unwrap();
            assert_eq!(reaped.status, expect_status, "mode={mode} arg={arg}");
            assert_eq!(reaped.accepted, expect_accepted, "mode={mode} arg={arg}");
            assert_eq!(reaped.forced_kill, expect_forced, "mode={mode} arg={arg}");
        }
    }

    // 2. Display helper lifecycle: writes display + neutral-pid, stops neutral on baseline-taken, writes baseline-ready, exits on stop.
    let disp_dir = scratch.dir("display");
    let disp_dir_str = disp_dir.to_string_lossy().into_owned();
    let cfg = display::DisplayConfig {
        base: disp_dir.clone(),
        display: ":2".into(),
        poll: Duration::from_millis(20),
        term_grace: Duration::from_secs(2),
    };
    let disp_dir_bg = disp_dir.clone();
    let driver = thread::spawn(move || {
        wait_for_file(&disp_dir_bg.join("neutral-pid"), Duration::from_secs(5));
        wait_for_file(&disp_dir_bg.join("neutral-started"), Duration::from_secs(5));
        assert_eq!(
            fs::read_to_string(disp_dir_bg.join("display"))
                .unwrap()
                .trim(),
            ":2"
        );
        wire::atomic_write(&disp_dir_bg.join("baseline-taken"), b"yes\n").unwrap();
        wait_for_file(&disp_dir_bg.join("baseline-ready"), Duration::from_secs(5));
        wire::atomic_write(&disp_dir_bg.join("stop"), b"yes\n").unwrap();
    });
    let mut neutral_cmd = fixture(&["display-neutral", &disp_dir_str]);
    display::run_with(&cfg, &mut neutral_cmd).unwrap();
    driver.join().unwrap();
    let neutral_pid = wire::read_u64_file(&disp_dir.join("neutral-pid")).unwrap() as u32;
    process_absent(neutral_pid);

    // 3. Gamescope session lifecycle (positive + wrong-renderer rejection + escaped grandchild subreaper cleanup).
    let sample_png = scratch.0.join("sample.png");
    let mut valid_png = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
    valid_png.extend_from_slice(&wire::PNG_IEND_TAIL);
    fs::write(&sample_png, &valid_png).unwrap();

    let gs_dir = scratch.dir("gamescope-ok");
    let gs_dir_str = gs_dir.to_string_lossy().into_owned();
    let sample_str = sample_png.to_string_lossy().into_owned();
    let gs_bg = gs_dir.clone();
    let gs_driver = thread::spawn(move || {
        wait_for_file(&gs_bg.join("baseline-taken"), Duration::from_secs(5));
        for suffix in wire::CAPTURE_SUFFIXES {
            wire::atomic_write(&gs_bg.join(format!("capture-request{suffix}")), b"43\n").unwrap();
            wait_for_file(
                &gs_bg.join(format!("capture-complete{suffix}")),
                Duration::from_secs(5),
            );
            wait_for_file(
                &gs_bg.join(format!("visible-ready{suffix}")),
                Duration::from_secs(5),
            );
        }
        wire::atomic_write(&gs_bg.join("stop"), b"yes\n").unwrap();
    });
    let gs_cfg = gamescope::GamescopeConfig {
        base: gs_dir.clone(),
        socket: gs_dir.join("gamescope-0"),
        ready_timeout: Duration::from_secs(5),
        settle: Duration::from_millis(20),
        capture_cmd_timeout: Duration::from_secs(5),
        png_polls: 4,
        png_poll_interval: Duration::from_millis(20),
        request_timeout: Duration::from_secs(5),
        stop_timeout: Duration::from_secs(5),
        reap_grace: Duration::from_secs(2),
        verify_stock_renderer: false,
    };
    let mut gs_cmd = fixture(&["fake-gamescope", &gs_dir_str, "clean-term"]);
    let mut gs_out = Vec::new();
    gamescope::run_session(&gs_cfg, &mut gs_cmd, &mut gs_out, |img| {
        fixture(&["fake-gamescopectl", &sample_str, &img.to_string_lossy()])
    })
    .unwrap();
    gs_driver.join().unwrap();
    let gs_text = String::from_utf8(gs_out).unwrap();
    assert!(gs_text.contains("FRICO_VISIBLE_BASELINE "));
    assert_eq!(
        gs_text.matches("FRICO_VISIBLE_CAPTURE ").count(),
        wire::CAPTURE_SUFFIXES.len()
    );
    assert_eq!(
        fs::read_to_string(gs_dir.join("exit-status"))
            .unwrap()
            .trim(),
        "143"
    );

    // Wrong renderer must fail closed.
    let gs_bad = scratch.dir("gamescope-bad-renderer");
    let gs_bad_str = gs_bad.to_string_lossy().into_owned();
    let gs_bad_cfg = gamescope::GamescopeConfig {
        base: gs_bad.clone(),
        socket: gs_bad.join("gamescope-0"),
        ready_timeout: Duration::from_millis(400),
        settle: Duration::from_millis(10),
        capture_cmd_timeout: Duration::from_secs(2),
        png_polls: 2,
        png_poll_interval: Duration::from_millis(10),
        request_timeout: Duration::from_secs(1),
        stop_timeout: Duration::from_secs(1),
        reap_grace: Duration::from_secs(2),
        verify_stock_renderer: false,
    };
    let mut gs_bad_cmd = fixture(&["fake-gamescope", &gs_bad_str, "wrong-renderer"]);
    assert!(
        gamescope::run_session(&gs_bad_cfg, &mut gs_bad_cmd, &mut Vec::new(), |img| {
            fixture(&["fake-gamescopectl", &sample_str, &img.to_string_lossy()])
        })
        .is_err()
    );

    // Escaped grandchild ignoring TERM is reaped by subreaper and flagged as forced kill.
    let gs_esc = scratch.dir("gamescope-escape");
    let gs_esc_str = gs_esc.to_string_lossy().into_owned();
    let gs_esc_bg = gs_esc.clone();
    let esc_driver = thread::spawn(move || {
        wait_for_file(&gs_esc_bg.join("baseline-taken"), Duration::from_secs(5));
        for suffix in wire::CAPTURE_SUFFIXES {
            wire::atomic_write(&gs_esc_bg.join(format!("capture-request{suffix}")), b"43\n")
                .unwrap();
        }
        wait_for_file(&gs_esc_bg.join("visible-ready"), Duration::from_secs(5));
        wire::atomic_write(&gs_esc_bg.join("stop"), b"yes\n").unwrap();
    });
    let gs_esc_cfg = gamescope::GamescopeConfig {
        base: gs_esc.clone(),
        socket: gs_esc.join("gamescope-0"),
        ready_timeout: Duration::from_secs(5),
        settle: Duration::from_millis(10),
        capture_cmd_timeout: Duration::from_secs(5),
        png_polls: 4,
        png_poll_interval: Duration::from_millis(20),
        request_timeout: Duration::from_secs(5),
        stop_timeout: Duration::from_secs(5),
        reap_grace: Duration::from_millis(200),
        verify_stock_renderer: false,
    };
    let mut gs_esc_cmd = fixture(&["fake-gamescope", &gs_esc_str, "escape-child"]);
    let mut esc_out = Vec::new();
    assert!(
        gamescope::run_session(&gs_esc_cfg, &mut gs_esc_cmd, &mut esc_out, |img| {
            fixture(&["fake-gamescopectl", &sample_str, &img.to_string_lossy()])
        })
        .is_err()
    );
    esc_driver.join().unwrap();
    assert!(
        String::from_utf8_lossy(&esc_out).contains("FRICO_VISIBLE_ERROR=gamescope_forced_kill")
    );
    let escaped_pid = wire::read_u64_file(&gs_esc.join("escaped.pid")).unwrap() as u32;
    process_absent(escaped_pid);

    // 4. Monado session lifecycle (positive + inspect failure + forced kill).
    let mon_dir = scratch.dir("monado-ok");
    let mon_dir_str = mon_dir.to_string_lossy().into_owned();
    let mon_bg = mon_dir.clone();
    let mon_driver = thread::spawn(move || {
        wait_for_file(&mon_bg.join("inspect-ready"), Duration::from_secs(5));
        wire::atomic_write(&mon_bg.join("captured"), b"yes\n").unwrap();
    });
    let mon_cfg = monado::MonadoConfig {
        base: mon_dir.clone(),
        display: ":0".into(),
        ipc_timeout: Duration::from_secs(5),
        xcb_timeout: Duration::from_secs(5),
        inspect_timeout: Duration::from_secs(5),
        client_finish_timeout: Duration::from_secs(5),
        client_reap_grace: Duration::from_secs(1),
        monado_reap_grace: Duration::from_secs(2),
        verify_stock_maps: false,
    };
    let mut mon_out = Vec::new();
    monado::run_session(
        &mon_cfg,
        &mut fixture(&["fake-monado", &mon_dir_str, "clean"]),
        &mut fixture(&["fake-client", &mon_dir_str, "66", "wait-captured"]),
        &mut fixture(&["fake-inspect", &mon_dir_str, "0"]),
        &mut mon_out,
    )
    .unwrap();
    mon_driver.join().unwrap();
    assert_eq!(
        String::from_utf8(mon_out).unwrap(),
        "FRICO_VISIBLE_XCB verified\n"
    );
    assert!(
        fs::read_to_string(mon_dir.join("client.json"))
            .unwrap()
            .contains("\"rendered_frames_submitted\":66")
    );

    // Inspect failure emits exact window_pixels_not_ready error and cleans up both children.
    let mon_fail = scratch.dir("monado-inspect-fail");
    let mon_fail_str = mon_fail.to_string_lossy().into_owned();
    let mon_fail_cfg = monado::MonadoConfig {
        base: mon_fail.clone(),
        display: ":0".into(),
        ipc_timeout: Duration::from_secs(5),
        xcb_timeout: Duration::from_secs(5),
        inspect_timeout: Duration::from_secs(5),
        client_finish_timeout: Duration::from_secs(5),
        client_reap_grace: Duration::from_millis(500),
        monado_reap_grace: Duration::from_secs(2),
        verify_stock_maps: false,
    };
    let mut fail_out = Vec::new();
    assert!(
        monado::run_session(
            &mon_fail_cfg,
            &mut fixture(&["fake-monado", &mon_fail_str, "clean"]),
            &mut fixture(&["fake-client", &mon_fail_str, "66", "wait-captured"]),
            &mut fixture(&["fake-inspect", &mon_fail_str, "1"]),
            &mut fail_out,
        )
        .is_err()
    );
    assert!(
        String::from_utf8_lossy(&fail_out).contains("FRICO_VISIBLE_ERROR=window_pixels_not_ready")
    );

    // 5. PID 1 orchestrator lifecycle: full success + stalled post-capture failure + invalid display refusal.
    let orch_ok = scratch.dir("orch-ok");
    let gfx_ok = orch_ok.join("gfx");
    let xr_ok = orch_ok.join("xr");
    let proc_ok = orch_ok.join("proc");
    fs::create_dir_all(&gfx_ok).unwrap();
    fs::create_dir_all(&xr_ok).unwrap();
    fs::create_dir_all(&proc_ok).unwrap();
    let init_cfg = init::InitConfig {
        gfx_dir: gfx_ok.clone(),
        xr_dir: xr_ok.clone(),
        proc_root: proc_ok.clone(),
        baseline_timeout: Duration::from_secs(5),
        inspect_timeout: Duration::from_secs(5),
        capture_timeout: Duration::from_secs(5),
        capture_poll: Duration::from_millis(20),
        continued_polls: 25,
        continued_interval: Duration::from_millis(20),
        transfer_timeout: Duration::from_secs(5),
        transfer_poll: Duration::from_millis(20),
        xr_wait_timeout: Duration::from_secs(5),
        gamescope_wait_timeout: Duration::from_secs(5),
        worker_reap_grace: Duration::from_secs(2),
        check_lingering: true,
    };
    let mut orch_out = Vec::new();
    let ok = init::orchestrate(
        &init_cfg,
        &mut orch_out,
        || {
            Process::spawn(&mut fixture(&[
                "orch-gamescope",
                &gfx_ok.to_string_lossy(),
                &xr_ok.to_string_lossy(),
                ":0",
                "143",
            ]))
        },
        |disp| {
            assert_eq!(disp, ":0");
            Process::spawn(&mut fixture(&[
                "orch-monado",
                &xr_ok.to_string_lossy(),
                &gfx_ok.to_string_lossy(),
                "pass",
            ]))
        },
    );
    assert!(
        ok,
        "orchestrate failed: {}",
        String::from_utf8_lossy(&orch_out)
    );
    let orch_text = String::from_utf8(orch_out).unwrap();
    assert!(orch_text.contains("FRICO_VISIBLE_FRONT 36\n"));
    assert!(orch_text.contains("FRICO_VISIBLE_PROGRESS 43 63 65\n"));
    assert_eq!(
        orch_text.matches("FRICO_VISIBLE_PROGRESS ").count(),
        wire::CAPTURE_SUFFIXES.len()
    );
    assert!(orch_text.contains("FRICO_VISIBLE_CLIENT "));
    assert!(orch_text.contains("FRICO_VISIBLE_CLEAN monado 0 gamescope 143\n"));
    assert!(orch_text.contains("FRICO_VISIBLE_SHUTDOWN poweroff\n"));

    // Stalled submission emits exact no_post_capture_submission + guest_shutdown_failure.
    let orch_stall = scratch.dir("orch-stall");
    let gfx_st = orch_stall.join("gfx");
    let xr_st = orch_stall.join("xr");
    let proc_st = orch_stall.join("proc");
    fs::create_dir_all(&gfx_st).unwrap();
    fs::create_dir_all(&xr_st).unwrap();
    fs::create_dir_all(&proc_st).unwrap();
    let stall_cfg = init::InitConfig {
        gfx_dir: gfx_st.clone(),
        xr_dir: xr_st.clone(),
        proc_root: proc_st.clone(),
        continued_polls: 5,
        continued_interval: Duration::from_millis(10),
        ..init_cfg
    };
    let mut stall_out = Vec::new();
    let stalled = init::orchestrate(
        &stall_cfg,
        &mut stall_out,
        || {
            Process::spawn(&mut fixture(&[
                "orch-gamescope",
                &gfx_st.to_string_lossy(),
                &xr_st.to_string_lossy(),
                ":0",
                "0",
            ]))
        },
        |_| {
            Process::spawn(&mut fixture(&[
                "orch-monado",
                &xr_st.to_string_lossy(),
                &gfx_st.to_string_lossy(),
                "stalled",
            ]))
        },
    );
    assert!(!stalled);
    let stall_text = String::from_utf8(stall_out).unwrap();
    assert!(stall_text.contains("FRICO_VISIBLE_ERROR=no_post_capture_submission\n"));
    assert!(stall_text.contains("FRICO_VISIBLE_ERROR=guest_shutdown_failure\n"));
    assert!(!stall_text.contains("FRICO_VISIBLE_SHUTDOWN poweroff"));

    // 6. Optional host/ARM64 serial parity fixture against unchanged Python host evaluator.
    if let Some(serial_dir) = env::var_os("FRICO_VISIBLE_SERIAL_FIXTURE") {
        let dir = PathBuf::from(serial_dir);
        let mut transcript = Vec::new();
        std::io::Write::write_all(
            &mut transcript,
            b"FRICO_VISIBLE_IDENTITY 12345 992 0 0660\n",
        )
        .unwrap();
        wire::emit_packet(
            &mut transcript,
            "BASELINE",
            &dir.join("baseline.png"),
            wire::MAX_PNG_BYTES,
        )
        .unwrap();
        std::io::Write::write_all(&mut transcript, b"FRICO_VISIBLE_XCB verified\n").unwrap();
        std::io::Write::write_all(&mut transcript, b"FRICO_VISIBLE_FRONT 36\n").unwrap();
        wire::emit_packet(
            &mut transcript,
            "CAPTURE",
            &dir.join("capture.png"),
            wire::MAX_PNG_BYTES,
        )
        .unwrap();
        std::io::Write::write_all(&mut transcript, b"FRICO_VISIBLE_PROGRESS 43 63 65\n").unwrap();
        wire::emit_packet(
            &mut transcript,
            "CLIENT",
            &dir.join("client.json"),
            wire::MAX_CLIENT_JSON_BYTES,
        )
        .unwrap();
        std::io::Write::write_all(
            &mut transcript,
            b"FRICO_VISIBLE_CLEAN monado 0 gamescope 143\nFRICO_VISIBLE_SHUTDOWN poweroff\n[   30.196557] reboot: Power down\n",
        )
        .unwrap();
        fs::write(dir.join("visible.serial"), transcript).unwrap();
    }
}

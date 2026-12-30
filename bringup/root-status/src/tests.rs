// SPDX-License-Identifier: MIT
use super::*;
use std::os::fd::FromRawFd;

#[test]
fn exact_registered_mode() {
    assert!(has_bootloader(b"recovery bootloader\n\0"));
    assert!(has_bootloader(b"bootloader recovery\n"));
    assert!(!has_bootloader(b"recovery bootloader-extra\n"));
    assert!(!has_bootloader(b""));
}

#[test]
fn feed_then_query_and_request_return_on_one_pty() {
    session(false);
}

#[test]
fn trial_requires_fresh_matching_status_on_one_pty() {
    session(true);
}

fn session(trial: bool) {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty initializes both descriptors, transferred once on success.
    let (host, mut guest) = unsafe {
        assert_eq!(
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null()
            ),
            0
        );
        (File::from_raw_fd(master), File::from_raw_fd(slave))
    };
    raw(&guest).unwrap();
    let mut client = Command::new("python3")
        .env(
            "FRICO_TEST_UPDATER",
            cfg!(all(feature = "updater", not(feature = "display-test"))).to_string(),
        )
        .env(
            "FRICO_TEST_BTREADY",
            cfg!(all(
                feature = "bluetooth-probe",
                not(feature = "display-test")
            ))
            .to_string(),
        )
        .env(
            "FRICO_TEST_PRESENT2",
            cfg!(all(feature = "present-poll", not(feature = "display-test"))).to_string(),
        )
        .env(
            "FRICO_TEST_PICOINIT",
            cfg!(all(feature = "pico-init", not(feature = "display-test"))).to_string(),
        )
        .env(
            "FRICO_TEST_PRESENT",
            cfg!(all(
                feature = "present-summary",
                not(feature = "display-test")
            ))
            .to_string(),
        )
        .env(
            "FRICO_TEST_DETAIL",
            cfg!(all(
                feature = "tracking-detail",
                not(feature = "display-test")
            ))
            .to_string(),
        )
        .env(
            "FRICO_TEST_STOCK",
            if cfg!(all(
                feature = "stock-tracking",
                not(feature = "display-test")
            )) {
                "1"
            } else {
                "0"
            },
        )
        .env(
            "FRICO_TEST_TRACKING2",
            if cfg!(all(feature = "tracking2", not(feature = "display-test"))) {
                "1"
            } else {
                "0"
            },
        )
        .env(
            "FRICO_TEST_STARTUP2",
            if cfg!(all(feature = "startup2", not(feature = "display-test"))) {
                "1"
            } else {
                "0"
            },
        )
        .args(["-B", "test_client.py", if trial { "trial" } else { "pty" }])
        .env(
            "FRICO_TEST_PERSISTENCE",
            cfg!(all(
                feature = "persistence-probe",
                not(feature = "display-test")
            ))
            .to_string(),
        )
        .env(
            "FRICO_TEST_PSI2",
            if cfg!(all(
                feature = "interface-progress",
                not(feature = "display-test")
            )) {
                "1"
            } else {
                "0"
            },
        )
        .env(
            "FRICO_TEST_PSI",
            if cfg!(all(feature = "psi", not(feature = "display-test"))) {
                "1"
            } else {
                "0"
            },
        )
        .env(
            "FRICO_TEST_VOLUME",
            if cfg!(all(feature = "volume-probe", not(feature = "display-test"))) {
                "1"
            } else {
                "0"
            },
        )
        .env(
            "FRICO_TEST_DIRECT2",
            if cfg!(feature = "display-test") {
                "1"
            } else {
                "0"
            },
        )
        .stdin(host)
        .spawn()
        .unwrap();
    let mut greeting = [0; 1];
    guest.read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting, b"?");
    writeln!(guest, "FRICO_ROOT_V1 {}", "a".repeat(64)).unwrap();
    let mut stream = [0; 5];
    guest.read_exact(&mut stream).unwrap();
    assert_eq!(&stream, b"bytes");
    guest.write_all(b"FRICO_ROOT_VERIFIED\n").unwrap();
    let queries = std::cell::Cell::new(0);
    #[cfg(all(feature = "interface-progress", not(feature = "display-test")))]
    let mut interface_queries = 0;
    let mut graphics_queries = 0;
    let mut dxvk_queries = 0;
    let result = serve(
        guest.try_clone().unwrap(),
        trial,
        || {
            queries.set(queries.get() + 1);
            Ok("degraded".into())
        },
        || {
            "active/running/success/? failed/failed/exit-code/2 missing/unknown/unknown/? 111100"
                .into()
        },
        || format!("{}1?", "unknown/unknown/unknown/? ".repeat(17)),
        || {
            "active/running/success/? inactive/dead/success/? active/running/success/? unknown/unknown/unknown/? 0000??".into()
        },
        || "42 discharging -15 40 5120 001".into(),
        #[cfg(all(feature = "psi", not(feature = "display-test")))]
        psi::tests::fixture,
        #[cfg(all(feature = "interface-progress", not(feature = "display-test")))]
        || {
            interface_queries += 1;
            "111 121 0 0 1 2 100 10 0 0 1 0".into()
        },
        |tty, paced| {
            tty.write_all(if paced {
                b"FRICO_UFS_NO\n"
            } else {
                b"\x00\xff\n\r"
            })
        },
        |op| match op {
            "status" => "unknown away".into(),
            "left" => "paired".into(),
            _ => panic!("unexpected operation"),
        },
        || "a650 1111111111101".into(),
        || {
            graphics_queries += 1;
            turnip::fixture(graphics_queries)
        },
        || {
            let reply = turnip::dxvk::tests::fixture(dxvk_queries);
            dxvk_queries += 1;
            reply
        },
        || "boot-tail 1?11??1".into(),
        || {
            format!(
                "{}111101011 0 9 1024 512 256 3 81/2/0/300/0 0/1/3/10/20 0/0/0/0/0 boot-tail 1{}1{} 201 200 199 20 200 ? 77/6/202 ?/?/?",
                "active/running/success/? ".repeat(4),
                "?".repeat(19),
                "?".repeat(17)
            )
        },
        || {
            "1111 1/0/1108 ? ? ? 0/0/8/9/10 30/0/13 ? 31000 110/321-200 1/300/100 2/400/? ? ? ? ? ? 89-11-120 ? 1-1108-88 0".into()
        },
        #[cfg(all(feature = "startup2", not(feature = "display-test")))]
        || "unavailable unavailable 2/102416".into(),
        || "300 ok limited imu-request/10/10 pose-thread/20/240".into(),
        #[cfg(all(feature = "tracking2", not(feature = "display-test")))]
        || "300 400 ok/2 sw/310 ph/330 limited/1 ex/330".into(),
        #[cfg(all(feature = "tracking-detail", not(feature = "display-test")))]
        || {
            "300 400 ok/2 sw/310 ph/330 limited/1 ex/330 20/sample/500/490/3/tracked/on/8/6/untracked/off/0/0".into()
        },
        #[cfg(all(
            feature = "tracking-detail",
            feature = "stock-tracking",
            not(feature = "display-test")
        ))]
        || {
            "450 completed running running running initialized same advancing advancing advancing fresh positive recent 400 unknown 12/sample/20/412/0/1/79/0/0".into()
        },
        #[cfg(all(feature = "stock-tracking", not(feature = "display-test")))]
        || {
            "450 completed running running running initialized same advancing advancing advancing fresh positive recent".into()
        },
        |detail| match detail {
            panel::Detail::Reason => "200 203 0 tail 120/130/read 125/135/error ? ?".into(),
            panel::Detail::Legacy => "200 203 0 unavailable ? ? ? ?".into(),
            panel::Detail::Order => "200 203 0 unavailable ? ? ? ? source-ahead".into(),
        },
        || {
            "phoenix/sm8250 pico4 unavailable unavailable tail 3 0 1 empty 88/empty/vrserver 88/empty/vrserver".into()
        },
        aborts::tests::fixture,
        xcpu::tests::fixture,
        #[cfg(all(feature = "bluetooth-probe", not(feature = "display-test")))]
        || "110?1".into(),
        #[cfg(all(feature = "pico-init", not(feature = "display-test")))]
        pico_init::tests::paired,
        #[cfg(all(feature = "updater", not(feature = "display-test")))]
        |early| {
            if early {
                "existing/0/10000000".into()
            } else {
                "appended/0/00000100 tail/0/00000100 empty/0/00000000".into()
            }
        },
        #[cfg(all(feature = "present-summary", not(feature = "display-test")))]
        present::tests::paired,
        #[cfg(all(feature = "present-poll", not(feature = "display-test")))]
        present::poll::tests::paired,
        #[cfg(all(feature = "volume-probe", not(feature = "display-test")))]
        volume::controls::paired,
    );
    assert!(client.wait().unwrap().success());
    assert_eq!(graphics_queries, 3);
    assert_eq!(dxvk_queries, 53 + usize::from(trial));
    assert_eq!(
        result.unwrap(),
        if trial {
            Reboot::Bootloader
        } else {
            Reboot::Normal
        }
    );
    assert!(queries.get() >= 3);
    #[cfg(all(feature = "interface-progress", not(feature = "display-test")))]
    assert_eq!(interface_queries, usize::from(trial));
}

#[test]
fn connected_panel_requires_bonded_geometry() {
    let root = std::env::temp_dir().join(format!("frico-status-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let dsi = root.join("card4-DSI-1");
    fs::create_dir(&dsi).unwrap();
    fs::write(dsi.join("status"), "connected\n").unwrap();
    assert_eq!(probes::drm(&root, &root), "0?");
    fs::write(dsi.join("modes"), "2160x2160\n").unwrap();
    assert_eq!(probes::drm(&root, &root), "00");
    fs::write(dsi.join("modes"), "4320x2160\n").unwrap();
    assert_eq!(probes::drm(&root, &root), "01");
    fs::write(dsi.join("status"), "disconnected\n").unwrap();
    assert_eq!(probes::drm(&root, &root), "00");
    fs::remove_dir_all(root).unwrap();
}
